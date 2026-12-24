use crate::config::DeliveryConfig;
use anyhow::{anyhow, Context, Result};
use ipnet::IpNet;
use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use zeroize::Zeroize;

const DNS_LOOKUP_TIMEOUT: Duration = Duration::from_secs(15);

#[derive(Debug, Clone, Default)]
pub struct OutboundPolicy {
    pub allow_private_targets: bool,
    pub allowed_private_cidrs: Vec<String>,
    pub allow_unverified_sftp_host_key: bool,
}

impl From<&DeliveryConfig> for OutboundPolicy {
    fn from(cfg: &DeliveryConfig) -> Self {
        Self {
            allow_private_targets: cfg.allow_private_targets,
            allowed_private_cidrs: cfg.allowed_private_cidrs.clone(),
            allow_unverified_sftp_host_key: cfg.allow_unverified_sftp_host_key,
        }
    }
}

/// Validate a remote filename from an SFTP/FTP peer before using it in glob matching,
/// remote paths, or S3 key construction.
pub fn is_safe_remote_filename(name: &str) -> bool {
    if name.is_empty() || name == "." || name == ".." {
        return false;
    }
    !name
        .chars()
        .any(|c| c == '/' || c == '\\' || c == '\0' || c.is_control())
}

/// Validate a remote directory or subpath (e.g. `target.remote_dir`, `remote_subpath`)
/// before joining and traversing/creating directories on an outbound SFTP/FTP peer.
pub fn validate_remote_path_segment_list(path: &str) -> Result<()> {
    if path
        .chars()
        .any(|c| c == '\\' || c == '\0' || c.is_control())
    {
        return Err(anyhow!(
            "invalid remote path {path:?}: contains backslash, NUL, or control character"
        ));
    }
    for seg in path.split('/') {
        let trimmed = seg.trim();
        if seg == "." || seg == ".." || trimmed == "." || trimmed == ".." {
            return Err(anyhow!(
                "invalid remote path {path:?}: path traversal segment '{trimmed}' is not allowed"
            ));
        }
    }
    Ok(())
}

pub fn canonical_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(v4) => IpAddr::V4(v4),
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
    }
}

fn parse_allowed_cidrs(entries: &[String]) -> Vec<IpNet> {
    let mut nets = Vec::new();
    for raw in entries {
        let s = raw.trim();
        if s.is_empty() {
            continue;
        }
        if let Ok(net) = s.parse::<IpNet>() {
            nets.push(net);
        } else if let Ok(ip) = s.parse::<IpAddr>() {
            nets.push(IpNet::from(ip));
        } else {
            tracing::warn!(entry = %s, "ignoring invalid entry in allowed_private_cidrs");
        }
    }
    nets
}

fn matches_allowed_cidrs(ip: IpAddr, allowed_nets: &[IpNet]) -> bool {
    let canon = canonical_ip(ip);
    allowed_nets
        .iter()
        .any(|net| net.contains(&ip) || net.contains(&canon))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum IpClass {
    Public,
    Private,
    AlwaysBlocked(&'static str),
}

fn classify_ipv4(v4: Ipv4Addr) -> IpClass {
    let o = v4.octets();
    // 0.0.0.0/8 (unspecified / "this network")
    if o[0] == 0 {
        return IpClass::AlwaysBlocked("unspecified 0.0.0.0/8");
    }
    // 127.0.0.0/8 (loopback)
    if o[0] == 127 {
        return IpClass::AlwaysBlocked("loopback 127.0.0.0/8");
    }
    // 169.254.0.0/16 (link-local / cloud metadata)
    if o[0] == 169 && o[1] == 254 {
        return IpClass::AlwaysBlocked("link-local/metadata 169.254.0.0/16");
    }
    // 224.0.0.0/4 (multicast)
    if v4.is_multicast() {
        return IpClass::AlwaysBlocked("multicast 224.0.0.0/4");
    }
    // 240.0.0.0/4 (reserved / broadcast 255.255.255.255)
    if o[0] >= 240 {
        return IpClass::AlwaysBlocked("reserved/broadcast 240.0.0.0/4");
    }
    // RFC 5737 documentation ranges: 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24
    if (o[0] == 192 && o[1] == 0 && o[2] == 2)
        || (o[0] == 198 && o[1] == 51 && o[2] == 100)
        || (o[0] == 203 && o[1] == 0 && o[2] == 113)
    {
        return IpClass::AlwaysBlocked("documentation range");
    }
    // 192.0.0.0/24 (IETF protocol assignments)
    if o[0] == 192 && o[1] == 0 && o[2] == 0 {
        return IpClass::AlwaysBlocked("reserved 192.0.0.0/24");
    }
    // 198.18.0.0/15 (benchmarking, RFC 2544)
    if o[0] == 198 && (o[1] == 18 || o[1] == 19) {
        return IpClass::AlwaysBlocked("benchmarking 198.18.0.0/15");
    }

    // RFC 1918 private networks
    if o[0] == 10 || (o[0] == 172 && (16..=31).contains(&o[1])) || (o[0] == 192 && o[1] == 168) {
        return IpClass::Private;
    }
    // RFC 6598 CGNAT shared address space: 100.64.0.0/10
    if o[0] == 100 && (64..=127).contains(&o[1]) {
        return IpClass::Private;
    }

    IpClass::Public
}

fn classify_ipv6(v6: Ipv6Addr) -> IpClass {
    if let Some(v4) = v6.to_ipv4_mapped() {
        return classify_ipv4(v4);
    }

    if v6.is_unspecified() {
        return IpClass::AlwaysBlocked("unspecified ::");
    }
    if v6.is_loopback() {
        return IpClass::AlwaysBlocked("loopback ::1");
    }
    if v6.is_multicast() {
        return IpClass::AlwaysBlocked("multicast ff00::/8");
    }

    let s = v6.segments();

    // Link-local fe80::/10
    if (s[0] & 0xffc0) == 0xfe80 {
        return IpClass::AlwaysBlocked("link-local fe80::/10");
    }
    // Deprecated site-local fec0::/10
    if (s[0] & 0xffc0) == 0xfec0 {
        return IpClass::AlwaysBlocked("deprecated site-local fec0::/10");
    }
    // Documentation 2001:db8::/32
    if s[0] == 0x2001 && s[1] == 0x0db8 {
        return IpClass::AlwaysBlocked("documentation 2001:db8::/32");
    }
    // Teredo 2001:0000::/32
    if s[0] == 0x2001 && s[1] == 0x0000 {
        return IpClass::AlwaysBlocked("Teredo 2001:0000::/32");
    }
    // Benchmarking 2001:2::/48
    if s[0] == 0x2001 && s[1] == 0x0002 {
        return IpClass::AlwaysBlocked("benchmarking 2001:2::/48");
    }
    // 6to4 2002::/16
    if s[0] == 0x2002 {
        return IpClass::AlwaysBlocked("6to4 2002::/16");
    }
    // Discard-only 100::/64
    if s[0] == 0x0100 && s[1] == 0 && s[2] == 0 && s[3] == 0 {
        return IpClass::AlwaysBlocked("discard-only 100::/64");
    }
    // RFC 2765 IPv4-translated ::ffff:0:0:0/96
    if s[0] == 0 && s[1] == 0 && s[2] == 0 && s[3] == 0 && s[4] == 0xffff && s[5] == 0 {
        return IpClass::AlwaysBlocked("IPv4-translated ::ffff:0:0:0/96");
    }
    // Deprecated IPv4-compatible ::/96
    if s[0] == 0 && s[1] == 0 && s[2] == 0 && s[3] == 0 && s[4] == 0 && s[5] == 0 {
        return IpClass::AlwaysBlocked("deprecated IPv4-compatible ::/96");
    }
    // NAT64 well-known 64:ff9b::/96 & local-use 64:ff9b:1::/48
    if s[0] == 0x0064
        && s[1] == 0xff9b
        && (s[2] == 0x0001 || (s[2] == 0 && s[3] == 0 && s[4] == 0 && s[5] == 0))
    {
        return IpClass::AlwaysBlocked("NAT64 64:ff9b::/96 or 64:ff9b:1::/48");
    }

    // Unique local address (ULA) fc00::/7
    if (s[0] & 0xfe00) == 0xfc00 {
        return IpClass::Private;
    }

    IpClass::Public
}

fn classify_ip(ip: IpAddr) -> IpClass {
    match ip {
        IpAddr::V4(v4) => classify_ipv4(v4),
        IpAddr::V6(v6) => classify_ipv6(v6),
    }
}

#[cfg(test)]
fn validate_ip(ip: IpAddr, policy: &OutboundPolicy) -> Result<()> {
    let allowed_nets = parse_allowed_cidrs(&policy.allowed_private_cidrs);
    validate_ip_with_nets(ip, policy.allow_private_targets, &allowed_nets)
}

fn validate_ip_with_nets(
    ip: IpAddr,
    allow_private_targets: bool,
    allowed_nets: &[IpNet],
) -> Result<()> {
    if matches_allowed_cidrs(ip, allowed_nets) {
        return Ok(());
    }

    match classify_ip(ip) {
        IpClass::Public => Ok(()),
        IpClass::Private => {
            if allow_private_targets {
                Ok(())
            } else {
                Err(anyhow!(
                    "outbound connection to private IP {ip} blocked by SSRF policy"
                ))
            }
        }
        IpClass::AlwaysBlocked(reason) => Err(anyhow!(
            "outbound connection to {ip} ({reason}) blocked by SSRF policy"
        )),
    }
}

/// Resolve `(host, port)` via DNS and validate every resolved IP against `OutboundPolicy`.
/// Returns all validated `SocketAddr`s so callers can fall back across dual-stack addresses
/// while connecting directly to validated IPs without a second DNS resolution (mitigating DNS rebinding).
pub async fn resolve_and_validate_target(
    host: &str,
    port: u16,
    policy: &OutboundPolicy,
) -> Result<Vec<SocketAddr>> {
    let clean_host = host.trim().trim_start_matches('[').trim_end_matches(']');
    if clean_host.is_empty() {
        return Err(anyhow!("outbound target host is empty"));
    }
    if port == 0 {
        return Err(anyhow!("outbound target port must be non-zero"));
    }

    let addrs: Vec<SocketAddr> = tokio::time::timeout(
        DNS_LOOKUP_TIMEOUT,
        tokio::net::lookup_host((clean_host, port)),
    )
    .await
    .with_context(|| format!("DNS lookup timed out for {clean_host}:{port}"))?
    .with_context(|| format!("DNS lookup failed for {clean_host}:{port}"))?
    .collect();

    if addrs.is_empty() {
        return Err(anyhow!(
            "DNS lookup returned no addresses for {clean_host}:{port}"
        ));
    }

    let allowed_nets = parse_allowed_cidrs(&policy.allowed_private_cidrs);
    for addr in &addrs {
        validate_ip_with_nets(addr.ip(), policy.allow_private_targets, &allowed_nets)
            .with_context(|| {
                format!("target {clean_host}:{port} resolved to disallowed address {addr}")
            })?;
    }

    Ok(addrs)
}

/// Normalize host string (trim brackets, trailing root dots, lowercase, canonical IP formatting).
pub fn normalize_host_for_allowlist(host: &str) -> String {
    let trimmed = host.trim();
    let unbracketed = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed);
    let cleaned = unbracketed.trim_end_matches('.').to_ascii_lowercase();
    if let Ok(ip) = cleaned.parse::<IpAddr>() {
        return ip.to_string();
    }
    cleaned
}

/// Parse a list of `host:port` (or `[ipv6]:port`, or bare `host` using `default_port`) entries.
pub fn parse_host_port_allowlist(entries: &[String], default_port: u16) -> BTreeSet<(String, u16)> {
    let mut out = BTreeSet::new();
    for raw in entries {
        for part in raw.split(',') {
            let item = part.trim();
            if item.is_empty() {
                continue;
            }
            if let Some(rest) = item.strip_prefix('[') {
                if let Some((h, tail)) = rest.split_once(']') {
                    let norm = normalize_host_for_allowlist(h);
                    if norm.is_empty() {
                        continue;
                    }
                    if tail.is_empty() {
                        out.insert((norm, default_port));
                    } else if let Some(p_str) = tail.strip_prefix(':') {
                        if let Ok(port) = p_str.trim().parse::<u16>() {
                            if port > 0 {
                                out.insert((norm, port));
                            }
                        }
                    }
                }
                continue;
            }
            if item.matches(':').count() >= 2 {
                let norm = normalize_host_for_allowlist(item);
                if !norm.is_empty() {
                    out.insert((norm, default_port));
                }
                continue;
            }
            if let Some((h, p_str)) = item.rsplit_once(':') {
                if let Ok(port) = p_str.trim().parse::<u16>() {
                    let norm = normalize_host_for_allowlist(h);
                    if !norm.is_empty() && port > 0 {
                        out.insert((norm, port));
                    }
                    continue;
                }
            }
            let norm = normalize_host_for_allowlist(item);
            if !norm.is_empty() {
                out.insert((norm, default_port));
            }
        }
    }
    out
}

/// Strict SSRF IP check (Redline 6 / manifest-runner parity):
/// unconditionally blocks all private, loopback, link-local, CGNAT, 0.0.0.0/8,
/// IPv4-mapped (::ffff:0:0/96), IPv4-translated (::ffff:0:0:0/96), NAT64, 6to4, Teredo, ULA.
pub fn is_strict_forbidden_ip(ip: IpAddr) -> bool {
    if let IpAddr::V6(v6) = ip {
        if v6.to_ipv4_mapped().is_some() || v6.to_ipv4().is_some() {
            return true;
        }
    }
    classify_ip(ip) != IpClass::Public
}

fn is_nonstandard_numeric_ip_literal(host_clean: &str) -> bool {
    if host_clean.chars().all(|c| c.is_ascii_digit()) {
        return true;
    }
    if host_clean.starts_with("0x")
        && host_clean.len() > 2
        && host_clean[2..].chars().all(|c| c.is_ascii_hexdigit())
    {
        return true;
    }
    let parts: Vec<&str> = host_clean.split('.').collect();
    if (2..=4).contains(&parts.len())
        && parts.iter().all(|p| {
            !p.is_empty()
                && (p.chars().all(|c| c.is_ascii_digit())
                    || (p.starts_with("0x")
                        && p.len() > 2
                        && p[2..].chars().all(|c| c.is_ascii_hexdigit())))
        })
    {
        return true;
    }
    false
}

/// Strict hostname SSRF guard (blocks localhost/.local/.internal/instance-data, trailing root dots,
/// alternative numeric encodings, and any forbidden literal IP).
pub fn is_forbidden_hostname(raw_host: &str) -> bool {
    let host_clean = raw_host
        .trim()
        .trim_matches(['[', ']'])
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if host_clean.is_empty() {
        return true;
    }
    if let Ok(ip) = host_clean.parse::<IpAddr>() {
        return is_strict_forbidden_ip(ip);
    }
    if is_nonstandard_numeric_ip_literal(&host_clean) {
        return true;
    }
    host_clean == "localhost"
        || host_clean.ends_with(".localhost")
        || host_clean == "local"
        || host_clean.ends_with(".local")
        || host_clean == "internal"
        || host_clean.ends_with(".internal")
        || host_clean == "instance-data"
}

pub fn parse_proxy_host_port(proxy_url: &str) -> std::result::Result<(String, u16), String> {
    let stripped = proxy_url
        .trim()
        .strip_prefix("socks5h://")
        .or_else(|| proxy_url.trim().strip_prefix("socks5://"))
        .ok_or_else(|| "egress_proxy_url must start with socks5h://".to_string())?;
    if stripped.contains('@')
        || stripped.contains('/')
        || stripped.contains('?')
        || stripped.contains('#')
        || stripped
            .chars()
            .any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(
            "egress_proxy_url must be a plain socks5h://host:port without credentials or path"
                .to_string(),
        );
    }
    let (host, port_str) = if let Some(rest) = stripped.strip_prefix('[') {
        let (h, tail) = rest
            .split_once("]:")
            .ok_or_else(|| "invalid bracketed IPv6 proxy address".to_string())?;
        (h.to_string(), tail)
    } else {
        let (h, p) = stripped
            .rsplit_once(':')
            .ok_or_else(|| "egress_proxy_url must include explicit :port".to_string())?;
        if h.contains(':') {
            return Err("IPv6 proxy host must be enclosed in brackets".to_string());
        }
        (h.to_string(), p)
    };
    let port: u16 = port_str
        .parse()
        .ok()
        .filter(|&p| p > 0)
        .ok_or_else(|| "invalid egress_proxy_url port".to_string())?;
    if host.is_empty() {
        return Err("egress_proxy_url missing host".to_string());
    }
    Ok((host, port))
}

#[derive(Debug, Clone)]
pub struct SsrfConnectError {
    pub retryable: bool,
    pub code: &'static str,
    pub message: String,
}

pub async fn resolve_and_validate_strict_ssrf(
    host: &str,
    port: u16,
    label: &str,
) -> std::result::Result<Vec<SocketAddr>, SsrfConnectError> {
    if port == 0 {
        return Err(SsrfConnectError {
            retryable: false,
            code: "INVALID_PORT",
            message: format!("{label} port must be non-zero"),
        });
    }
    if is_forbidden_hostname(host) {
        return Err(SsrfConnectError {
            retryable: false,
            code: "SSRF_BLOCKED",
            message: format!("forbidden {label} hostname or IP target"),
        });
    }
    let lookup_host_str = host.trim().trim_matches(['[', ']']);
    let addrs: Vec<SocketAddr> = tokio::time::timeout(
        DNS_LOOKUP_TIMEOUT,
        tokio::net::lookup_host((lookup_host_str, port)),
    )
    .await
    .map_err(|_| SsrfConnectError {
        retryable: true,
        code: "DNS_RESOLVE_FAILED",
        message: format!("{label} DNS resolve timed out"),
    })?
    .map_err(|e| SsrfConnectError {
        retryable: true,
        code: "DNS_RESOLVE_FAILED",
        message: format!("{label} DNS resolve failed: {e}"),
    })?
    .collect();
    if addrs.is_empty() {
        return Err(SsrfConnectError {
            retryable: true,
            code: "DNS_EMPTY",
            message: format!("{label} DNS returned no addresses"),
        });
    }
    for a in &addrs {
        if is_strict_forbidden_ip(a.ip()) {
            return Err(SsrfConnectError {
                retryable: false,
                code: "SSRF_BLOCKED",
                message: format!("resolved {label} IP is forbidden by SSRF policy"),
            });
        }
    }
    Ok(addrs)
}

pub fn select_pinned_addr(
    addrs: &[SocketAddr],
    label: &str,
) -> std::result::Result<SocketAddr, SsrfConnectError> {
    addrs
        .iter()
        .copied()
        .find(|a| a.is_ipv4())
        .or_else(|| addrs.first().copied())
        .ok_or_else(|| SsrfConnectError {
            retryable: true,
            code: "DNS_EMPTY",
            message: format!("{label} DNS returned no addresses"),
        })
}

/// Builds an RFC 1928 SOCKS5 CONNECT request using ONLY literal IP addressing (`ATYP=0x01` IPv4
/// or `ATYP=0x04` IPv6), never `ATYP=0x03` (DOMAINNAME), eliminating proxy-side split-horizon DNS
/// and DNS rebinding SSRF bypasses.
pub fn build_socks5_connect_request(
    target_addr: SocketAddr,
) -> std::result::Result<Vec<u8>, SsrfConnectError> {
    if is_strict_forbidden_ip(target_addr.ip()) {
        return Err(SsrfConnectError {
            retryable: false,
            code: "SSRF_BLOCKED",
            message: "resolved target IP is forbidden by SSRF policy".to_string(),
        });
    }
    match target_addr {
        SocketAddr::V4(v4) => {
            let mut req = Vec::with_capacity(10);
            req.extend_from_slice(&[0x05, 0x01, 0x00, 0x01]);
            req.extend_from_slice(&v4.ip().octets());
            req.extend_from_slice(&v4.port().to_be_bytes());
            Ok(req)
        }
        SocketAddr::V6(v6) => {
            let mut req = Vec::with_capacity(22);
            req.extend_from_slice(&[0x05, 0x01, 0x00, 0x04]);
            req.extend_from_slice(&v6.ip().octets());
            req.extend_from_slice(&v6.port().to_be_bytes());
            Ok(req)
        }
    }
}

pub async fn connect_via_socks5h(
    proxy_url: &str,
    proxy_user: Option<&str>,
    proxy_pass: Option<&str>,
    target_host: &str,
    target_port: u16,
) -> std::result::Result<(TcpStream, SocketAddr), SsrfConnectError> {
    let clean_target_lookup = target_host.trim().trim_matches(['[', ']']);
    let target_addrs =
        resolve_and_validate_strict_ssrf(clean_target_lookup, target_port, "target").await?;
    let pinned_target = select_pinned_addr(&target_addrs, "target")?;
    connect_via_socks5h_pinned(proxy_url, proxy_user, proxy_pass, pinned_target).await
}

pub async fn connect_via_socks5h_pinned(
    proxy_url: &str,
    proxy_user: Option<&str>,
    proxy_pass: Option<&str>,
    pinned_target: SocketAddr,
) -> std::result::Result<(TcpStream, SocketAddr), SsrfConnectError> {
    let connect_req = build_socks5_connect_request(pinned_target)?;

    let (proxy_host, proxy_port) =
        parse_proxy_host_port(proxy_url).map_err(|m| SsrfConnectError {
            retryable: false,
            code: "SSRF_BLOCKED",
            message: m,
        })?;
    let proxy_addrs = resolve_and_validate_strict_ssrf(&proxy_host, proxy_port, "proxy").await?;
    let proxy_addr = select_pinned_addr(&proxy_addrs, "proxy")?;
    let mut stream = TcpStream::connect(proxy_addr)
        .await
        .map_err(|e| SsrfConnectError {
            retryable: true,
            code: "SOCKS5_CONNECT_FAILED",
            message: format!("socks5h connect failed: {e}"),
        })?;

    let use_auth = proxy_user.is_some_and(|u| !u.is_empty());
    let greeting: &[u8] = if use_auth {
        &[0x05, 0x02, 0x00, 0x02]
    } else {
        &[0x05, 0x01, 0x00]
    };
    stream
        .write_all(greeting)
        .await
        .map_err(|e| SsrfConnectError {
            retryable: true,
            code: "SOCKS5_CONNECT_FAILED",
            message: format!("socks5h greeting write failed: {e}"),
        })?;
    let mut resp = [0u8; 2];
    stream
        .read_exact(&mut resp)
        .await
        .map_err(|e| SsrfConnectError {
            retryable: true,
            code: "SOCKS5_CONNECT_FAILED",
            message: format!("socks5h greeting read failed: {e}"),
        })?;
    if resp[0] != 0x05 {
        return Err(SsrfConnectError {
            retryable: true,
            code: "SOCKS5_CONNECT_FAILED",
            message: "invalid socks5h server version".into(),
        });
    }
    if resp[1] == 0x02 {
        let u = proxy_user.unwrap_or("").as_bytes();
        let p = proxy_pass.unwrap_or("").as_bytes();
        if u.len() > 255 || p.len() > 255 {
            return Err(SsrfConnectError {
                retryable: false,
                code: "SOCKS5_AUTH_INVALID",
                message: "socks5h credentials exceed 255 bytes".into(),
            });
        }
        let mut auth = Vec::with_capacity(3 + u.len() + p.len());
        auth.push(0x01);
        auth.push(u.len() as u8);
        auth.extend_from_slice(u);
        auth.push(p.len() as u8);
        auth.extend_from_slice(p);
        let write_res = stream.write_all(&auth).await;
        auth.zeroize();
        write_res.map_err(|e| SsrfConnectError {
            retryable: true,
            code: "SOCKS5_CONNECT_FAILED",
            message: format!("socks5h auth write failed: {e}"),
        })?;
        let mut aresp = [0u8; 2];
        stream
            .read_exact(&mut aresp)
            .await
            .map_err(|e| SsrfConnectError {
                retryable: true,
                code: "SOCKS5_CONNECT_FAILED",
                message: format!("socks5h auth read failed: {e}"),
            })?;
        if aresp[1] != 0x00 {
            return Err(SsrfConnectError {
                retryable: false,
                code: "SOCKS5_AUTH_REJECTED",
                message: "socks5h authentication rejected".into(),
            });
        }
    } else if resp[1] != 0x00 {
        return Err(SsrfConnectError {
            retryable: false,
            code: "SOCKS5_AUTH_REJECTED",
            message: "socks5h unsupported auth method".into(),
        });
    }

    stream
        .write_all(&connect_req)
        .await
        .map_err(|e| SsrfConnectError {
            retryable: true,
            code: "SOCKS5_CONNECT_FAILED",
            message: format!("socks5h connect req failed: {e}"),
        })?;

    let mut hdr = [0u8; 4];
    stream
        .read_exact(&mut hdr)
        .await
        .map_err(|e| SsrfConnectError {
            retryable: true,
            code: "SOCKS5_CONNECT_FAILED",
            message: format!("socks5h connect resp failed: {e}"),
        })?;
    if hdr[1] != 0x00 {
        return Err(SsrfConnectError {
            retryable: true,
            code: "SOCKS5_CONNECT_FAILED",
            message: format!("socks5h target connect rejected (code {})", hdr[1]),
        });
    }
    let skip_len = match hdr[3] {
        0x01 => 4 + 2,
        0x04 => 16 + 2,
        0x03 => {
            let mut l = [0u8; 1];
            stream
                .read_exact(&mut l)
                .await
                .map_err(|e| SsrfConnectError {
                    retryable: true,
                    code: "SOCKS5_CONNECT_FAILED",
                    message: format!("socks5h domain len read failed: {e}"),
                })?;
            (l[0] as usize) + 2
        }
        _ => {
            return Err(SsrfConnectError {
                retryable: true,
                code: "SOCKS5_CONNECT_FAILED",
                message: "socks5h invalid atyp".into(),
            })
        }
    };
    let mut discard = vec![0u8; skip_len];
    stream
        .read_exact(&mut discard)
        .await
        .map_err(|e| SsrfConnectError {
            retryable: true,
            code: "SOCKS5_CONNECT_FAILED",
            message: format!("socks5h tail read failed: {e}"),
        })?;
    Ok((stream, pinned_target))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn default_policy() -> OutboundPolicy {
        OutboundPolicy::default()
    }

    fn private_allowed_policy() -> OutboundPolicy {
        OutboundPolicy {
            allow_private_targets: true,
            allowed_private_cidrs: vec![],
            allow_unverified_sftp_host_key: false,
        }
    }

    #[test]
    fn test_default_policy_allows_public_ips() {
        let p = default_policy();
        for s in [
            "1.1.1.1",
            "8.8.8.8",
            "93.184.216.34",
            "2606:4700:4700::1111",
            "2001:4860:4860::8888",
        ] {
            let ip: IpAddr = s.parse().unwrap();
            assert!(
                validate_ip(ip, &p).is_ok(),
                "expected public IP {s} to be allowed"
            );
        }
    }

    #[test]
    fn test_default_policy_blocks_loopback_metadata_reserved_and_private() {
        let p = default_policy();
        let blocked = [
            // Unspecified
            "0.0.0.0",
            "0.1.2.3",
            "::",
            "::ffff:0.0.0.0",
            // Loopback
            "127.0.0.1",
            "127.255.255.254",
            "::1",
            "::ffff:127.0.0.1",
            // Link-local / Cloud metadata
            "169.254.169.254",
            "169.254.0.1",
            "fe80::1",
            "::ffff:169.254.169.254",
            // Multicast / Broadcast / Reserved / Documentation
            "224.0.0.1",
            "240.0.0.1",
            "255.255.255.255",
            "192.0.2.1",
            "198.51.100.5",
            "203.0.113.9",
            "198.18.0.1",
            "ff02::1",
            "2001:db8::1",
            // RFC1918 / CGNAT / ULA + IPv4-mapped equivalents
            "10.0.0.1",
            "172.16.0.1",
            "172.31.255.254",
            "192.168.1.1",
            "100.64.0.1",
            "100.127.255.254",
            "fc00::1",
            "fd12:3456::1",
            "::ffff:10.0.0.1",
            "::ffff:192.168.1.10",
            "::ffff:100.64.1.2",
            // NAT64 wrapping metadata / loopback
            "64:ff9b::169.254.169.254",
            "64:ff9b::127.0.0.1",
        ];
        for s in blocked {
            let ip: IpAddr = s.parse().unwrap();
            assert!(
                validate_ip(ip, &p).is_err(),
                "expected IP {s} to be blocked under default policy"
            );
        }
    }

    #[test]
    fn test_allow_private_targets_still_blocks_loopback_and_metadata() {
        let p = private_allowed_policy();
        for s in [
            "10.1.2.3",
            "172.16.5.6",
            "192.168.0.1",
            "100.64.0.1",
            "fd00::1",
            "::ffff:10.0.0.5",
        ] {
            let ip: IpAddr = s.parse().unwrap();
            assert!(
                validate_ip(ip, &p).is_ok(),
                "expected private IP {s} to be allowed when allow_private_targets=true"
            );
        }
        for s in [
            "127.0.0.1",
            "::1",
            "::ffff:127.0.0.1",
            "169.254.169.254",
            "fe80::1",
            "::ffff:169.254.169.254",
            "0.0.0.0",
            "::",
            "224.0.0.1",
            "192.0.2.1",
            "2001:db8::1",
        ] {
            let ip: IpAddr = s.parse().unwrap();
            assert!(
                validate_ip(ip, &p).is_err(),
                "expected sensitive IP {s} to remain blocked even when allow_private_targets=true"
            );
        }
    }

    #[test]
    fn test_allowed_private_cidrs_override() {
        let p = OutboundPolicy {
            allow_private_targets: false,
            allowed_private_cidrs: vec![
                "10.20.0.0/16".to_string(),
                "127.0.0.1".to_string(),
                "not-a-cidr".to_string(),
            ],
            allow_unverified_sftp_host_key: false,
        };
        assert!(validate_ip("10.20.1.5".parse().unwrap(), &p).is_ok());
        assert!(validate_ip("::ffff:10.20.1.5".parse().unwrap(), &p).is_ok());
        assert!(validate_ip("10.21.1.5".parse().unwrap(), &p).is_err());
        assert!(validate_ip("127.0.0.1".parse().unwrap(), &p).is_ok());
        assert!(validate_ip("127.0.0.2".parse().unwrap(), &p).is_err());
        assert!(validate_ip("169.254.169.254".parse().unwrap(), &p).is_err());
    }

    #[test]
    fn test_is_safe_remote_filename() {
        for ok in [
            "report.csv",
            "2026-01_orders (1).txt",
            ".hidden",
            "a..b.csv",
            "订单_2026.xlsx",
        ] {
            assert!(is_safe_remote_filename(ok), "expected '{ok}' to be safe");
        }
        for bad in [
            "",
            ".",
            "..",
            "../secret.txt",
            "a/b.txt",
            "/etc/passwd",
            "a\\b.txt",
            "..\\secret.txt",
            "file\0.txt",
            "bad\nname.txt",
            "bad\rname.txt",
            "bad\x1fname.txt",
            "bad\x7fname.txt",
        ] {
            assert!(
                !is_safe_remote_filename(bad),
                "expected '{bad:?}' to be rejected"
            );
        }
    }

    #[test]
    fn test_validate_remote_path_segment_list() {
        for ok in [
            "",
            "/",
            "/inbox",
            "/inbox/2026/orders",
            "inbox/sub",
            "a..b/c.d/.hidden",
            "/客户/订单_2026",
        ] {
            assert!(
                validate_remote_path_segment_list(ok).is_ok(),
                "expected '{ok}' to be valid"
            );
        }
        for bad in [
            ".",
            "..",
            "/.",
            "/..",
            " .. ",
            " . ",
            "../escape",
            "./local",
            "/inbox/../etc",
            "/inbox/./sub",
            "inbox/..",
            "inbox/.",
            "inbox\\sub",
            "../\\escape",
            "inbox\0/sub",
            "inbox\n/sub",
            "inbox\r/sub",
            "inbox\x1f/sub",
            "inbox\x7f/sub",
        ] {
            assert!(
                validate_remote_path_segment_list(bad).is_err(),
                "expected '{bad:?}' to be rejected"
            );
        }
    }

    #[test]
    fn test_strict_ssrf_blocks_ipv6_tunnels_mapped_and_hostnames() {
        for blocked in [
            "0.0.0.0",
            "10.0.0.1",
            "100.64.0.1",
            "169.254.169.254",
            "::ffff:1.1.1.1",
            "::ffff:127.0.0.1",
            "::ffff:0:1.1.1.1",
            "64:ff9b::1.1.1.1",
            "64:ff9b:1::1",
            "2002:0101:0101::1",
            "2001:0000:4136:e378::1",
            "2001:0002:0001::1",
            "2001:0db8::1",
            "fe80::1",
            "fc00::1",
        ] {
            let ip: IpAddr = blocked.parse().unwrap();
            assert!(
                is_strict_forbidden_ip(ip),
                "strict SSRF must block {blocked}"
            );
        }
        assert!(!is_strict_forbidden_ip("1.1.1.1".parse().unwrap()));
        assert!(!is_strict_forbidden_ip(
            "2606:4700:4700::1111".parse().unwrap()
        ));

        for bad_host in [
            "localhost",
            "localhost.",
            "sub.localhost.",
            "svc.local",
            "svc.local.",
            "db.internal",
            "db.internal.",
            "instance-data",
            "2130706433",
            "0x7f000001",
            "0177.0.0.1",
            "[::ffff:1.1.1.1]",
            "[2002:c0a8:0001::1]",
        ] {
            assert!(
                is_forbidden_hostname(bad_host),
                "expected hostname {bad_host} to be blocked"
            );
        }
        assert!(!is_forbidden_hostname("sftp.carrier.example.com"));
        assert!(!is_forbidden_hostname("150.158.223.201"));
    }

    #[test]
    fn test_socks5h_proxy_parsing_and_pinned_connect_request() {
        assert_eq!(
            parse_proxy_host_port("socks5h://proxy.example.com:1080").unwrap(),
            ("proxy.example.com".to_string(), 1080)
        );
        assert_eq!(
            parse_proxy_host_port("socks5h://[2606:4700::1]:1080").unwrap(),
            ("2606:4700::1".to_string(), 1080)
        );
        assert!(parse_proxy_host_port("http://proxy.example.com:8080").is_err());
        assert!(parse_proxy_host_port("socks5h://user:pass@proxy.example.com:1080").is_err());
        assert!(parse_proxy_host_port("socks5h://proxy.example.com").is_err());

        let v4_req = build_socks5_connect_request("93.184.216.34:22".parse().unwrap()).unwrap();
        assert_eq!(v4_req.len(), 10);
        assert_eq!(&v4_req[0..4], &[0x05, 0x01, 0x00, 0x01]);
        assert_eq!(&v4_req[4..8], &[93, 184, 216, 34]);
        assert_eq!(&v4_req[8..10], &22u16.to_be_bytes());

        let v6_req =
            build_socks5_connect_request("[2606:4700:4700::1111]:2222".parse().unwrap()).unwrap();
        assert_eq!(v6_req.len(), 22);
        assert_eq!(&v6_req[0..4], &[0x05, 0x01, 0x00, 0x04]);
        assert_eq!(&v6_req[20..22], &2222u16.to_be_bytes());

        assert!(build_socks5_connect_request("127.0.0.1:22".parse().unwrap()).is_err());
        assert!(build_socks5_connect_request("[::ffff:1.1.1.1]:22".parse().unwrap()).is_err());
    }

    #[test]
    fn test_parse_host_port_allowlist() {
        let set = parse_host_port_allowlist(
            &[
                "150.158.223.201:50122, SANDBOX.EXAMPLE.COM.:21 ".to_string(),
                "[2606:4700::1]:990".to_string(),
            ],
            22,
        );
        assert!(set.contains(&("150.158.223.201".to_string(), 50122)));
        assert!(set.contains(&("sandbox.example.com".to_string(), 21)));
        assert!(set.contains(&("2606:4700::1".to_string(), 990)));
    }
}

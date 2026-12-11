use crate::config::DeliveryConfig;
use anyhow::{anyhow, Context, Result};
use ipnet::IpNet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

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

fn canonical_ip(ip: IpAddr) -> IpAddr {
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
    if o[0] == 10
        || (o[0] == 172 && (16..=31).contains(&o[1]))
        || (o[0] == 192 && o[1] == 168)
    {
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
    // Benchmarking 2001:2::/48
    if s[0] == 0x2001 && s[1] == 0x0002 && s[2] == 0 {
        return IpClass::AlwaysBlocked("benchmarking 2001:2::/48");
    }
    // Discard-only 100::/64
    if s[0] == 0x0100 && s[1] == 0 && s[2] == 0 && s[3] == 0 {
        return IpClass::AlwaysBlocked("discard-only 100::/64");
    }
    // Deprecated IPv4-compatible ::/96
    if s[0] == 0 && s[1] == 0 && s[2] == 0 && s[3] == 0 && s[4] == 0 && s[5] == 0 {
        return IpClass::AlwaysBlocked("deprecated IPv4-compatible ::/96");
    }
    // NAT64 well-known prefix 64:ff9b::/96 — inspect embedded IPv4 address
    if s[0] == 0x0064
        && s[1] == 0xff9b
        && s[2] == 0
        && s[3] == 0
        && s[4] == 0
        && s[5] == 0
    {
        let embedded = Ipv4Addr::new(
            (s[6] >> 8) as u8,
            (s[6] & 0xff) as u8,
            (s[7] >> 8) as u8,
            (s[7] & 0xff) as u8,
        );
        return classify_ipv4(embedded);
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
        validate_ip_with_nets(addr.ip(), policy.allow_private_targets, &allowed_nets).with_context(
            || format!("target {clean_host}:{port} resolved to disallowed address {addr}"),
        )?;
    }

    Ok(addrs)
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
            assert!(validate_ip(ip, &p).is_ok(), "expected public IP {s} to be allowed");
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
            assert!(!is_safe_remote_filename(bad), "expected '{bad:?}' to be rejected");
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
}

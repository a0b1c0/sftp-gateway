export const MANAGED_PREFIX = "[sftp-gw-managed] ";
export const MAX_PASV_PORTS = 10;
export const LOCKED_RELOAD_PORT = 8443;
const RESERVED_PORTS = new Set([22, 25, 53, 80, 443, 26379]);

export const DEFAULT_PORTS = {
  sftp_enabled: true,
  sftp_port: 2222,
  ftp_enabled: true,
  ftp_port: 21,
  pasv_start: 50000,
  pasv_end: 50009,
  reload_port: LOCKED_RELOAD_PORT,
};

function parsePort(v, name, min = 1) {
  const n = Number(v);
  if (!Number.isInteger(n) || n < min || n > 65535) {
    throw new Error(`${name} 必须为 ${min}-65535 之间的整数`);
  }
  if (RESERVED_PORTS.has(n)) {
    throw new Error(`${name} 不能使用系统保留端口 ${n}`);
  }
  return n;
}

export function validatePortConfig(input) {
  const sftp_enabled = input.sftp_enabled !== false;
  const ftp_enabled = input.ftp_enabled !== false;
  if (!sftp_enabled && !ftp_enabled) {
    throw new Error("SFTP 和 FTP/FTPS 至少需要启用一项");
  }

  const sftp_port = parsePort(input.sftp_port ?? DEFAULT_PORTS.sftp_port, "SFTP 端口", 1);
  const ftp_port = parsePort(input.ftp_port ?? DEFAULT_PORTS.ftp_port, "FTP 控制端口", 1);
  if (
    input.reload_port !== undefined &&
    input.reload_port !== null &&
    input.reload_port !== "" &&
    Number(input.reload_port) !== LOCKED_RELOAD_PORT
  ) {
    throw new Error(`内部回调端口已锁定为 ${LOCKED_RELOAD_PORT}，不允许修改`);
  }
  const reload_port = LOCKED_RELOAD_PORT;
  const pasv_start = parsePort(input.pasv_start ?? DEFAULT_PORTS.pasv_start, "PASV 起始端口", 1024);
  const pasv_end = parsePort(input.pasv_end ?? DEFAULT_PORTS.pasv_end, "PASV 结束端口", 1024);

  if (pasv_end < pasv_start) {
    throw new Error("PASV 结束端口不能小于起始端口");
  }
  if (pasv_end - pasv_start + 1 > MAX_PASV_PORTS) {
    throw new Error(`安全限制：PASV 连续端口数量最多允许 ${MAX_PASV_PORTS} 个（当前选择了 ${pasv_end - pasv_start + 1} 个）`);
  }
  for (let p = pasv_start; p <= pasv_end; p++) {
    if (RESERVED_PORTS.has(p)) {
      throw new Error(`PASV 区间包含系统保留端口 ${p}`);
    }
  }

  // Ensure enabled ports do not collide with each other
  const singles = [
    ...(sftp_enabled ? [["SFTP 端口", sftp_port]] : []),
    ...(ftp_enabled ? [["FTP 控制端口", ftp_port]] : []),
    ["内部回调端口", reload_port],
  ];
  for (let i = 0; i < singles.length; i++) {
    for (let j = i + 1; j < singles.length; j++) {
      if (singles[i][1] === singles[j][1]) {
        throw new Error(`${singles[i][0]} 与 ${singles[j][0]} 冲突（均为 ${singles[i][1]}）`);
      }
    }
    if (ftp_enabled && singles[i][1] >= pasv_start && singles[i][1] <= pasv_end) {
      throw new Error(`${singles[i][0]} (${singles[i][1]}) 与 PASV 区间 (${pasv_start}-${pasv_end}) 重叠`);
    }
  }

  return { sftp_enabled, sftp_port, ftp_enabled, ftp_port, pasv_start, pasv_end, reload_port };
}

export function buildDesiredManagedRules(cfg) {
  const rules = [];
  if (cfg.sftp_enabled) {
    rules.push({
      start: String(cfg.sftp_port),
      end: String(cfg.sftp_port),
      comment: `${MANAGED_PREFIX}sftp`,
    });
  }
  if (cfg.ftp_enabled) {
    rules.push({
      start: String(cfg.ftp_port),
      end: String(cfg.ftp_port),
      comment: `${MANAGED_PREFIX}ftp`,
    });
    rules.push({
      start: String(cfg.pasv_start),
      end: String(cfg.pasv_end),
      comment: `${MANAGED_PREFIX}ftp-pasv`,
    });
  }
  rules.push({
    start: String(LOCKED_RELOAD_PORT),
    end: String(LOCKED_RELOAD_PORT),
    comment: `${MANAGED_PREFIX}reload-webhook`,
  });
  return rules;
}

async function upcloudFetch(cred, method, path, body) {
  const res = await fetch(`https://api.upcloud.com/1.3${path}`, {
    method,
    headers: {
      Authorization: cred.auth_header,
      "Content-Type": "application/json",
    },
    body: body ? JSON.stringify(body) : undefined,
    signal: AbortSignal.timeout(15000),
  });
  const text = await res.text();
  if (!res.ok) {
    throw new Error(`UpCloud API ${method} ${path} 失败 (${res.status}): ${text.slice(0, 200)}`);
  }
  return text ? JSON.parse(text) : {};
}

export async function listFirewallRules(cred) {
  const data = await upcloudFetch(cred, "GET", `/server/${cred.server_uuid}/firewall_rule`);
  return data?.firewall_rules?.firewall_rule || [];
}

export async function listManagedFirewallRules(cred) {
  const all = await listFirewallRules(cred);
  return all
    .filter((r) => String(r.comment || "").startsWith(MANAGED_PREFIX))
    .map((r) => ({
      position: Number(r.position),
      protocol: r.protocol || "tcp",
      start: String(r.destination_port_start || ""),
      end: String(r.destination_port_end || ""),
      comment: String(r.comment || ""),
    }));
}

function ruleKey(r) {
  return `${r.start}-${r.end}|${r.comment}`;
}

export async function addMissingManagedRules(cred, desired) {
  // Hard safety guard: never allow large continuous port ranges
  for (const d of desired) {
    const span = Number(d.end) - Number(d.start) + 1;
    if (!Number.isFinite(span) || span < 1 || span > MAX_PASV_PORTS) {
      throw new Error(`拒绝放行不合法端口范围 ${d.start}-${d.end}`);
    }
  }

  const all = await listFirewallRules(cred);
  const existingKeys = new Set(
    all
      .filter((r) => String(r.comment || "").startsWith(MANAGED_PREFIX))
      .map((r) => ruleKey({ start: r.destination_port_start, end: r.destination_port_end, comment: r.comment }))
  );

  const dropRule = all.find((r) => r.direction === "in" && r.family === "IPv4" && r.action === "drop");
  const insertPos = dropRule ? Number(dropRule.position) : 1;

  for (const d of desired) {
    if (existingKeys.has(ruleKey(d))) continue;
    await upcloudFetch(cred, "POST", `/server/${cred.server_uuid}/firewall_rule`, {
      firewall_rule: {
        position: String(insertPos),
        direction: "in",
        family: "IPv4",
        protocol: "tcp",
        destination_port_start: d.start,
        destination_port_end: d.end,
        action: "accept",
        comment: d.comment,
      },
    });
  }
}

export function isProtectedReloadPortRule(r) {
  const start = Number(r.destination_port_start ?? r.start);
  const end = Number(r.destination_port_end ?? r.end);
  return (
    Number.isInteger(start) &&
    Number.isInteger(end) &&
    start <= LOCKED_RELOAD_PORT &&
    end >= LOCKED_RELOAD_PORT
  );
}

export async function pruneObsoleteManagedRules(cred, desired) {
  const desiredKeys = new Set(desired.map(ruleKey));
  const all = await listFirewallRules(cred);
  const obsoletePositions = all
    .filter((r) => {
      const comment = String(r.comment || "");
      if (!comment.startsWith(MANAGED_PREFIX)) return false;
      // Hard safety guard (F2): never auto-prune any rule covering locked :8443
      if (isProtectedReloadPortRule(r)) return false;
      const k = ruleKey({ start: r.destination_port_start, end: r.destination_port_end, comment });
      return !desiredKeys.has(k);
    })
    .map((r) => Number(r.position))
    .sort((a, b) => b - a); // Delete from highest position downward

  for (const pos of obsoletePositions) {
    await upcloudFetch(cred, "DELETE", `/server/${cred.server_uuid}/firewall_rule/${pos}`);
  }
}

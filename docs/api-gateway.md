# Rust 网关 `:8443` 内部与 Xshipping MFT API 文档

- **Base URL**：`https://<gateway-host>:8443`（端口锁定 `8443`，TLS 使用网关配置的证书，支持 HTTP/2 与 HTTP/1.1）
- **源码真身**：`gateway/src/server/reload.rs`、`gateway/src/server/xshipping_api.rs`、`gateway/src/delivery/xshipping_types.rs`、`gateway/src/storage/vfs.rs`

---

## 一、公共连接与安全契约

1. **前置准入与零读体拦截**：所有 `/internal/*` 与 `/internal/v1/xshipping/*` 路由均挂有前置准入中间件，在读取请求体任何字节之前按顺序校验：
   1. `Authorization: Bearer <token>`（未通过立即返回 `404`/`401`，**不缓冲 1 字节 Body**）；
   2. 排空或连接满载门禁（返回可安全重试的 `503 GATEWAY_DRAINING` + `Retry-After: 5` + `{"ok":false,"phase":"before_rename","retryable":true}`）；
   3. `Content-Length` 超限拦截（`413 PAYLOAD_TOO_LARGE`）；
   4. 双池环境并发信号量与全局工作集内存预算（满载返回 `503 GATEWAY_OVERLOADED` + `Retry-After: 5`）。
2. **绝不污染 `ip_bans`**：`:8443` 接口鉴权失败**绝不写入** SFTP/FTP 共享的 `ip_bans` 表，避免配置错误误封管理后台 Worker 或 Xshipping 出口 IP。
3. **连接、软排水与超时保护**：
   - 全局并发连接上限：`128` 主槽位 + `32` 鉴权前置过载快返槽位（超主上限时仍保留完整鉴权，未认证返 `404`/`401`，管理接口 `/internal/status`、`/internal/reload`、`/internal/restart` 正常放行，已认证 Xshipping 请求返回可重试 `503 GATEWAY_DRAINING` 后关闭连接）
   - TLS 握手超时：`10s`；HTTP/1 请求头读取超时：`10s`；HTTP/2 保活：`20s` 探测 / `10s` 超时
   - 优雅停机排空窗口：配置上限 `55s`（`XSHIPPING_GRACEFUL_SHUTDOWN_SECS` 默认 `55s`，范围 `5–55s`），进程停机时按 `protocol_wait = (drain_timeout + 2s 收尾宽限).min(57s)` 等待协议层退出，再预留最多 `5s` 给 `xqueued` 尾部排空（`57s + 5s == 62s` 硬上限，严格低于 systemd `TimeoutStopSec=65s`）；其中前 `3s` 为软排水窗口（从总排空窗口内切出，已认证 Xshipping 新请求返回 `503 GATEWAY_DRAINING`，HTTP/1.1 附带 `Connection: close`，HTTP/2 严格遵循 RFC 9113 不发 `Connection` 头而由 `GOAWAY` 优雅收口）
   - 外发全链路 `t0` 总超时：从收到请求即计时，覆盖 Body 读取（`15s` 独立超时）、`cpu_sem` 等待（`5s` 超时返 `503 CPU_POOL_BUSY`）、gzip 解压、DNS 解析、沙盒校验与远端传输；建连前若剩余预算 `< 3s` 直接以 `before_rename` + `retryable: true` 快速失败
4. **双环境 KeyRing 硬隔离（Xshipping API）**：
   - 网关启动时硬断言 `StagingKeyRing ∩ ProdKeyRing == ∅`（若重叠则拒绝启动 Fail-Closed）。
   - `runtime_env` **完全由命中的 Bearer Token 推导**，严禁信任请求头或 Body 中的任何环境声明（S3 路径前缀与 `/internal/status`、`/internal/reload` JSON 键名用 `"staging"` / `"prod"`；`/ready` 响应体与 `xqueued` 入站事件载荷中的 `runtime_env` 字段在生产规范输出 `"production"`，与 Xshipping `SG_RUNTIME_ENV` 对齐）。
   - 支持双槽位无感轮换：`XSHIPPING_{STAGING,PROD}_TOKEN` 与 `XSHIPPING_{STAGING,PROD}_TOKEN_NEXT`（每个 Token 至少 16 字符）。
5. **出站安全四道门禁**：
   - **双向 `sandbox_hosts` 隔离**：`staging` Token **只能**连入 `sandbox_hosts` 中的 `host:port`（否则 `403 SANDBOX_HOST_REQUIRED`）；`prod` Token **严禁**连入 `sandbox_hosts`（无论直连域名还是 DNS 解析后命中沙盒 IP，均 `403 SANDBOX_HOST_FORBIDDEN_IN_PROD`；若 `prod` 检查期间沙盒域名解析失败则 Fail-Closed 返回 **`503 SANDBOX_POLICY_UNVERIFIED`** + `Retry-After: 5`）。
   - **严格 SSRF 封锁**：出站 DNS 解析后拒绝回环、私网 RFC1918、CGNAT、链路本地/云元数据、保留地址及非标准数字 IP 写法，且把已验证的 `SocketAddr` 固定（pin）用于建连，防 DNS Rebinding。
   - **加密协议守卫**：仅允许 `sftp` / `ftps`；明文 `ftp` 默认拒绝（`403 PLAINTEXT_FTP_FORBIDDEN`），除非命中服务端 `XSHIPPING_PLAINTEXT_FTP_ALLOWLIST`。SFTP 强制要求 `host_key_sha256`（零 TOFU）。
   - **出站代理白名单（Fail-Closed）**：默认 `XSHIPPING_EGRESS_PROXY_ALLOWLIST` 为空，拒绝一切 `egress_proxy_url`（`403 EGRESS_PROXY_FORBIDDEN`）；且 FTPS/FTP 禁止使用代理（`PROXY_UNSUPPORTED_FOR_FTPS`）；SOCKS5h 仅发 IP 字面量（`ATYP=0x01/0x04`）。
6. **双并发限流池与工作集内存预算**：
   - **重数据面并发池**（`outbound/push`、`outbound/pull-ack`、`GET inbound/files`）：`XSHIPPING_PROD_CONCURRENCY`（默认 `6`）、`XSHIPPING_STAGING_CONCURRENCY`（默认 `2`），满载在前置层即返 `503 GATEWAY_OVERLOADED` + `Retry-After: 5`。
   - **轻控制面独立并发池**（`PUT inbound/accounts`、`ack`、`quarantine`、`stale-files`、`ack-remote`、`ready`）：固定 Prod `16` / Staging `8`，与 35s 慢外发隔离，永不饿死管理、确认与探活请求。
   - **全局工作集内存预算**：`XSHIPPING_MEMORY_BUDGET_MIB`（默认 `96 MiB`，范围 `32–512 MiB`），覆盖入参缓冲、gzip 解压工作集、`pull-ack` 与 `GET inbound/files` 解压缓冲区，无锁 RAII 自动归还，耗尽时返 `503 GATEWAY_OVERLOADED` + `Retry-After: 5`。
   - **单账号并发池**：`XSHIPPING_PER_ACCOUNT_CONCURRENCY`（默认 `2`，按 `runtime_env + host + port + username` 隔离），满载返回 `429 MANIFEST_ACCOUNT_BUSY`。
   - **CPU 密集任务池**：Xshipping `gzip`/`zip` 解压与 `PBKDF2` 哈希使用 `spawn_blocking` + 并发上限 `2`（排队超 `5s` 返 `503 CPU_POOL_BUSY`）；SFTP/FTP 密码登录校验同样通过 `spawn_blocking` + 有界信号量（并发上限 `2`、`5s` 超时）执行，信号量随阻塞任务全程持有防断连绕过，队列饱和时返回临时过载且不误封来源 IP。

---

## 二、内部控制面 API（Admin Worker 调用）

### 鉴权 Token 派生规则
`reload_token = lowercase_hex(SHA-256("sftp-gateway-reload-v1:" + trim(APP_MASTER_KEY)))`

### 2.1 立即重载内存认证与封禁缓存

- **Endpoint**：`POST /internal/reload`
- **鉴权**：`Authorization: Bearer <reload_token>`（失败返回 `404 {"error":"not_found"}`，隐藏端点存在性）
- **请求体上限**：`4 KiB`（空 Body 即可）
- **响应**：
  - `200 OK`：
    ```json
    {
      "ok": true,
      "users": 12,
      "bans": 3,
      "ports": {
        "sftp_enabled": true,
        "sftp_port": 2222,
        "ftp_enabled": true,
        "ftp_port": 21,
        "pasv_start": 50000,
        "pasv_end": 50009,
        "reload_port": 8443
      },
      "xqueued": {
        "queue": "sftp-inbound",
        "staging": {
          "configured": true,
          "enabled": true,
          "disabled_reason": null,
          "queue": "sftp-inbound",
          "published_ok": 12,
          "published_failed": 0,
          "dropped_full": 0,
          "in_flight": 0,
          "last_ok_at_ms": 1797060000000,
          "last_error_at_ms": null,
          "last_error_status": null,
          "last_error_code": null,
          "last_error_reason": null
        },
        "prod": {
          "configured": false,
          "enabled": false,
          "disabled_reason": null,
          "queue": "sftp-inbound",
          "published_ok": 0,
          "published_failed": 0,
          "dropped_full": 0,
          "in_flight": 0,
          "last_ok_at_ms": null,
          "last_error_at_ms": null,
          "last_error_status": null,
          "last_error_code": null,
          "last_error_reason": null
        }
      }
    }
    ```
    > 注：`/internal/reload` 会向 XSQLD 执行全量刷新，仅用于变更重载与 `deploy.sh smoke`；管理台高频只读巡检请调用零 I/O 的 `GET /internal/status`（Xshipping 业务侧探活请调用 `GET /internal/v1/xshipping/ready`）。
  - `503 Service Unavailable`：
    - `{"error":"service_not_ready"}`：新进程启动加载尚未完成；
    - `{"error":"gateway_draining"}`：旧进程正在优雅排空退出（与新进程启动中明确区分，避免误抑制管理后台的异常回滚）。
  - `500 Internal Server Error`：`{"error":"reload_failed"}`（查询 XSQLD 失败）

```bash
TOKEN=$(printf '%s' "sftp-gateway-reload-v1:${APP_MASTER_KEY}" | sha256sum | awk '{print $1}')
curl -sS -X POST "https://<gateway-host>:8443/internal/reload" \
  -H "Authorization: Bearer ${TOKEN}"
```

### 2.2 触发优雅排空并重启进程

- **Endpoint**：`POST /internal/restart`
- **鉴权**：`Authorization: Bearer <reload_token>`（失败返回 `404`）
- **行为**：立即将 `draining` 置 `true`、`ready` 置 `false`（后续 `/internal/reload` 返 `503 gateway_draining`），约 `50ms` 后进入 `3s` 软排水窗口（从总排空超时内切出，Xshipping 新请求获可重试 `503 GATEWAY_DRAINING`），随后关闭监听并等待在途 `:8443`、SFTP 及 FTP/FTPS 传输排空（总计最长 `drain_timeout_secs` 秒），最后退出进程由 `systemd` 自动拉起加载新端口。
- **响应（`200 OK`）**：
  ```json
  {
    "ok": true,
    "restarting": true,
    "draining": false,
    "active_conns": 1,
    "https_active_conns": 1,
    "protocol_active_conns": 0,
    "drain_timeout_secs": 55
  }
  ```
  - `draining`：`https_active_conns > 1 || protocol_active_conns > 0` 时为 `true`（同时计入活跃的 SFTP 与 FTP/FTPS 会话），供管理后台区分「正在排空活跃传输」与「启动失败」。

### 2.3 零 I/O 运行态、证书与队列遥测快照

- **Endpoint**：`GET /internal/status`
- **鉴权**：`Authorization: Bearer <reload_token>`（与 `/internal/reload` 复用同一前置鉴权中间件，失败返 `404`，绝不写 `ip_bans`）
- **特征**：**100% 零 XSQLD / S3 I/O**，仅读取进程内存状态与原子计数；即使网关处于 `ready=false`、`draining=true` 或主连接满载（进入 32 槽过载快返窗口）仍返回 `200 OK` 并显式暴露运行态，且不返回任何密钥或凭据。
- **响应（`200 OK`）**：
  ```json
  {
    "ok": true,
    "ready": true,
    "draining": false,
    "started_at_ms": 1798000000000,
    "uptime_secs": 7200,
    "drain_timeout_secs": 55,
    "ports": { "sftp_enabled": true, "sftp_port": 2222, "ftp_enabled": true, "ftp_port": 21, "pasv_start": 50000, "pasv_end": 50009, "reload_port": 8443 },
    "passive_host": "203.0.113.10",
    "cache": { "users": 4, "bans": 2 },
    "connections": { "https_active": 1, "protocol_active": 3 },
    "security": {
      "sftp_host_key_sha256": "SHA256:...",
      "ftps_cert_subject": "sftp.example.com",
      "ftps_cert_not_after_ms": 1804699143000,
      "self_ips_count": 2,
      "self_tls_cert_guard": true
    },
    "xshipping": {
      "staging_enabled": true,
      "prod_enabled": false,
      "memory_used_bytes": 0,
      "memory_budget_bytes": 100663296,
      "pools": {
        "prod": { "in_use": 0, "capacity": 6 },
        "staging": { "in_use": 0, "capacity": 2 },
        "prod_ctrl": { "in_use": 0, "capacity": 16 },
        "staging_ctrl": { "in_use": 0, "capacity": 8 },
        "cpu": { "in_use": 0, "capacity": 2 }
      }
    },
    "xqueued": { "queue": "sftp-inbound", "staging": {}, "prod": {} }
  }
  ```

---

## 三、Xshipping 外发 API（Outbound）

> 以下 3 个接口均为**无状态透传执行**：网关不落盘请求中的凭据，凭据结构体实现 `ZeroizeOnDrop`，传输前即释放多余内存副本。所有外发/入站关键操作与 `403` 策略拦截（沙盒、明文 FTP、代理白名单、防自环）均通过有界异步审计队列（并发上限 `16`、单次写库 `3s` 超时、脱敏且不记录 `egress_proxy_url`）写入 `audit_logs`（`protocol = "xshipping"`）。

### 3.1 外发推送文件（`framed-v1` 二进制协议）

- **Endpoint**：`POST /internal/v1/xshipping/outbound/push`
- **鉴权**：`Authorization: Bearer <xshipping_token>`
- **必需请求头**：`X-SG-Delivery-Format: framed-v1`
- **Body 上限**：`8 MiB + 64 KiB + 4B`（约 `8.06 MiB`；明文载荷硬上限 `8 MiB`）

#### `framed-v1` 二进制帧格式

```text
+---------------------------+------------------------------+---------------------------+
| 4 bytes (Big-Endian u32)  | meta_len bytes (UTF-8 JSON)  | remaining bytes           |
| meta_len (1..=65536)      | OutboundPushMeta             | artifact (raw 或 gzip)    |
+---------------------------+------------------------------+---------------------------+
```

#### `OutboundPushMeta` JSON 字段表

| 字段 | 类型 | 必填 | 默认值 | 说明与校验规则 |
| --- | --- | --- | --- | --- |
| `manifest_id` | string | 否 | `""` | 业务批次号（仅用于结构化日志追踪） |
| `attempt_token` | string | 否 | `""` | 单次尝试唯一令牌（取末尾 12 位字母数字拼接临时文件名防冲突） |
| `attempt_no` | integer | 否 | `0` | 重试序号（拼入临时文件名） |
| `account_id` | string | 否 | `null` | 保留可选字段 |
| `protocol` | string | 否 | `"sftp"` | `"sftp"` \| `"ftps"` \| `"ftp"`（明文 `ftp` 需服务端白名单） |
| `host` | string | **是** | — | 目标主机域名或公网 IP（受 `sandbox_hosts` 与 SSRF 策略校验） |
| `port` | integer | **是** | — | 目标端口（`1–65535`） |
| `remote_dir` | string | **是** | — | 远端目录，必须以 `/` 开头，长度 ≤ 512，禁止 `..`、`\`；每段 ≤ 64 且仅 `[a-zA-Z0-9._-]` |
| `filename` | string | **是** | — | 远端最终文件名，长度 1–128，禁止 `.` 开头、`..`，仅 `[a-zA-Z0-9._-]` |
| `host_key_sha256` | string | SFTP **必填** | `null` | SSH 主机密钥指纹（如 `SHA256:...`），SFTP 缺省返回 `SSH_HOST_KEY_MISSING` |
| `ftps_implicit` | boolean | 否 | `false` | `true` 表示隐式 FTPS（通常 990），`false` 为显式 `AUTH TLS` |
| `tls_max_version` | string | 否 | `null` | 可选限制 FTPS 最大 TLS 版本（如 `"1.2"` 兼容老旧服务器） |
| `temp_naming_mode` | string | 否 | `"dot_prefix"` | 临时文件命名：`dot_prefix`（`.{fn}.a{n}.{tok}.tmp`）、`tmp_suffix_no_dot`（`{fn}.a{n}.{tok}.tmp`）、`staging_subdir`（`.staging/{fn}.a{n}.{tok}.tmp`） |
| `atomic_rename` | boolean | 否 | `true` | `true` 先写临时文件再原子重命名为 `filename` |
| `allow_posix_overwrite` | boolean | 否 | `false` | 是否允许 POSIX 覆盖同名文件（别名 `allow_overwrite`） |
| `username` | string | **是** | — | 目标账号用户名 |
| `password` | string | 否 | `null` | 目标密码（SFTP 与 `ssh_private_key_pem` 二选一或共用） |
| `ssh_private_key_pem` | string | 否 | `null` | OpenSSH / PKCS#8 私钥 PEM |
| `egress_proxy_url` | string | 否 | `null` | SOCKS5h 出口代理（如 `socks5h://proxy:1080`；仅 SFTP 支持且须命中 `egress_proxy_allowlist`） |
| `egress_proxy_username` | string | 否 | `null` | 代理用户名 |
| `egress_proxy_password` | string | 否 | `null` | 代理密码 |
| `storage_codec` | string | **是** | — | 载荷编码：`"raw"` 或 `"gzip"`（`gzip` 解压硬上限 `8 MiB`） |
| `raw_sha256` | string | **是** | — | 明文载荷小写十六进制 SHA-256（外发前强校验，不匹配即拒绝连接） |
| `raw_size_bytes` | integer | **是** | — | 明文载荷精确字节数（≤ `8388608`） |
| `timeout_ms` | integer | 否 | `35000` | 单次硬超时毫秒数，自动钳位至 `5000..=35000` |

#### 响应结构（`OutboundPushReply`）

> 业务层执行结果（含远端连接失败、超时、校验失败）通常返回 **HTTP `200`** 并在 JSON 中给出 `ok`、`phase`、`retryable`、`error_code`；仅鉴权（`401`）、策略拒绝（`403`）、格式错误（`400`）、超大帧（`413`）、限流（`429`）或过载/排空/沙盒 DNS 校验暂不可用（`503`）返回对应非 200 HTTP 状态码。

```json
{
  "ok": true,
  "phase": "completed",
  "retryable": false,
  "outcome": "uploaded",
  "remote_bytes_written": 4096,
  "latency_ms": 612
}
```

**关键重试语义（务必遵守）**：
- `phase = "before_rename"` 且 `retryable = true`：可安全自动重试（尚未重命名为正式文件名，不会产生重复投递）。
- `phase = "during_or_after_rename"` 且 `retryable = false`：已进入 `rename` 阶段后发生超时/断连（如 `OUTBOUND_SESSION_TIMEOUT`），**严禁盲目自动重试**，需人工或对账确认远端是否已落地。

#### `framed-v1` 调用示例（Node.js 18+）

```javascript
import crypto from "node:crypto";
import zlib from "node:zlib";

const raw = Buffer.from("ORDER_ID,STATUS\n10001,OK\n", "utf8");
const gz = zlib.gzipSync(raw);
const meta = {
  manifest_id: "mf_20261211_001",
  attempt_token: "0195aabbccdd1234",
  attempt_no: 1,
  protocol: "sftp",
  host: "carrier.example.com",
  port: 22,
  remote_dir: "/in",
  filename: "PAN_20261211.csv",
  host_key_sha256: "SHA256:xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx",
  username: "carrier_user",
  password: "carrier_password",
  storage_codec: "gzip",
  raw_sha256: crypto.createHash("sha256").update(raw).digest("hex"),
  raw_size_bytes: raw.length,
  timeout_ms: 25000,
};
const metaBuf = Buffer.from(JSON.stringify(meta), "utf8");
const lenBuf = Buffer.alloc(4);
lenBuf.writeUInt32BE(metaBuf.length, 0);
const body = Buffer.concat([lenBuf, metaBuf, gz]);

const res = await fetch("https://<gateway-host>:8443/internal/v1/xshipping/outbound/push", {
  method: "POST",
  headers: {
    Authorization: `Bearer ${process.env.XSHIPPING_TOKEN}`,
    "X-SG-Delivery-Format": "framed-v1",
    "Content-Type": "application/octet-stream",
  },
  body,
});
console.log(res.status, await res.json());
```

#### `framed-v1` 调用示例（Python 3）

```python
import gzip, hashlib, json, struct, urllib.request

raw = b"ORDER_ID,STATUS\n10001,OK\n"
gz = gzip.compress(raw)
meta = {
    "manifest_id": "mf_20261211_001",
    "attempt_token": "0195aabbccdd1234",
    "attempt_no": 1,
    "protocol": "sftp",
    "host": "carrier.example.com",
    "port": 22,
    "remote_dir": "/in",
    "filename": "PAN_20261211.csv",
    "host_key_sha256": "SHA256:xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx",
    "username": "carrier_user",
    "password": "carrier_password",
    "storage_codec": "gzip",
    "raw_sha256": hashlib.sha256(raw).hexdigest(),
    "raw_size_bytes": len(raw),
    "timeout_ms": 25000,
}
meta_bytes = json.dumps(meta).encode("utf-8")
frame = struct.pack(">I", len(meta_bytes)) + meta_bytes + gz
req = urllib.request.Request(
    "https://<gateway-host>:8443/internal/v1/xshipping/outbound/push",
    data=frame,
    method="POST",
    headers={
        "Authorization": f"Bearer {TOKEN}",
        "X-SG-Delivery-Format": "framed-v1",
        "Content-Type": "application/octet-stream",
    },
)
with urllib.request.urlopen(req, timeout=40) as resp:
    print(resp.status, resp.read().decode("utf-8"))
```

---

### 3.2 主动拉取远端回执文件（Pull ACK）

- **Endpoint**：`POST /internal/v1/xshipping/outbound/pull-ack`
- **鉴权**：`Authorization: Bearer <xshipping_token>`
- **Content-Type**：`application/json`

#### 请求体字段表

除连接公共字段（`protocol`、`host`、`port`、`host_key_sha256`、`ftps_implicit`、`tls_max_version`、`username`、`password`、`ssh_private_key_pem`、`egress_proxy_*`、`timeout_ms` 同 3.1）外，专有字段如下：

| 字段 | 类型 | 必填 | 默认值 | 说明 |
| --- | --- | --- | --- | --- |
| `remote_dir` | string | **是** | — | 远端回执目录（按 `mtime_ms DESC` 最新优先拉取，自动跳过点文件/临时后缀/0 字节文件） |
| `seen_files` | array | 否 | `[]` | 已处理文件三元组去重列表：`[{"remote_path":"/out/a.xml","size_bytes":120,"mtime_ms":1796900000000}]` |
| `min_age_secs` | integer | 否 | `30` | 最小静默秒数（下限钳位 `30`），防止拉到承运商正在写入的半截文件 |
| `max_age_secs` | integer | 否 | `1296000` (15 天) | 忽略早于此秒数的历史文件（钳位 `3600..=7776000`，即 1 小时–90 天） |
| `max_files` | integer | 否 | `20` | 单次最多拉取文件数（钳位 `1..=50`），且总响应 JSON 预算上限 **10 MiB** |
| `max_file_bytes` | integer | 否 | `2097152` (2 MiB) | 单文件明文上限（钳位 `1..=2097152`）；自动解压 `.gz`/`.zip`（炸弹上限 16 MiB），超限返回 `too_large: true`（`error_code` 为 `ACK_FILE_TOO_LARGE` / `ACK_PLAINTEXT_TOO_LARGE` / `ARCHIVE_BOMB_EXCEEDED`），损坏归档返回 `corrupt_archive: true`（`error_code: "CORRUPT_ARCHIVE"`），两者均置 `content_base64: null` |

#### 响应示例（`200 OK`）

```json
{
  "ok": true,
  "files": [
    {
      "remote_path": "/out/ack_001.xml.gz",
      "filename": "ack_001.xml",
      "size_bytes": 512,
      "mtime_ms": 1796980000000,
      "content_type": "application/xml",
      "content_base64": "PGFjaz5PSzwvYWNrPg==",
      "raw_size_bytes": 13,
      "raw_sha256": "a1b2c3...",
      "too_large": false
    }
  ],
  "skipped_seen": 4,
  "skipped_fresh": 1
}
```

---

### 3.3 远端回执文件确认清理（Ack Remote）

- **Endpoint**：`POST /internal/v1/xshipping/outbound/ack-remote`
- **鉴权**：`Authorization: Bearer <xshipping_token>`
- **Content-Type**：`application/json`

#### 专有请求字段（连接字段同 3.1）

| 字段 | 类型 | 必填 | 说明 |
| --- | --- | --- | --- |
| `remote_path` | string | **是** | 远端完整文件路径（须以 `/` 开头，≤ 640 字符，禁止 `..` 与点文件） |
| `policy` | string | **是** | 清理策略：`"none"`（不做远端操作，不建连）、`"delete"`（删除远端文件）、`"move_archive"`（移动到 `archive_dir`） |
| `archive_dir` | string | `move_archive` 时**必填** | 归档目标目录（须以 `/` 开头，不存在时自动尝试创建） |

#### 响应示例（`200 OK`）

```json
{
  "ok": true,
  "action": "moved_archive"
}
```
（`action` 枚举：`"none"` \| `"deleted"` \| `"already_deleted"` \| `"moved_archive"`；FTP 删除遇 `550` 须经二次 `SIZE` 正向确认不存在才判 `"already_deleted"`，权限报错一律 Fail-Closed 失败）

---

## 四、Xshipping 入站 API（Inbound）

### 4.1 同步 / 幂等更新托管入站账号

- **Endpoint**：`PUT /internal/v1/xshipping/inbound/accounts/{binding_id}`
- **路径参数**：`binding_id`（长度 1–128，仅 `[a-zA-Z0-9._-]`，禁止 `..`）
- **行为**：事务写入 `users` 与锁定 `path_rules` 后，**在请求内立即触发 `AuthService` 内存重载**（0 延迟生效）。`PBKDF2` 哈希在阻塞线程池执行。

#### 请求体字段表

| 字段 | 类型 | 必填 | 默认值 | 说明 |
| --- | --- | --- | --- | --- |
| `env` | string | **是** | — | API 环境：`"test"` 或 `"live"` |
| `username` | string | **是** | — | 长度 1–64，`[a-zA-Z0-9._-]`；Staging 须以 `xs_stg_` 开头，Prod 须以 `xs_prd_` 开头 |
| `fencing_revision` | integer | **是** | — | 严格单调递增版本号（`>= 0`）；若小于当前库内版本则返回 `409 STALE_FENCING_REVISION` 防止乱序回写 |
| `enabled` | boolean | 否 | `true` | 是否启用账号 |
| `password` | string | 否 | `null` | 传入非空字符串时更新密码；不传或空字符串时保留原密码 |
| `clear_password` | boolean | 否 | `false` | `true` 时清空密码（仅保留 SSH 公钥登录） |
| `ssh_public_keys` | string[] \| string | 否 | `[]` | SSH 公钥列表（数组或按行分隔字符串，保留注释中逗号；每条严格经 OpenSSH 解析校验，非法返 `400 INVALID_SSH_PUBLIC_KEY`） |
| `ip_whitelist` | string[] \| string | 否 | `[]` | 允许登录的 IP/CIDR 列表（兼容数组或换行/逗号分隔字符串；`null`/省略/`[]`/`""` 表示不限制；严禁空元素 `[""]`、纯空白/逗号、`/0` 泛网段或超过 `64` 条，非法返 `400 INVALID_IP_WHITELIST`；双栈 `::ffff:a.b.c.d` 自动归一化） |

#### 响应示例

- `200 OK`：
  ```json
  {
    "ok": true,
    "binding_id": "bind_yodel",
    "username": "xs_stg_yodel",
    "fencing_revision": 3
  }
  ```
- `409 Conflict`（旧版本号）：
  ```json
  {
    "ok": false,
    "error_code": "STALE_FENCING_REVISION",
    "error_message": "fencing_revision 2 is older than current 3",
    "current_fencing_revision": 3
  }
  ```

```bash
curl -sS -X PUT "https://<gateway-host>:8443/internal/v1/xshipping/inbound/accounts/bind_yodel" \
  -H "Authorization: Bearer ${XSHIPPING_TOKEN}" \
  -H "Content-Type: application/json" \
  -d '{
    "env": "test",
    "username": "xs_stg_yodel",
    "fencing_revision": 1,
    "enabled": true,
    "ssh_public_keys": ["ssh-ed25519 AAAA... yodel@partner"],
    "ip_whitelist": ["203.0.113.10/32"]
  }'
```

---

### 4.2 读取入站文件（含可选解压与权威 ETag）

- **Endpoint**：`GET /internal/v1/xshipping/inbound/files/{binding_id}/{*key}?env=<test|live>&decompress=<true|false>&max_bytes=<usize>`
- **Query 参数**：
  - `env`（必填）：`"test"` \| `"live"`
  - `decompress`（可选，默认 `false`）：`true` 时对 `.gz` 与 `.zip`（提取首个常规文件）在阻塞线程池安全解压（受 `max_bytes` 实时早停保护，硬上限 `2 MiB` / 防炸弹上限 `16 MiB`）
  - `max_bytes`（可选，默认 `2097152`，钳位 `1..=2097152`）：单文件明文字节上限；未压缩或 `decompress=false` 时在 `stat` 阶段即零缓冲返 `413` + `ETag`，压缩文件则在流式解压超限时立即早停返 `413` + `ETag`
- **成功响应（`200 OK`）**：
  - Body：原始或解压后的文件二进制内容（明文上限 `2 MiB`）
  - 响应头：
    - `ETag`：权威对象 ETag（底层 S3 无 ETag 时自动流式计算 `sha256-<hex>`），后续 `ack` / `quarantine` 必须原样传回
    - `Content-Type`：根据有效文件名推断（如 `application/xml`、`text/csv`、`application/octet-stream`）
    - `X-SG-Filename`：最终有效文件名（如 `.gz` 解压后去掉 `.gz`、`.zip` 返回包内文件名）
- **重要错误响应（均携带权威 `ETag` 头以便直接调 `quarantine` 隔离）**：
  - `413 Payload Too Large`：`ACK_FILE_TOO_LARGE`（原始文件 > 16 MiB）、`ACK_PLAINTEXT_TOO_LARGE`（解压炸弹早停或明文 > `max_bytes` / 2 MiB）
  - `422 Unprocessable Entity`：`DECOMPRESS_FAILED`（损坏的 `.gz`/`.zip` 或危险压缩包路径）
  - `404 Not Found`：`FILE_NOT_FOUND`

---

### 4.3 入站文件确认归档（ETag CAS）

- **Endpoint**：`POST /internal/v1/xshipping/inbound/files/{binding_id}/ack`
- **行为**：严格执行 **ETag CAS**（复制前后双重比对 ETag）：仅当 `inbox/{key}` 当前 ETag 精确等于 `expected_etag` 时，先复制到 `archive/{YYYYMMDD}/{etag_short}_{filename}` 再删除 `inbox/{key}`；若中途被承运商上传同名新版本覆盖，则返回 `409 ETAG_MISMATCH`，**绝不误删未读新文件**。
- **请求体**：
  ```json
  {
    "env": "test",
    "key": "ack_001.xml",
    "expected_etag": "d41d8cd98f00b204e9800998ecf8427e"
  }
  ```
- **成功响应（`200 OK`）**：
  ```json
  {
    "ok": true,
    "archive_key": "xshipping/staging/test/bind_yodel/archive/20261211/d41d8cd98f00b204_ack_001.xml"
  }
  ```
- **冲突响应（`409 Conflict`）**：
  ```json
  {
    "ok": false,
    "error_code": "ETAG_MISMATCH",
    "error_message": "inbound file was overwritten by a newer upload; refusing to delete unread version",
    "current_etag": "9988776655443322",
    "actual_etag": "9988776655443322"
  }
  ```

---

### 4.4 毒丸文件隔离（Quarantine）

- **Endpoint**：`POST /internal/v1/xshipping/inbound/files/{binding_id}/quarantine`
- **请求体**：在 `ack` 基础上增加可选字段 `reason`（string，写入 `audit_logs`）
  ```json
  {
    "env": "test",
    "key": "corrupt.xml.gz",
    "expected_etag": "sha256-...",
    "reason": "xml parse error"
  }
  ```
- **成功响应（`200 OK`）**：
  ```json
  {
    "ok": true,
    "quarantine_key": "xshipping/staging/test/bind_yodel/quarantine/20261211/sha256-123456789_corrupt.xml.gz"
  }
  ```

---

### 4.5 滞留入站文件兜底巡检（Stale Files Sweep）

- **Endpoint**：`GET /internal/v1/xshipping/inbound/stale-files?min_age_secs=900&limit=100`
- **Query 参数**：
  - `env`（可选）：`"test"` \| `"live"`，仅扫描指定 API 环境（非法值返 `400 INVALID_API_ENV`；省略时按 `live` 优先于 `test` 扫全部环境）
  - `min_age_secs`（可选，默认 `900` = 15 分钟）
  - `limit`（可选，默认 `100`，钳位 `1..=500`）
- **行为**：严格限定在当前 `runtime_env` 下，按 **`live` 优先于 `test`** 顺序与公平轮询并发扫描（`buffer_unordered(8)`），仅扫 `{binding_id}/inbox/`（**绝不扫描** `archive/`、`quarantine/` 及隐藏目录，跳过 N+1 `stat()` 且不下载对象体）；内置 **`6s` 软截止**与单通道 **`500` 对象上限**，单个通道 S3 异常或超时局部降级（不因单通道故障返回 `502` 丢弃健康通道，改为在 `200` 响应中标出 `partial: true` 与 `failed_bindings`）。若底层 S3 列表未返回 ETag，则 `etag` 为空字符串 `""`（消费方以 `GET` 响应头 `ETag` 为准）。
- **响应示例（`200 OK`）**：
  ```json
  {
    "ok": true,
    "files": [
      {
        "binding_id": "bind_yodel",
        "env": "live",
        "key": "stale_ack.csv",
        "filename": "stale_ack.csv",
        "etag": "a1b2c3d4",
        "size_bytes": 1024,
        "age_secs": 1820
      }
    ],
    "partial": false,
    "failed_bindings": 0
  }
  ```

### 4.6 零 I/O 就绪探测（Readiness Probe）

- **Endpoint**：`GET /internal/v1/xshipping/ready`
- **鉴权**：`Authorization: Bearer <xshipping_token>`（仅访问内存态，**零 S3 / 零 XSQLD I/O**）
- **响应（`200 OK`）**（生产环境 `runtime_env` 固定输出 `"production"`）：
  ```json
  {
    "ok": true,
    "ready": true,
    "runtime_env": "staging",
    "latency_ms": 0,
    "xqueued": {
      "configured": true,
      "enabled": true,
      "disabled_reason": null,
      "queue": "sftp-inbound",
      "published_ok": 12,
      "published_failed": 0,
      "dropped_full": 0,
      "in_flight": 0,
      "last_ok_at_ms": 1797060000000,
      "last_error_at_ms": null,
      "last_error_status": null,
      "last_error_code": null,
      "last_error_reason": null
    }
  }
  ```
- **硬契约**：
  - `xqueued` 字段严格按调用方 Token 推导的 `runtime_env` 隔离，绝不跨环境泄漏另一环境的计数或禁用原因；
  - `xqueued` 仅作附加只读可观测字段，**队列未配置、禁用或推送失败绝不影响 `/ready` 返回 HTTP `200` 与 `"ready": true`**（进程就绪仅受启动与停机排空门禁控制）。

---

## 五、`xqueued` 异步入站通知事件规范

当承运商通过 SFTP / FTPS 向 Xshipping 托管目录 `xshipping/{runtime_env}/{api_env}/{binding_id}/inbox/` 成功上传（或 `rename` 落地）非空、非隐藏、非临时后缀文件时，网关同步非阻塞写入 **Staging / Prod 相互独立的有界内存通道**（每环境 `cap=512`、最大 `4` 并发在途请求，worker 发送前 `yield_now()` 保证先刷出 SFTP OK / FTP 226）并异步 POST 通知对应环境的 `xqueued`。

- **目标地址与启动校验护栏**：`POST {XQUEUED_{STAGING,PROD}_URL}/v1/queues/{XQUEUED_INBOUND_QUEUE}/messages`（默认队列名 `sftp-inbound`）
  - **跨环境物理隔离（Fail-Closed）**：启动时最先校验 Staging 与 Prod 的非空 `XQUEUED_*_TOKEN`（恒定时间哈希比对）与规范化 Origin URL（忽略大小写、尾斜杠与默认 `:443`）；一旦发生跨环境碰撞，**直接拒绝启动**（与 `StagingKeyRing ∩ ProdKeyRing == ∅` 同级红线）。
  - **单环境严格白名单与分级降级**：生产仅放行无区域段项目地址 `https://<32位小写hex>.queues.xsqld.dev`（允许单个可选尾 `/` 并自动归一化；拒绝旧区域子域、裸域、非队列 `*.xsqld.dev`、第三方域名、非 443 端口、userinfo、path/query/fragment、回环与 IP 字面量）以及合法队列名（`^[a-z0-9][a-z0-9_-]{0,62}$`）。单环境配置不合法时仅禁用该环境推送、记录 `ERROR` 并将静态短码 `disabled_reason` 暴露到 `/ready`、`/internal/status` 与 `/internal/reload`，绝不阻断 SFTP/FTP 主服务。
  - **优雅停机有界排空**：收到 `SIGTERM` 或 `/internal/restart` 后，以总预算 `62s`（低于 systemd `TimeoutStopSec=65s`）为硬上限，协议层等待上限为 `min(drain_timeout <= 55s + 2s 收尾宽限, 57s)`，稳定为 `xqueued` 预留最多 `5s` 尾部并行排空窗口（`57s + 5s == 62s`，关闭发送端并立刻打断重试 `sleep` 优先冲刷首跳队列）。
- **连接池与重试策略（对齐新版 `xqueued` 发布端规范）**：
  - HTTP 连接池显式配置 `pool_idle_timeout=60s`（严格小于 `xqueued` 服务端 120s 空闲关闭阈值）、`tcp_keepalive=30s`、`connect_timeout=2s`、单次请求超时 `3s`、禁用自动重定向。
  - 单条通知最多尝试 **3 次**（首次 + 2 次带 ±25% 抖动的退避重试 `250ms` / `750ms`），复用同一幂等 `dedup_id` 绝不重复入队；遇 `429` / `503` 优先遵循响应头 `Retry-After`（封顶 `5s`，下限 `50ms`）。
  - **精准错误分流**：仅对 `429`、`500`、`503`（非 `schema_version`）、`504`、其他 `5xx` 及网络超时/断连重试；对请求构造错误（`reqwest::Error::is_builder()`）、`400 bad_host`、`401 unauthenticated`、`403 wrong_project`、`404 no_such_project` / `queue_not_found`、`413` 以及 `503 unavailable (details.reason="schema_version")` **立即停止重试**并记录含 `error_code` / `error_reason` / `request_id` 的 `ERROR` 日志（全部失败均由下游每 15 分钟 `stale-files` 兜底恢复）。
- **请求头**：`Authorization: Bearer {XQUEUED_{STAGING,PROD}_TOKEN}`、`Content-Type: application/json`、`Accept: application/json`（内存 Token 使用 `Zeroizing<String>` 并在启动完成后擦除 `AppConfig` 副本）
- **推送载荷（JSON）**（生产环境 `body.runtime_env` 规范输出 `"production"`）：
  ```json
  {
    "messages": [
      {
        "body": {
          "kind": "sftp_inbound_ack",
          "runtime_env": "staging",
          "binding_id": "bind_yodel",
          "env": "test",
          "key": "ack_001.xml",
          "filename": "ack_001.xml",
          "etag": "d41d8cd98f00b204e9800998ecf8427e",
          "size_bytes": 1024
        },
        "headers": {
          "content-type": "application/json"
        },
        "dedup_id": "sftp_in:bind_yodel:8f14e45fceea167a:d41d8cd98f00b204",
        "rate_key": "test:bind_yodel"
      }
    ]
  }
  ```
- **字段说明**：
  - `etag`：800ms 内 `stat` 取到的对象 ETag；若底层对象存储未提供 ETag 则为 `null`（此时 `dedup_id` 末段退化为 `sz{size_bytes}`），消费方下载文件后以 `GET` 响应头 `ETag` 作为 CAS 依据。
  - `dedup_id`：`sftp_in:{binding_id}:{sha256(key)[0..16hex]}:{etag_short_or_sz}`，防不同路径同名文件碰撞。

---

## 六、`:8443` 常见错误码速查

| HTTP | `error_code` | 含义与处理建议 |
| --- | --- | --- |
| `400` | `INVALID_SSH_PUBLIC_KEY` / `INVALID_IP_WHITELIST` / `INVALID_FRAME` / `INVALID_DELIVERY_META_JSON` | OpenSSH 公钥格式非法、IP 白名单含空元素/`/0`/超 64 条/格式错误、帧头损坏或元数据 JSON 解析失败 |
| `401` | `UNAUTHORIZED` | Bearer Token 缺失或未命中 Staging/Prod KeyRing（前置拦截，未读 Body） |
| `403` | `SELF_LOOP_FORBIDDEN` | 命中网关 Xshipping 出站三层防自环（本机/`passive_host` IP、自家 SSH Host Key 或自家 FTPS 叶子 TLS 证书指纹）；`outbound/push` 同步返 `retryable: false`，`pull-ack`/`ack-remote` 无 `retryable` 字段（下游统一按 `403 + error_code` 视为永久配置错误不重试） |
| `403` | `SANDBOX_HOST_REQUIRED` | Staging Token 访问了不在 `sandbox_hosts` 中的目标 |
| `403` | `SANDBOX_HOST_FORBIDDEN_IN_PROD` | Prod Token 访问了命中 `sandbox_hosts` 的域名或解析后 IP |
| `403` | `PLAINTEXT_FTP_FORBIDDEN` | 试图使用明文 `ftp` 且未命中服务端 `plaintext_ftp_allowlist` |
| `403` | `EGRESS_PROXY_FORBIDDEN` / `EGRESS_PROXY_INVALID` | `egress_proxy_url` 未命中 `egress_proxy_allowlist` 或格式非法 |
| `404` | `FILE_NOT_FOUND` | 入站文件不存在（或已被其他并发消费者归档/隔离） |
| `409` | `STALE_FENCING_REVISION` / `USERNAME_CONFLICT` / `ETAG_MISMATCH` | 版本号过期、用户名冲突，或入站文件已被新上传覆盖（响应含 `current_etag`） |
| `413` | `PAYLOAD_TOO_LARGE` / `ACK_FILE_TOO_LARGE` / `ACK_PLAINTEXT_TOO_LARGE` | 请求帧超 8.06 MiB（前置 `Content-Length` 零读体拦截），或入站文件超 16 MiB / 解压炸弹早停 / 明文超 `max_bytes`（带 `ETag` 头供隔离；`pull-ack` 解压炸弹另在 `200` 项内标 `ARCHIVE_BOMB_EXCEEDED`） |
| `422` | `DECOMPRESS_FAILED` | 入站 `.gz` / `.zip` 损坏或含非法穿越条目（带 `ETag` 头供隔离） |
| `429` | `MANIFEST_ACCOUNT_BUSY` | 单账号并发上限已满，带 `Retry-After: 5`，退避重试 |
| `503` | `GATEWAY_DRAINING` / `GATEWAY_OVERLOADED` / `CPU_POOL_BUSY` / `BODY_READ_TIMEOUT` / `SANDBOX_POLICY_UNVERIFIED` | 网关软排空/连接满载、并发池或工作集内存预算满载、CPU 池超 5s、读体超 15s，或 Prod 沙箱同端口 DNS 校验失败（Fail-Closed）；均带 `Retry-After: 5`（HTTP/2 路径不附 `Connection: close`），可安全自动重试（注：JSON 内的 `retryable: true` 仅保证存在于 `outbound/push` 与前置/通用过载 `503` 中，`pull-ack`/`ack-remote` DTO 级 `503` 如 `SANDBOX_POLICY_UNVERIFIED` 与 `pull-ack` `GATEWAY_OVERLOADED` 不含 `retryable` 字段，统一按状态码 + `Retry-After` 判定） |
| `200` (`ok:false`) | `SSH_HOST_KEY_MISSING` / `PROXY_UNSUPPORTED_FOR_FTPS` / `SSRF_BLOCKED` / `ARTIFACT_SHA_MISMATCH` / `ARTIFACT_TOO_LARGE` / `OUTBOUND_CONNECT_OR_UPLOAD_TIMEOUT` / `OUTBOUND_SESSION_TIMEOUT` | 外发业务校验或传输失败，按响应内 `phase` 与 `retryable` 决定是否重试 |

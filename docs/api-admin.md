# 管理后台 `admin-worker` REST API 文档

- **Base URL**：`https://<admin-host>`（Cloudflare Worker，所有 API 路径以 `/api/` 开头）
- **源码真身**：`admin-worker/src/index.js`、`admin-worker/src/upcloud.js`、`admin-worker/src/crypto.js`、`admin-worker/src/webauthn.js`、`admin-worker/src/xsqld.js`

---

## 一、鉴权、CSRF 与全局安全规则

1. **两种认证模式**：
   - **浏览器会话 Cookie（推荐）**：通过 `POST /api/login` 或 Passkey 登录获取签名的 `__Host-` Cookie（`HttpOnly; Secure; SameSite=Strict`，有效期 `43200s` = 12 小时）。
     - **CSRF 防护**：使用 Cookie 调用任意非 `GET`/`HEAD` 接口时，必须携带同源 `Origin` 请求头（否则返回 `403 {"error":"bad_origin"}`）。
     - **页面 CSP**：`GET /` 与 `GET /index.html` 采用每请求独立 128-bit `nonce` 的严格 `Content-Security-Policy`（零内联 `on*=` 事件）。
   - **Bearer Token（仅限未设自定义密码的初始态）**：`Authorization: Bearer <ADMIN_TOKEN>`。一旦在后台（或数据库 `app_secrets.admin_auth`）设置了自定义 PBKDF2 密码，旧 `ADMIN_TOKEN` Bearer 认证会自动禁用（返回 `401`）。
2. **防暴破与实时封禁拦截**：登录、Passkey 校验、Bearer 校验、Cookie 校验连续失败均按 RFC 5952 归一化后的来源 IP 累计失败次数，触发阈值自动写入 `ip_bans`（返回 `429`）并通知网关生效；已被封禁的 IP 即使仍持有有效签名 Cookie，访问 `GET /` 或 `/api/*` 也会立即被拒绝返回 `429` 并下发 `Max-Age=0` 清空 Cookie。
3. **Xshipping 托管资源隔离**：
   - 凡 `users.managed_by = 'xshipping'` 的账号及其 `path_rules` 在本后台为**只读**，任何修改或删除均返回 `403`。
   - 手工创建用户禁止使用 `xs_stg_` / `xs_prd_` 前缀（`400`）。
   - 手工创建 `path_rules`、`pulls`、`jobs` 均禁止指向保留命名空间 `xshipping/`（`400`）。
4. **响应格式约定**：
   - 所有响应均为 `application/json; charset=utf-8`，附带 `Cache-Control: no-store`。
   - 错误响应统一为 `{"error": "<可读错误信息>"}`；成功创建通常返回 `201 Created`，更新/删除返回 `200 OK`（端口切换遇活跃排空返 `202 Accepted`）。

---

## 二、登录、登出与 Passkey 认证（公开接口）

### 2.1 账号口令登录

- **Endpoint**：`POST /api/login`
- **请求体**：
  | 字段 | 类型 | 必填 | 说明 |
  | --- | --- | --- | --- |
  | `username` | string | 配置了管理员用户名时**必填** | 必须通过系统 HMAC 校验位验证并与当前管理员用户名匹配 |
  | `token` | string | **是** | 管理员口令（自定义 PBKDF2 密码，或未设自定义密码时的 `ADMIN_TOKEN`） |
- **响应**：
  - `200 OK`（附 `Set-Cookie`）：`{"ok": true, "expires_in_s": 43200}`
  - `401 Unauthorized`：`{"error": "用户名或口令无效"}`
  - `429 Too Many Requests`：`{"error": "当前 IP 已被临时封禁，请稍后再试"}`

```bash
curl -sS -c cookies.txt -X POST "https://<admin-host>/api/login" \
  -H "Content-Type: application/json" \
  -H "Origin: https://<admin-host>" \
  -d '{"username":"<admin_username>","token":"<admin_password>"}'
```

### 2.2 Passkey 登录（两步 WebAuthn）

- `POST /api/login/passkey/options`（空 Body）：返回 WebAuthn `PublicKeyCredentialRequestOptions`（`challenge`、`rpId`、`timeout: 60000`、`allowCredentials`）；尚未绑定任何 Passkey 时返回 `400`。
- `POST /api/login/passkey/verify`：提交浏览器 `navigator.credentials.get()` 断言结果；验证通过返回 `200 OK` + `Set-Cookie`：`{"ok": true, "passkey": "<设备名>", "expires_in_s": 43200}`。

### 2.3 登出并吊销服务端会话

- **Endpoint**：`POST /api/logout`
- **行为**：清除浏览器 Cookie，并在已认证状态下递增 `session_version` 与轮换 `cookie_secret`，令所有已签发旧会话立即失效。
- **响应（`200 OK`）**：`{"ok": true}`

---

## 三、管理员账号与 Passkey 管理

> 以下所有接口均需通过身份认证（携带有效会话 Cookie + 同源 `Origin`，或允许时的 Bearer）。

| Method & Path | 说明 | 关键请求体 / 响应 |
| --- | --- | --- |
| `GET /api/admin-auth` | 查看当前管理员账号状态 | `{"username":"...","source":"db_encrypted\|worker_secret","has_custom_password":true,"updated_at":1796983425818}` |
| `POST /api/admin-auth/generate-username` | 生成带合法 HMAC 校验位的新管理员用户名 | `{"username":"..."}` |
| `PUT /api/admin-auth` | 修改管理员用户名和/或密码 | Body: `{"username":"...","new_password":"<可选，若填须>=10位且不可含首尾空格>"}`；成功后自动递增 `session_version` 并下发新 Cookie |
| `GET /api/passkeys` | 列出已绑定的 Passkey 设备 | `{"passkeys":[{"id","name","alg","sign_count","transports","created_at","last_used_at"}]}` |
| `POST /api/passkeys/register/options` | 生成 Passkey 绑定挑战参数 | 返回 WebAuthn `PublicKeyCredentialCreationOptions`（支持 ES256 `-7` / RS256 `-257`） |
| `POST /api/passkeys/register/verify` | 提交浏览器注册结果完成绑定 | 返回 `201 Created` 新 Passkey 记录并写审计日志 |
| `DELETE /api/passkeys/:id` | 解绑指定 Passkey | 返回 `{"ok": true}` |

---

## 四、SFTP / FTP 用户与虚拟路径 ACL

> 用户或路径规则变更后，Worker 会通过 `ctx.waitUntil` 异步调用网关 `:8443/internal/reload` 实现秒级生效。

### 4.1 用户管理

- `POST /api/users/generate-username`：生成带 HMAC 校验位的推荐 SFTP 用户名，返回 `{"username": "..."}`。
- `GET /api/users`：返回全部用户列表（不返回 `password_hash` 明文，仅返 `has_password: 0|1`、`managed_by` / `managed_env` / `external_binding_id` / `fencing_revision`，以及近 90 天 SFTP/FTP/FTPS 成功活跃时间戳 `last_activity_at`）。
- `POST /api/users`：创建手工 SFTP/FTP 账号（返回 `201 {"id","username"}`）。
- `PUT /api/users/:id`：修改手工账号（`password` 留空则保留原密码；若为 Xshipping 托管账号返 `403`）。
- `DELETE /api/users/:id`：级联删除手工账号及其 `path_rules`（托管账号返 `403`；若仍被 `delivery_routes` 自动转发规则引用则返 **`409 Conflict`** 阻止产生孤儿路由）。

#### `POST /api/users` 与 `PUT /api/users/:id` 字段表

| 字段 | 类型 | 必填 | 默认值 | 说明与校验 |
| --- | --- | --- | --- | --- |
| `username` | string | POST **必填** | — | 长度 1–64，`[a-zA-Z0-9._-]`；禁止 `xs_stg_` / `xs_prd_` 前缀（PUT 不修改用户名） |
| `enabled` | boolean \| 0/1 | 否 | `1` | 是否启用 |
| `allowed_protocols` | string | 否 | `"sftp,ftps"` | 逗号分隔协议白名单，如 `"sftp"`、`"sftp,ftps"`、`"sftp,ftps,ftp"` |
| `password` | string | 否 | `null` | 明文提交，服务端 PBKDF2-SHA256 哈希落库；PUT 留空保持原密码 |
| `ssh_public_keys` | string | 否 | `""` | 多行 OpenSSH 公钥 |
| `allowed_ips` | string | 否 | `""` | 逗号分隔允许来源 IP / CIDR；留空不限 |
| `note` | string | 否 | `""` | 备注说明 |

### 4.2 虚拟路径规则（Path Rules）

- `GET /api/path-rules`（可选 `?user_id=<uuid>`）：返回 `{"path_rules": [...]}`。
- `POST /api/path-rules`：新增映射规则（返回 `201 {"id"}`；托管账号返 `403`）。
- `PUT /api/path-rules/:id`：修改规则（托管账号返 `403`）。
- `DELETE /api/path-rules/:id`：删除规则（托管账号返 `403`）。

| 字段 | 类型 | 必填 | 默认值 | 说明 |
| --- | --- | --- | --- | --- |
| `user_id` | UUID | POST **必填** | — | 所属手工用户 ID |
| `virtual_path` | string | **是** | — | 客户端看到的虚拟路径（如 `/inbox`、`/`） |
| `s3_prefix` | string | **是** | — | 对应的 S3 相对前缀（禁止 `..` 与系统保留前缀 `xshipping/`） |
| `permissions` | string | 否 | `"list,read,write"` | 逗号分隔权限：`list,read,write,mkdir,rename,delete` |

---

## 五、外发目标、自动路由与投递任务

### 5.1 外发目标（Delivery Targets）

- `GET /api/targets`：列出所有外发目标（密码与私钥不返明文，仅返 `has_password` / `has_ssh_key`）。
- `POST /api/targets`：新建目标（返回 `201 {"id"}`）。密码与私钥使用 `APP_MASTER_KEY` 按行列 AAD 作用域（`delivery_targets:{id}:{column}`）以 `aes256gcm2$` 加密落库。
- `PUT /api/targets/:id`：更新目标（`password` / `ssh_private_key` 留空时保留原密文；重填时自动以 `aes256gcm2$` 覆盖）。
- `DELETE /api/targets/:id`：删除目标；若仍被 `delivery_routes`、`pull_schedules` 或处于 `pending`/`running` 状态的 `delivery_jobs` 引用则返回 **`409 Conflict`**。

| 字段 | 类型 | 必填 | 默认值 | 说明与安全约束 |
| --- | --- | --- | --- | --- |
| `name` | string | **是** | — | 目标显示名称 |
| `protocol` | string | 否 | `"sftp"` | `"sftp"` \| `"ftps"` \| `"ftp"` |
| `host` | string | **是** | — | 目标主机域名或 IP（仅允许合法主机名/IP 字符、禁止 `-` 开头，且默认拦截回环/云元数据地址） |
| `port` | integer | 否 | SFTP `22`，FTP/FTPS `21` | `1–65535` |
| `username` | string | **是** | — | 远端登录账号 |
| `password` | string | 否 | `null` | 远端登录密码（加密存储） |
| `ssh_private_key` | string | 否 | `null` | SSH 私钥 PEM（加密存储） |
| `ssh_host_key_fingerprint` | string | SFTP **默认必填** | `""` | 如 `SHA256:...`（除非 Worker 环境变量 `ALLOW_UNVERIFIED_SFTP_HOST_KEY=true`） |
| `remote_dir` | string | 否 | `"/"` | 远端基础目录 |
| `use_temp_suffix` | boolean \| 0/1 | 否 | `1` | 先传 `.part` 临时文件再原子重命名 |
| `enabled` | boolean \| 0/1 | 否 | `1` | 是否启用 |

### 5.2 自动投递路由（Delivery Routes）

- `GET /api/routes`、`POST /api/routes`（`201`）、`PUT /api/routes/:id`、`DELETE /api/routes/:id`
- 字段：`name`（必填）、`source_user_id`（默认 `"*"` 匹配全部手工用户，或指定用户 UUID）、`source_path_prefix`（缺省省略时默认 `"/inbox"`，显式传 `""` 或 `"/"` 保存为 `"/"` 匹配全部目录）、`filename_glob`（默认 `"*"`）、`target_id`（必填）、`target_subpath`（可选相对子路径）、`enabled`（默认 `1`）。

### 5.3 手工投递任务（Delivery Jobs）

- `GET /api/jobs`：返回最新 100 条任务（按 UUID v7 `id DESC` 排序）。
- `POST /api/jobs`：提交手工外发任务（`201 {"id"}`，默认 `max_retries = 5`）。
  - 字段：`target_id`（必填）、`source_s3_key`（必填相对路径，禁止 `xshipping/`）、`remote_filename`（可选，默认取源文件名）、`remote_subpath`（可选相对子目录）。
- `POST /api/jobs/:id/retry`：将 `failed` 或 `pending` 状态的任务重置为立即重试（同时清空 `last_error` 与 `finished_at = NULL`；`running` 或 `completed` 返 **`409`**）。

---

## 六、定时拉取计划（Pull Schedules）

- `GET /api/pulls`：列出全部定时拉取计划及 `last_run_at` / `next_run_at` / `last_error`。
- `POST /api/pulls`（`201 {"id"}`）、`PUT /api/pulls/:id`、`DELETE /api/pulls/:id`（级联清理 `pull_history`）。
- `POST /api/pulls/:id/run`：将启用中的计划 `next_run_at` 设为当前时间立即触发拉取（不存在或已停用返 **`409`**）。
- `GET /api/pulls/:id/history?limit=100`：按拉取时间倒序返回该计划的 `pull_history` 归档记录（`limit` 默认 `100`、上限 `200`，非法 UUID 返 **`400`**），返回 `{"history":[...],"total":N,"limit":100}`。

| 字段 | 类型 | 必填 | 默认值 | 说明 |
| --- | --- | --- | --- | --- |
| `name` | string | **是** | — | 任务名称 |
| `target_id` | UUID | **是** | — | 引用的外发/拉取目标 ID |
| `remote_dir` | string | 否 | `"/"` | 远端扫描目录 |
| `filename_glob` | string | 否 | `"*"` | 文件名通配符 |
| `s3_prefix` | string | **是** | — | 拉回后写入的 S3 前缀（禁止 `xshipping/`） |
| `interval_secs` | integer | 否 | `300` | 拉取周期秒数（**必须 ≥ 30**） |
| `delete_after_pull` | boolean \| 0/1 | 否 | `0` | 拉取成功后是否删除远端源文件 |
| `enabled` | boolean \| 0/1 | 否 | `1` | 是否启用 |

---

## 七、IP 封禁管理（IP Bans）

- `GET /api/ip-bans?limit=200`（`limit` 上限 `500`）：返回当前生效的封禁列表 `{"bans": [...], "total": 12, "truncated": false, "viewer_ip": "203.0.113.10"}`（`viewer_ip` 为当前访问者归一化后的 IP）。
- `POST /api/ip-bans`：手动封禁 IPv4 或 IPv6（自动执行 RFC 5952 规范化与 RFC 4291 IPv4-mapped IPv6 解包，禁止自封当前管理员 IP 返回 `400`；若该 IP 当前已有永久封禁或更长封禁期，默认返回 `409 {"code":"ban_shorten_blocked"}` 阻止静默缩短，除非显式传 `allow_shorten: true`；写库、清理旧 `::ffff:` 孪生行、记审计并通知网关立即重载）。
  - Body：`{"ip": "203.0.113.50", "duration_secs": 3600, "reason": "恶意扫描", "allow_shorten": false}`
  - `duration_secs`：传 `-1` 表示永久封禁；正数下限 `60s`，缺省 `2592000s`（30 天）。
  - 响应（`201 Created`）：`{"id", "ip", "banned_until"}`（永久封禁时 `banned_until = -1`）。
- `DELETE /api/ip-bans/:id`：解封指定记录（同时清理等价 `::ffff:` 孪生行），记审计并通知网关立即重载。

---

## 八、网关动态端口与 UpCloud 防火墙同步

### 8.1 查询当前端口、实时状态与托管防火墙规则

- **Endpoint**：`GET /api/gateway-ports?include_firewall=<0|1>&probe_live=<0|1>`
  - `include_firewall=1`：附带拉取 UpCloud 受管防火墙规则列表 `managed_rules`。
  - `probe_live=1`：同步探测网关 `:8443/internal/reload`，额外返回 `live_ports`、`live_verified`（布尔）、`live_status`（`ready` \| `mismatch` \| `service_not_ready` \| `gateway_draining` \| `unreachable`）、`live_users`（内存已加载账号数，含停用）、`live_bans`（内存拦截数）、`xqueued`（双环境队列快照）与 `checked_at`（毫秒时间戳）。
- **响应（`200 OK`）**：
  ```json
  {
    "ports": {
      "sftp_enabled": true,
      "sftp_port": 2222,
      "ftp_enabled": true,
      "ftp_port": 21,
      "pasv_start": 50000,
      "pasv_end": 50009,
      "reload_port": 8443
    },
    "firewall_linked": true,
    "managed_rules": [
      { "position": "1", "protocol": "tcp", "start": "8443", "end": "8443", "comment": "[sftp-gw-managed] reload-webhook" }
    ],
    "firewall_error": ""
  }
  ```

### 8.2 动态切换端口（带安全编排、55 秒排空适配与失败自动回滚）

- **Endpoint**：`PUT /api/gateway-ports`
- **请求体**：
  | 字段 | 类型 | 约束 |
  | --- | --- | --- |
  | `sftp_enabled` | boolean | 与 `ftp_enabled` 至少启用一个 |
  | `sftp_port` | integer | 合法端口，不可为系统保留端口（`22/25/53/80/443/26379`）或与 `8443`、`ftp_port`、PASV 区间冲突 |
  | `ftp_enabled` | boolean | 与 `sftp_enabled` 至少启用一个 |
  | `ftp_port` | integer | 合法端口，不可为系统保留端口或与 `8443`、`sftp_port`、PASV 区间冲突 |
  | `pasv_start` / `pasv_end` | integer | `1024–65535`，最多 10 个连续端口，不可包含 `8443` 或系统保留端口 |
  | `reload_port` | integer | **全局锁定为 `8443`**，传其他值返回 `400` |
- **编排与响应语义**：
  1. 严格读取当前 `gateway_settings['ports']` 与 `app_secrets['upcloud_firewall']`（读库/解密/JSON 异常直接返 **`503`**，绝不静默回退默认值或跳过防火墙）；
  2. 基于 `updated_at` 乐观并发锁写入 XSQLD `gateway_settings['ports']`（若并发冲突 `affected === 0` 直接返 **`409 {"code":"ports_concurrent_update"}`**，不触碰 UpCloud 防火墙）；
  3. 先向 UpCloud 防火墙追加新端口规则（先增后删，`:8443` 规则受永久保护绝不被清理；若放行失败则条件回滚 DB 并返 `502`）；
  4. 调用网关 `:8443/internal/restart` 并轮询 `:8443/internal/reload`（10 次 × 1.5s ≈ 15s）；
  5. **主要结果**：
     - **`200 OK`（即时生效）**：新端口校验通过并已清理旧托管防火墙规则：
       `{"ok": true, "ports": {...}, "firewall_synced": true, "restarted": true, "verified": true, "pruned": true}`
     - **`202 Accepted`（活跃排空中，不误回滚）**：网关回报 `draining: true` 或轮询收到 `503 service_not_ready`（正优雅排空在途传输，默认最长 55s），**保留新配置与新防火墙规则不回滚**；前端随后定时调用 `POST /api/gateway-ports/verify` 完成就绪核验与旧规则清理：
       `{"ok": true, "pending": true, "restarted": true, "verified": false, "firewall_synced": true, "firewall_pruned": false, "drain_timeout_secs": 55, "ports": {...}, "message": "..."}`
     - **`409 Conflict`（并发冲突）**：`{"error": "...", "code": "ports_concurrent_update"}`（未修改云防火墙也未触发重启）；
     - **`503 Service Unavailable`（严格读取失败）**：端口配置或 UpCloud 凭据读取/解密失败，拒绝盲改；
     - **`502 Bad Gateway`（失败自动回滚）**：防火墙追加失败、重启指令未送达或空闲启动校验失败，仅当本请求写入仍为最新版本（`WHERE key = 'ports' AND updated_at = ?`）时才条件回滚 DB `gateway_settings['ports']`、尝试拉回迟起进程并清理无效防火墙规则，避免覆盖更新的并发变更：
       `{"ok": false, "rolled_back": true, "late_restart_sent": false, "firewall_rolled_back": true, "restarted": false, "verified": false, "error": "..."}`

### 8.3 无副作用日常探活并重载网关内存

- **Endpoint**：`POST /api/gateway-ports/reload`
- **行为**：仅调用网关 `:8443/internal/reload` 刷新网关内存账号与 IP 封禁缓存并返回实时监听一致性与计数，**不调用 UpCloud 云防火墙 API、不清理防火墙规则、不写入 `ports_verify` 审计噪音**。
- **响应（`200 OK`）**：
  `{"ok": true, "ports": {...}, "live_ports": {...}, "live_verified": true, "live_status": "ready", "live_users": 7, "live_bans": 3, "xqueued": {...}, "checked_at": 1796983425818}`

### 8.4 排空后核验并清理旧云防火墙规则

- **Endpoint**：`POST /api/gateway-ports/verify`
- **行为**：探测网关 `:8443/internal/reload`，**仅在确认 `live_verified === true`（新进程实际监听端口与 DB 配置完全一致）时**才执行 `pruneObsoleteManagedRules` 清理旧的 UpCloud 托管防火墙规则并写入 `ports_verify` 审计日志；若网关仍在排空或未就绪，绝不提前删旧规则。
- **响应（`200 OK`）**：
  `{"ok": true, "ports": {...}, "live_ports": {...}, "live_verified": true, "live_status": "ready", "live_users": 7, "live_bans": 3, "xqueued": {...}, "checked_at": 1796983425818, "firewall_linked": true, "firewall_pruned": true, "managed_rules": [...], "firewall_error": ""}`

### 8.5 零 I/O 网关运行态与队列总览

- **Endpoint**：`GET /api/gateway-status`
- **行为**：优先调用网关零 I/O 的 `GET :8443/internal/status`，返回就绪/排空状态、运行时长、端口、`passive_host`、内存账号/封禁数、连接数、SSH Host Key 指纹、FTPS 证书 Subject/到期时间、Xshipping 内存预算与并发池及 `xqueued` 双环境遥测；若遇到未升级的旧版网关返回 `404`/`405`，自动平滑回退 `POST :8443/internal/reload` 兼容过渡（若回退仍返 `404` 密钥错配则置 `reachable: false, live_status: "auth_mismatch"`）。

---

## 九、审计日志（服务端分页、筛选、24h 汇总与 CSV 导出）

- **Endpoint**：`GET /api/audit-logs?page=1&page_size=50&q=&username=&remote_ip=&status=&protocol=&category=&action=&exclude_scanner=1&since_ms=&until_ms=&include_summary=1&format=`
- **Query 参数**：
  - `page`：页码，默认 `1`（最小 `1`，超出总页数自动钳位到末页）
  - `page_size`：每页条数，默认 `50`（钳位 `10..=100`）
  - `q`：搜索关键词（最长 120 字符，对 `protocol`、`username`、`action`、`remote_ip`、`path`、`status`、`detail` 七列模糊匹配）
  - `username`：可选精确账号筛选（`username = ?`，最长 120 字符）
  - `remote_ip`：可选精确来源 IP 筛选（最长 64 字符，自动以 `IN (...)` 覆盖规范化 IPv4 与 `::ffff:` 双栈写法，避免 `10.0.0.1` 误命中 `10.0.0.10`）
  - `status`：可选状态筛选，`ok`（成功）或 `fail` / `error`（非 `ok` 异常记录）
  - `protocol`：可选来源筛选，`admin`（后台管理操作）、`partner`（非 `admin` 合作方记录）或具体协议（`sftp` / `ftps` / `ftp` / `xshipping`）
  - `category`：可选运维分类预设，`transfers`（文件收发操作）、`xshipping`（托管 MFT 通道流水）、`auth`（登录与拦截）、`admin`（后台操作）
  - `action`：可选精确动作筛选（`action = ?`）
  - `exclude_scanner`：传 `1` 时自动过滤公网扫描器触发的 `action='login' AND status!='ok' AND detail LIKE '%user not found%'` 噪音
  - `since_ms` / `until_ms`：可选 UTC 毫秒时间戳范围过滤（走 `idx_audit_logs_created` 索引）
  - `include_summary`：传 `1` 时附带返回 `grand_total`（总条数）及仅扫近 24h 的 `summary_24h`（`transfers_ok` / `transfers_fail` / `xshipping_ok` / `xshipping_fail` / `scanner_denied`）
  - `format`：传 `csv` 时按当前筛选导出最多 `limit`（默认/上限 `1000`）条 RFC 4180 CSV（`Content-Disposition: attachment`，已中和含前导空白/换行在内的 `=+-@\t` 表格公式注入）
- **响应示例（`200 OK`）**：
  ```json
  {
    "logs": [
      {
        "id": "0195...",
        "protocol": "sftp",
        "username": "partner_a",
        "action": "upload",
        "path": "/inbox/order.csv",
        "size_bytes": 2048,
        "status": "ok",
        "detail": "",
        "remote_ip": "203.0.113.10",
        "created_at": 1796984000000
      }
    ],
    "total": 245,
    "grand_total": 5682,
    "page": 1,
    "page_size": 50,
    "total_pages": 5,
    "summary_24h": {
      "transfers_ok": 18,
      "transfers_fail": 0,
      "xshipping_ok": 18,
      "xshipping_fail": 0,
      "scanner_denied": 320
    }
  }
  ```

```bash
curl -sS -b cookies.txt "https://<admin-host>/api/audit-logs?page=1&page_size=20&q=login"
```

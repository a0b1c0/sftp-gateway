# `sftp-gateway` 接口文档总览与接入规范

本文档集覆盖 `sftp-gateway` 全部三个对外/对内接口面，所有路径、字段、默认值、约束与错误码均以现役源码为准，且已做域名与密钥脱敏处理。

```mermaid
flowchart LR
    Client["承运商 / 外部客户端"] -- "SFTP :2222 / FTPS :21 + PASV" --> GW["Rust 网关 (sftp-gateway)"]
    XS["Xshipping / 业务系统"] -- "HTTPS :8443 (/internal/v1/xshipping/*)" --> GW
    AdminUI["管理员浏览器 / 运维脚本"] -- "HTTPS (/api/*)" --> Worker["Cloudflare Admin Worker"]
    Worker -- "HTTPS :8443 (/internal/status, /internal/reload, /internal/restart)" --> GW
    GW -- "POST /v1/queues/{queue}/messages" --> XQ["xqueued 入站队列"]
    GW <--> S3["S3 兼容对象存储"]
    GW <--> DB["XSQLD / libSQL"]
    Worker <--> DB
```

---

## 一、分册导航

| 文档 | 适用对象 | 覆盖内容 |
| --- | --- | --- |
| **[本页 `docs/API.md`](API.md)** | 全部角色 / 外部对接方 | 架构总览、鉴权矩阵、**SFTP / FTP / FTPS 传输接入规范** |
| **[`docs/api-gateway.md`](api-gateway.md)** | Xshipping / 内部服务开发 | 网关 `:8443` 全部 12 个 HTTPS 接口（控制面含零 I/O `/internal/status` + 外发 `framed-v1` + 入站 CAS + `/ready` 探活）、`xqueued` 异步事件载荷与完整错误码表 |
| **[`docs/api-admin.md`](api-admin.md)** | 管理后台开发 / 运维脚本 | Cloudflare `admin-worker` 全部 `/api/*` REST 接口（Passkey/登录、用户/ACL、外发目标/路由/任务、拉取计划与历史、IP 封禁、网关运行态、端口与 UpCloud 防火墙、审计日志与 CSV 导出） |
| **[`docs/DEPLOY.md`](DEPLOY.md)** | 运维 / 发布负责人 | 生产部署红线、`./scripts/deploy.sh` 一键发布与回滚手册 |
| **[`docs/ENGINEERING-PLAYBOOK.md`](ENGINEERING-PLAYBOOK.md)** | Rust 网关开发 / 审计 | 协议与防自环深坑、小内存背压与账本、白名单 Fail-Closed 与上线前 8 项自检 |

---

## 二、三大接口面鉴权与限流速查

| 接口面 | 默认地址 | 鉴权方式 | 防暴破 / 限流机制 |
| --- | --- | --- | --- |
| **网关控制面** | `https://<gateway-host>:8443/internal/{status,reload,restart}` | `Authorization: Bearer <reload_token>`（由 `APP_MASTER_KEY` 派生） | 前置鉴权零读体（失败返 `404`），**永不写 `ip_bans`**；全局 128 连接上限 + HTTP/1 10s 请求头超时 |
| **Xshipping MFT API** | `https://<gateway-host>:8443/internal/v1/xshipping/*` | `Authorization: Bearer <staging 或 prod token>`（由 KeyRing 唯一推导运行环境） | 前置鉴权零读体（失败返 `401`），**永不写 `ip_bans`**；按环境并发池 + 单账号并发池 + CPU 阻塞池（cap=2） |
| **管理后台 REST API** | `https://<admin-host>/api/*` | `__Host-` 签名 `HttpOnly` Cookie（带同源 CSRF 校验，Web 页面采用每请求独立 `nonce` CSP）或未设自定义密码时的 Bearer `ADMIN_TOKEN` | 连续失败 5 次自动封禁 IP（写入 `ip_bans` 并同步网关）；已持有有效 Cookie 的被封 IP 也会在 `GET /` 与 `/api/*` 被实时拦截返 `429` 并清 Cookie |
| **SFTP / FTP / FTPS** | `<gateway-host>:2222` / `:21` | 密码（PBKDF2-SHA256 / Argon2）或 SSH 公钥 + 可选 IP 白名单 | 连续失败 5 次触发阶梯封禁；SFTP 全局 256 / 单 IP 32 连接上限；FTP 全局 `FTP_MAX_CONNECTIONS`（默认 128，小内存推荐 32） |

---

## 三、SFTP / FTP / FTPS 文件传输接入规范

本节面向外部承运商、合作伙伴或内部定时传输客户端。

### 3.1 连接端点与端口

| 协议 | 默认端口 | 加密要求 | 说明 |
| --- | --- | --- | --- |
| **SFTP** | `2222`（可在管理台动态调整） | SSHv2 传输加密 | 纯 Rust `russh` + `russh-sftp`；Ed25519 主机密钥；单次读请求最大 256 KiB，全局预读缓存上限 32 MiB |
| **FTPS (Explicit TLS)** | `21` + 被动端口 `50000-50009` | `AUTH TLS` + `PROT P`（控制与数据通道双加密） | 当 `ftps_required = true` 时强制拒绝明文 FTP（且缺证书/私钥时拒绝启动）；客户端需支持被动模式（PASV / EPSV） |
| **FTP（明文）** | `21` + 被动端口 `50000-50009` | 无（仅当网关显式配置 `ftps_required = false` 且账号允许 `ftp` 时可用） | 不建议对公网新对接方开放 |

> 端口若通过管理台 `PUT /api/gateway-ports` 动态修改，以管理台当前生效端口为准；`:8443` 端口全局锁定不可修改。

### 3.2 账号认证与访问控制

1. **认证方式**：
   - **SFTP**：支持账号密码（PBKDF2-SHA256 / Argon2）及 SSH 公钥（`authorized_keys` 多行格式，支持 Ed25519 / RSA / ECDSA）。
   - **FTP / FTPS**：仅支持账号密码。
2. **协议级白名单**：每个账号有独立的 `allowed_protocols`（默认 `sftp,ftps`，可按需收窄为仅 `sftp`）。
3. **来源 IP 白名单**：账号字段 `allowed_ips` 支持逗号分隔的单 IP 或 CIDR（如 `203.0.113.10,198.51.100.0/24`）；留空表示不限来源 IP。
4. **虚拟路径 ACL（最长前缀匹配）**：
   - 每个账号可配置多条 `path_rules`（将虚拟目录如 `/inbox`、`/outbox` 映射到隔离的 S3 前缀）。
   - 细粒度权限枚举（逗号分隔）：`list`、`read`、`write`、`mkdir`、`rename`、`delete`。
   - 路径防穿越：严禁 `..`、反斜杠 `\` 及控制字符，任何越权访问直接拒绝。

### 3.3 Xshipping 托管入站账号特殊规则

由 Xshipping 通过 `PUT /internal/v1/xshipping/inbound/accounts/{binding_id}` 自动同步的入站账号遵循更严格的隔离约束：

- **强制用户名前缀**：Staging 环境必须以 `xs_stg_` 开头，Prod 环境必须以 `xs_prd_` 开头（长度 1–64，仅允许 `[a-zA-Z0-9._-]`）。
- **锁定路径与隔离空间**：自动映射到保留命名空间 `xshipping/{runtime_env}/{api_env}/{binding_id}/inbox/`，在管理后台为只读，且普通手工账号绝对禁止读写 `xshipping/` 前缀。
- **单文件大小硬上限**：**32 MiB**（`MAX_XSHIPPING_INBOUND_FILE_BYTES`），超限将在上传流阶段立即中止并拒绝写入。
- **推荐上传原子写法（避免半截文件触发事件）**：
  - 网关在触发 `xqueued` 入站通知时，会自动忽略以下文件：
    - 0 字节空文件；
    - 任意路径段以 `.` 开头的文件或目录（如 `.ack.xml.tmp`、`/.staging/ack.xml`）；
    - 后缀为 `.tmp`、`.part`、`.filepart`（不区分大小写）的临时文件。
  - **最佳实践**：先上传为 `.filename.tmp` 或 `filename.part`，上传完毕后再 `rename` 为最终文件名（如 `ack_001.xml`），`rename` 成功瞬间会异步推送 `xqueued` 事件。

### 3.4 IP 防暴破封禁阶梯

当同一来源 IP 在 1 小时窗口内连续认证失败达到 **5 次**（`FAIL_THRESHOLD = 5`）时，自动触发阶梯封禁并持久化到 XSQLD `ip_bans`（封禁成功后若正确登录一次，失败计数清零）：

| 触发次数（`strike_level`） | 自动封禁时长 |
| --- | --- |
| 第 1 次 | **10 分钟**（`600s`） |
| 第 2 次 | **1 小时**（`3600s`） |
| 第 3 次 | **24 小时**（`86400s`） |
| 第 4 次 | **7 天**（`604800s`） |
| 第 5 次及以上 | **30 天**（`2592000s` 封顶） |

### 3.5 客户端连接示例

**SFTP 命令行（密钥认证 + 原子上传）**：
```bash
sftp -P 2222 -i ~/.ssh/partner_ed25519 partner_user@<gateway-host> <<'EOF'
cd /inbox
put local_ack.xml .local_ack.xml.tmp
rename .local_ack.xml.tmp local_ack.xml
ls -la
EOF
```

**Explicit FTPS（`lftp`）**：
```bash
lftp -u partner_user,'<password>' -p 21 <gateway-host> -e "
  set ftp:ssl-force true;
  set ftp:ssl-protect-data true;
  set ftp:passive-mode true;
  cd /inbox;
  put local_ack.xml -o .local_ack.xml.tmp;
  mv .local_ack.xml.tmp local_ack.xml;
  bye
"
```

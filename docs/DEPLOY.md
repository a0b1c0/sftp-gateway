# 生产发布实战手册与踩坑复盘

本文档沉淀了 `sftp-gateway`（Rust 网关）+ `admin-worker`（Cloudflare Worker 管理后台）+ XSQLD 数据库在 **1 vCPU / 848 MiB 小内存共用 VPS** 上的真实全栈上线经验、硬性红线与一键发布/回滚流程。

---

## 一、生产硬性红线（绝对不可违背）

1. **绝不碰同机其他业务服务**：共用主机上除了 `sftp-gateway`（以及明确核实为 0 容器、0 镜像的空闲 Docker）外，同机共存服务（如 `agent-bridge-rs`、`cloudflared`、`valkey-sentinel-arbiter` 等）**严禁重启、严禁改配置、严禁顺带清理波及**。每次更新网关前后必须比对同机服务 `MainPID`，确保 100% 零影响。
2. **严禁在 1 核小内存目标机上编译或跑 Docker**：在本地开发机 `cargo build --release` + `strip`（体积从 ~36 MiB 压到 ~28 MiB），校验 `SHA-256` 后 `scp` 上传、保留 `.bak` 原子替换。
3. **严格遵守「先扩表 → 再发代码」顺序**：涉及新列或新索引（如 `sql/migrations/0002_xshipping_managed_users.sql`、`sql/migrations/0003_audit_logs_admin_ip_idx.sql`），必须先执行幂等增量 SQL，再发布 Worker 和 Rust 网关。
4. **绝不把真实配置与令牌提交进 Git**：非密钥部署参数放 `env/deploy.env`，令牌放 `env/secrets.env`（均已加入 `.gitignore`，并设置 `chmod 600`）；仓库内只保留脱敏模板 `env/*.example`。
5. **发布 `admin-worker` 必须显式传真实 `--var` 与 `--keep-vars`**：仓库中的 `admin-worker/wrangler.toml` 是脱敏示例占位值，直接 `wrangler deploy` 会覆盖线上 `XSQLD_DB_URL`、`GATEWAY_HOST`、`S3_BUCKET_LABEL`！

---

## 二、首次本地配置（仅需做一次）

```bash
cp env/deploy.env.example env/deploy.env
cp env/secrets.env.example env/secrets.env
chmod 600 env/deploy.env env/secrets.env
```

- 在 `env/deploy.env` 填写你的非密钥生产目标（SSH 别名、Cloudflare Account ID、Worker 名称、XSQLD URL、网关域名、S3 Bucket 前缀、同机受保护服务列表）。
- 在 `env/secrets.env` 填写最小权限的 `CLOUDFLARE_API_TOKEN`（仅需目标账号的 `Workers Scripts: Edit`；仅发布 Worker 时需要）。
- 确认 `git status -s` 永远不会列出 `env/deploy.env` 和 `env/secrets.env`。

---

## 三、一键发布与回滚命令

全部通过 [scripts/deploy.sh](../scripts/deploy.sh) 统一执行：

```bash
# 1. 上线前只读体检（查主机内存/磁盘、同机服务 PID、监听端口、数据库表）
./scripts/deploy.sh preflight

# 2. 发布 Rust 网关（本地单测 → release 编译+strip → 记录同机 PID → SHA-256 校验原子替换 → 仅重启 sftp-gateway → 验证同机 PID 未变 + 冒烟）
./scripts/deploy.sh gateway

# 3. 发布 Cloudflare admin-worker（语法+单测 → 显式带真实 --var + --keep-vars 发布 → 探活 / 200 与 /api/users 401）
./scripts/deploy.sh worker

# 4. 独立执行全链路冒烟验收
./scripts/deploy.sh smoke

# 5. 秒级回滚（幂等恢复 .bak 二进制与 .service.bak 单元、校验同机 PID 未变并自动冒烟）
./scripts/deploy.sh rollback-gateway
./scripts/deploy.sh rollback-worker
```

> 也可以不在 `env/secrets.env` 落盘令牌，发布 Worker 时临时传入：
> ```bash
> CLOUDFLARE_API_TOKEN="<临时令牌>" ./scripts/deploy.sh worker
> ```

---

## 四、小内存主机推荐宿主机配置（已落地基线，核实于 2026-12-24；生产大批量建议欧洲独享 2 vCPU / 2 GiB 节点）

- **systemd 内存与优雅退出护栏**（[gateway/deploy/sftp-gateway.service](../gateway/deploy/sftp-gateway.service)）：
  - `RestartSec=1`、`TimeoutStopSec=65s`（对应网关 `62s` 硬停机预算 == 协议等待上限 `57s`〔`drain_timeout <= 55s` + `2s` 收尾宽限〕+ `xqueued` 尾部 `<= 5s` 并行排空，避免被 systemd 提前 `SIGKILL`）
  - `MemoryHigh=300M`、`MemoryMax=384M`、`MemorySwapMax=256M`（防止单进程突发峰值拖垮同机 Valkey 哨兵或 Cloudflare Tunnel）
- **宿主机 `/opt/sftp-gateway/.env` 推荐低内存并发限额**（`XSHIPPING_*` 已成为代码内置默认值，`FTP_MAX_CONNECTIONS` 代码默认 `128`、小内存机推荐显式压到 `32`）：
  ```ini
  FTP_MAX_CONNECTIONS=32
  XSHIPPING_PROD_CONCURRENCY=6
  XSHIPPING_STAGING_CONCURRENCY=2
  XSHIPPING_PER_ACCOUNT_CONCURRENCY=2
  XSHIPPING_MEMORY_BUDGET_MIB=96
  XSHIPPING_GRACEFUL_SHUTDOWN_SECS=55
  ```
- **停用空转 Docker/containerd**：在二次确认 `docker ps -aq` 与 `docker images -q` 均为 0 后停用，实测立省 ~75 MiB 常驻内存、Swap 减半。
- **TLS 证书自动续签同步**：当 `config.toml` 直接指向 `/etc/letsencrypt/live/<domain>/fullchain.pem` 与 `privkey.pem` 时，在 `/etc/letsencrypt/renewal-hooks/deploy/sftp-gateway.sh` 仅写 `systemctl restart sftp-gateway`（`chmod 0755`），避免 90 天证书续签后 FTPS / `:8443` 仍持旧证书，同时刷新启动期固化的 FTPS 防自环指纹 `self_tls_cert_sha256`（`/internal/reload` 不会刷新该指纹）。
- **日志体积封顶**：写入 `/etc/systemd/journald.conf.d/99-disk-cap.conf`（`SystemMaxUse=100M`、`RuntimeMaxUse=32M`、`MaxRetentionSec=14day`）并执行 `journalctl --vacuum-size=100M`（无需重启 `systemd-journald`）。

---

## 五、真实踩坑清单与避坑经验

| # | 遇到的真实问题 | 根因 | 标准化防复发做法 |
| --- | --- | --- | --- |
| 1 | `ssh` 突然报 `private key ... contents do not match public` | 本机 `~/.ssh/<key>.pub` 被误覆盖为另一把公钥；此前靠 `ControlPersist 10m` 掩盖，连接复用过期后才暴露 | 先备份误放 `.pub`，再用 `ssh-keygen -y -f ~/.ssh/<key> > ~/.ssh/<key>.pub` 无损重建匹配公钥 |
| 2 | 本地 `cargo build/test` 报 MSRV 版本不兼容 | `opendal@0.60` 声明 MSRV 1.95，开发机 `rustc` 为 1.94.1 | `env/deploy.env` 默认配置 `CARGO_BUILD_FLAGS="--offline --ignore-rust-version"` |
| 3 | `wrangler deployments list` 报 `This Worker does not exist [code: 10007]` | 本机默认 OAuth 登录的是另一个个人账号，而线上 `admin-worker` 托管在独立业务账号下 | 永远显式指定 `CLOUDFLARE_ACCOUNT_ID` + 独立 `CLOUDFLARE_API_TOKEN`，发前先核对 `/settings` 确认已有 Secret 与自定义域名 |
| 4 | `wrangler deploy --keep-vars` 仍可能覆盖线上变量 | `--keep-vars` 只保留未在 `wrangler.toml` 声明的变量；`wrangler.toml` 里写了占位 `[vars]` 仍会被覆盖 | `scripts/deploy.sh worker` 强制显式传入 `--var XSQLD_DB_URL:... --var GATEWAY_HOST:... --var S3_BUCKET_LABEL:... --keep-vars` |
| 5 | 改端口时管理后台 12 秒超时误触发回滚 | 网关 `/internal/restart` 最长优雅排空 55 秒，后台原轮询超时未见 `200` 就误滚数据库和防火墙 | 网关返回 `draining` / `503 service_not_ready`，后台识别排空态返回 `202 pending` 不回滚，待新端口就绪后通过 `POST /api/gateway-ports/verify` 核验并清理旧防火墙规则 |
| 6 | `:8443` 暴露公网时未认证大包可能打爆 848 MiB 内存 | Axum 默认在 `Bytes`/`Json` 提取器读完 8 MiB 请求体后才进 handler 验 Token | 已加前置鉴权中间件（未认证 0 字节直接返 404/401）+ 128 连接上限 + HTTP/1 10s Header 超时 |
| 7 | 远端 `bash -lc "..."` 拼接 JS 写 PBKDF2 哈希登录 401 | 双引号里的 `$100000` 被远程 shell 展开成 `$1`（空）+ `00000`，写入的哈希格式损坏 | 任何通过 SSH 执行含 `$` 的脚本一律用**单引号 heredoc**（`node << 'EOF'`），且变更后立刻实测接口返回 `HTTP 200` |
| 8 | 忘记管理后台口令无法反查 | `ADMIN_TOKEN` 是 Cloudflare 只写 Secret，`admin_auth` 存的是不可逆 PBKDF2 哈希 | 优先使用已绑定的 Passkey 免密登录；如需重置，通过带单引号 heredoc 的脚本更新 `app_secrets.admin_auth`（`aes256gcm2$` + AAD）并实测 `POST /api/login` 返回 200 |
| 9 | 本地预览正常但线上点击登录/Passkey 完全无反应 | `wrangler deploy` 默认开启 esbuild `keep_names`，往 `fn.toString()` 序列化到浏览器的客户端脚本里注入了 `__name(fn, "...")`，浏览器未定义 `__name` 导致脚本首行即 `ReferenceError` 中断，所有事件监听未挂上 | `admin-worker/src/ui-client.js` 在序列化头部固定注入 `BUNDLER_SHIM`（定义 `__defProp`/`__name`），单测中模拟 `__name` 注入并真实执行脚本验证 `loginForm:submit` / `passkeyBtn:click` 已挂载 |
| 10 | `deploy.sh worker` 报 `wrangler not found` 即使刚跑过 `npx wrangler` | `npx` 缓存的 `~/.npm/_npx/.../node_modules/.bin/wrangler` 是软链接，原 `find -type f` 漏匹配；且 `env/deploy.env` 里空值 `WRANGLER_BIN=""` 曾覆盖调用前传入的环境变量 | `scripts/deploy.sh` 已修复为同时匹配文件与软链（`-type f -o -type l`）并保留调用方传入的 `WRANGLER_BIN`；本机如未全局安装，先运行一次 `npx -y wrangler --version` 写入缓存即可 |

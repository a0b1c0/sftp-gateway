# `sftp-gateway` 工程踩坑录与协议/内存安全心法（Engineering Playbook）

> 沉淀自 Xshipping × `sftp-gateway` 跨洋压测、两轮深度审计、三路独立红队盲审与 6 渠道实网闭环实践。
> 接口字段与错误码真源见 [api-gateway.md](api-gateway.md)；VPS 发版与同机共存红线见 [DEPLOY.md](DEPLOY.md)。

---

## 一、传输协议与防自环深坑

| 主题 | 真实隐患 / 踩坑现象 | 根因 | 工程铁律（必须遵守） |
| --- | --- | --- | --- |
| **三层防自环（含 FTPS 证书与启动快照前提）** | 仅防本机 IP 在云主机 NAT、公网域名 CNAME 或未配 `passive_host` 时会被穿透，导致外发任务连回自家网关形成自环 | 出站目标可能经 NAT / 域名指向本机，且 FTPS 不走 SSH Host Key 校验 | 在 Xshipping 全部 3 条出站路径（`push` / `pull-ack` / `ack-remote`）同时维护 3 套本机指纹：**本机监听/配置/`passive_host` IP（经 `canonical_ip` 归一化）+ SSH Host Key SHA-256 + FTPS 叶子证书 DER SHA-256**，在 DNS 解析后与 SSH/TLS 握手阶段（`SelfLoopGuardingCertVerifier`）拦截，统一返 **HTTP `403 SELF_LOOP_FORBIDDEN`**（`outbound/push` 同步标 `retryable: false`；`pull-ack`/`ack-remote` 无 `retryable` 字段，按状态码 + `error_code` 判定）。**边界注意**：`self_tls_cert_sha256` 仅在启动期加载一次（解析失败会 `warn` 降级为空集），`/internal/reload` **不刷新**，证书续签必须重启进程（未来若做 TLS 热重载须同步原子刷新）；云 NAT 下明文 FTP 仍需显式配 `passive_host`/`self_ips`；传统内置手动 `delivery/pull` 任务不在此路径内 |
| **FTP 拉回执断流卡死 30 秒** | `retr_as_stream` 中途 `io_error` 或文件超限时仍无上限 `await stream.finish()`，挂起 30s 触发外层总超时，把前 N 份已拉回的回执整批丢弃 | 控制通道在数据流异常断开后可能永远等不到服务端 `226` 响应 | 遇 `exceeded_download_cap \|\| io_error` **立刻 `drop(stream)`，严禁 `await stream.finish()`**；正常 EOF 才调用 `finish()` 且必须套 `3s` 短超时；循环结束后的 `QUIT` / SFTP 会话关闭统一 `500ms` 封顶，保证已拉回批次安全返回 |
| **FTP `550` 误判已删除丢回执** | 删远端回执时把所有 `550` 都当 `already_deleted` 放行，结果遇到「无删除权限（550 Permission denied）」也当删除成功，后续重复拉取或丢失清理 | RFC 959 中 `550` 同时表示「文件不存在」和「拒绝访问/无权限」 | 删除失败返回 `550` 时，必须发二次 `SIZE` 并用**正向 not-found 文本匹配**确认文件确实不存在才判 `already_deleted`；权限报错或语义模糊一律 **Fail-Closed 报失败** |
| **外发超时 `before_rename` 诚实语义** | 开启 `allow_posix_overwrite` 或无法确定是否进入 `rename` 阶段时仍标 `before_rename=true`，触发下游自动重发导致承运商重复收单 | 覆盖写或已发出 `RNTO`/`rename` 的写请求天然不可幂等 | 仅在明确位于 `rename` 之前且非覆盖写不确定态时才返回 `phase="before_rename", retryable=true`；已跨过 `rename` 或状态模糊一律交由上游人工/对账判定，绝不误标安全重试 |
| **HTTP/2 响应头禁发 `Connection: close`** | `503` 过载/排空响应无脑附加 `Connection: close`，在 HTTP/2（Cloudflare Tunnel / TLS ALPN h2）下违反 RFC 9113 被代理判协议错误 | RFC 9113 §8.2.2 明确禁止 HTTP/2 携带连接级头字段 `Connection` | 仅当 `req.version() < Version::HTTP_2` 时附加 `Connection: close`；HTTP/2 路径省略该头，由帧层优雅关闭处理 |

---

## 二、小内存网关背压、并发与内存账本

> 目标机常驻预算极紧（共用 1 vCPU / 848 MiB VPS，systemd `MemoryHigh=300M` / `MemoryMax=384M`，Xshipping 内存预算默认 `96 MiB`），以下 5 条缺一不可：

1. **前置零读体拦截 + 响应全周期占额（`GuardedBody`）**：
   - 未鉴权、正在排空（`GATEWAY_DRAINING`）或并发/内存池满载时，必须在中间件读取 Body **之前**直接返 `401/404/503`，实现 0 字节防内存放大。
   - 并发许可（`env_permit`）与内存配额（`mem_guard`）必须封装在自定义响应体 `GuardedBody` 中，**直到 HTTP 响应体发送完成并被 Drop 后才释放**，杜绝大回执刚返回 `Response` 就放行下一波请求引发峰值叠加 OOM。
2. **`pull-ack` 动态内存账本三原则（SFTP / FTP 必须对称）**：
   - **计入解压工作集**：遇到 `.gz`/`.zip` 时，`file_work_reserve` 必须叠加解压工作集预算（`max_file_bytes.min(MAX_DECOMPRESSED_BYTES)`），不能只算原始压缩包大小。
   - **早释放下载锁防双倍扣减**：单文件明文准备入响应列表前，**显式 `drop(dl_mem_guard)` 再调用 `memory_budget.try_reserve(item_bytes)`**，否则大明文文件会同时占两份配额导致误报 `503`。
   - **提前超限分支也要记账**：在 `size > download_cap` 跳过下载直接拼 `ACK_FILE_TOO_LARGE` 元数据项的分支，同样必须先 `try_reserve(item_bytes)`，防大量超限文件撑爆响应 JSON 预算。
3. **CPU 密集闭包持有所有权许可**：
   - 解压与 `PBKDF2` 哈希放进 `tokio::task::spawn_blocking` 时，必须把 `OwnedSemaphorePermit`（`cpu_sem.clone().acquire_owned()`）**移入闭包内部**；严禁在外部持有普通借用 permit（外部超时 drop 会导致后台阻塞任务仍在跑但信号量已泄漏放行）。
4. **损坏归档 vs 超限严格拆分（注意两接口错误码口径不同）**：
   - **`GET /inbound/files`**：原始文件超 16 MiB 返回 `413 ACK_FILE_TOO_LARGE`，解压早停/超 `max_bytes`（含炸弹）返回 `413 ACK_PLAINTEXT_TOO_LARGE`，损坏或非法路径压缩包返回 `422 DECOMPRESS_FAILED`（均带权威 `ETag` 头供隔离）。
   - **`POST /outbound/pull-ack`**：HTTP `200` 单文件项内分别标注超限（`too_large: true` + `ACK_FILE_TOO_LARGE` / `ACK_PLAINTEXT_TOO_LARGE` / `ARCHIVE_BOMB_EXCEEDED`）与损坏归档（`corrupt_archive: true` + `CORRUPT_ARCHIVE`），且下载完成后复核真实字节数。
5. **优雅停机预算精确对齐**：
   - 始终满足：`systemd TimeoutStopSec (65s) > 网关硬总预算 (62s) == 协议等待上限 (57s = drain_timeout <= 55s + 2s 收尾宽限) + xqueued 尾部排空 (<= 5s)`；管理重连与核心协议并发排空，绝不擅自调大任一窗口或删去 `+2s` 宽限导致触发 `SIGKILL` 或截断在途传输。

---

## 三、输入校验、双栈白名单与多通道故障隔离

1. **严禁在 Serde 反序列化层静默过滤安全列表（防 Fail-Open）**：
   - 曾踩真实红队坑：`deserialize_string_or_vec` 对数组做了 `.filter(|s| !s.is_empty())`，导致调用方传入 `ip_whitelist: [""]` 或 `["   "]` 时被静默洗成 `[]`（语义变为**无限制全放行**！）。
   - **铁律**：`null` / 省略 / `[]` / 空字符串 `""` 才表示不限制；数组中的空元素 `[""]`/`["   "]`、仅含逗号/空格的字符串、`/0` 泛网段（`0.0.0.0/0`、`::/0`）、超过 64 条及任何非法 IP/CIDR 一律在校验层 **Fail-Closed 返回 `400 INVALID_IP_WHITELIST`**。（注：当前仅按 `prefix_len() == 0` 拦截 `/0`，罕见写法 `::ffff:0.0.0.0/96` 暂未拦截，属管理员受控输入边界。）
2. **双栈客户端 IP 必须经 `canonical_ip` 归一化**：
   - Linux 双栈 socket 接入 IPv4 客户端常表现为 `::ffff:a.b.c.d`；鉴权白名单与自环检测必须统一调用 `net_guard::canonical_ip` 剥离 IPv4-mapped 前缀，同时支持 IPv6 CIDR（如 `::ffff:203.0.113.0/120`）匹配规范化后的 IPv4，确保单 IP、IPv4 CIDR、IPv6 映射 CIDR 四种组合全部正确放行与拦截。
3. **多通道后台巡检必须「正式优先 + 有界 + 故障隔离」（`stale-files`）**：
   - 禁止全量无界扫 S3 或遇到单个 binding 报错就整接口返 `502`（会把健康的 `live` 通道告警一并丢弃）。
   - 固定采用：**`live` 优先于 `test` + 并发受控（`buffer_unordered(8)`）+ 公平轮询 + 内部 `6s` 软截止 + 单通道最多扫 `500` 个对象 + 跳过 N+1 `stat()`**；单个 binding 超时或 S3 异常时局部降级并在 `200` 响应标注 `partial: true` 与 `failed_bindings`，绝不毒杀健康通道。
4. **Xshipping 数据面与策略临时过载出口统一 `Retry-After`**：
   - `429 MANIFEST_ACCOUNT_BUSY`、`503 GATEWAY_DRAINING / GATEWAY_OVERLOADED / CPU_POOL_BUSY / BODY_READ_TIMEOUT / SANDBOX_POLICY_UNVERIFIED` 全部统一附带 `Retry-After: 5`，让下游异步队列稳定进入可控退避。（注：控制面 `AUTH_RELOAD_FAILED` 与 `/internal/reload` 的两个 `503` 出口当前不附 `Retry-After`。）

---

## 四、修改 `sftp-gateway` 上线前快速自检清单

每次修改 `gateway/src/` 涉及协议、入站鉴权、内存预算或 Xshipping 内部接口，提测/发版前核对：

1. **新增 Xshipping 出站路径是否注入 3 层防自环**（本机 IP、SSH Host Key、FTPS 叶子证书指纹），并在所有调用端点把 `SELF_LOOP_FORBIDDEN` 映射为 HTTP `403`（`outbound/push` 同步置 `retryable: false`），且未引入不刷新 `self_tls_cert_sha256` 的证书热重载？
2. **SFTP / FTP 所有读写循环与收尾**是否在 `io_error`/超限时立刻丢弃流、正常收尾与 `quit` 均有显式短超时封顶？
3. **SFTP 与 FTP 的 `pull-ack` 逻辑是否保持对称**（解压工作集、提前超限分支、`drop(dl_mem_guard)` 位于 `try_reserve(item_bytes)` 之前）？
4. **任何安全白名单/策略字段的反序列化**是否做到 Fail-Closed（绝不静默丢弃非法/空元素退化为全放行）？
5. **新增受控扫描或批量接口**是否带内部软截止、单通道上限、正式优先及单点错误局部降级，避免单租户拖垮全环境？
6. **Xshipping 数据面/策略临时过载 `429` / `503` 新出口**是否带 `Retry-After: 5` 且遵守 HTTP/2 禁发 `Connection: close`？
7. **本地全量校验通过**：`cargo fmt --manifest-path gateway/Cargo.toml --check` + `cargo test --manifest-path gateway/Cargo.toml --offline --ignore-rust-version` + `cargo clippy --manifest-path gateway/Cargo.toml --offline --ignore-rust-version --all-targets` 全绿。
8. **安全发布闭环**：仅通过 `./scripts/deploy.sh gateway` 原子发布并核对同机服务 `MainPID` 零变动 + 冒烟全绿，发布后同步更新根目录 [AGENTS.md](../AGENTS.md) 基线快照。

# 活跃 Bug 与待验收缺陷追踪表（Bug Tracker · 仅保留未发布关闭）

> **更新日期**：2026-12-11（含 `v0.5.4` F6–F9 待验收清单与 `v0.4.39..HEAD` 全量零记忆复审实锤遗留项）  
> **当前主线基线**：以 [`package.json`](../../package.json) 为准  
> **规则**：本表**只记录尚未发布关闭的 Bug 与待验收缺陷**（新需求请走 [feature-backlog.md](./feature-backlog.md)）。一旦随正式包发布并通过真机验收，立即移出归档。

## 1. `v0.5.4` 发版前必做门禁（待人工执行）

| 门禁项 | 状态 | 强制要求与执行说明 |
| :--- | :---: | :--- |
| **F6 `diag-worker` 远端发布顺序** | 迁移已就绪·待 deploy | 2026-12-11 只读核验远端 `fd_diag_db`：`001~003` 的列与 `idx_tel_device_cid_uniq` 索引**均已存在**（历史为手工执行，未登记 `d1_migrations` 表）。**严禁执行 `wrangler d1 migrations apply --remote`**（会重放 `ALTER TABLE ADD COLUMN` 报重复列）；发布时仅需 `wrangler deploy`，再发布客户端安装包 |
| **管理员真机实测门禁** | 未执行 | 在**管理员 PowerShell** 中执行 `node scripts/check-realmachine.mjs`（2026-12-11 自动会话无管理员权限，尚未运行） |

## 2. `v0.4.39..HEAD` 全量零记忆复审遗留缺陷

> 来源：2026-12-11 对 `git diff v0.4.39..HEAD`（81 文件）及 7 处重点模块的零记忆逐行复审，所有条目均经主会话源码切片核验实锤；属于 F6/F8 的复审发现（原 P1-3、P2-6、P3-2）已当场修复并单测通过，此处仅留未修项。

| 编号 | 严重度 | 状态 | 位置与缺陷简述 | 根因与修法 / 验证要点 |
| :--- | :---: | :---: | :--- | :--- |
| **R-P1-1** | P1 | 已修复 `f231af3` | [`src-tauri/src/lib.rs`](../../src-tauri/src/lib.rs)（`fast_hide_and_exit`、`quit_app`）：正常退出前未调用 `logger::flush_logger()` | 写入退出日志后直接 `app.exit(0)` + 250ms 后 `process::exit(0)`，后台异步写线程可能未排空即终止导致退出证据链丢失；在两条路径 `app.exit(0)` 前补调 `logger::flush_logger()` |
| **R-P1-2** | P1 | 已修复 `f231af3` | [`src-tauri/src/lib.rs`](../../src-tauri/src/lib.rs)（`log_watch_rx` 消费处）：`seen_anomaly_ids` 超 4096 裁剪误丢当前窗口全部旧异常 ID | `events` 已被 `into_iter()` 消费，超限时 `next_seen` 仅保留本拍新增项，下拍会把窗口内全部未 ack 历史异常重判为新增触发弹窗与 L2 遥测重报；改用 `events.iter()` 保留窗口内全部 `anomaly` ID |
| **R-P1-4** | P1 | 已修复 `f231af3` | [`src-tauri/src/engines/log_watch.rs`](../../src-tauri/src/engines/log_watch.rs)：持续写入期永不刷新新建目录，且无退出取消事件导致线程/目录句柄最长滞留 60s | 内层仅在 `WAIT_TIMEOUT`（60s 无写入）才跳出刷新目录列表，且无 `CreateEventW` 取消事件；需为 `ClaudeLogWatchRx` 增加 manual-reset `stop_event`（目录上限 63 留 1 槽）并在满 60s 主动刷新目录 |
| **R-P1-5** | P1 | 已修复 `f231af3`（安装器不碰用户子目录，改由非提权 fd-launcher 清理） | [`src-tauri/nsis/hooks.nsh`](../../src-tauri/nsis/hooks.nsh)：管理员对用户可写 `$SMPROGRAMS\FD Claude Guard` 仍保留 `GetFileAttributesW + Delete/RMDir` TOCTOU 窗口 | F9 已移除 `%LOCALAPPDATA%\FD Claude Guard` 文件删除，但旧 currentUser 开始菜单目录清理仍为非原子两步；若需零管理员删用户目录，改为登录用户侧无提权清理或降权执行 |
| **R-P2-1** | P2 | 留 v0.5.5 | [`src-tauri/src/logger/writer.rs`](../../src-tauri/src/logger/writer.rs)：去重折叠存在跨目录过期桶丢汇总、墙钟回拨抑制、`Flush` 未刷挂起汇总 | 跨目录写日志会直接删掉已过期其他目录桶致 `suppressed` 丢失；墙钟 `timestamp()` 回拨会延长抑制；改为 `Instant` 计时、跨目录仅删 `suppressed == 0` 桶并在 `Flush` 时落盘同目录待汇总 |
| **R-P2-2** | P2 | 留 v0.5.5 | [`src-tauri/src/killswitch/mod.rs`](../../src-tauri/src/killswitch/mod.rs) / [`src-tauri/src/startup_audit/mod.rs`](../../src-tauri/src/startup_audit/mod.rs)：`decode_reg_sz_utf16le` 未按首个 NUL 截断，且无 BOM 纯中文 UTF-16LE 与 XML `&amp;` 存在边界缺陷 | `REG_SZ` 仅去尾 `\0` 可能吞入首个 NUL 后脏数据；奇数字节末尾被 `as_chunks::<2>` 丢弃；纯中文无 BOM `zero_odd == 0` 失配；XML `.replace("&amp;", "&")` 过早致双重反转义；需 `take_while(\|&w\| w != 0)` 并把 `&amp;` 放末尾 |
| **R-P2-3** | P2 | 已修复 `f231af3`（另排除 `PUT /configs` 重放） | [`src-tauri/src/mihomo/pipe_client.rs`](../../src-tauri/src/mihomo/pipe_client.rs)：复用已关闭空闲命名管道发 `PUT`/`DELETE` 读状态行前遇纯 EOF 返回 `Fatal` | Mihomo 主动回收空闲连接时，写完后读首行遇 EOF 未重试，可能令切节点或热熔断 `DELETE /connections/{id}` 偶发失败；对非 `GET`/`HEAD` 直接新建管道或仅对读首行纯 EOF 重试一次 |
| **R-P2-4** | P2 | 留 v0.5.5 | [`src-tauri/src/engines/process_churn.rs`](../../src-tauri/src/engines/process_churn.rs)：`N -> 0` 归零时直接 `reset()` 丢弃未满 60s 的非零抖动汇总 | 崩溃或熔断前 <60s 内的进程暴涨/反复重启轨迹从日志蒸发；在 `count == 0` 调 `reset()` 前若 `changes > 0` 先 flush 一次收口汇总 |
| **R-P2-5** | P2 | 已修复 `f231af3` | [`src-tauri/src/telemetry/mod.rs`](../../src-tauri/src/telemetry/mod.rs)：`START_HEARTBEAT_IN_FLIGHT` 缺 RAII 守卫，且 L2 遥测在 `clash_online` 代理超时时静默回退直连 | 任务取消/panic 会永久锁死 `start` 心跳；代理超时静默回退直连可能暴露宿主机真实 IP；需补 `Drop` 守卫并在 `clash_online == true` 代理超时时放弃本轮直连回退 |
| **R-P3-1** | P3 | 留 v0.5.5 | [`diag-worker/src/index.js`](../../diag-worker/src/index.js)：`kind=wishlist` 汇总受 `LIMIT 200` 截断，缺失 `CF-Connecting-IP` 时共享 `"unknown"` 桶 | 超过 200 条提交后 `summary` 仅统计近 200 条；后续改 SQL 聚合或明确字段语义 |
| **R2-P2-3** | P2 | 留 v0.5.5 | [`src-tauri/src/engines/single_instance.rs`](../../src-tauri/src/engines/single_instance.rs)：单实例互斥锁以默认 DACL `CreateMutexW` 创建，同会话非提权进程可预占 | 预占后管理员主程序误判已有实例直接退出（开机自启静默失效）；前提为攻击者已能以该用户身份执行代码。修法：互斥锁同唤醒事件带 SDDL 并校验属主，或启动失败给可见提示 |

## 3. `v0.5.4` 已修复待随包验收项（F6–F9）

| 编号 | 状态 | 改动摘要与已通过验证 |
| :--- | :---: | :--- |
| **F6** | 已修复·待按序上线 | 拆出 [`diag-worker/src/heartbeat.js`](../../diag-worker/src/heartbeat.js)，心跳与 `growth` 查询缺 003 列时自动降级兼容 SQL 并打告警日志；加固 `index.js` 顶层 `catch` URL 解析安全与 `wishlist` `User-Agent` 脱敏及 `p95 >= p50`；[`tests/diag-worker.test.mjs`](../../tests/diag-worker.test.mjs) 4/4 通过 |
| **F7** | 已修复·待发版验收 | `MihomoConfigs.dns_ipv6` / `find_process_mode` 改为 `Option`，缺失时分别标注「未上报（以实测 DNS 为准）」/「未上报（以实测规则为准）」且不含 `(OK)`，不阻断 `CheckStatus::Ok`；[`tests_config_honesty.rs`](../../src-tauri/src/preflight/tests_config_honesty.rs) 与 `pipe_client` 单测通过 |
| **F8** | 已修复·待发版验收 | [`engines/node_lock.rs`](../../src-tauri/src/engines/node_lock.rs) 新增 `decide_node_lock_with_health`、无锁 3s `/proxies/{name}/delay` 探测、60s 失败探测冷却、探测后二次状态复核及 `node_lock:restored` 10 分钟同组去重；13/13 单测通过 |
| **F9** | 已修复·待发版验收 | [`src-tauri/nsis/hooks.nsh`](../../src-tauri/nsis/hooks.nsh) 移除 `$LOCALAPPDATA\FD Claude Guard` 全部 `Delete`/`RMDir` 并同步校准 [`CHANGELOG.md`](../../CHANGELOG.md)；已打包生成 `0.5.4` NSIS 安装器并核验 `installer.nsi` 生效 |

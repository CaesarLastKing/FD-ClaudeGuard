# 活跃 Bug 与待验收缺陷追踪表（Bug Tracker · 仅保留未发布关闭）

> **更新日期**：2026-12-11（`v0.5.4` 已发版：F1–F9 与零记忆复审 R-P1-1/2/4/5、R-P2-3/5 已随包关闭移出，详见 `CHANGELOG.md` 与提交 `ffb3751` / `4d69ced` / `f231af3` / `17c3474`）  
> **当前主线基线**：以 [`package.json`](../../package.json) 为准  
> **规则**：本表**只记录尚未发布关闭的 Bug 与待验收缺陷**（新需求请走 [feature-backlog.md](./feature-backlog.md)）。一旦随正式包发布并通过真机验收，立即移出归档。

## 1. 发布运维备忘

- **`diag-worker` 远端 D1**：`001~003` 的列与索引均已存在（历史手工执行，未登记 `d1_migrations` 表）。**严禁执行 `wrangler d1 migrations apply --remote`**（会重放 `ALTER TABLE ADD COLUMN` 报重复列），发布 Worker 仅需 `wrangler deploy`。

## 2. 待修缺陷（目标 `v0.5.5`）

| 编号 | 严重度 | 位置与缺陷简述 | 根因与修法 / 验证要点 |
| :--- | :---: | :--- | :--- |
| **R2-UX-1** | P2 | [`account_audit/subscription_label.rs`](../../src-tauri/src/account_audit/subscription_label.rs) / [`AccountAuditPage.tsx`](../../src/pages/AccountAuditPage.tsx)：「订阅 X 天」「预计续费 ~MM-DD」错用**首次订阅日**推算，断订重订账号显示错误（用户已确认待办） | 2026-12-11 真机（Apple 内购）：云端 `created_at=10-17`、本地 `subscriptionCreatedAt=10-18` 均为首次订阅日且无下次扣款日。改为仅采信官方当期字段（`next_charge_*` / `current_period_*` / `plan_ending_*`）展示当期周期与下次续费日；都拿不到时 Apple「周期见 App Store」、Google「周期见 Google Play」、Stripe「续费日未知」；**严禁**用首次订阅日推算周期或续费日；24h 支付敏感窗仅以本地升级跃迁观测为准。补断订重订 / 内购无当期字段 / Stripe 有 next_charge 正反例单测 |
| **R-P2-1** | P2 | [`logger/writer.rs`](../../src-tauri/src/logger/writer.rs)：去重折叠跨目录过期桶丢汇总、墙钟回拨延长抑制、`Flush` 未刷挂起汇总 | 改 `Instant` 计时，跨目录仅删 `suppressed == 0` 桶，`Flush` 时落盘同目录待汇总 |
| **R-P2-2** | P2 | [`killswitch/mod.rs`](../../src-tauri/src/killswitch/mod.rs) / [`startup_audit/mod.rs`](../../src-tauri/src/startup_audit/mod.rs)：`decode_reg_sz_utf16le` 未按首个 NUL 截断；无 BOM 纯中文 UTF-16LE 与 XML `&amp;` 边界 | `take_while(\|&w\| w != 0)`；奇数字节与纯中文启发式补夹具；`&amp;` 放最后反转义 |
| **R-P2-4** | P2 | [`engines/process_churn.rs`](../../src-tauri/src/engines/process_churn.rs)：`N -> 0` 归零直接 `reset()` 丢弃未满 60s 的抖动汇总 | `count == 0` 且 `changes > 0` 时先 flush 再 `reset()` |
| **R2-P2-3** | P2 | [`engines/single_instance.rs`](../../src-tauri/src/engines/single_instance.rs)：单实例互斥锁默认 DACL，同会话非提权进程可预占致主程序误退（开机自启静默失效） | 互斥锁同唤醒事件带 SDDL 并校验属主，或启动失败给可见提示（前提：攻击者已能以该用户身份执行代码） |
| **R-P3-1** | P3 | [`diag-worker/src/index.js`](../../diag-worker/src/index.js)：`kind=wishlist` 汇总受 `LIMIT 200` 截断，缺 `CF-Connecting-IP` 时共享 `"unknown"` 桶 | 改 SQL 聚合或明确字段语义 |

# 活跃 Bug 与待验收缺陷追踪表（Bug Tracker · 仅保留未发布关闭）

> **更新日期**：2026-12-23（独立验收 5 项 P1 + 2 项 P2 与多轮零记忆红队终审均已系统收口并补齐跨端回归单测）
> **当前主线基线**：以 [`package.json`](../../package.json)（`0.5.29`）为准
> **规则**：本表**只记录尚未发布关闭的 Bug 与待验收缺陷**（新需求请走 [feature-backlog.md](./feature-backlog.md)）。一旦随正式包发布并通过真机验收，立即移出归档。

## 1. 发布运维备忘

- **`diag-worker` 远端 D1**：`001~003` 的列与索引均已存在（历史手工执行，未登记 `d1_migrations` 表）。**严禁执行 `wrangler d1 migrations apply --remote`**（会重放 `ALTER TABLE ADD COLUMN` 报重复列），发布 Worker 仅需 `wrangler deploy`。
- **外部未观测样本备忘**：真实付费账号 `/subscription_details` 原始响应新字段仍属未观测盲区（脱敏红线不回传原始正文），后续捕获真实样本后再做线上字段扩展校准。

## 2. 当前活跃待修 / 待验收缺陷

| 编号 | 事项 | 状态 | 下次更新时要做 |
| :--- | :--- | :---: | :--- |
| `DIAG-0529-V` | 一键修复补 TUN 路由硬化，代码与离线测试已完成 | 待真机验收 | 配置带公网 `/32` 排除，分别在 TUN 关闭、TUN 已开时各点一次一键修复：`node_tun` 应转绿、节点不变、无 `one_click_fix_auto_failed`。先备份 Clash 配置；过程会热重载，连接可能短断 |
| `DIAG-0529-M` | 旧节点名只写在日志正文、`meta` 无字段时，仍可能随诊断尾迹上报 | 待开发 | 给 `lib.rs`、`mihomo/mod.rs`、`mihomo/agy_auth_verify.rs`、`engines/node_lock.rs` 中含节点名的日志补 `meta` 节点字段，字段名须在 `diag_trail.rs` 的 `LOG_META_NODE_KEYS` 内；补单测 |

背景与完整验收标准：[`SPEC-DIAG-0529`](../specs/SPEC-DIAG-0529-tun-one-click-hardening.md)。

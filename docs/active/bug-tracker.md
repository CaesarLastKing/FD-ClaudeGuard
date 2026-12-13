# 活跃 Bug 与待验收缺陷追踪表（Bug Tracker · 仅保留未发布关闭）

> **更新日期**：2026-12-13（`v0.5.8` 全部待验收缺陷已通过 Gate 0~5 与 Windows 真机验收并随 `v0.5.8` 正式发版关闭移出；历史闭环明细见 [`v0.5.8-delivery-and-verification-report.md`](../plans/v0.5.8-delivery-and-verification-report.md)）
> **当前主线基线**：以 [`package.json`](../../package.json)（`0.5.8`）为准
> **规则**：本表**只记录尚未发布关闭的 Bug 与待验收缺陷**（新需求请走 [feature-backlog.md](./feature-backlog.md)）。一旦随正式包发布并通过真机验收，立即移出归档。

## 1. 发布运维备忘

- **`diag-worker` 远端 D1**：`001~003` 的列与索引均已存在（历史手工执行，未登记 `d1_migrations` 表）。**严禁执行 `wrangler d1 migrations apply --remote`**（会重放 `ALTER TABLE ADD COLUMN` 报重复列），发布 Worker 仅需 `wrangler deploy`。
- **外部未观测样本备忘**：真实付费账号 `/subscription_details` 原始响应新字段仍属未观测盲区（脱敏红线不回传原始正文），后续捕获真实样本后再做线上字段扩展校准。

## 2. 当前活跃待修 / 待验收缺陷

当前无未关闭的活跃缺陷（`0` 项）。

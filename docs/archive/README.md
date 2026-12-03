# 已完成历史冷归档区（Archive · 日常严禁主动读取）

> **用途**：精简收纳具有长期追溯、防踩坑、安全审计留证或防重复讨论价值的硬核历史档案（共 15 份归档文件 + 本索引），**彻底与活跃工作区隔离**。  
> **规则**：日常开发、排查、排期**禁止读取本目录**；仅在排查历史回归（按需查阅 [`audits/dev-issues-log.md`](./audits/dev-issues-log.md)）或核查历史发版背景时定向查阅。一次性交接单、过程待办与废稿原型一律直接删除，不再塞入本目录。

---

## 一、历史总账、规格与定案记录

| 归档文件 | 覆盖范围 | 说明 |
| :--- | :--- | :--- |
| [`completed-tasks-v021-v040.md`](./completed-tasks-v021-v040.md) | `v0.2.1` ~ `v0.4.0`（`T-001` ~ `T-060`） | 60 条已发布关闭历史任务与 Bug 总账 |
| [`completed-v041-v044.md`](./completed-v041-v044.md) | `v0.4.1` ~ `v0.4.4` | 既有缺陷修复、UI 验收与阶段性发布归档 |
| [`declined-multi-account-v041.md`](./declined-multi-account-v041.md) | `F-13 / F-14 / F-16` | 已定案暂不采用的多账户隔离与账户登录规划（防重复讨论） |
| [`specs/SPEC-F12-safe-quota-fusion.md`](./specs/SPEC-F12-safe-quota-fusion.md) | `F-12`（`v0.4.5` 已上线） | Claude 5h/7d 零风控三层额度融合规格书冷归档 |
| [`CHANGELOG.md`](../../CHANGELOG.md) | `v0.1.0` ~ 最新 | 按版本沉淀的正式发版日志（对外公开真源） |

---

## 二、审计留证、防踩坑台账与底层技术档案

| 归档文件 / 目录 | 覆盖范围 | 说明 |
| :--- | :--- | :--- |
| [`audits/dev-issues-log.md`](./audits/dev-issues-log.md) | `ISS-001 ~ ISS-040` | **防踩坑台账**：记录从 M0 至今的真实工程踩坑经验 |
| [`audits/v041-real-machine-qa-report.md`](./audits/v041-real-machine-qa-report.md) | `v0.4.1` | `v0.4.1` 大改版全量真机实测验收留证报告 |
| [`audits/v0414-pre-release-deep-audit.md`](./audits/v0414-pre-release-deep-audit.md) | `v0.4.14 → v0.4.15` | 三轮红队审查 + Gate 1~5 真机终验主报告 |
| [`bugs/2026-11-26/`](./bugs/2026-11-26/README.md) | `2026-11-26`（6 份：`README` + `01~05`） | 全仓 46 项 P0/P1 底层安全架构大修根因与修复分卷 |
| [`research-legacy/claude-clash-audit-and-console-integration.md`](./research-legacy/claude-clash-audit-and-console-integration.md) | Clash 分流专项 | Clash 分流隐患专项审计技术底座档案 |
| [`research-legacy/claude-desktop-audit-and-risk-slots.md`](./research-legacy/claude-desktop-audit-and-risk-slots.md) | Claude Desktop 审计 | Claude Desktop 12 槽位风险模型技术底座档案 |

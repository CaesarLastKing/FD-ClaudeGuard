# 已完成历史冷归档区（Archive · 日常严禁主动读取）

> **用途**：集中收纳已发布关闭的需求台账、历史 Bug 记录、过期阶段计划、审计报告与旧原型，**彻底将其与活跃工作区隔离**，避免 AI 每次开工白白消耗几十 KB 上下文。  
> **规则**：日常开发、排查、排期**禁止读取本目录**；仅在需要追溯早期决策原因或核查历史提交背景时按需定向查阅。

---

## 一、已归档历史总账

| 归档文件 | 覆盖范围 | 说明 |
| :--- | :--- | :--- |
| [`completed-tasks-v021-v040.md`](./completed-tasks-v021-v040.md) | `v0.2.1` ~ `v0.4.0`（`T-001` ~ `T-060`） | 从原 `docs/task-ledger.md` 完整迁出的 60 条已发布关闭历史记录 |
| [`completed-v041-v044.md`](./completed-v041-v044.md) | `v0.4.1` ~ `v0.4.4` | 既有缺陷修复、UI 验收与阶段性发布归档 |
| [`v049-deep-qa-fix-list.md`](./v049-deep-qa-fix-list.md) | `v0.4.9` ~ `v0.4.10`（`QA-01~09` + `ENG-01~03`） | `v0.4.9` 深度实体验收 12 项全量修复归档 |
| [`specs/SPEC-F12-safe-quota-fusion.md`](./specs/SPEC-F12-safe-quota-fusion.md) | `F-12`（`v0.4.5` 已上线） | Claude 5h/7d 零风控三层额度融合规格书冷归档 |
| [`declined-multi-account-v041.md`](./declined-multi-account-v041.md) | `F-13 / F-14 / F-16` | 已定案暂不采用的多账户隔离与账户登录规划冷归档 |
| [`CHANGELOG.md`](../../CHANGELOG.md) | `v0.1.0` ~ 最新 | 按版本沉淀的正式发版日志（对外公开真源） |

---

## 二、归档分类子目录索引（按目录精简登记）

| 子目录 | 收纳范围 | 归档批次说明 |
| :--- | :--- | :--- |
| [`plans/`](./plans/) | 已完成阶段路线图、待办清单、兼容指针与 `backlog-optimization/` 已落地分册 | 原 `docs/todo-v0*`、`development-plan.md`、`task-ledger.md` 等（`v0.2.3 ~ v0.4.16`） |
| [`audits/`](./audits/) | 历史缺陷踩坑录、全仓审计与真机验收报告 | 原 `dev-issues-log.md`、`v040/v041/v0414` 审计与验收报告 |
| [`bugs/2026-11-26/`](./bugs/2026-11-26/README.md) | `2026-11-26` 全仓 46 项 Bug 审计分卷（6 份） | 已在 `v0.3.4` 全部清零闭环 |
| [`handoffs/`](./handoffs/) | 历史一次性 AI 开发交接单与弹窗 Prompt | 原 `handoff-*` 与 `prompt-ui-v3-settings-modal.md` |
| [`research-legacy/`](./research-legacy/) | 早期已完成/已合并调研与方案分析 | 原 `solution-analysis.md`、早期账户/Clash 调研与已暂缓多账户调研 |
| [`mockups-legacy/`](./mockups-legacy/) | 过时 HTML 探索原型、套组预览壳与已落地游戏设计 `.md` | 早期 v1/v2 原型、`backlog-proposal` 套组及游戏规划文档 |

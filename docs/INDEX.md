# FD Claude Guard 文档速查索引（INDEX）

> 开工首读热区与对应真源；`docs/archive/` 为冷归档（`.rgignore` 屏蔽，查历史用 `rg --no-ignore`）。

## 1. 核心入口
- 规则真源：[`AGENTS.md`](../AGENTS.md)（[`CLAUDE.md`](../CLAUDE.md) 为指针）
- 专属教训：[`docs/LESSONS.md`](./LESSONS.md) · 目录规范：[`docs/README.md`](./README.md)

## 2. 活跃热区（`docs/active/`）
- [`feature-backlog.md`](./active/feature-backlog.md) — 未完成需求与规划
- [`bug-tracker.md`](./active/bug-tracker.md) — 待修/待验收缺陷
- [`decisions-open.md`](./active/decisions-open.md) — 待拍板决策（Q 池）

## 3. 长期真源（`docs/standards/` & `docs/architecture/`）
| 领域 | 真源 |
| :--- | :--- |
| 流程与协作 | [`engineering-lifecycle-sop.md`](./standards/engineering-lifecycle-sop.md) · [`engineering-workflow.md`](./standards/engineering-workflow.md) |
| 开发/测试/验收 | [`development-standard.md`](./standards/development-standard.md) · [`testing-standard.md`](./standards/testing-standard.md) · [`acceptance-checklist.md`](./standards/acceptance-checklist.md) |
| UI 与协议 | [`ui-design-system.md`](./standards/ui-design-system.md) · [`ui-page-specs.md`](./standards/ui-page-specs.md) · [`protocol-constants.md`](./standards/protocol-constants.md) |
| 架构与防封 | [`architecture-and-design.md`](./architecture/architecture-and-design.md) · [`anti-ban-playbook.md`](./architecture/anti-ban-playbook.md) · [`reversible-safety-and-qa-plan.md`](./architecture/reversible-safety-and-qa-plan.md) |
| 安全白皮书 | [`SECURITY-AUDIT.md`](../SECURITY-AUDIT.md) |

## 4. 自动化守卫
- [`scripts/check-contracts.mjs`](../scripts/check-contracts.mjs)（`npm run check:contracts`）：17 维跨端契约、安全/解码、体积与吞错门禁
- [`tests/docs-guard.test.mjs`](../tests/docs-guard.test.mjs)（`npm run check:docs`）：目录同步、体积预算、白名单与零断链
- [`tests/dashboard-auto-sync/sync-and-delta.test.mjs`](../tests/dashboard-auto-sync/sync-and-delta.test.mjs)：看板同步与增量单测

## 5. 冷归档（日常禁主动读）
- [`docs/archive/README.md`](./archive/README.md)：历史总账、里程碑主报告、已否方案与 `dev-issues-log.md`。

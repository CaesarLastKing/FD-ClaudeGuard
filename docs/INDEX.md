# FD Claude Guard 文档速查索引（INDEX）

> **原则**：开工优先读热区（`< 5 KB`）与对应领域真源；`docs/archive/` 为冻结冷归档，已被 `.rgignore` 默认屏蔽（需查历史时用 `rg --no-ignore`）。

## 1. 规则与教训入口
- **唯一工程规则真源**：[`AGENTS.md`](../AGENTS.md)（[`CLAUDE.md`](../CLAUDE.md) 仅作指针）
- **项目专属教训库**：[`docs/LESSONS.md`](./LESSONS.md)（架构/UI/防封/第三方客户端解析踩坑汇总）
- **完整目录职责说明**：[`docs/README.md`](./README.md)

## 2. 活跃热区（`docs/active/` · 开工必读）
| 文档 | 用途 |
| :--- | :--- |
| [`docs/active/feature-backlog.md`](./active/feature-backlog.md) | 未完成需求与远期生态规划 |
| [`docs/active/bug-tracker.md`](./active/bug-tracker.md) | 活跃待修 Bug 与待验收缺陷 |
| [`docs/active/decisions-open.md`](./active/decisions-open.md) | 待拍板开放决策（Q 池） |
| [`docs/active/remaining-backlog-ranked.md`](./active/remaining-backlog-ranked.md) | 剩余待办优先级总表 |

## 3. 长期规范真源（`docs/standards/` & `docs/architecture/`）
| 领域 | 活跃真源 |
| :--- | :--- |
| 生命周期与协作 | [`engineering-lifecycle-sop.md`](./standards/engineering-lifecycle-sop.md) · [`engineering-workflow.md`](./standards/engineering-workflow.md) |
| 开发 / 测试 / 验收 | [`development-standard.md`](./standards/development-standard.md) · [`testing-standard.md`](./standards/testing-standard.md) · [`acceptance-checklist.md`](./standards/acceptance-checklist.md) |
| UI 规范与协议常量 | [`ui-design-system.md`](./standards/ui-design-system.md) · [`protocol-constants.md`](./standards/protocol-constants.md) |
| 系统架构与防封知识 | [`architecture-and-design.md`](./architecture/architecture-and-design.md) · [`anti-ban-playbook.md`](./architecture/anti-ban-playbook.md) · [`reversible-safety-and-qa-plan.md`](./architecture/reversible-safety-and-qa-plan.md) |
| 开源安全白皮书 | [`SECURITY-AUDIT.md`](../SECURITY-AUDIT.md) |

## 4. 代码守卫与自动化门禁入口
| 守卫脚本 | 覆盖范围 |
| :--- | :--- |
| [`scripts/check-contracts.mjs`](../scripts/check-contracts.mjs) | `npm run check:contracts`：10 维跨端契约（IPC/事件/SQL/CSS 变量/版本与协议/安全红线/原子写盘/外连白名单） |
| [`tests/docs-guard.test.mjs`](../tests/docs-guard.test.mjs) | `node --test tests/docs-guard.test.mjs`：目录指南与源码同步、规则入口预算、活跃文档零断链、`.rgignore` 覆盖 |
| [`tests/dashboard-auto-sync/`](../tests/dashboard-auto-sync/sync-and-delta.test.mjs) | 看板分源同步、4h 增量与启动器单测 |

## 5. 冻结历史目录（日常禁止主动读取）
- [`docs/archive/`](./archive/README.md)：已完成版本总账、里程碑终验主报告、已否方案与 `dev-issues-log.md`。
- [`docs/iterations/`](./iterations/v0.4.17/dashboard-auto-sync/ACCEPTANCE.md)：已结案版本的专题迭代档案（如 `v0.4.17/dashboard-auto-sync/`）。

# FD Claude Guard 文档体系规范（热冷分层）

> 原则：热区极简、冷区隔离、方案实时落盘 `docs/specs/` 防失忆。速查入口见 [`docs/INDEX.md`](./INDEX.md)。

## 一、目录职责与读取规则

| 目录 / 文件 | 职责边界 | 禁止放入 | AI 读取原则 |
| :--- | :--- | :--- | :--- |
| **仓库根** | 开源标准与规则真源：`AGENTS.md`、`CLAUDE.md`、`README.md`、`CHANGELOG.md`、`SECURITY-AUDIT.md`、`LICENSE` | 临时笔记、todo、交接单 | 开工读 `AGENTS.md` |
| [`docs/INDEX.md`](./INDEX.md) / [`LESSONS.md`](./LESSONS.md) | AI 速查总索引 / 项目专属踩坑库 | 重复正文、历史流水账 | 开工与排障必读 |
| `docs/active/` | **热区**：[`feature-backlog.md`](./active/feature-backlog.md)（需求）、[`bug-tracker.md`](./active/bug-tracker.md)（Bug）、[`decisions-open.md`](./active/decisions-open.md)（Q 池） | 已发布关闭项、长篇方案正文 | 开工/排期/发版必读；发布即删 |
| [`docs/specs/`](./specs/README.md) | **进行中复杂规格**：`SPEC-<ID>-<slug>.md`（模板 [`_TEMPLATE-spec.md`](./specs/_TEMPLATE-spec.md)） | 已上线 Spec、纯 Bug 记录 | 讨论/开发该专题时边聊边写 |
| `docs/sop/`（预留未建） | 预留给 `CaesarLastKing/sterlet` 多智能体协作 `WORKFLOW.md`/`state.json` | 手工业务文档 | 严禁提前占用 |
| [`docs/standards/`](./standards/) | **长期规范**：[`engineering-lifecycle-sop.md`](./standards/engineering-lifecycle-sop.md)、[`engineering-workflow.md`](./standards/engineering-workflow.md)、[`development-standard.md`](./standards/development-standard.md)、[`testing-standard.md`](./standards/testing-standard.md)、[`acceptance-checklist.md`](./standards/acceptance-checklist.md)、[`ui-design-system.md`](./standards/ui-design-system.md) / [`ui-page-specs.md`](./standards/ui-page-specs.md)、[`protocol-constants.md`](./standards/protocol-constants.md) | 阶段计划、单版本报告 | 改对应领域前按需读 |
| [`docs/architecture/`](./architecture/) | **架构与核心知识**：[`architecture-and-design.md`](./architecture/architecture-and-design.md)、[`anti-ban-playbook.md`](./architecture/anti-ban-playbook.md)、[`design-lessons-and-reflections.md`](./architecture/design-lessons-and-reflections.md)、[`reversible-safety-and-qa-plan.md`](./architecture/reversible-safety-and-qa-plan.md) | 阶段待办、单版本 Bug | 按需查阅 |
| [`docs/research/`](./research/README.md) · [`docs/plans/`](./plans/) | 专题调研（`01-` 编号）与远期 RFC（[`04-phase4-exploratory-and-ecosystem-rfcs.md`](./plans/04-phase4-exploratory-and-ecosystem-rfcs.md)） | 已执行的阶段交接单 | 设计/立项时查阅（立项转 `specs/`） |
| [`docs/prompts/`](./prompts/) · [`docs/mockups/`](./mockups/) | 复用审查/验收 Prompt；定稿 `ui-v3-*-final.html` 与构建依赖原型 | 一次性交接稿、废弃原型、规划 `.md` | UI/验收时查阅；每页留 1 终稿 |
| [`docs/archive/`](./archive/README.md) · [`CHANGELOG.md`](../CHANGELOG.md) | **冷归档**：版本总账（[`completed-tasks-v021-v040.md`](./archive/completed-tasks-v021-v040.md)、[`completed-v041-v044.md`](./archive/completed-v041-v044.md)）、里程碑主报告、定案拒绝方案、核心 Spec、`dev-issues-log.md` | 活跃文档、过程草稿 | **日常禁主动读**，查回归定向翻 |

## 二、流转、命名与归档纪律

1. **命名**：全小写 `kebab-case`（如 `SPEC-F22-node-probe.md`），禁空格、中文名或日期碎片堆在 `docs/` 根。
2. **严格分表与热表瘦身**：需求进 `feature-backlog.md`，缺陷进 `bug-tracker.md`，二选一拍板进 `decisions-open.md`。随正式版发布关闭的条目在推 Tag 前写入 `CHANGELOG.md` 摘要并**立刻从 `docs/active/` 删除**。
3. **复杂需求先建 Spec**：多轮讨论或含 ≥3 个细节的需求，复制 `_TEMPLATE-spec.md` 边聊边更新「已敲定/否决项/待决项」（压缩或换会话前必落盘）；上线后有长期价值者迁 `docs/archive/specs/`，其余直删。
4. **删除 vs 归档**：一次性交接单、过程排查清单、废弃草稿与旧版 HTML 原型**定稿/完结即删**；仅留 1 份里程碑终验主报告至 `docs/archive/audits/`。`docs/archive/README.md` 仅记一行索引，禁拷贝历史正文。

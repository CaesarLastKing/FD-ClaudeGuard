# FD Claude Guard 文档体系导航总览（v3.1 · 热冷分层与目录规范）

> **核心原则**：**热区极简（AI 每次开工只读 < 5 KB）、冷区隔离（已完成历史绝不混入活跃表）、方案落盘（讨论需求边聊边写 `specs/` 防上下文压缩失忆）**。

---

## 一、全仓目录与文档职责划分

| 层级 | 目录 / 文件 | 职责定位 | 含已完成项？ | AI 日常读取规则 |
| :--- | :--- | :--- | :---: | :--- |
| **1. 活跃跟踪表（热区）** | [`docs/INDEX.md`](./INDEX.md) | **AI 速查总索引**：活跃热表、长期真源、代码守卫入口一屏速查 | ❌ 否 | **开工首读** |
| | [`docs/LESSONS.md`](./LESSONS.md) | **项目专属教训库**：防封/解析/Windows/UI 踩坑与设计铁律 | 长期有效 | **开发/排障必读** |
| | [`docs/active/feature-backlog.md`](./active/feature-backlog.md) | **需求表**：只记录未完成的新功能、重构优化、专项调研与生态规划 | ❌ 否 | **必读**（开工/排期/同步进度） |
| | [`docs/active/bug-tracker.md`](./active/bug-tracker.md) | **Bug 表**：只记录未发布关闭的缺陷与待验收/待打包确认项 | ❌ 否 | **必读**（修 Bug/验收/发版前） |
| | [`docs/active/decisions-open.md`](./active/decisions-open.md) | **待拍板决策表**：只记录卡住开发的开放选择题（Q 池） | ❌ 否 | **按需必读**（拍板后即移出） |
| | [`docs/active/remaining-backlog-ranked.md`](./active/remaining-backlog-ranked.md) | **剩余待办排序总表**：`v0.4.16` 遗留项与优先级对照 | ❌ 否 | **按需参考** |
| **2. 需求方案细节库（防失忆区）** | [`docs/specs/`](./specs/README.md) · `docs/iterations/` | **需求方案与迭代记录**：进行中的 `SPEC-<ID>-<slug>.md` 与按版本沉淀的迭代记录（如 `v0.4.17/dashboard-auto-sync/`） | 仅进行中方案（上线后迁 `archive/specs/`） | **讨论/开发该专题时必读必写** |
| **3. 协作底座（预留区）** | `docs/sop/`（预留，暂不创建） | **多智能体协作 SOP 与状态**：为 `CaesarLastKing/sterlet` 分支合入预留的 `WORKFLOW.md` / `state.json` 空间 | — | **严禁手工占用或提前建目录** |
| **4. 长期规范真源区** | [`docs/standards/`](./standards/) | **工程/UI/协议规范**：[`engineering-lifecycle-sop.md`](./standards/engineering-lifecycle-sop.md)、[`engineering-workflow.md`](./standards/engineering-workflow.md)、[`development-standard.md`](./standards/development-standard.md)、[`testing-standard.md`](./standards/testing-standard.md)、[`acceptance-checklist.md`](./standards/acceptance-checklist.md)、[`ui-design-system.md`](./standards/ui-design-system.md)、[`protocol-constants.md`](./standards/protocol-constants.md) | 长期有效 | 修改对应领域前按需读取 |
| **5. 架构与核心知识** | [`docs/architecture/`](./architecture/) | **产品架构与防封知识库**：[`architecture-and-design.md`](./architecture/architecture-and-design.md)、[`anti-ban-playbook.md`](./architecture/anti-ban-playbook.md)、[`design-lessons-and-reflections.md`](./architecture/design-lessons-and-reflections.md)、[`reversible-safety-and-qa-plan.md`](./architecture/reversible-safety-and-qa-plan.md) | 长期有效 | 按需查阅 |
| **6. 专题调研与远期 RFC** | [`docs/research/`](./research/README.md) · [`docs/plans/`](./plans/) | 外部生态对标、403 消歧契约、协议实测与未排期 RFC（[`node-defense-hardening-review.md`](./plans/node-defense-hardening-review.md)、[`04-phase4-exploratory-and-ecosystem-rfcs.md`](./plans/04-phase4-exploratory-and-ecosystem-rfcs.md)） | 参考/远期 | 做对应设计/研发时查阅 |
| **7. 可复用 Prompt 与视觉原型** | [`docs/prompts/`](./prompts/) · [`docs/mockups/`](./mockups/) | 发版 3 遍审查与 UAT 验收 Prompt；定稿 `ui-v3-*-final.html` 及构建强依赖原型 `ui-v3-aitools-rf-arena-preview.html` | 现行真源 | 做 UI/发版验收时查阅 |
| **8. 已完成冷归档（冷区）** | [`docs/archive/`](./archive/README.md) · [`CHANGELOG.md`](../CHANGELOG.md) | 精简冷归档区（版本关闭总账、里程碑终验主报告、定案拒绝方案、核心复杂 Spec 与 `dev-issues-log.md`） | ✅ 是 | **日常禁止主动读取**（防占上下文），仅回溯查历史或排查回归时定向查阅 |

---

## 二、流转纪律（保持文档永不臃肿的 4 条铁律）

1. **热表只减不增历史**：`docs/active/` 下任何条目一旦随版本发布关闭，**立刻从热表删除**，仅在 `CHANGELOG.md` 写入摘要；里程碑关闭总账沉淀于 [`docs/archive/completed-tasks-v021-v040.md`](./archive/completed-tasks-v021-v040.md) 与 [`completed-v041-v044.md`](./archive/completed-v041-v044.md)。
2. **需求与 Bug 严格分表**：新能力/重构/体验升级/调研进 `feature-backlog.md`；实机故障/逻辑错误/跨界契约缺陷进 `bug-tracker.md`；需要用户二选一拍板的统一汇入 `decisions-open.md`。
3. **讨论需求先建 Spec**：凡涉及多轮讨论或 3 个以上细节的需求，先复制 [`docs/specs/_TEMPLATE-spec.md`](./specs/_TEMPLATE-spec.md) 创建 `SPEC-<ID>-<slug>.md`，**每轮讨论结束或执行 `/compact` 前必须把新敲定的细节与否决项落盘**。
4. **删除 vs 归档分流**：一次性 AI 交接单/Prompt、废弃 HTML 原型、阶段性碎片 todo、已被替代的调研草稿与过程性排查清单**直接删除（禁止塞入归档）**；仅保留版本总账、里程碑终验主报告、定案拒绝方案、核心复杂 Spec 与 `dev-issues-log.md` 至 [`docs/archive/`](./archive/README.md)。

---

## 三、后续文档存放与归档规范

### 3.1 目录职责边界

| 目录 | 职责边界（放什么） | 禁止放入 | 维护与读取原则 |
| :--- | :--- | :--- | :--- |
| **仓库根目录** | 仅放对外开源标准文件与仓库协作规范：`AGENTS.md`、`README.md`、`CHANGELOG.md`、`SECURITY-AUDIT.md`、`LICENSE` | 临时笔记、阶段 todo、Bug 清单、交接单 | 随发版同步更新 `CHANGELOG.md` 与 `SECURITY-AUDIT.md` |
| `docs/active/` | **热区**：未完成需求、未关闭 Bug、待拍板问题 | 已发布关闭条目、长篇方案正文 | 每次开工必读；随版本发布即删，只减不增历史 |
| `docs/specs/` | **防失忆区**：进行中的复杂需求方案 `SPEC-<ID>-<slug>.md` | 已上线需求 Spec、纯 Bug 修复记录 | 讨论期间边聊边写；上线后有长期追溯价值者迁入 `docs/archive/specs/`，其余直接删除 |
| `docs/sop/` | **协作底座（预留）**：多智能体/自动化工作流状态与 SOP（`WORKFLOW.md`、`state.json`） | 手工开发业务文档 | 留待 `CaesarLastKing/sterlet` 分支合入，日常勿手动占用 |
| `docs/standards/` | **长期规范真源**：研发/测试/验收 SOP、工作流、UI 设计规范、协议常量 | 一次性阶段计划、版本验收报告 | 长期有效，修改对应领域代码前按需读取 |
| `docs/architecture/` | **架构与核心知识**：系统架构、防封守则、可逆安全方案、长期工程反思 | 阶段性待办、特定版本 Bug 清单 | 长期有效，重大架构演进时同步更新 |
| `docs/research/` | **专题调研**：外部生态对标、协议逆向、可行性调研 | 具体版本排期与开发交接单 | 按 `01-`、`02-` 编号沉淀 |
| `docs/plans/` | **中远期 RFC**：暂不排期的探索性方案与纵深防御复审清单 | 已落地执行的阶段计划 | 立项开发时转为 `docs/specs/SPEC-*.md` |
| `docs/prompts/` | **可复用提示词**：发版 3 遍审查、UAT 验收等标准复用 Prompt | 一次性某版本开发交接 Prompt | 长期迭代复用 |
| `docs/mockups/` | **现行原型真源**：定稿的 `ui-v3-*-final.html` 与构建依赖原型 | 废弃早期原型、文字类规划 `.md` | 定稿后每页保留 1 份终稿，旧版探索原型**定稿即删** |
| `docs/archive/` | **冷归档区**：版本关闭总账、里程碑终验主报告、定案拒绝方案、核心 Spec 与 `dev-issues-log.md` | 仍在推进中的活跃文档、过程性垃圾稿 | **AI 日常开工严禁主动读取** |

### 3.2 文件命名规则与归档触发机制

1. **命名规则**：统一使用 **全小写英文 + 短横线（`kebab-case`）**，如 `SPEC-F22-node-probe.md`、`v0417-qa-report.md`；禁止使用空格、中文文件名或无意义日期后缀堆砌在 `docs/` 根目录。
2. **删除与归档触发时机**：
   - **版本发布时（Release 门禁 G6）**：由主程/发布负责人在推 Tag 前，将已随该版本关闭的 `docs/active/` 条目摘要写入 `CHANGELOG.md` 并从热表移除；对应的 `docs/specs/SPEC-*.md` 有长期追溯价值者迁入 `docs/archive/specs/`，其余直接删除。
   - **专项审计/验收完结后**：红队/真机终验通过发版后，仅保留最终 1 份主报告至 `docs/archive/audits/`，其余过程排查清单全部删除，不得滞留 `docs/` 根目录。
   - **原型迭代定稿后**：确保 `docs/mockups/` 中每页最多保留 1 份当前生效终稿，旧版探索 HTML 原型**定稿即删**，不进归档。
3. **索引维护原则**：`docs/README.md` 仅维护热区与真源目录导航；`docs/archive/README.md` 仅按子目录/批次登记一行索引，禁止在索引中重复拷贝历史明细。

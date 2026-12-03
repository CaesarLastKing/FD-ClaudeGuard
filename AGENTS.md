# FDtools (FD Claude Guard) 仓库协作与文档硬规范

## 1. 全仓目录地图
- `src/` · `src-tauri/`：React 前端与 Rust/Tauri 桌面端核心源码（严禁堆放文档或临时文件）
- `public/`：静态资源与小游戏运行产物（`public/aitools-game/` 由 `scripts/build-aitools-game.mjs` 生成，勿手改）
- `scripts/` · `clash-scripts/` · `diag-worker/`：契约门禁与构建脚本 / Clash 覆写模板 / 云端诊断 Worker
- `docs/`：根目录仅允许保留 `README.md`，所有文档必须按职责落入以下子目录：
  - `docs/active/`：活跃热表（未修 Bug、未做需求、待拍板问题，**发布关闭即删**）
  - `docs/specs/`：进行中的复杂需求规格 `SPEC-<ID>-<slug>.md`（**防上下文失忆**）
  - `docs/architecture/` & `docs/standards/`：系统架构、防封知识库、UI/开发/测试/协议常量真源
  - `docs/mockups/`：现行定稿 HTML 原型真源（**构建/组件对齐依赖，严禁随意删改**）
  - `docs/research/` & `docs/plans/`：专题技术调研与远期 RFC 方案
  - `docs/prompts/` & `docs/sop/`：发版验收提示词与 AI/人机协作 SOP 底座
  - `docs/archive/`：精简冷归档区（仅留里程碑审计、已关闭总账、定案拒绝方案与 `dev-issues-log.md`）

## 2. 文档存放与流转硬规矩
1. **新需求/复杂改动**：边讨论边写入 `docs/specs/SPEC-<ID>-<slug>.md`；随版本发布后，有长期追溯价值者移入 `docs/archive/specs/`，其余直接删除。
2. **Bug 与待办热表**：统一登记在 `docs/active/`；随版本发布关闭后，摘要写入 `CHANGELOG.md`，热表条目**立刻移除**。
3. **原型迭代**：定稿原型放 `docs/mockups/`（每页仅保留 1 份终稿），旧版探索 HTML 原型**定稿即删**，不进归档。
4. **发版审计**：红队/真机终验通过发版后，仅保留最终 1 份主报告至 `docs/archive/audits/`，其余过程排查清单全部删除。

## 3. 删除 vs 归档触发规则
- **直接删除（禁止塞入归档）**：一次性 AI 交接单/Prompt、废弃 HTML 原型、阶段性碎片 todo、已被新版替代的调研草稿、过程性 Bug 临时清单。
- **保留归档（放入 `docs/archive/`）**：版本关闭总账、里程碑真机/红队终验报告、已定案拒绝方案（防重复讨论）、核心复杂功能 Spec、`dev-issues-log.md` 防踩坑台账。

## 4. 绝对红线
- **严禁**在仓库根目录和 `docs/` 根目录新建或堆放任何临时脚本、测试截图、过程稿或阶段 todo。
- **严禁** AI 日常开工主动读取 `docs/archive/`（仅排查历史回归时按需定向查阅 `dev-issues-log.md`）。
- **临时测试产物**（截图、日志、临时脚本）统一放系统临时目录或 `.tmp/`（已进 `.gitignore`），用完即清。
- **发版与改契约必跑**：`npm run check:contracts`（门禁已禁止任何活跃代码/文档引用 `docs/archive/`）。

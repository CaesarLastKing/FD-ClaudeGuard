# FDtools (FD Claude Guard) 仓库协作与文档硬规范

> 本文件为本仓库**唯一工程规则真源（SSOT）**；跨客户端（Claude Code / Codex / Antigravity）共用。
> 客户端私有能力（如 `/swarm`、`orca` CLI）仅在对应客户端会话中按需生效，不作为通用前置条件。

## 1. 全仓目录地图（与源码/文档一级目录 1:1 同步）

| 一级目录 | 职责与边界 |
| :--- | :--- |
| `src/` | React 19 + TypeScript 前端核心源码（严禁堆放文档或临时文件） |
| `src-tauri/` | Rust / Tauri v2 桌面端核心源码、`quota-bridge` sidecar 与 NSIS 钩子 |
| `public/` | 静态资源与小游戏运行产物（`public/aitools-game/` 由 `scripts/build-aitools-game.mjs` 生成，勿手改） |
| `scripts/` | 契约门禁（`check-contracts.mjs`）与构建脚本 |
| `clash-scripts/` | Clash Verge Rev `Script.js` 覆写模板 |
| `diag-worker/` | Cloudflare D1 云端脱敏诊断与心跳 Worker |
| `website/` | 官方介绍与安装包下载站（Cloudflare + GitHub Releases） |
| `tests/` | 独立 Node 自动化测试（看板自动同步、文档守卫 `docs-guard.test.mjs` 等） |
| `docs/` | 项目文档体系（根目录仅保留 `README.md`、`INDEX.md`、`LESSONS.md`，其余按职责归入子目录） |

### `docs/` 子目录划分
- `docs/active/`：活跃热表（未修 Bug、未做需求、待拍板问题，**随版本发布关闭即删**）
- `docs/specs/`：进行中的复杂需求规格 `SPEC-<ID>-<slug>.md`（防上下文压缩失忆）
- `docs/iterations/`：按版本沉淀的专题迭代文档（如 `v0.4.17/dashboard-auto-sync/`）
- `docs/architecture/` & `docs/standards/`：系统架构、防封知识库、UI/开发/测试/协议常量真源
- `docs/mockups/`：现行定稿 HTML 原型真源（**构建/组件对齐依赖，严禁随意删改**）
- `docs/research/` & `docs/plans/`：专题技术调研与远期 RFC 方案
- `docs/prompts/`：发版验收与红队复审可复用提示词
- `docs/archive/`：精简冷归档区（仅留里程碑审计、已关闭总账、定案拒绝方案、`dev-issues-log.md`；`docs/sop/` 为预留目录，暂未创建，勿手工占用）

## 2. 文档流转与真源分工

| 文档 | 唯一职责 | 禁止放入 |
| :--- | :--- | :--- |
| `AGENTS.md` | 仓库目录边界、协作纪律、红线与守卫入口 | 版本流水账、具体业务踩坑细节 |
| `docs/INDEX.md` | AI 速查导引（活跃热表、长期真源、代码守卫指针） | 重复正文、已完成历史明细 |
| `docs/LESSONS.md` | 本项目专属踩坑与架构反思（Git 跟踪，全 worktree 共享） | 其他项目教训、通用礼仪规则 |
| `docs/active/` | 未完成需求、活跃 Bug、待决问题 | 已发布关闭条目 |
| `docs/specs/` | 进行中复杂需求的边界与否决项 | 已上线需求（上线后迁 `archive/specs/` 或删除） |

- **删除 vs 归档**：一次性交接单、废弃原型、阶段碎片 todo、过程性排查清单**直接删除**；仅里程碑审计主报告、版本总账、定案拒绝方案与 `dev-issues-log.md` 进 `docs/archive/`。

## 3. 多工作树与共享环境回退

- 隔离工作树（如 Orca / Codex worktree）若缺失被 `.gitignore` 忽略的 `node_modules/`、`dist/`、`.local-private/` 或 `website/.wrangler/`，通过 `git worktree list` 首行定位主仓库回退复用，禁在隔离树重复初始化全局环境。

## 4. 代码守卫与绝对红线

- **严禁**在仓库根目录与 `docs/` 根目录堆放临时脚本、截图或阶段 todo；临时产物统一放 `.tmp/`（用完即清）。
- **严禁** AI 日常开工主动读取 `docs/archive/`（已被 `.rgignore` 默认屏蔽；排查历史回归时用 `rg --no-ignore` 或定向查阅 `docs/LESSONS.md`、`docs/archive/audits/dev-issues-log.md`）。
- **改契约/发版/改文档必跑**：
  - `npm run check:contracts`（14 维跨端契约 + 安全词法守卫 + 禁止活跃区引用 `docs/archive/`）
  - `npm run check:docs`（`node --test tests/docs-guard.test.mjs`：目录同步、体积预算、根目录白名单与零断链守卫）

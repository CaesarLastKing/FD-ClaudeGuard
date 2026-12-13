# FDtools (FD Claude Guard) 仓库协作与文档硬规范

> 唯一工程规则真源（SSOT），跨客户端（Claude Code / Codex / Antigravity）共用；客户端私有能力（`/swarm`、`orca`）仅按需生效。

## 1. 全仓目录地图（与真实目录 1:1 同步）

| 目录 | 职责与边界 |
| :--- | :--- |
| `src/` | React 19 + TS 前端源码（禁放文档/临时文件） |
| `src-tauri/` | Rust / Tauri v2 桌面端、`quota-bridge` sidecar、NSIS 钩子 |
| `public/` | 静态资源与小游戏产物（`public/aitools-game/` 由脚本生成，勿手改） |
| `scripts/` | 契约门禁（`check-contracts.mjs`）与构建脚本 |
| `clash-scripts/` | Clash Verge Rev `Script.js` 覆写模板 |
| `diag-worker/` | Cloudflare D1 云端脱敏诊断与心跳 Worker |
| `website/` | 官网与下载站（Cloudflare + GitHub Releases） |
| `tests/` | Node 自动化测试（看板同步、`docs-guard.test.mjs` 等） |
| `docs/` | 文档体系（根目录仅留 `README.md`/`INDEX.md`/`LESSONS.md`） |

- `docs/` 子目录：`docs/active/`（活跃热表，发版关闭即删）· `docs/specs/`（进行中规格 `SPEC-<ID>-<slug>.md`）· `docs/standards/` & `docs/architecture/`（长期规范与架构/防封真源）· `docs/mockups/`（定稿 HTML 原型，构建依赖禁删改）· `docs/research/` & `docs/plans/`（专题调研与远期 RFC）· `docs/prompts/`（复用验收/审查提示词）· `docs/archive/`（冷归档；`docs/sop/` 预留未建，勿占）。详表与流转见 [`docs/README.md`](./docs/README.md)。

## 2. 真源分工与清理纪律

- **分工**：`AGENTS.md`（规则红线）· [`docs/INDEX.md`](./docs/INDEX.md)（AI 速查导引）· [`docs/LESSONS.md`](./docs/LESSONS.md)（项目踩坑，全 worktree 共享）· `docs/active/`（仅未关闭项）· `docs/specs/`（仅进行中需求，上线后迁 `archive/specs/` 或删）。
- **删 vs 归**：一次性交接单、废弃原型、碎片 todo、过程清单**直接删**；仅里程碑主报告、版本总账、定案拒绝方案与 `dev-issues-log.md` 进 `docs/archive/`。

## 3. 多工作树共享回退

- 隔离工作树缺失被忽略的 `node_modules/`、`dist/`、`.local-private/` 或 `website/.wrangler/` 时，用 `git worktree list` 首行定位主仓库复用，禁重复初始化。

## 4. 代码守卫与红线

- **禁乱放/禁读冷区**：临时产物只放 `.tmp/`（用完清），禁散落根目录与 `docs/` 根；日常禁主动读 `docs/archive/`（已由 `.rgignore` 屏蔽，查回归用 `rg --no-ignore`）。
- **改契约/发版/改文档必跑**：`npm run check:contracts`（17 维跨端契约/安全解码/体积/吞错守卫）与 `npm run check:docs`（目录同步/预算/白名单/零断链）。
- **体积红线**（`check-contracts.mjs` 第 16 维强检）：`.rs` ≤ 1000 行、`.ts/.tsx/.js` ≤ 600 行、单函数 ≤ 150 行；`scripts/file-size-baseline.json` 超标文件**只降不升**（增代码先等量外迁）；新功能建职责子模块，禁顺手堆入 `lib.rs` / `preflight/mod.rs`；Rust 单测 > 300 行迁同目录 `tests.rs`；禁上调基线或滥加 `#[allow]` 绕过。

## 5. 日志与可观测性红线（失败必须可复盘）

- **失败必留证**：`Err`/超时/降级/回滚/重试耗尽须经 `logger::log_event` / `log_failure` 记「模块 + 事件 + 原因码(`timeout`/`io_error`/`parse_error`/`not_ready`) + 耗时」。
- **禁静默吞错**：禁对 `Result` 裸用 `.ok()` / `let _ =`；可忽略须用 `logger::log_swallow` 或行尾注理由（第 17 维增量门禁只降不升）。
- **探测/修复口径**：探测类(DNS/端口/管道/HTTP)留逐目标 outcome 与耗时，禁合并为空列表；修复类记「前快照 → 动作结果 → 复测」。
- **遥测**：结构化字段（禁截断长文本），`client_event_id` 含时间片，必经 `sanitize_*` 脱敏。新增项 review 必查，存量分批补齐只增不退。

## 6. AI 回复输出纪律

- **长内容只落盘、不贴正文**：审核结论、方案、提示词、报告等写入文件（提示词放 `docs/prompts/`，临时放 `.tmp/`），对话仅回路径 + ≤ 3 行要点。
- 回复极简：不复述背景、不铺陈过程，有待拍板事项只留一句问题。

# FD Claude Guard 研发协作与防呆工程规范（v2.2）

> 适用：`FDtools` 全部迭代、优化、修 Bug、插单与发版。地图：[docs/README.md](../README.md) · 总门禁：[SOP](./engineering-lifecycle-sop.md)
> **总纲**：**任务全登记、边界先划清、异常前置想、多端同兼容、联动全回归、1 秒契约防错、双速分级验收、确认才打包**。

## 1. 热冷分层台账与 Spec 防失忆（v3.0）

| 载体 | 职责与红线 |
| :--- | :--- |
| [活跃需求表](../active/feature-backlog.md) | 未完成/进行中的功能、重构、优化、调研与规划 |
| [活跃 Bug 表](../active/bug-tracker.md) | 未发布关闭的缺陷、跨界契约与待真机验收项 |
| [待拍板决策表](../active/decisions-open.md) | 卡住推进的二选一开放问题，拍板即移出 |
| [冷归档区](../archive/README.md) | 发版关闭即移出 `docs/active/` 至此及 `CHANGELOG.md`；**AI 日常开工禁主动读 `docs/archive/`** |
| [docs/specs/](../specs/README.md) | 多轮讨论或 `≥ 3` 细节须复制 [`_TEMPLATE-spec.md`](../specs/_TEMPLATE-spec.md) 建 `SPEC-<编号>-<主题>.md`；每轮敲定细节、保护边界、否决方案与理由、未决项**当轮原地更新**；`/compact` 或打断前必同步 |

- **状态流转（禁跳步）**：`待确认 → 待排期 → 方案定稿(Spec) → 开发中 → 代码已完·待真机验收 → 待打包确认 → 移出热表并归档关闭`
- **打断续传**：遇插单/额度尽/压缩先落盘至 `docs/active/` 或 `SPEC-*.md`；恢复首动作即读两处按优先级续跑。

## 2. 需求边界与跨模块联动

### 2.1 动手前边界审查（对照 [`dev-issues-log.md`](../archive/audits/dev-issues-log.md) 与 [`protocol-constants.md`](./protocol-constants.md)）
1. **In-Scope**：列明本次改动的模块、页面、IPC 或配置项。
2. **Protected / Out-of-Scope**：禁顺带破坏既有能力（未激活 3/14 边界、`Fuck Dario！！！`、不碰 AGY 分流、不擅跨洲切节点、悬浮窗自适应尺寸）。
3. **改旧 vs 新增**：仅冲突或存实锤缺陷时改旧逻辑并验全部调用方；**禁**将“功能有 Bug”误改为“删/禁功能”，底层受限时须给实测证据与替代方案。

### 2.2 跨模块联动矩阵（改完必查周边）
| 改动域 | 必查联动链路 |
| :--- | :--- |
| **节点/网络/日志/熔断** | 控制台 17 项 ↔ 侧边栏「控制台/节点流量/日志分析」角标 ↔ 节点表评分/禁用 ↔ 悬浮窗（国码/副标题/三微卡/CTA） |
| **Clash/Win/Claude 目录** | Mihomo 内存态 ↔ 持久化（`Script.js`/`profiles.yaml`/`clash-verge.yaml`/`config.yaml`/`verge.yaml`）↔ 重载/重启持久性 ↔ 2s 哨兵 |
| **UI 样式与状态** | 默认 → 激活 → 还原态（禁混用 CSS 简写与细分属性致残留白边/错色）；深浅主题、高 DPI/130% 文本缩放、空/满态 |

## 3. 代码级防呆与多客户环境兼容（v2.1/v2.2）

> 具体 Rust/TS/NSIS 编码细则见 [开发规范](./development-standard.md)。

1. **Tauri 线程隔离**：涉及磁盘遍历/压解压、外部子进程（`taskkill`/`netsh`/`powershell`/`explorer`）、注册表重操作或网络 I/O 的 `#[tauri::command]` 强制 `async fn` + `tokio::task::spawn_blocking`；单测 `lib::tests::tauri_commands_thread_isolation_audit` 静态扫描 `src-tauri/src/lib.rs` 超白名单即失败。
2. **大体积、软链与防错删**：
   - 遍历/打包/清理强制 `fs::symlink_metadata` 跳软链与 NTFS Junction；流式 `std::io::copy` + ZIP64（禁 `read_to_end`）；可再生缓存只清不入 ZIP；
   - 硬保护 VM 镜像（`vm_bundles`/`claude-code-vm`）与程序本体（`WindowsApps`/`Local\Claude\app-*`/`Update.exe`/`packages`/`Local\AnthropicClaude`）；
   - 清理前异步扫描并弹**分项勾选清单**，`claude_desktop_config.json` 与本地工作会话默认不勾选；单测须含仿真多形态+大文件+软链，断言外部软链/本体/未勾选项 0 改动。
3. **多形态安装兼容**：
   - **Clash Verge**：优先从运行中 `clash-verge.exe`/`verge-mihomo` 反推真实目录（Portable/自定义/跨账号 UAC → 回退 `%APPDATA%`）；写 `Script.js` 同步 `profiles.yaml` `uid: Script`；支持 `proxies` 与 `proxy-providers`（`use` + `exclude-filter`，禁退化 `DIRECT`）。
   - **Claude**：区分 MSIX（`LocalCache\{Roaming,Local}\Claude`、`Local\Claude-Data`）、经典版（`%APPDATA%\Claude`/`%LOCALAPPDATA%\Claude`/`%LOCALAPPDATA%\AnthropicClaude`）与 CLI（`~/.claude`）。
4. **并发互斥与可观测**：`node_audit`/`tx_locked` 与 `preflight`/250ms `kill_hold` 互斥（禁污染 `node_geo`、禁锁期误顺延）；版本号用 `env!("CARGO_PKG_VERSION")`；长耗时日志记「命中目录 / 识别形态 / 跳过保护项 / 阶段耗时」。
5. **跨界静态契约与安全**：
   - `npm run check:contracts`（[`check-contracts.mjs`](../../scripts/check-contracts.mjs)）9 维红线：Command/参数、Event 收发、D1 SQL 列名、CSS 变量、多端版本/GPL-3.0、废弃文案/死页/归档隔离、防 `sk` 裸连、禁 `taskkill` 强杀 Clash、原子写+PS UTF-8 头；
   - **防 `sk` 裸连**：核验真实外域（非回环）代理必非空，无在线 Clash 端口直接报错禁直连；
   - **原子写 + 版本锁定**：`~/.claude/settings.json`、`~/.claude.json`、`account-audit-cache.json`、`update-state.json` 及节点缓存均用 `pid/seq` 唯一临时文件 + `rename`；更新器回退直连重检须校验版本号仍等于用户已确认目标版本。

## 4. 双速分级验收、6 维审查与打包确认门禁

> 开发期前置覆盖异常：代理离线、权限拒/取消 UAC、脚本损坏、节点送中/超时/漂移、高并发心跳、重复点击、小屏超界。

| 阶段 | 必跑动作 | 严禁擅自执行 |
| :--- | :--- | :--- |
| **日常迭代/修 Bug/调 UI** | `npm run check:contracts`（< 1s）+ `npx tsc --noEmit` + `cargo check` + 定向 Vitest/`cargo test <filter>` | ❌ 高频盲跑全量单测<br>❌ 私自 `npm run tauri build` |
| **发版收敛与验收** | 过 6 维审查 + Layer 1–4 留证 | 未全通或未获用户确认禁打包 |

- **6 维深度审查**：① 跨端契约（`#[tauri::command]`↔`ipc.ts`、`emit`↔`listen`、D1 SQL↔`schema.sql`）；② 样式与死页（`var(--*)`、`src/pages/` 零死页、旧页入 `archive/`）；③ 持久化与并发（`pid/seq` 原子写、尾读截断保护、前后端防重入）；④ 安全隐私（禁 `sk` 裸连、更新锁版本、命令行零泄露）；⑤ Win 兼容（PS UTF-8 头、提权错透传禁 `let _ =`、高耗时探测缓存）；⑥ 真机 CDP 逐页巡检（弹窗/气泡/双主题/极端尺寸）。
- **Layer 1–3**：
  - **L1 全量单测**（见 [测试规范](./testing-standard.md)）：`check:contracts` + `tsc --noEmit` + `npm test -- --run` + `cargo test` 双模 0 警 0 败；
  - **L2 Web/CDP**：`npm run dev` 逐页查主窗/弹窗/抽屉/悬浮窗，Console 0 错；
  - **L3 全栈真机**（见 [验收手册 B–D](./acceptance-checklist.md)）：真实环境截屏审图 + 故障注入 + 持久化，测完无损还原原节点与代理模式。
- **Layer 4 · 打包前用户确认铁律**：
  1. **严禁未经用户确认私自运行 `npm run tauri build`！**
  2. 核对 [活跃需求表](../active/feature-backlog.md) 未闭项并汇报 L1–L3 实测证据，询问遗漏/顺手改项；
  3. 获同意且确认**版本号递增、不覆盖旧包**后打包，验版本号/大小/图标/覆盖升级，更新任务为 `已发布关闭`。

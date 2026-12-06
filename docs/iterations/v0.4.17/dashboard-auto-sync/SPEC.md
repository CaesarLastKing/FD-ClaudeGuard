# SPEC：FDtools 数据看板每 4 小时自动更新与页面优化

> **迭代版本**：`v0.4.17`（本地运营工具链路，不影响客户端发版包体）  
> **所属轨道**：标准轨（交付经理跟踪项：item 3）  
> **当前阶段**：`已定稿·待开发（门禁 1 效果图已通过）`  
> **1:1 视觉与交互真源**：[`mockup-dashboard-v1.html`](./mockup-dashboard-v1.html)（参考全站视觉规范 [`docs/ui-design-system.md`](../../../standards/ui-design-system.md) v3.2）  
> **最后更新**：2026-12-03

---

## 1. 背景与核心目标

- **现状痛点**：
  1. 当前看板（`.local-private/diag-dashboard.mjs` + `diag-template.html`）完全依赖手动双击 `查看线上工单与日志.cmd` 拉取远端 D1 与 GitHub 数据，缺少定时自动同步、同步状态展示与页内一键刷新；
  2. 离线 `file://` 单文件模式下，备注与排期状态主要存 `localStorage`，不能自动实时落盘到 `board-state.json`；
  3. 页面头部堆叠过多（顶栏 + 元信息条 + KPI 碎方框 + 计票横幅 + 二级 Tab + 筛选栏），视觉未对齐主程序 v3.2 规范且缺少暗色主题。
- **核心目标**：
  1. **每 4 小时自动静默更新**「错误日志与工单（ops）、功能祈愿需求（wish）、装机与使用人数（growth）+ GitHub 下载」全部数据源，电脑休眠错过后唤醒自动补跑；
  2. **本地极轻量 HTTP 服务**（仅 `127.0.0.1`），实现打开即看最新快照、**页内无刷新热更新**、**全量刷新 + 单源补刷**、**备注实时自动落盘 `board-state.json`**；
  3. **保留 3 工作区结构不变**，按定稿效果图完成头部瘦身、一体化 4 段统计条 + 4h 周期增量、同步健康浮层、降级保护与浅/暗双主题改造。

---

## 2. 架构选型与决策结论（已拍板）

| 方案 | 结论 | 核心理由与权衡 |
| :--- | :---: | :--- |
| **方案 A：Windows 计划任务（每 4h 静默拉取）+ 本地轻服务（`127.0.0.1`）** | **采用** | 零公网暴露面，直接复用本机 `wrangler` 登录态与代理；支持页内刷新与 `board-state.json` 实时落盘。短板：仅限本机访问，休眠期间由 `StartWhenAvailable` 唤醒补跑。 |
| 方案 B：Cloudflare Worker Cron + 鉴权在线看板 | 否决 | 需改造重部署线上 Worker、新增公网鉴权入口及备注表迁移，运维与安全代价过高。 |
| 方案 C：仅本地定时静默重写离线 HTML | 否决 | 受 `file://` 安全限制无法页内点刷新，亦无法自动回写本地状态文件。 |

---

## 3. 功能需求与技术契约（开发与 TDD 唯一依据）

### 3.1 数据源分层与独立容错
系统维护 **4 路独立数据源**（对应 `scope` 标识）：
1. `ops`：D1 `feedback_reports` + `telemetry_events` + 14 天故障聚类 + 每日上报趋势；
2. `wish`：D1 `wishlist_submissions` + 同设备同项去重统计；
3. `growth`：D1 `device_installs` + `device_daily_activity`（在线 35m / DAU / WAU / MAU / 时长 / 版本与地区分布）；
4. `github`：GitHub Releases API（仓库 Star/Fork/各版本安装包下载与 `latest.json` 巡检）。

**分源降级红线**：
- 4 路源各自独立 `try/catch` 采集并记录单源状态 `{ ok, fetchedAtIso, durationMs, error, fallbackUsed, proxyUsed }`；
- 任一源拉取失败时：**严禁清空该源已有数据**，自动沿用上一次成功快照中该源的数据，标记 `fallbackUsed: true` 并记录错误摘要；整体快照状态置为 `degraded`（全部成功为 `ok`，全军覆没且无旧快照为 `error`）。

### 3.2 每 4 小时自动调度与可逆运维
- **调度工具**：Windows Task Scheduler，任务名固定纯 ASCII：`FDtools_DiagDashboard_AutoSync`；
- **触发周期**：每 4 小时一次（固定整点对齐：`02:00 / 06:00 / 10:00 / 14:00 / 18:00 / 22:00` 北京时间，或在脚本中计算下一次 4h 整点输出 `nextSyncAtIso`）；
- **静默与补跑**：无黑窗静默执行 `node .local-private/diag-dashboard.mjs --sync-only --no-open`；开启 `StartWhenAvailable`（电脑休眠错过调度点后唤醒自动补跑一次）；
- **可逆管理**：提供独立且可逆的 CLI 参数或命令脚本：
  - `--install-task`：注册/更新 `FDtools_DiagDashboard_AutoSync`（严禁影响用户其他计划任务）；
  - `--uninstall-task`：仅删除该指定任务名，干净撤回；
  - `--task-status`：只读查询任务注册态、上次运行时间与结果码（PowerShell 调用显式设置 UTF-8 编码，避免中文输出乱码）。

### 3.3 快照落盘与「近 4h 增量」计算口径
在 `.local-private/.dashboard-data/`（已在 `.local-private` 本地私有目录内，不入 Git）维护：
- `snapshot-latest.json`：最新完整快照（原子写入：先写 `.tmp` 再 `fs.renameSync`）；
- `snapshot-prev.json`：用于计算「近 4h 增量」的对比基准快照；
- `sync-meta.json`：最近同步元信息（上次尝试时间、上次成功时间、下次计划同步时间、4 路分源状态、最近 10 次同步历史摘要）；
- 同时继续向下兼容更新 `.local-private/diag-report.html`（作为离线兜底可读文件）。

**4h 增量基准防归零规则**：
- 当执行一次新同步并成功时，仅当「当前 `snapshot-latest` 的生成时间距 `snapshot-prev`（若无 `prev` 则距原 `snapshot-latest` 首次生成时间）已满 30 分钟」或「属于定时自动触发（`trigger === "scheduled"`）」时，才将旧 `snapshot-latest` 轮换为 `snapshot-prev`；
- 首次运行产出 `snapshot-latest.json` 后，若 30 分钟内再次手动点击「立即刷新」，**不提前建立 `snapshot-prev.json`**（`deltas` 保持 `null` 显示首次基线），避免 5 分钟内手刷产生全 `+0` 伪基准；
- 这样用户在 5 分钟内连续手动点两次「立即刷新」，页面上的 `近 4h +N` 增量不会瞬间被刷成 `0`。
- 计算增量字段（`deltas`）：
  - `ops`：`todoDelta`（未闭环待办变化）、`feedbackDelta`（工单增量）、`telemetryDelta`（遥测增量）；
  - `wish`：`effectiveVotesDelta`（有效总票数增量）、`uniqueDevicesDelta`（参与设备增量）；
  - `growth`：`onlineDelta`（较上周期在线变化）、`installsDelta`（新增总装机）、`ghDownloadsDelta`（GitHub 新增下载）。
- 若无 `snapshot-prev.json`（首次运行），增量值返回 `null`，UI 隐去增量或显示 `首次基线`。

### 3.4 本地轻服务契约（`diag-server.mjs`，零外部 npm 依赖）
纯 Node.js `node:http` 实现，**仅监听 `127.0.0.1`**（默认端口 `47890`，支持 `FD_DASHBOARD_PORT` 覆盖；端口被占时若同服务已在运行则直接打开浏览器，避免重复报错）：

| 路由 | 方法 | 功能与边界约束 |
| :--- | :---: | :--- |
| `/` | `GET` | 返回看板 HTML 页面（注入/拉取最新快照，自动启用本地服务在线模式） |
| `/api/snapshot` | `GET` | 返回 `{ snapshot, syncMeta, deltas, boardState }` JSON；前端每 60s 静默轮询 `generatedAtIso` 实现无刷新热更新 |
| `/api/refresh` | `POST` | 触发数据拉取。支持 `?scope=all\|ops\|wish\|growth\|github`（默认 `all`）。**必须内置并发刷新锁**：相同 `scope` 或已有 `scope=all` 进行中时复用同一 Promise 并返回 `200`（响应体含 `deduped: true`），严禁并发拉起多个 `wrangler` 进程；单源补刷成功后自动重算整体状态（如所有源均正常则从 `degraded` 恢复 `ok`） |
| `/api/state` | `GET` | 读取本地 `.local-private/board-state.json` |
| `/api/state` | `POST` | 按字段 `updatedAt` 合并并原子写入 `.local-private/board-state.json`（防旧标签页覆盖新修改）；前端状态/备注编辑防抖 300ms 自动调用 |
| `/api/shutdown` | `POST` | **手动安全关闭本地轻服务**（仅接受本机请求）：立即返回 `200 { ok: true, message: "shutting_down" }`，随后优雅 `server.close()` 并彻底退出 `node` 进程（0 残留）；关闭网页服务绝不影响每 4h 自动拉数计划任务 |

- **纯按需一键入口（零开机自启 · 零闪黑窗）**：
  - 新增 `.local-private/查看线上工单与日志.vbs`（Windows `wscript.exe` 原生无窗口执行）作为默认双击启动入口：全程 **0 黑窗口闪现**，静默探测 `127.0.0.1:47890`（已跑则直接开浏览器；未跑则隐藏启动 `diag-server.mjs`、轮询等待端口就绪最长 5s 后自动打开浏览器），异常写入 `.local-private/.dashboard-data/launcher.log` 并在超时失败时弹出清晰提示；
  - 保留 `.local-private/查看线上工单与日志.cmd` 用于命令行调试/排障查看输出；
  - **不配置任何开机自启项**，坚持「按需双击静默启动 → 看完网页一键关闭」的零常驻体验。

### 3.5 前端页面与视觉交互规范（严格对齐效果图）
以 [`mockup-dashboard-v1.html`](./mockup-dashboard-v1.html) 与 [`docs/ui-design-system.md`](../../../standards/ui-design-system.md) v3.2 为唯一视觉真源：
1. **头部瘦身（单行 54px）**：左品牌 + 服务地址、中 3 工作区分段开关（运维与故障中心 / 功能祈愿与需求池 / 增长与活跃，带语义角标）、右「同步状态胶囊 + 立即刷新（全量）+ **关闭服务**（仅在线服务模式显示，离线 `file://` 自动隐藏）+ 浅/暗双主题切换」。
   - **「关闭服务」一点即关（不弹窗）**：紧挨「立即刷新」右侧放置克制描边按钮（`31px` 高）；点击后先立即 flush 防抖未落盘备注至 `/api/state`，再调 `POST /api/shutdown`；成功后页面**不白屏**，原地切为只读已关闭态（同步胶囊变灰 `本地服务已关闭`、「立即刷新」与「关闭服务」置灰、停止 60s 轮询，Toast 提示「本地服务已关闭，下次查看请双击快捷方式重新启动」）。
2. **同步状态胶囊与健康浮层**：
   - 胶囊常驻显示状态色点 + `HH:mm 已同步（X 分钟前） · 下次 HH:mm`；部分降级态切琥珀色 `部分降级（3/4 正常）`；刷新中切蓝色旋转态；
   - 点击展开健康浮层：列出 4 路数据源各自状态、耗时、代理情况，并**在每一路源右侧提供轻量「单源刷新」按钮**（调用 `POST /api/refresh?scope=<id>`）；
   - 降级时在主区顶部显示温和琥珀色横幅说明哪路源沿用了旧缓存，并提供一键「重试刷新」。
3. **无刷新热更新**：手动点刷新或 60s 静默感知到后台 4h 定时任务产出新快照时，**局部重绘数据与角标**，保持当前工作区、子 Tab、搜索筛选词与展开行状态不丢失，并弹出轻 Toast 提示「已更新至 HH:mm 最新快照」。
4. **一体化 4 段统计条 + 二级条合并**：
   - 每个工作区顶部为单张通透 4 格统计条（`1px --divider` 竖线分隔，弃用碎卡片与彩色大底图标），每格右上展示 4h 增量微标；
   - 二级页签与筛选控件合并为单行；计票口径横幅收敛为 `ⓘ` 0ms 悬停气泡；备份导入/导出收口至极简底栏。
5. **异常降噪与双主题**：
   - 严禁异常行整行铺粉红底或粗黑加粗，统一使用 `5px` 语义微色点与 `21px` 轻胶囊；
   - 完整实现浅色（莫兰迪）与暗色（v5.7 压暗柔化）双主题切换并持久化至 `localStorage` / `board-state.json`；
   - 保留原有全部业务能力：工单展开诊断摘要与「复制 AI 精简摘要」、L2 遥测筛选、故障聚类、按设备追查跳转、祈愿池 QA 过滤与排期 JSON 复制、增长 DAU+时长 SVG 组合图、版本/地区分布、GitHub 发行下载与设备清单。

---

## 4. 明确不做与保护边界（Out-of-Scope & 安全红线）

- **严禁改动**：
  - 不修改线上 `diag-worker/` 代码与 Cloudflare D1 表结构；
  - 不触碰客户端 Tauri 主程序（`src/`、`src-tauri/`）及发版构建流程；
  - 严禁读取、打印或向前端接口暴露任何密钥文件（`diag-admin-key.txt`、`worker-secrets.txt`、`build-secrets.json` 等）；
  - 严禁对本机 Clash 等第三方代理客户端执行任何强杀或配置改写，仅只读探测 `127.0.0.1:7890`。
- **本期不做**：公网部署/多端登录、新增第四个“全局总览”工作区、邮件/桌面推送通知。

---

## 5. 涉及文件与向后兼容

- **新增/改造范围（均在 `.local-private/` 及测试目录内）**：
  - `.local-private/diag-dashboard.mjs`：拆出可复用的分源拉取、降级合并、4h 增量计算、原子落盘与计划任务管理模块（支持 `--sync-only` / `--scope` / `--install-task` / `--uninstall-task` / `--task-status` / `--no-open` / `--rehydrate`）；
  - `.local-private/diag-server.mjs`（新增）：零依赖本地 HTTP 服务（`127.0.0.1:47890`）；
  - `.local-private/diag-template.html`：按 `mockup-dashboard-v1.html` 重构双主题 UI、无刷新热更新与自动落盘；
  - `.local-private/查看线上工单与日志.cmd`：升级为一键拉起/复用本地服务并打开浏览器；
  - 自动化单测（Vitest / Node test runner）：覆盖分源降级、4h 增量防归零轮换、并发刷新锁、状态按 `updatedAt` 合并与原子落盘。
- **向后兼容**：
  - 原有 `board-state.json` 格式 100% 无损兼容（新增 `theme` 等可选字段缺省优雅回退）；
  - 直接双击打开 `.local-private/diag-report.html`（无本地服务离线态）仍可正常浏览历史快照与 `localStorage` 编辑，仅将「立即刷新」降级提示为“离线快照模式，请通过快捷方式启动本地服务刷新”。

---

## 6. 变更与决策日志
- **2026-12-03**：老板拍板方案 A、保留 3 工作区结构、对齐 v3.2 双主题规范、认可同步胶囊与 4h 增量；门禁 1 效果图通过，补充明确「顶部默认全量无刷新热更新 + 浮层支持单源补刷」。
- **2026-12-03（门禁 2 TDD 审核定稿）**：统一并发锁返回 `200` + `deduped: true` 复用进行中 Promise；首次无 `snapshot-prev` 时 30 分钟内手刷不提前建基准；明确 `.local-private` 本地拷贝不入库、测试归属 `tests/dashboard-auto-sync/` 且在无 `.local-private` 环境优雅 skip。
- **2026-12-03（终验前流程对齐增补 · `[D08]~[D10]`）**：明确纯按需启动（零开机自启）、`.cmd` 改用 `Start-Process -WindowStyle Hidden` 脱离控制台 + 端口就绪轮询；顶栏「立即刷新」旁新增「关闭服务」按钮（一点即关不弹窗，先 flush 备注再调 `POST /api/shutdown` 彻底退出进程，页面原地切只读态）。

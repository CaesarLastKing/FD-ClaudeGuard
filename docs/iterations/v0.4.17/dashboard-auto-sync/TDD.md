# TDD 测试设计：FDtools 数据看板每 4 小时自动更新与页面优化

> **迭代版本**：`v0.4.17`  
> **关联文档**：[`SPEC.md`](./SPEC.md) · [`ACCEPTANCE.md`](./ACCEPTANCE.md) · [`mockup-dashboard-v1.html`](./mockup-dashboard-v1.html) · [`docs/ui-design-system.md`](../../../standards/ui-design-system.md)  
> **当前阶段**：阶段 2 · 门禁 2 已过审，按确认口径编码与测试验证  
> **最后更新**：2026-12-03

---

## 1. 架构与改动范围映射

### 1.1 业务模块与改造边界
所有业务改造严格收敛在 `.local-private/` 内，**严禁修改** `diag-worker/`、`src/`、`src-tauri/` 及任何密钥文件：

| 目标文件 | 职责与核心改动点 |
| :--- | :--- |
| `.local-private/diag-dashboard.mjs` | 拆出可复用的分源采集（`ops` / `wish` / `growth` / `github`）、分源降级合并、4h 增量计算与 30 分钟防归零轮换、原子落盘（`snapshot-latest.json` / `snapshot-prev.json` / `sync-meta.json` / `diag-report.html`）、CLI 参数（`--sync-only` / `--scope` / `--no-open` / `--rehydrate` / `--install-task` / `--uninstall-task` / `--task-status`） |
| `.local-private/diag-server.mjs`（新增） | 零外部依赖 `node:http` 本地服务（仅绑定 `127.0.0.1`，默认端口 `47890`，支持 `FD_DASHBOARD_PORT`）；提供 `GET /`、`GET /api/snapshot`、`POST /api/refresh`（含并发锁）、`GET/POST /api/state`（按 `updatedAt` 合并） |
| `.local-private/diag-template.html` | 对齐 `mockup-dashboard-v1.html` 与 `docs/ui-design-system.md` v3.2：54px 单行顶栏、3 工作区与一体化 4 段统计条、4h 增量微标、同步胶囊与健康浮层（含单源刷新）、60s 静默轮询无白屏热更新、300ms 防抖自动落盘、浅/暗双主题 |
| `.local-private/查看线上工单与日志.cmd` | 一键拉起/复用 `127.0.0.1:47890` 本地服务并打开浏览器，端口已就绪时不重复拉起 |

### 1.2 拟新增测试文件与运行命令
考虑 `.local-private/` 零外部依赖及 `vitest.config.ts` 默认仅扫描 `src/**/*.test.{ts,tsx}` 的现状，采用**双层测试入口**：

1. **后端逻辑 / 轻服务 / 调度单测与集成测试**：使用 Node.js v24 内置 `node:test` + `node:assert/strict`（零新增依赖）
   - 拟建目录：`tests/dashboard-auto-sync/`
     - `tests/dashboard-auto-sync/sync-and-delta.test.mjs`（分源降级、4h 增量、30m 防归零、原子落盘、调度参数）
     - `tests/dashboard-auto-sync/state-merge.test.mjs`（`board-state.json` 按 `updatedAt` 合并与向后兼容）
     - `tests/dashboard-auto-sync/server.test.mjs`（HTTP 路由、仅绑 `127.0.0.1`、并发锁、单源补刷）
   - 运行命令：`node --test tests/dashboard-auto-sync/*.test.mjs`
2. **前端 DOM / 交互 / 视觉令牌测试**：复用项目现有 `vitest` + `jsdom`（通过 CLI 显式指定路径，不污染客户端主流程）
   - 拟建文件：`tests/dashboard-auto-sync/frontend-dom.test.mjs`（加载编译/注入后的 HTML 到 `jsdom` 验证交互、防抖、双主题、离线兜底与 6 维 UI Token）
   - 运行命令：`npx vitest run tests/dashboard-auto-sync/frontend-dom.test.mjs`（或纳入 `node --test` + `jsdom`）

---

## 2. 需求与验收追溯矩阵

| 来源条款 | 需求 / 验收摘要 | 覆盖用例 ID |
| :--- | :--- | :--- |
| `SPEC 3.1` / `T-01` / `S-03` | 4 路数据源独立采集、单源失败沿用旧快照（`fallbackUsed: true`）、整体状态 `ok` / `degraded` / `error` | `UT-01`, `UT-02`, `UT-03`, `ER-01`, `ER-02` |
| `SPEC 3.2` / `S-01` / `S-02` | 每 4h 整点调度（`02/06/10/14/18/22` 北京时间）、`StartWhenAvailable`、`--install-task` / `--uninstall-task` / `--task-status` UTF-8、静默 `--sync-only --no-open` | `UT-08`, `UT-09`, `UT-10`, `ER-04` |
| `SPEC 3.3` / `T-01` / `S-04` | 快照原子落盘（`.tmp` + rename）、`snapshot-prev` 30 分钟防归零 & `scheduled` 轮换、`deltas` 计算与首次 `null` | `UT-04`, `UT-05`, `UT-06`, `UT-07`, `UT-13`, `ER-05` |
| `SPEC 3.4` / `T-01` / `T-02` / `L-01`~`L-04` | `127.0.0.1:47890` 绑定、4 个 API 路由、并发刷新锁、单源补刷、`updatedAt` 合并、端口复用 | `IT-01`, `IT-02`, `IT-03`, `IT-04`, `IT-05`, `IT-06` |
| `SPEC 3.5` / `U-01`~`U-06` / `L-02`~`L-05` | 54px 顶栏、3 工作区、4 段统计条、同步胶囊与浮层、无白屏热更新、300ms 防抖落盘、浅/暗双主题、异常降噪、离线兜底 | `FE-01`, `FE-02`, `FE-03`, `FE-04`, `FE-05`, `FE-06`, `ER-03` |
| `SPEC 4` / `T-02` | 严禁读取/泄露密钥、不修改 `diag-worker/` / `src/` / `src-tauri/`、不强杀代理 | `UT-14`, `IT-01` |

---

## 3. 分层测试用例清单

### A. 单元测试（核心逻辑、调度与落盘）

| 用例 ID | 所属层级 | 场景 / 输入 | 前置条件 / Mock | 预期断言 |
| :--- | :---: | :--- | :--- | :--- |
| `UT-01` | 单测 | 4 路数据源全部采集成功 | Mock `ops` / `wish` / `growth` / `github` 均返回有效数据 | 快照 `status === "ok"`；4 路 `syncMeta.sources[k].ok === true`、`fallbackUsed === false`、记录 `durationMs` 与 `fetchedAtIso` |
| `UT-02` | 单测 | 部分数据源失败（如 `github` 超时、`ops` 正常）及单源补刷恢复 | Mock `github` 抛错；预置上一次成功的 `snapshot-latest.json`，随后恢复 `github` Mock 正常并执行单源补刷 | 失败时：`github` 沿用旧快照且 `fallbackUsed === true`、`error` 保留摘要，整体 `status === "degraded"`，`ops/wish/growth` 更新；恢复后执行 `github` 单源补刷：`fallbackUsed` 复位为 `false`、`error` 清空，整体状态从 `degraded` 自动恢复为 `ok` |
| `UT-03` | 单测 | 全部数据源失败且无历史快照 | Mock 4 路全部抛错；临时数据目录为空 | 不写入半截脏快照；返回/记录整体 `status === "error"`，4 路均有清晰非空 `error` |
| `UT-04` | 单测 | 首次运行无 `snapshot-prev.json` 时计算 4h 增量（含 30 分钟内手刷不提前建基准） | 空数据目录首次同步成功；5 分钟内再次执行 `trigger: "manual"` | 首次同步 `deltas` 全字段均为 `null`；30 分钟内手刷不提前建立 `snapshot-prev.json`，`deltas` 仍保持 `null`（显示首次基线），避免产出全 0 伪基准 |
| `UT-05` | 单测 | 5 分钟内连续两次手动刷新（防归零） | 已存在 `snapshot-prev.json`（T0）与 `snapshot-latest.json`（T0+5m）；触发第 2 次 `trigger: "manual"` 同步（T0+10m） | `snapshot-prev.json` **不被覆盖**（仍为 T0）；新 `snapshot-latest.json` 更新为 T0+10m；`deltas` 仍基于 T0 计算而不归零 |
| `UT-06` | 单测 | 距 `snapshot-prev` 满 30 分钟后手动刷新 / 或 `scheduled` 触发 | `snapshot-prev.json` 为 T0，`snapshot-latest.json` 为 T0+31m；分别测试 `trigger: "manual"` 与 `trigger: "scheduled"`（即使间隔 5m） | 原 `snapshot-latest.json` 被原子轮换为新 `snapshot-prev.json`，再基于新 `snapshot-prev` 与最新快照重算 `deltas` |
| `UT-07` | 单测 | 4h 增量正值、持平与负值计算 | `prev` 与 `latest` 构造差异：`feedback` +3、`wish` +0、`online` -2 | `feedbackDelta === 3`、`effectiveVotesDelta === 0`、`onlineDelta === -2`，数值精确无 `NaN` |
| `UT-08` | 单测 | 北京时间 4h 整点 `nextSyncAtIso` 计算 | 注入固定系统时间：`01:59 CST`、`02:00 CST`、`23:30 CST` | 分别返回当日 `02:00 CST`、当日 `06:00 CST`、次日 `02:00 CST` 对应的 ISO 时间 |
| `UT-09` | 单测 | `--install-task` 与 `--uninstall-task` 命令构造 | Mock `spawnSync` 捕获 PowerShell / `schtasks` 参数 | 仅针对纯 ASCII 任务名 `FDtools_DiagDashboard_AutoSync`；含 `StartWhenAvailable`、每 4h 整点、`--sync-only --no-open`；卸载仅删该任务名 |
| `UT-10` | 单测 | `--task-status` UTF-8 编码安全 | Mock PowerShell 输出含中文任务状态文本 | 命令参数显式包含 `[Console]::OutputEncoding = [System.Text.Encoding]::UTF8`，返回状态文本无乱码 |
| `UT-11` | 单测 | `board-state.json` 按字段 `updatedAt` 合并 | 本地 `ops["id-1"].updatedAt = "2026-12-03T10:00:00Z"`，传入较旧 `"09:00:00Z"` 与较新 `ops["id-2"]` `"11:00:00Z"` | `id-1` 保留本地较新版本；`id-2` 采纳传入新版本；顶层 `hideQa` / `activeWs` / `theme` 正常合并 |
| `UT-12` | 单测 | 旧版 `board-state.json` 向后兼容 | 预置无 `theme`、无 `updatedAt` 的旧格式 `board-state.json` | 正常解析不报错；`theme` 缺省回退默认值（如 `"light"`），原有 `ops` / `wish` 数据 100% 保留 |
| `UT-13` | 单测 | 快照与状态原子写入 | 模拟目标目录可写与写入中途失败（Mock `writeFileSync` 抛错） | 正常流程先写 `.tmp` 再 `renameSync` 替换目标；写入异常时不破坏原有 `snapshot-latest.json` / `board-state.json` |
| `UT-14` | 单测 | 密钥零泄露扫描 | 临时目录放置含哨兵密钥串的模拟 `diag-admin-key.txt` / `worker-secrets.txt` | 快照 JSON、`syncMeta`、`console` 日志输出中均不包含任何密钥文件明文内容 |

### B. 集成测试（本地轻服务 `diag-server.mjs`）

| 用例 ID | 所属层级 | 场景 / 输入 | 前置条件 / Mock | 预期断言 |
| :--- | :---: | :--- | :--- | :--- |
| `IT-01` | 集成 | 服务启动与 `127.0.0.1` 绑定校验 | 使用 `port: 0`（或 `FD_DASHBOARD_PORT` 临时端口）启动服务 | `server.address().address === "127.0.0.1"`（绝非 `0.0.0.0`）；环境变量 `FD_DASHBOARD_PORT` 可覆盖默认 `47890` |
| `IT-02` | 集成 | `GET /` 与 `GET /api/snapshot` | 预置 `snapshot-latest.json`、`sync-meta.json`、`board-state.json` | `GET /` 返回 `200 text/html` 且含在线服务模式标识；`GET /api/snapshot` 返回 `200 application/json`，含 `{ snapshot, syncMeta, deltas, boardState }` |
| `IT-03` | 集成 | `POST /api/refresh?scope=all`、单源补刷 `?scope=github` 与降级恢复 | Mock 采集器记录被调用的 `scope` 参数；预置 `github` 降级态后补刷恢复 | `scope=all` 触发 4 路采集；`scope=github` 仅触发 `github` 采集，`ops`/`wish`/`growth` 沿用现值；补刷成功后 `github.fallbackUsed === false`、`error === ""`，整体 `status` 从 `degraded` 自动恢复为 `ok` |
| `IT-04` | 集成 | 并发刷新互斥锁（`all` 复用与 `single -> all` 串行） | Mock 采集器延迟 150ms 返回；测试①并发 `all`+`all`/`github`；测试②`github` 进行中来 `scope=all` | ① 已有 `scope=all` 进行中时，后续并发 `all` 或子 `scope` 复用同一 Promise 并返回 `200`（`deduped: true`），底层仅执行 1 次；② 单源进行中来 `scope=all`，串行等待当前单源完成后再拉剩余源并正常返回 `200` |
| `IT-05` | 集成 | `GET /api/state` 与 `POST /api/state` | 并发发送新旧两个 `updatedAt` 的状态修改请求 | 持久化文件 `.local-private/board-state.json` 最终保留较新的 `updatedAt` 记录；`GET /api/state` 读回与落盘一致 |
| `IT-06` | 集成 | 端口占用探测与复用 | 先占定临时端口并模拟 `/api/snapshot` 响应 | 启动探测识别同服务已在运行，直接返回复用结果而不抛出 `EADDRINUSE` 崩溃 |

### C. 前端 DOM 与交互测试（`diag-template.html`）

| 用例 ID | 所属层级 | 场景 / 输入 | 前置条件 / Mock | 预期断言 |
| :--- | :---: | :--- | :--- | :--- |
| `FE-01` | 前端DOM与交互 | 头部瘦身、3 工作区切换与计票气泡 | `jsdom` 加载注入测试快照的 HTML | 顶栏存在品牌、3 工作区分段（`ops`/`wish`/`growth`）及语义角标；无旧版冗余元信息条；计票口径通过 `ⓘ` 气泡呈现；点击分段正确切换 `active` 工作区 |
| `FE-02` | 前端DOM与交互 | 一体化 4 段统计条与 4h 增量微标 | 注入含 `deltas`（正值/0/`null`）的快照 | 3 工作区各渲染 4 格统计条；正增量显示 `+N`、0 显示 `持平`、`null` 显示 `首次基线` 或隐去 |
| `FE-03` | 前端DOM与交互 | 同步胶囊、健康浮层与单源刷新触发 | Mock `window.fetch`；分别注入 `ok` 与 `degraded`（3/4 正常）快照 | `ok` 态显示绿色色点与下次同步时间；`degraded` 态胶囊切 `is-warn` 显示 `部分降级（3/4 正常）`；点击展开浮层列出 4 源，点单源「刷新」调用 `POST /api/refresh?scope=<id>` |
| `FE-04` | 前端DOM与交互 | 无刷新热更新、状态保留与工单 AI 摘要回归 | 当前处于 `wish` 工作区、`wish-raw` 子 Tab、搜索框输入 `"导出"`、展开第 1 行；触发手动刷新或 60s 轮询返回新 `generatedAtIso`；在 `ops` 验证工单展开与「复制 AI 精简摘要」 | 数据与时间戳更新且未发生整页重载；工作区/子 Tab/搜索词/展开行状态保留，弹出 Toast「已更新至 HH:mm 最新快照」；工单展开行详情完整，点击「复制 AI 精简摘要」成功写入剪贴板并提示 |
| `FE-05` | 前端DOM与交互 | 备注/排期 300ms 防抖落盘与双主题切换 | Mock `fetch` 与 Fake Timers | 连续输入备注仅在停止 300ms 后发起 1 次 `POST /api/state`；点击主题切换按钮交替设置 `data-theme="dark"`/`"light"` 并同步更新 `localStorage` 与触发状态保存 |
| `FE-06` | 前端DOM与交互 | UI 规范 6 维与令牌校验 | 解析 `<style>` 与关键 DOM 结构 | 定义完整的 `--fd-*` 莫兰迪浅色与 v5.7 暗色 Token；顶栏 `min-height: 54px`；不使用表外粗黑字重（常规最高 `500`）；异常行无整行粉红背景 |

### D. 异常降级与边界测试

| 用例 ID | 所属层级 | 场景 / 输入 | 前置条件 / Mock | 预期断言 |
| :--- | :---: | :--- | :--- | :--- |
| `ER-01` | 异常降级 | 单源断网降级横幅与重试 | 注入 `github.ok === false`、`fallbackUsed === true` 的 `degraded` 快照 | 主区顶部 `.degrade-banner` 显示，点明降级源名称，提供「重试刷新」按钮；GitHub 区域仍展示旧缓存数据 |
| `ER-02` | 异常降级 | 全源失败无缓存容错 | 注入 `status: "error"` 且各模块为空的兜底快照 | 页面正常渲染不白屏、无未捕获 `TypeError`；明确提示错误摘要 |
| `ER-03` | 异常降级 | 离线 `file://` 打开 `diag-report.html` | `location.protocol === "file:"`（无本地服务） | 3 工作区浏览、筛选与展开详情正常；点击「立即刷新」不发假请求，明确提示「当前为离线快照，请通过快捷方式启动本地服务刷新」 |
| `ER-04` | 异常降级 | `--sync-only --no-open` 静默模式 | Mock 采集成功 + `spawnSync` 监控 | 正确更新 `snapshot-latest.json`、`sync-meta.json` 与 `diag-report.html`；**零次调用**浏览器拉起命令（`start`/`open`/`xdg-open`） |
| `ER-05` | 异常降级 | 损坏 JSON 容错 | `board-state.json` 或 `snapshot-prev.json` 写入非法 JSON 字符串 | 捕获解析异常并打印告警，自动回退为空状态 / `deltas: null`，服务与同步流程不崩溃 |

---

## 4. 测试替身与隔离策略

为确保自动化测试**零外网依赖、零真实计划任务污染、可重复执行**：

1. **外部数据源 Mock（依赖注入）**：在 `diag-dashboard.mjs` 中将 `wrangler` D1 查询、`curl.exe` GitHub API 请求及本地代理探测 `detectLocalProxy` 封装为可注入依赖（`deps` 参数），单测直接传入内存 Stub，不触达 Cloudflare D1 或 GitHub。
2. **定时器与系统时间隔离**：4h 整点调度与 30 分钟防归零测试通过注入 `nowFn` / `Date` 桩函数实现；前端 60s 轮询与 300ms 防抖使用 Vitest / Node Fake Timers 控制时间推进。
3. **文件系统隔离**：所有读写路径（`snapshot-latest.json`、`snapshot-prev.json`、`sync-meta.json`、`board-state.json`、`diag-report.html`）支持通过配置对象或环境变量覆盖，单测在 `os.tmpdir()` 下创建独立临时目录并在 `afterEach` 清理，严禁写入真实 `.local-private/` 数据。
4. **Windows 计划任务与浏览器启动隔离**：`--install-task` / `--uninstall-task` / `--task-status` 与 `--no-open` 通过注入 `execFn` 验证命令行参数与 UTF-8 编码设置，不在测试机注册真实计划任务或弹出浏览器窗口。
5. **HTTP 服务端口隔离**：集成测试固定监听 `127.0.0.1` + 端口 `0`（系统随机分配空闲端口），测试结束立即 `server.close()`，避免与本机 `47890` 冲突。

---

## 5. 已确认的边界口径（门禁 2 审核定稿）

1. **并发刷新互斥锁（`SPEC.md` 3.4）**：统一复用进行中的 Promise 并返回 `200`（响应体携带 `deduped: true`）；当已有 `scope=all` 进行中时，后续并发 `all` 或子 `scope` 请求均复用之；若单源进行中来了 `scope=all`，串行等待当前单源完成后再拉剩余源并正常返回 `200`。
2. **首次无 `snapshot-prev` 轮换（`SPEC.md` 3.3）**：严守满 30 分钟或 `scheduled` 触发才建立/轮换 `snapshot-prev`；首次运行后 30 分钟内手刷不提前建基准（`deltas` 保持 `null` 显示首次基线），避免产出全 0 伪基准。
3. **Worktree 与测试目录归属**：
   - 从主仓 `.local-private/` 仅拷贝 `diag-dashboard.mjs`、`diag-template.html`、`查看线上工单与日志.cmd` 到当前 worktree 的 `.local-private/` 进行改造（不拷贝密钥文件，不入库 `.local-private/`）；
   - 测试统一放在 `tests/dashboard-auto-sync/` 入库；当处于干净克隆无 `.local-private/` 环境时，通过 `node:test` 的 `{ skip: !HAS_LOCAL_PRIVATE }` 优雅跳过且退出码为 `0`，确保不破坏原有 `npm test`。

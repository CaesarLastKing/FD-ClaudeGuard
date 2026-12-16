# AGY 真实登录准入核验方案

## 目标

让 FD 使用本机已登录的 `agy.exe` 对当前锁定节点执行零配额真实登录准入核验，并同步核对 Mihomo 出口链路，在节点列表明确区分「匿名接口可达」与「真实账号准入可用」。

## 用户决定

- **状态归左、操作归右**：平台支持列仅做纯状态展示（绝不放按钮）；当前锁定行右侧操作列并排提供 `测节点` 与 `验 AGY` 两个分工按钮。
- **灰勾 vs 绿勾**：匿名探测可达只给灰色 `✓ AGY`（悬停气泡明确说明未做登录验证及其与绿勾的差别）；仅当本机 `agy.exe usage --json` 真实登录验证通过且 Mihomo 出口对账确认命中当前节点时点亮绿色 `✓ AGY`。
- **启动自检与持久化缓存**：应用启动时其余节点仍走匿名轮询，当前锁定节点自动跑 1 遍 AGY 真实登录验证；同节点同出口 30 分钟内复用持久化缓存（`~/.fd-claude-guard/agy-auth-cache.json`），避免频繁重启重复触发。

## 现行结论

- 本机实证：同一 `UnitedStates 02` 出口访问 `daily-cloudcode-pa.googleapis.com/v1internal:loadCodeAssist` 时，匿名请求返回 `401 CREDENTIALS_MISSING`，而本机已登录 CLI 走同节点返回 `403 LOCATION_NOT_ELIGIBLE`（`Detected location: CN`）。匿名探测无法替代真实登录准入判断。
- 零配额探测路径：改用 `agy.exe usage --json` 读取当前登录会话配额接口完成准入核验（**零对话配额消耗**、不发起模型补全），同步轮询 Mihomo `/connections` 对账策略链归因。
- 实测结论隔离：实测限区带地区码（如 `AGY 限区 · CN`），后续匿名重测绝不覆盖实测结论；历史通过节点切出或出口 IP 变更时，悬停气泡明确提示为历史记录或出口已变更，需切回当前锁定后点击 `验 AGY` 复核。

## 界面状态与按钮分工

### 1. 平台支持列（纯状态，不放任何按钮）

| 状态标识 | 视觉形态 | 语义与悬停气泡要点 |
| --- | --- | --- |
| 绿色 `✓ AGY` | `plat-ok` | 已通过本机 `agy.exe usage --json` 真实登录验证 + Mihomo 出口对账确认可用（标明核验相对时间；非当前节点或出口 IP 变更时提示复核） |
| 灰色 `✓ AGY` | `plat-gray-check` | 仅匿名探测接口可达（未经过本机 AGY 真实登录验证，不代表账号实际能用；明确说明与绿勾的差别） |
| `AGY 限区 · <CC>` | `guard-chip-fail` | 真实登录返回 `LOCATION_NOT_ELIGIBLE`（附 Google 识别地区码如 `CN`），匿名重测不覆盖 |
| `AGY 限区` | `guard-chip-warn` | 匿名探测触发 Google 送中跳转或 403/451，直接标限区且不消耗真实登录请求 |
| `AGY 未登录` | `guard-chip-neutral` | 本机 `agy.exe` 未登录或凭据已失效，引导在终端执行 `agy login` 后复测 |
| `AGY 出口未确认` | `guard-chip-warn` | 核验期间发生切节点，或 Mihomo 未捕获命中当前节点的出口归因证据 |
| `AGY 未安装` | `guard-chip-neutral` | 本机未检测到 `agy.exe`，仅影响 AGY 验真，不影响节点测速与 Claude 防护 |
| `AGY 待测` | `guard-chip-neutral` | 尚未探测或上次探测超时；核验进行中时展示 `验 AGY 中`（测节点进行中展示 `测节点中`） |

### 2. 操作列（当前锁定行右侧并排双按钮）

- **`测节点`**：原地仅测当前节点的延迟、出口 IP、Claude 连通性与 AGY 匿名可达（不带账号凭据，0 风控风险），不覆盖已有 AGY 实测限区结论。
- **`验 AGY`**：调用本机已登录 `agy.exe usage --json` + Mihomo `/connections` 出口对账（零对话配额消耗），验证通过即由灰勾点亮为绿勾 `✓ AGY`。
- **互斥禁用**：执行 `测节点`、`验 AGY`、批量深度体检或修复任务期间，双按钮与其余节点「切换锁定」同步禁用，防并发切点污染归因。

## 核验流程与启动缓存

1. **启动自动验证**：应用启动初始化后，其余节点沿用匿名轮询（展示灰勾 / 匿名限区 / 待测）；当前锁定节点自动执行 1 次 AGY 真实登录验证（静默不抢焦点）。
2. **30 分钟持久化缓存**：核验结果（节点名、出口 IP、状态、地区码、核验时间戳）落盘至 `~/.fd-claude-guard/agy-auth-cache.json`。同节点且出口 IP 未变化时，30 分钟内启动复用缓存防重复刷；用户手动点击 `验 AGY` 时强制穿透缓存重测。
3. **单飞任务与前置守卫**：读取 `Claude-Fixed` 当前锁定节点与 Mihomo 运行态；若 CLI 缺失、Mihomo 不可读、节点离线或正在切换节点，立即中止并返回明确原因，每次只允许运行一个核验任务。
4. **零配额调用与 Mihomo 出口对账**：以独立子进程执行 `agy.exe usage --json`（设有限超时、禁交互弹窗），同时在启动前至结束窗口持续采集 Mihomo `/connections`，关联 Google / AGY 关键目标域（如 `daily-cloudcode-pa.googleapis.com`、`aicode.googleapis.com`、`cloudcode-pa.googleapis.com`）与当前锁定策略链。
5. **脱敏留痕**：仅持久化节点名、脱敏出口 IP、状态码、地区码与核验时间，不接触也不落盘账号 Token/Cookie；凭据全程由本机 AGY CLI 自行管理。

## 判定合同与归因红线

| 上游实际结果（`agy.exe usage --json` + Mihomo 对账） | 下游状态与展示 |
| --- | --- |
| `agy.exe usage --json` 返回有效配额 JSON，且关键请求已归因命中当前锁定节点 | `verified_ok` → 绿色 `✓ AGY`（已通过真实登录验证） |
| CLI 返回明确 `LOCATION_NOT_ELIGIBLE`，且拒绝请求已归因命中当前锁定节点 | `verified_restricted` → `AGY 限区 · <CC>`（附 Google 地区码，匿名重测不覆盖） |
| 探测期间发生切节点，或未捕获命中当前锁定节点的 Mihomo 出口归因证据 | `exit_unconfirmed` → `AGY 出口未确认`（**红线：绝不写入通过或限区状态**） |
| CLI 明确要求登录、无会话或凭据失效（401 / 未登录错误） | `unauthenticated` → `AGY 未登录`（提示先在 AGY CLI 登录） |
| 本机未找到 `agy.exe` 可执行文件 | `cli_missing` → `AGY 未安装` |
| 仅匿名端点可达（含 `401 CREDENTIALS_MISSING`）且无有效实测缓存 | 匿名 `reachable` → 灰色 `✓ AGY`（悬停说明未做真实登录验证） |
| 匿名探针触发 Google 送中跳转或 403/451 | 匿名 `cn_redirect` / `restricted` → `AGY 限区` |
| 网络超时、子进程异常退出、非预期 403/429 或 JSON 无法解析 | `error` → 保留原态并弹 Toast 提示原因，不覆盖可信状态 |

> **归因红线**：任何出口证据缺失、探测窗口内节点漂移/切换、或无法关联当前锁定节点的请求，一律落入 `exit_unconfirmed`（`AGY 出口未确认`），严禁写入 `verified_ok` 或 `verified_restricted`。

## 交付与验收

- **合同与单测**：覆盖判定合同全分支、归因缺失/切点防污染负例、30 分钟缓存命中/失效与出口 IP 变更提示，以及前端灰勾/绿勾状态、操作列双按钮分工与并发禁用态。
- **真机验收**：在受限节点复现 `AGY 限区 · CN` 且验证匿名重测不覆盖；在可用节点验证 `agy.exe usage --json` 零对话配额消耗并通过 Mihomo 出口对账点亮绿色 `✓ AGY`。

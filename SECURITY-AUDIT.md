# FD ClaudeGuard 开源安全审计白皮书（SECURITY-AUDIT）

> 本文档面向安全审计人员与开源社区用户，以**客观、可验证、可逐行回溯源码**的原则，公开 FD ClaudeGuard（FD Claude 安全启动器）的全部外连域名白名单、提权与系统写操作清单、First-Write-Wins 可逆恢复机制，以及 `sessionKey` / Cookie 零落盘与对话正文零读取的源码核查指引。

---

## 一、全部外连域名白名单（Rust 后端 + 前端）

本软件的所有外部网络请求均受静态契约门禁 [`scripts/check-contracts.mjs`](./scripts/check-contracts.mjs)（17 维跨界静态安全守卫，含外连白名单、全量 80 IPC 反白名单主窗口隔离、全仓禁裸 `fs::write`、生产 CSP `frame-ancestors 'self'`、NSIS 词法校验与 PS 5.1 无引号注入守卫）强制约束：任何未登记在白名单中的 Rust 生产源码 `http://` / `https://` 目标域名，都会在 `npm run check:contracts` 阶段直接阻断构建。

### 1.1 Rust 后端生产代码外连白名单

| 域名 / 主机 | 协议与用途 | 触发条件 | 源码位置 |
|---|---|---|---|
| `127.0.0.1` / `localhost` | 本机 Clash Verge / Mihomo 混合代理与外部控制 API（只读或用户触发热重载） | 常驻检测 / 代理请求 | `src-tauri/src/mihomo/mod.rs:826,1687`、`src-tauri/src/preflight/mod.rs:326` |
| `claude.ai` | ① 无状态入口弹盾探测（`/login`，不带任何 Cookie）；② **仅在用户主动粘贴 `sessionKey` 点击「开始核验」时**经本机代理只读 `GET` 核验账号状态 | 预检无状态探测 / 用户手动核验 | `src-tauri/src/preflight/mod.rs:1855`、`src-tauri/src/mihomo/mod.rs:924`、`src-tauri/src/account_audit/cloud_probe.rs:23` |
| `api.anthropic.com` | 无状态只读探测 `/v1/models`（不带任何 Cookie/Token），检验当前出口节点是否被 Cloudflare 403 拉黑 | 启动预检 / 节点测速 | `src-tauri/src/preflight/mod.rs:1796`、`src-tauri/src/mihomo/mod.rs:869` |
| `status.anthropic.com` | 只读拉取官方故障状态摘要 `/api/v2/summary.json`，用于在控制台异常时提示「Claude官网异常」 | 预检轮询（可选降级） | `src-tauri/src/preflight/mod.rs:350` |
| `api.ipapi.is` / `ipinfo.io` / `ip-api.com` / `api.country.is` | 经本机代理探测当前出口落地 IP 的国家、ASN 与机房/共享/滥用评级（多源按序降级） | 预检 / 节点体检 | `src-tauri/src/preflight/mod.rs:1882,1942,1989,2037` |
| `cp.cloudflare.com` | 代理通路最小化连通探测（`generate_204`） | 代理探测 / 延迟测速 | `src-tauri/src/preflight/mod.rs:1392`、`src-tauri/src/mihomo/mod.rs:1059` |
| `cloudflare.com` / `[2606:4700:4700::1111]` | 经本机代理只读请求无状态 `/cdn-cgi/trace`，用于单节点连续 3 次采样检测动态多 IP 池与远程 IPv6 逃逸（不带任何 Cookie/账号信息） | 仅在用户锁定/单行重测主力节点时 | `src-tauri/src/mihomo/mod.rs:1130,1162` |
| `1.1.1.1` / `8.8.8.8` | 写入 Clash Fake-IP DoH 上游配置（`https://1.1.1.1/dns-query` 等）与 DNS 防泄漏对照 | 仅写入本地 Clash 覆写配置 | `src-tauri/src/preflight/mod.rs:6775-6776`、`src-tauri/src/rollback/mod.rs:910-911` |
| `www.google.com` / `www.youtube.com` / `aistudio.google.com` / `generativelanguage.googleapis.com` / `daily-cloudcode-pa.sandbox.googleapis.com` | 节点页无状态只读探测 Gemini / Google 服务地区可用性（含流式有界只读提取公开页 `INNERTUBE_CONTEXT_GL` 检测跨区分流，不带任何用户凭据）；另外仅在用户手动点击「验 AGY」且官方 `agy.exe usage --json` 配额与 Mihomo `/connections` 出口对账通过后，才会在本地独立沙盒目录触发 1 次事前最小推理验真（`agy.exe -p --output-format json`，传入固定无隐私提示词 `"Reply OK only."` 及 `--effort low --print-timeout 18s --no-server --disable-slash-commands`；老版本不支持 `--effort` 时仅去该参数重试 1 次），不读取或落盘任何账号 Token，启动静默模式零推理调用 | 用户手动执行节点测速 / AGY 核验 | `src-tauri/src/mihomo/mod.rs`、`src-tauri/src/mihomo/agy_probe.rs`、`src-tauri/src/mihomo/agy_auth_verify.rs`、`src-tauri/src/mihomo/agy_infer_probe.rs` |
| `api.openai.com` / `chatgpt.com` | 节点页无状态只读探测 ChatGPT / Codex / OpenAI API 入口可用性、VPN 拦截与地区支持度（零 Authorization / 零 Cookie / 零重定向） | 用户手动执行节点三平台测速 | `src-tauri/src/mihomo/gpt_probe.rs` |
| `www.baidu.com` / `connect.rom.miui.com` | 「一键网络急救（提权）」后验证宿主本机网络恢复连通性 | 仅用户手动点击网络急救时 | `src-tauri/src/rollback/mod.rs:2592-2593` |
| `github.com` / `api.github.com` | ① `tauri-plugin-updater` 检查并下载经 Ed25519 公钥验签（Key ID `524DD4CBF003E3FD`）的正式发行版（含 GitHub Releases API 校验）；② 外部链接白名单 | 更新检查 / 用户手动打开仓库 | `src-tauri/tauri.conf.json`、`src-tauri/src/updater/mod.rs`、`src-tauri/src/lib.rs` |
| `x.com` | 外部链接安全打开白名单（作者公开主页） | 仅用户主动点击外链 | `src-tauri/src/lib.rs` |
| `apps.microsoft.com` | 外部链接安全打开白名单（Microsoft Store 官方 Claude Desktop 下载页，未装商店的精简系统回退 `claude.ai/download`） | 仅用户主动点击「商店下载」 | `src-tauri/src/lib.rs` |
| `diag.rookiebird.org` | 脱敏诊断日志、极简匿名活跃心跳与排障单号接收服务（详见下方 1.3 节完整边界说明） | **默认开启（设置页随时一键关闭），或用户手动点击「提交排障」/祈愿投票时** | `src-tauri/src/telemetry/mod.rs` |

> **NTP 对时说明**：时间偏差检测使用纯 UDP 123 只读查询 `time.cloudflare.com:123`、`pool.ntp.org:123`、`time.windows.com:123`（`src-tauri/src/preflight/mod.rs:4044`），不含任何本机身份字段。

### 1.2 前端生产代码外连白名单

前端不直接发起业务敏感外网请求，仅包含跳转外链与文档提示：
- `https://status.anthropic.com`：控制台「Claude官网异常 ↗」外链（`src/pages/ConsolePage.tsx`）
- `https://github.com/CaesarLastKing/FD-ClaudeGuard`（含 `/issues`、`/releases`、`/blob/main/SECURITY-AUDIT.md`）：设置页仓库、反馈与本审计白皮书外链（`src/lib/protocol.ts:45-49`）
- `https://x.com/Caesar_LastKing`：作者主页外链（`src/lib/protocol.ts:44`）
- `https://claude.ai`：账户审计 F12 复制 Cookie 指引展示文案（非请求）

### 1.3 `diag.rookiebird.org` 透明边界与关闭方式

- **服务架构与源码可查**：后端为本仓库开源的 Cloudflare Worker + D1 服务，完整服务端代码位于仓库 [`diag-worker/`](./diag-worker/) 目录。留存策略公开透明：客户端本地运行日志保留 **30 天** 自动滚动清理；云端故障诊断工单、L2 遥测事件、匿名日活明细、总装机计数与功能祈愿池投票均 **长期留存不自动删除**（云端定时任务仅清理过期限流桶）。
- **触发条件与默认策略**：
  1. **主动排障工单（`POST /api/v1/feedback/report`）**：仅在用户手动点击「提交脱敏排障报告」后发送，返回脱敏工单号；
  2. **高危日志静默遥测与极简匿名活跃心跳共用设置页同一开关（「允许自动上传脱敏诊断日志」，默认开启、随时可一键关闭）**：
     - **高危故障遥测与一次性恢复配对回执（`POST /api/v1/telemetry/batch`）**：
       - **故障事件与 60 秒黑匣子尾迹（`diagTrail` + `runtimeSnap`）**：仅在发生真实工具故障（4 层热熔断、防裸奔拦截、修复实测失败、节点锁恢复失败、必检项连续 `>=2` 次非离线失败）或 Claude 高危实锤报错（`level == "fail"`）时低频上报强脱敏摘要（单机每日硬上限 10 条 / 3 批、7 天去重）；工具故障事件仅附带故障前 60 秒内最近 10 条运行日志的严格白名单字段 `{ ts, level, module, event, reason, durationMs, msg }`（单条 `msg <= 120` 字符且私有节点名掩码为 `[NODE:CC#hash]`）与精简运行快照 `{ osArch, elevated, clashOnline, clashPort, clashVersion, region, mustPassed, mustTotal }`，单条事件 JSON 硬控 `<= 3072` 字节，绝不采集对话正文、代码、凭据或普通 `warn`；
       - **一次性故障恢复配对回执（`fix_incident_resolved`）**：当上述已上报的工具故障项随后通过自动修复（`auto_fix`）、一键修复（`one_click_fix`）、手动复检（`manual_preflight`）、后台自动巡检（`background_preflight`）或软件版本升级（严格 SemVer `version_upgrade`）恢复为通过状态时，基于本地 `~/.fd-claude-guard/pending-incidents.json`（上限 20 条、7 天自动过期）发送一条幂等恢复回执 `{ incidentId, failedClientEventId, failedEventType, resolvedBy, firstFailedVersion, lastFailedVersion, resolvedVersion, attempts, elapsedSecs }`（独立每日上限 10 条 / 5 批，送达后按 `incidentId` 精确从本地销账移除），用于验证发版修复真实生效；
     - **极简匿名活跃心跳（`POST /api/v1/heartbeat`）**：仅在启动 / 每 30 分钟 / 退出时发送极简计数载荷（8 位随机 FNV-1a 匿名安装哈希 `install_id_hash`、`app_version`、`os_arch`、`event`、当日 `guard_minutes` / `claude_minutes`），服务端对来源 IP 执行不可逆网段脱敏（IPv4 抹去末段为 `x.x.x.*`、IPv6 仅保留前三组前缀）且不关联任何账号、邮箱、聊天记录或节点信息；
     - 用户在「系统设置 → 诊断日志与隐私」关闭该开关后，上述故障遥测、本地事故挂起记账、恢复回执与活跃心跳将同时彻底停止（零记账、零外发）；
  3. **功能祈愿池投票（`POST /api/v1/wishlist`）**：仅在用户于 AI 工具箱内主动点击祈愿提交时发送所选功能与自定义心愿（长期留存用于需求排期，来源 IP 经同源不可逆网段脱敏后入库）。
- **强脱敏规则**：发送前经 [`src-tauri/src/maintenance/mod.rs:116-175`](./src-tauri/src/maintenance/mod.rs) 与 [`src-tauri/src/telemetry/mod.rs`](./src-tauri/src/telemetry/mod.rs) 执行二次正则强脱敏，自动抹除 JWT、`sk-ant-*`、`sk-*`、`sessionKey` / `oauth_token` / `cookie` / `cf_clearance`、代理账密、Windows 用户名路径、IPv4/IPv6 与订阅 Token。
- **彻底禁发或自托管覆盖**：除在 UI 关闭开关外，启动前设置环境变量 `FD_TELEMETRY_API_URL=off`（或 `none` / `disabled`）可在代码层彻底阻断一切请求（含心跳），或将其指向自托管 Worker 地址（`src-tauri/src/telemetry/mod.rs:73-86`）。

---

## 二、全部提权与系统写操作清单（可逆基线保障）

本软件严格遵守 **First-Write-Wins（首次改写前自动落盘基线快照）** 原则：所有系统级或第三方配置改写均先捕获首次基线至 `%USERPROFILE%\.fd-claude-guard\system-baseline.json`，并可在「系统设置 → 清理恢复」中精准撤回。

| 写入目标 / 操作 | 是否需要 UAC 提权 | 源码位置 | 首次基线捕获与撤回方式 |
|---|---|---|---|
| **Windows Defender 防火墙熔断规则**（`FDClaudeGuard_KillSwitch_*`） | 是（4 层热熔断断网兜底 / 防火墙助推计划任务） | `src-tauri/src/killswitch/mod.rs:1085-1155`（注册提权助推任务）、`src-tauri/src/killswitch/mod.rs`（写入/清理规则） | 规则仅带固定前缀 `FDClaudeGuard_KillSwitch_`（卸载脚本同步清理历史 `FDGuard_Block_Claude_Out`），解除熔断或「系统设置 → 清理恢复 → 一键网络急救（提权）」可全量精准清除，绝不改动系统其他防火墙策略。 |
| **物理网卡 DNS 修复与急救还原**（`Set-DnsClientServerAddress`） | 是（仅修复死 DNS / 网络急救） | `src-tauri/src/preflight/mod.rs:2588`、`src-tauri/src/rollback/mod.rs:2284` | 仅针对命中死回环 DNS 的物理网卡按 `InterfaceIndex` 精准恢复自动获取 DNS，严禁依赖中文网卡名。 |
| **IPv6 防泄漏禁用**（`Disable-NetAdapterBinding ms_tcpip6` 与 `Tcpip6\Parameters\DisabledComponents`） | 是（仅用户点击修复 IPv6 时） | `src-tauri/src/preflight/mod.rs:4974-4978` | 改写前调用 `capture_ipv6_baseline_if_needed()`（`src-tauri/src/rollback/mod.rs:563`）记录原网卡绑定状态与注册表值；清理恢复页可一键精准还原。 |
| **Windows 定位服务开关**（隐私防暴露） | 否 / 当前用户注册表 | `src-tauri/src/preflight/mod.rs:2848` | 改写前调用 `capture_location_baseline_if_needed()`（`src-tauri/src/rollback/mod.rs:618`）记录原值，可精准还原。 |
| **Chrome / Edge WebRTC 防直连 UDP 策略** | 否 / HKCU 策略键 | `src-tauri/src/preflight/mod.rs:4243` | 改写前调用 `capture_webrtc_baseline_if_needed()`（`src-tauri/src/rollback/mod.rs:663`）记录原策略值，可精准还原。 |
| **系统时间同步**（`w32tm /resync /force`） | 是（仅用户点击校准时间时） | `src-tauri/src/preflight/mod.rs:5020` | 仅触发 Windows 原生 `w32time` 同步，无持久化配置修改。 |
| **Clash Verge 全局脚本与覆写规则**（`Script.js` / `profiles.yaml`） | 否（用户目录） | `src-tauri/src/preflight/mod.rs:6008,6956,7046,7125` | 改写前调用 `capture_clash_rules_baseline_if_needed()`（`src-tauri/src/rollback/mod.rs:859`）保留首次原文件快照，支持一键撤回；**严禁 `taskkill /F` 强杀 `clash-verge.exe`**（已受 `check-contracts.mjs` 第 8 维门禁强制锁定）。 |
| **Claude Code CLI `settings.json` 降噪变量与 `statusLine` 实时额度桥接** | 否（`~/.claude/settings.json`） | `src-tauri/src/account_audit/mod.rs:2856,2910`、`src-tauri/src/account_audit/statusline_bridge.rs:395` | 改写前调用 `capture_claude_settings_env_baseline_if_needed()`（`rollback/mod.rs:1005`）与 `capture_claude_statusline_baseline_if_needed()`（`rollback/mod.rs:1034`）；且自动链式透传用户原有 `statusLine`，支持一键精准还原。 |
| **系统环境变量冲突清理**（非官方 `ANTHROPIC_BASE_URL` 等） | 否（HKCU 环境变量） | `src-tauri/src/preflight/mod.rs:2629`、`src-tauri/src/account_audit/mod.rs:2994` | 改写前调用 `capture_sys_env_baseline_if_needed()`（`rollback/mod.rs:706`）备份原键值，可一键撤回。 |
| **开机自启计划任务**（`schtasks`） | 否（当前用户登录触发，安装包锁死 `Program Files` 受保护目录） | `src-tauri/src/startup_audit/mod.rs`、`src-tauri/nsis/hooks.nsh` | 启用前强制校验程序位于受系统 ACL 保护的 `Program Files` 目录（NSIS 安装器禁止自定义安装路径），防止 `/RL HIGHEST` 低权限目录提权；设置页开关或清理恢复页可随时删除并实证校验任务已卸载。 |

> **统一提权执行器与写盘审计**：全仓关键配置落盘 100% 经 `atomic_write_text_safe`（`src-tauri/src/config/mod.rs`）执行符号链接 / Windows NTFS Junction 重解析点校验 + 随机后缀 `create_new(true)` 独占创建 + Win32 `MoveFileExW` 真原子替换（生产源码 0 处裸 `fs::write`）；所有提权 PowerShell 经 `run_ps_elevated_checked` 采用 `-EncodedCommand`、UTF-8 编码头与 Base64 传参；全量 80 个 Tauri IPC 采用反白名单默认受控（52 个主窗口写控/外连命令强隔离，含 `check_app_update` 更新外连），全部写操作/外连/控制命令均受 `ensure_main_window_caller` 主窗口权限隔离；前端日志入口 `log_frontend_event` 内置单周期限流（60 条/10s）与单条 4096 字节截断防护。
> **交易所策略组跨组提示**：`Claude-Fixed` 严格隔离且不触碰 `Binance-Proxy` 等独立交易所策略组；人机盾（`challenges.cloudflare.com`）与 Stripe 支付（`stripe.com` / `stripe.network`）已内置常驻锁定至 `Claude-Fixed`（不可关闭），若浏览器或 `Binance.exe` 触发的第三方验证码遇地区限制，建议为交易所使用独立浏览器环境或单独配置分流规则。

---

## 三、敏感凭据零落盘与对话正文零读取核查指引

欢迎审计人员直接检查以下关键源码位置：

### 3.1 `sessionKey` / Cookie 仅驻内存、用完即清零、严禁裸连
1. **严格强制走代理（防裸连泄漏本机真实 IP）**：
   - `src-tauri/src/account_audit/cloud_probe.rs`：强制校验 `validated_proxy`，若代理缺失且非回环单测地址直接拒绝发包（受 `scripts/check-contracts.mjs` 第 7 维 `AntiNakedSk` 静态门禁锁定）。
   - `src-tauri/src/account_audit/mod.rs`（`run_desktop_cloud_verify`）：无可用本地代理端口时直接中断并返回提示。
2. **仅发送 HTTP `GET` 只读请求**：
   - `src-tauri/src/account_audit/cloud_probe.rs:1-10` 注释及全部探针实现仅使用 `GET`，严禁调用任何写入、修改、吊销或刷新 KYC 接口。
3. **明文用完即焚（原地内存覆零）**：
   - `src-tauri/src/account_audit/cloud_probe.rs:1146,1158,1194,1218,1285` 在每次请求返回或出错分支均显式调用 `zeroize_string(&mut sk)`（定义见第 `1322` 行），确保 `sessionKey` 不落盘、不写入 `account-audit-cache.json`、不打印进日志。
   - 60 秒内存冷却锁仅存储不可逆短时 SHA-256 指纹，不存储明文 `sk`。
4. **本地缓存完全脱敏**：
   - `%LOCALAPPDATA%\FDClaudeGuard\account-audit-cache.json` 仅保存脱敏邮箱（如 `jaso***11@gmail.com`）、组织 8 位前缀、套餐名称、属地代码、数值型 5h/7d 额度百分比与安全参考分。

### 3.2 绝不读取、收集或上传用户对话正文
1. **本地离线节律扫描边界**：
   - [`src-tauri/src/account_audit/local_scan.rs`](./src-tauri/src/account_audit/local_scan.rs) 扫描 `~/.claude/projects/**/*.jsonl` 及桌面端会话索引时，**仅解析时间戳、消息角色计数（用于跨夜机刷节律统计）与子代理占比统计**，不提取、不缓存、不展示也不上传任何对话正文或代码内容。
2. **桌面端日志消歧边界**：
   - 仅读取客户端运行技术日志中的 HTTP 状态码（如 `403` / `429`）、断连标识与错误码关键字用于 7 类 403 消歧与防封提示；所有展示与导出的日志片段均强制经过脱敏管线处理。
3. **AGY 推理限区哨兵边界**：
   - [`src-tauri/src/mihomo/agy_infer_guard.rs`](./src-tauri/src/mihomo/agy_infer_guard.rs) 仅每 15s 增量读取 `%APPDATA%\orca\agy-sessions\*\log\acp-server-*.log` 尾部（冷启动预热至 EOF、单次 ≤256KB），仅匹配 `FAILED_PRECONDITION (400)` / `LOCATION_NOT_ELIGIBLE` 限区错误码与时间戳，不读取、不缓存也不上传任何对话正文；捕获 400 命中时向本地日志记录 `sourceFile` 日志文件名并弹出原生桌面告警，仅将脱敏出口 IP、节点名与浓缩原因码落盘至 `~/.fd-claude-guard/agy-infer-restricted.json`（72h 过期采用读时过滤、写盘惰性裁剪）。

---

## 四、如何自行复现安全核验

在仓库根目录执行以下命令即可复现静态安全契约与代码校验：

```bash
# 运行 17 维跨界静态契约检查（含 Rust 外连域名白名单、全量 IPC 反白名单隔离、防裸连 sk、禁强杀 clash-verge、原子写、生产 CSP 与 UTF-8 门禁）
npm run check:contracts
```

如发现任何未登记的外连域名、潜在凭据泄露或越权写操作，欢迎通过 GitHub Issues 提交安全反馈。

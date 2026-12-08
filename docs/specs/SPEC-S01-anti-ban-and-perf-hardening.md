# SPEC-S01：防 IP 泄漏、防封对抗加固与内核态 CPU 降耗全链路开发规格

> **目标**：根治 `v0.4.34` 红队审查实锤的 16 项防 IP 泄漏、主动探针反噬、跨号指纹连坐、60 天回滚覆盖与遥测脱敏漏洞，同时一次性拔除常驻 `87.3%` 内核态 CPU 消耗的 4 处高频系统调用热点。  
> **用户决定（2026-12-07 已全部拍板锁定）**：  
> 1. **CLI `statusLine` 桥接**：改为默认不静默自动注入（显式 Opt-In 开启），开启时强制联动写入 4 项官方遥测降噪变量并做桥接名去特征化；  
> 2. **运行态 90s 轻量出口漂移快检**：Claude 运行时每 90s 经代理请求锁定于 `Claude-Fixed` 的 `claude.ai/cdn-cgi/trace`，漂移入禁区 0ms 直接热熔断；24h 冷静期内同国静默换 IP 弹高优先级桌面强告警（不强杀打断正在进行的正常对话）；  
> 3. **Clash `config.tun` 路由硬化**：默认强制 `strict-route: true`、保障 `dns-hijack`、清洗公网 `route-exclude-address` / `exclude-package`，预留「企业双 VPN 内网兼容豁免」开关（默认关）；  
> 4. **防连坐清理拆分**：个人 MCP/Skills 配置默认保留；含旧账号 UUID 的会话轨迹（CLI `projects/`、`history.jsonl`、`.claude.json` 内 `projects` 与桌面端 `Claude-Data` 会话目录）在检出封号/Portal 受限或换号清理时默认勾选清理；  
> 5. **内核态 CPU 性能问题**：采纳「4 合 1 根治方案」随本版一并落地；开发与测试全程 **100% 隔离沙盒执行，零干扰本机正在运行的 Claude**。  
> **当前阶段**：`已完成全量门禁、本机真机只读性能验证与三轮零记忆红队终审收敛（0 P0 + 0 P1）`  
> **最后更新**：2026-12-08

---

## 1. 明确不做与最高保护边界（严禁误伤）
- **开发期本机零干扰铁律**：严禁在开发/测试阶段启动新编译主程序接管宿主机、严禁强杀宿主机正在运行的 Claude 或 `clash-verge.exe`、严禁读写宿主机真实防火墙、`~/.claude` 或 `%LOCALAPPDATA%\Claude`。
- **严禁误杀无关 Node 开发环境**：识别 `node.exe` / `bun.exe` 承载的 npm 版 Claude Code CLI 时，**严禁按 `program=...\node.exe` 写入防火墙规则或按进程名盲杀**（否则会杀死 Vite、MCP Server、VS Code 插件与其他 CLI）；仅允许经 Win32 PEB 命令行精确匹配 `@anthropic-ai/claude-code` / `claude-code/cli.js` 后按特定 `(pid, create_time)` 计数与定向处置。
- **严禁保留或退化既有 6 大防线**：保留方案 A+ `<1ms` Mihomo 句柄退出守望、Fake-IP/Sniffer 清洗、14 维静态契约门禁、`GetSystemDirectoryW` 绝对路径锁死、全链路反 Junction 重解析点与 `sessionKey` 内存覆零。

---

## 2. 备选方案对比与已拍板架构取舍（先列缺点与隐性代价）

| 专题 | 候选方案 | 缺点 / 隐性代价 / 不适用场景 | 拍板结论 |
| :--- | :--- | :--- | :---: |
| **内核态 CPU 降耗** | 仅删 `lib.rs` 300ms 拍前置快照 | `discover_endpoint()` 每 300ms 仍扫 `\\.\pipe\` 并发 `/version`；1s 连接流仍每秒拷 4 张内核 Socket 表；`SYSTEM` 内核仍 250ms 扫全机进程，仅能降耗 ~35%。 | `已否决（不彻底）` |
| **内核态 CPU 降耗** | **4 合 1 收口**（端点缓存复用 + 端口表懒加载 + `SYSTEM` PID `O(1)` 探活 + 220ms 共享进程快照） | 需在 `/configs` 报错或 `clash_exit_event` 时立即失效端点缓存回退慢查，增加少量状态同步代码。 | **`已采纳`** |
| **网络防逃逸兜底** | 熔断期封禁 Cloudflare 泛 IP 段 | 会误封 Clash 节点中转入口及用户浏览器全部正常网站，破坏面过大。 | `已否决` |
| **网络防逃逸兜底** | **`program=` + Anthropic 自有直属 CIDR（`160.79.104.0/23`, `2607:6bc0::/48`）双层出站锁 + Clash `IP-CIDR` 置顶** | 正常走代理时目的 IP 为机场入口不受影响；一旦 TUN 崩溃回退物理网卡直连，内核直接拦截 `node.exe` / 浏览器 / Cowork VM 直连包。 | **`已采纳`** |
| **`cloud_probe` 抗反噬** | 保持 6 进程 `curl.exe` 并发裸 `sk` | Schannel JA4 != Chrome UA + 6 次新 TLS 握手极易撞 CF Bot 低分与“导出 Cookie 查号池”风控标记。 | `已否决` |
| **`cloud_probe` 抗反噬** | **保留 `Copy as cURL` 真实头与伴生 Cookie + 单 `curl.exe` 多 URL 复用同一 HTTP/2 连接串行微抖动 + 禁二次确认重发** | 单次手动核验耗时从 `~0.8s` 增至 `~2.0s`（换取大幅降低风控反噬权重，完全值得）。 | **`已采纳`** |

---

## 3. 分阶段实施规格清单

### Phase 1A：内核态 CPU 降耗（`PERF-01`）与全形态进程精准识别（`NET-01` / `BAN-03`）
- [x] **PERF-01a（300ms 哨兵零快照复用）**：`lib.rs` 维护 `cached_mihomo_ep: Option<MihomoEndpoint>`；当 `was_online && !clash_exit_event` 且缓存存在时，直接调用 `fetch_configs(ep)`（跳过前置 `has_live_mihomo_kernel_process`、`discover_mihomo_pipes` 与 `discover_endpoint` 的 `/version`）；仅当 `clash_exit_event == true` 或 `fetch_configs` 失败时，立即清缓存并核验内核存活以保持 `0ms` 秒断。
- [x] **PERF-01b（1s 连接流端口表懒加载）**：`killswitch/mod.rs` 的 `get_live_claude_connections_on` 先检测原始 JSON 是否存在缺少 `metadata.process` 的候选连接；若 Mihomo `strict` 模式已填满 `process`，完全跳过 `build_local_port_process_map()`。
- [x] **PERF-01c（`SYSTEM` 内核 `O(1)` 探活 & 220ms 共享进程快照）**：`process/mod.rs` 对 `OpenProcess(SYNCHRONIZE)` 返回 `ERROR_ACCESS_DENIED` 的内核 PID，改用 `OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION)` + `GetExitCodeProcess` 在 250ms 周期做 `O(1)` 存活检查（每 2000ms 才全量快照刷新新 PID）；`snapshot_all_processes_win32` 提供 220ms 短 TTL 共享缓存（强杀/熔断路径传 `force_fresh = true`）。
- [x] **PROC-01（Win32 PEB 命令行识别 `node.exe` / `bun.exe` CLI）**：在 `process/mod.rs` 实现基于 `NtQueryInformationProcess(ProcessCommandLineInformation)` + `(pid, create_time)` 缓存的解释器 CLI 识别（精确匹配 `@anthropic-ai/claude-code`、`@anthropic-ai\claude-code`、`\claude-code\cli.js` 等），纳入 `list_claude_processes`、清理/回滚前 0 进程检查及按 PID `TerminateProcess`（绝不写 `program=node.exe` 防火墙）；补扫 `.vscode` / `.cursor` 扩展内置 `native-binary/claude.exe`；为 `cli-spawn-host.exe` 增加路径特征校验防同名误杀。

### Phase 1B：网络数据面防 IP 泄漏纵深加固（`NET-01 ~ NET-05` + `SYS-01`）
- [x] **FW-01（双层快写防火墙 + MSIX 实时路径合并 + 0ms 前置 `Kill-Hold`）**：`BlockOut` 与 `WakeWindow` 激活时同步注入 Anthropic 直属段 `160.79.104.0/23` 与 `2607:6bc0::/48` 出站阻断规则（统一 `FDClaudeGuard_KillSwitch_*` 前缀，随解封/急救 100% 清除）；`resolve_claude_firewall_targets_fast_no_ps` 即使命中缓存也无条件合并当前运行进程的真实镜像路径；热熔断触发前第 `0ms` 先激活 `acquire_killswitch_tx_once`；运行中 `sys_ipv6` 实测公网 IPv6 直连可达（`ipv6_reachable`）提升为高危阻断。
- [x] **WAKE-01（S0 现代待机 + 物理切网 / 关 TUN 无损预阻断）**：`process/mod.rs` 注册 `PowerRegisterSuspendResumeNotification` 捕获 Win11 S0 待机在睡前立墙；物理默认网关切换（`NotifyIpInterfaceChange`）或 `tun_disabled` 复核窗期间，当 Claude 活跃时先挂 `WakeWindow` 临时防火墙锁缓冲（不误杀对话），待路由/出口/IPv6 探活通过后自动拆墙。
- [x] **TUN-01（Clash `config.tun` 硬化 + DoH/ECH & WebRTC 防穿透）**：`clash-scripts/claude-verge-override.js` 与 `preflight/mod.rs` 1:1 同步硬化 `config.tun`（默认 `strict-route: true`、支持 `allow_tun_route_exclude` 企业双 VPN 兼容豁免、确保 `dns-hijack` 含 `any:53` 与 `tcp://any:53`、清洗非私网 `route-exclude-address` / `inet4-route-exclude-address` / `exclude-package`、`dns.respect-rules` 补齐 `proxy-server-nameserver`）；`CLAUDE_RULES` 置顶增补 Anthropic `IP-CIDR` / `IP-CIDR6` 与公共 STUN 端口管控；`opaque_ruleset_may_hijack_domain` 改 Fail-Closed 白名单；扩充 Firefox / Thorium / Waterfox / Floorp / Dia / Comet WebRTC 检测与 `opt_webrtc` 未受控浏览器 `Warn` 诚实分级。
- [x] **DRIFT-01（90s 轻量出口漂移快检 + `is_cross_country_glitch` 修复 + 500ms 外部启动即时复检）**：修复 `is_cross_country_glitch`（连续 2 次异国即判真漂移并作废 72h 节点缓存）；Claude 运行时每 90s 经代理请求 `cloudflare.com/cdn-cgi/trace`（落入禁区 0ms 熔断，24h 冷静期同国换 IP 弹高优强告警）；500ms 雷达检测到外部新启动 Claude 且上次体检 `>20s` 时异步触发无缓存快速复检。

### Phase 2：去探针反噬、去工具 IOC 指纹与外科级防连坐重置（`BAN-01 ~ BAN-06`）
- [x] **ANTI-IOC-01**：`fetch_anthropic_official_status` 在 `clash_online == false` 时直接跳过不直连，移除 `"FD-Claude-Guard/0.1"` UA；移除首次启动静默注入 `statusLine`，改为用户显式开启，且开启时强制联动写入 4 项官方遥测降噪变量、去特征化桥接调用并放宽链式脚本超时不强杀用户原脚本。
- [x] **PROBE-01**：`cloud_probe.rs` 解析 `Copy as cURL` 时白名单保留真实 `User-Agent`、`sec-ch-ua*`、`Accept-Language` 与同域安全伴生 Cookie（`cf_clearance`/`__cf_bm`/`_cfuvid`/`anthropic-device-id`/`lastActiveOrg`）并补齐 `Sec-Fetch-*`；废除 6 进程并发新握手，改为单线程温和间隔串行请求与 CF 早停短路；二次确认绑主号 90s 内直接复用脱敏快照禁重发；CF 403 撞盾保留 25s 退避冷却；`handle_external_check_sk` 强制接入禁区路由校验；前端显著提示高敏期优先零网络本地审计。
- [x] **CLEAN-01**：拆分 `CLEAN_CAT_MCP_SESSIONS`（个人 MCP/Skills 默认保留）与 `CLEAN_CAT_ACCOUNT_SESSIONS`（CLI `projects/`、`history.jsonl`、`todos/`、`plans/`、`shell-snapshots/`、`ide/`、`.claude.json` 内 `projects` 与桌面端 `Claude-Data` 会话目录，默认勾选清理并打包备份）；补齐 Win32 `CredEnumerateW`/`CredDeleteW` 清洗 Windows Vault Claude OAuth 凭据；清理统一停 `Cowork` 并覆盖 MSIX `AC\INetCookies`、`AC\INetCache`；单项清 CLI 补清 `telemetry/`；封号态备份写入 `contaminated` 标记并在还原时拦截阻断；升级 `CleanConfirmModal.tsx` 浏览器独立 Profile 防 `ant-did`/`__stripe_mid` 连坐红线提示。
- [x] **AUDIT-01**：`evaluate_geo_consistency` 与 `score.rs` 对禁区出口一票熔断封顶 `≤45` 分，合法同洲异国扣 `-8` 分；扩充 200+ 个 Cloudflare IATA 机场码；`CloudOnly` 封顶 `≤82` 分；本地封号锁存记入 `org_prefix8` 脱敏缓存防删日志失忆；识别 `"China Standard Time"` (`Asia/Shanghai`) 在体检详情与审计分（`-5` 分提示）中诚实说明 JS 时区暴露风险（不阻断启动）；`local_scan` 补齐活跃项目 `.claude/settings(.local).json`、`ProgramData\ClaudeCode\managed-settings.json`、PowerShell `$PROFILE`、VS Code/Cursor/Windsurf `settings.json` 与 `apiKeyHelper` / `ANTHROPIC_AUTH_TOKEN` 只读扫描。

### Phase 3：安全可逆回滚、降权环境刷新、双端零逃逸脱敏与 UI 修复（`SYS-02 ~ SYS-05`）
- [x] **ROLLBACK-01**：`Script.js` 撤回前自动保存 `.pre-rollback-{ts}.bak` 并优先按 `FD-CLAUDE-GUARD` 标记块外科剥离保留用户自定义代码；`Google-Fixed` 撤回按当前存活 `proxies` 过滤死节点防 Mihomo 400 死锁；`sys_env` 撤回增加 CAS 校验且严禁写回非官方危险 `ANTHROPIC_BASE_URL`。
- [x] **ENV-01**：补扫 `HKCU\Volatile Environment`；`launch_claude_desktop_unelevated` 拉起前对 `GetShellWindow()` 定向同步发送 `WM_SETTINGCHANGE("Environment")`；`safe_launch_claude` 增加 10s 启动互斥窗口防止后台 `spawn_deep_node_audit_task` 并发切节点串 IP。
- [x] **PRIVACY-01 & UI-01**：`diag.rookiebird.org` 心跳/遥测在本地代理在线时优先走代理；客户端与 `diag-worker` 同步补齐 URL 编码凭据（`%3D`/`%26`/`%40`）、2 段截断 JWT、节点名摘要化（`[NODE:CC#hash]`）、`RE_IPV6` `(?i)(^|[^0-9a-f:])` 边界、`172.16.0.0/12` 内网保留及动态 `CLAUDE_CONFIG_DIR` 前缀脱敏；修复 `ConsolePage.tsx` 在 `bgClaudeProcs > 0 && snapshot.nodeDown` 时安全退出按钮可达性，以及 `nodeDriftWarn` 顶栏黄灯胶囊同步。

---

## 4. 硬性验收标准（Done 的定义）
1. **本机零干扰铁律**：开发、编译与测试全过程不运行目标二进制接管宿主机、不触碰宿主机正在运行的 Claude / Clash / 防火墙 / 真实配置目录。
2. **全量自动化门禁 0 警告全绿**：
   - `cargo test --manifest-path src-tauri/Cargo.toml` & `cargo clippy --manifest-path src-tauri/Cargo.toml --all-targets -- -D warnings`
   - `cargo test --manifest-path src-tauri/quota-bridge/Cargo.toml` & `cargo clippy --manifest-path src-tauri/quota-bridge/Cargo.toml --all-targets -- -D warnings`
   - `npm run build` & `npm test` & `node --test tests/dashboard-auto-sync/*.test.mjs`
   - `npm run check:contracts`（含新增脱敏、规则对称与安全负例断言）& `npm run check:docs` & `node --check diag-worker/src/index.js`
3. **专项新增单测 100% 覆盖**：每项修复（4 合 1 CPU 短路/懒加载、`node.exe` CLI 命令行识别与防误杀、`config.tun` 硬化、`cloud_probe` 单连接复用与 cURL 头保留、防连坐拆分与 WinCred、`Script.js` 标记块安全撤回、双端 URL 编码/截断 JWT/IPv6 脱敏、前端 `nodeDown` 退出按钮）均具备独立正负例回归单测。
4. **三战区零记忆红队终审收敛**：全部代码落盘后，重新派发三战区全新零记忆只读红队子代理复审，实证 **`0 P0 + 0 P1`** 方可交付。

---

## 5. 讨论增量日志
- **2026-12-07（轮次 1）**：完成 `v0.4.34` 三战区红队审查与主会话 22 处源码切片核验；用户拍板全部 4 项安全策略并补充 `87.3%` 内核态 CPU 实测案例；经源码核查定位 4 处叠加内核调用热点，锁定本规格进入隔离开发。
- **2026-12-08（轮次 2）**：完成 Phase 1–3 全链路代码落地与第 1 轮三战区零记忆红队复审，修复 `diag-worker` 邮箱正则 $O(N^2)$ ReDoS、休眠唤醒世代分裂孤儿锁、800ms 护盾 Make-Before-Break、CIDR `/0` 宽掩码旁路、RFC 8941 `Sec-Ch-Ua` 引号保留及 `score.rs` 禁区红灯边界。
- **2026-12-08（轮次 3 · 收敛终审与真机验证）**：完成第 2 轮三战区复审（`0 P0` + 14 项跨层边界）与第 3 轮零记忆收敛终审（闭环 `Script.js SCHEMA: v6 + TUN-HARDEN` 升级、90s 禁区漂移 0ms 直接热熔断、800ms 瞬断自愈五元组复核与 `ND-02` 节点跳变衔接、切网两阶段零 PowerShell 快立墙、原生 Windows `Copy as cURL (cmd)` 单缓冲解转义与零化、`latched_banned_at_ms` 封号闩锁防旧快照/清日志洗白、`claude_settings` 回滚拦截第三方中转网关及 `(PID, CreationTime)` `O(1)` 内核探活），最终达成 **`0 P0 + 0 P1`**；经用户授权在本机执行零封号风险只读/副本实测：Win32 `GetProcessTimes` 实测 60 拍稳态内核态 CPU 从旧版 `234.38~468.75ms` 压降至 `0.00~31.25ms`（降幅 **`86.7% ~ 100%`**），真实 26,697 条规则 Clash 订阅 `v6 + TUN-HARDEN` 20/20 探针全绿。

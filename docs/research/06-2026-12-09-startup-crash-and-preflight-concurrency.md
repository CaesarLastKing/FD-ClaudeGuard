# 2026-12-09 开机自启 406s 无日志静默崩溃复盘与 Preflight 并发提速结论

> **目标**：定位并根治两项 P1 运行态缺陷：① `2026-12-09 21:31:41 (-07:00)` `v0.4.39` 以 `hud_only=true` 开机自启后 406 秒无任何日志、无“已有实例”提示且无退出日志；② `preflight` 耗时中位数从 `v0.4.35` 的 `4.2s` 退化至 `v0.4.37` 的 `6.4s`、`v0.4.39` 的 `7.9s`（最长 `13.0s`），在不降低检测严格度前提下压回 `5s` 以内。
> **现行结论**：
> 1. **问题 1 实锤根因（非卡死，系 1.8s 后 `0xc0000409` 静默崩溃）**：Windows Application Event Log 证实该进程在 `21:31:41.634` 打出首条启动日志后仅 **1.806 秒**（`21:31:43.440`）即因 `0xc0000409`（`BEX64` / Rust Release `panic = "abort"` `__fastfail`）崩溃退出；事故紧邻 `Winlogon` 登录完成通知（`21:31:40~41`），`setup_tray(handle)?` 在任务栏托盘未就绪时返回 `Err` 或静态 `hud` WebView2 冷初始化失败，触发 `.run(...).expect(...)` 直接 abort 且无 panic hook 落盘。进程退出后 OS 回收单实例 Mutex，导致 406 秒后再次启动无“已有实例”拦截。
> 2. **问题 1 修复**：在 [`src-tauri/src/lib.rs`](../../src-tauri/src/lib.rs) 新增全局 `panic` 落盘钩子、`setup_tray_with_retry` 后台退避补建托盘、`.run()` 显式落盘 `startup_failed`、4 阶段启动里程碑日志（进程启动 → `setup` 开始 → 窗口就绪 → 引擎启动完成，各带耗时）以及不依赖 Tokio 的独立 OS 线程 30s `startup_stall` 看门狗。
> 3. **问题 2 实锤根因与提速结果**：经 `preflight_done` 全链路分项耗时剖析，真正拖垮总耗时的是 6 处串行/重复扫描叠加——`probe_geo_via_proxy` 串行空等 `api.ipapi.is` 5s 超时、`probe_exit_geo` 后置串行 `load_bound_workspace_geo` 重复全盘扫盘（+2.1s）、`collect_claude_trace_samples` 串行 2 轮短连接（3.0–3.8s）、`has_active_guard_firewall_rules` 全量 `netsh` 扫 775 条规则（5–10s）、5 个 PowerShell 5.1 CIM 进程并发抢 CPU（`tun`/`sysEnv`/`ipv6`/`startup`）及前置串行冲突端口探测（0.82s）。经全链路并发化、Win32 原生 API/注册表替代重 PowerShell、`oneshot` 零重复扫盘共享与单项硬超时保护，同机 5 轮实测中位数由 **9639 ms** 降至 **4181 ms（-56.6%）**，稳定回到 `5s` 以内。

---

## 一、问题 1（P1）：`hud_only=true` 开机自启 406s 无日志复盘

### 1.1 UTC 归一化时间线（日志 × Windows 事件日志）

数据来源：`%LOCALAPPDATA%\FDClaudeGuard\logs\guard-runtime-20261209.jsonl` 与本机 Windows Application Event Log（全部换算为 UTC）。

| UTC 时间 | 原始时间 (`-07:00`) | 来源 | 事件与关键证据 |
| :--- | :--- | :--- | :--- |
| `2026-12-10T04:31:40.767Z` | `12-09 21:31:40.767` | Winlogon (ID 6003) | `SessionEnv` 通知不可用（系统刚完成用户登录，桌面外壳仍在冷初始化） |
| `2026-12-10T04:31:41.197Z` | `12-09 21:31:41.197` | Winlogon (ID 6000) | 用户登录通知刚结束 |
| `2026-12-10T04:31:41.634Z` | `12-09 21:31:41.634` | `guard-runtime` L384 | `FD Claude Guard v0.4.39 启动 \| hud_only=true \| show_hud=true \| boot_start=true \| theme=dark`（已获单实例 Mutex） |
| `2026-12-10T04:31:43.440Z` | `12-09 21:31:43.440` | Application Error (ID 1000) | `fd-claude-guard.exe (0.4.39.0)` 崩溃：**`Exception code: 0xc0000409`**，Offset `0x0000000000bafc15`（距首条日志仅 **1.806s**） |
| `2026-12-10T04:31:49.192Z` | `12-09 21:31:49.192` | Windows Error Reporting (ID 1001) | `Event Name: BEX64`，`P8: c0000409`（MSVC 下 Rust `panic = "abort"` 调用 `__fastfail` 的特征异常码） |
| `2026-12-10T04:38:27.723Z` | `12-09 21:38:27.723` | `guard-runtime` L385 | 用户手动重启 `hud_only=false`（距 L384 间隔 **406.089s**）；因旧进程已于 1.8s 后退出、OS 已回收 Mutex，未触发“已有实例”拦截，0.82s 后正常进入 HUD/主窗与引擎启动 |

### 1.2 启动路径同步阻塞与崩溃风险清单

- **首条日志之前**：`acquire_single_instance_guard()`（Win32 Mutex/Event/FindWindow，毫秒级）、`logger::cleanup_old_logs()`（同步扫目录删旧文件）、`load_config` / `save_config`。
- **首条日志之后至引擎就绪**：
  1. `tauri::Builder::run(...)` 同步创建 `tauri.conf.json` 静态声明的 `hud` WebView2 窗口（历史上其余 `hud_only=true` 冷开机此阶段耗时 `1.0s–5.1s`）；
  2. `.setup()` 首行 `setup_tray(handle)?` 调用 Win32 `Shell_NotifyIconW`，在刚登录 `explorer.exe` 任务栏未就绪时直接返回 `Err`；
  3. 外层 `.run(tauri::generate_context!()).expect(...)` 将任何初始化错误升级为 `panic = "abort"`（`0xc0000409`），且缺失 `std::panic::set_hook` 导致零日志静默退出。

### 1.3 修复清单（[`src-tauri/src/lib.rs`](../../src-tauri/src/lib.rs)）

| 修复项 | 实现要点 |
| :--- | :--- |
| 全局 Panic 落盘钩子 | `install_panic_log_hook()` 在 `run()` 入口注册，将线程名、代码位置与 payload 写入 `lifecycle / panic`（`ERROR`），杜绝零日志猝死 |
| 托盘抗竞态退避重试 | `setup_tray_with_retry()` 捕获首次挂载失败记 `tray_setup_retry`（`WARN`），后台按 `[1, 2, 4, 8, 15, 20]s` 经 `run_on_main_thread` 补建托盘，绝不中断 `hud` 与护航引擎 |
| `.run()` 显式错误处理 | 替换 `.expect(...)`，失败时写入 `lifecycle / startup_failed`（附 `stage`、`hudOnly`、`elapsed_ms` 与完整错误信息） |
| 后台异步清理旧日志 | 将 `logger::cleanup_old_logs()` 移入独立后台线程，减少首条日志前同步磁盘 I/O |
| 4 阶段里程碑日志 | `startup_process_init` → `startup_setup_start` → `startup_windows_ready` → `startup_engines_ready`，每阶段记录总耗时 `durationMs` 与阶段耗时 `stageMs` |
| 30s `startup_stall` 看门狗 | `spawn_startup_stall_watchdog()` 使用独立 OS 线程轮询无锁 `StartupWatchdogState`（不依赖 Tokio runtime），超 `30_000ms` 未完成即写 `WARN` 事件 `startup_stall`（含卡住阶段与 `hudOnly`） |

---

## 二、问题 2（P1）：`preflight` 耗时退化剖析与并发优化

### 2.1 历史运行日志趋势（UTC 归一化，全量 2168 条 `preflight_done`）

| 版本 | 样本数 | 最小值 | **中位数** | P90 | 最大值 |
| :--- | :---: | :---: | :---: | :---: | :---: |
| `v0.4.35` | 44 | 2840 ms | **4202.5 ms** | 4794 ms | 12061 ms |
| `v0.4.37` | 52 | 3681 ms | **6446.5 ms** | 7659 ms | 10119 ms |
| `v0.4.38` | 113 | 3281 ms | **7622 ms** | 8997 ms | 21535 ms |
| `v0.4.39` | 33 | 7019 ms | **7920 ms** | 9241 ms | 13043 ms |

### 2.2 分项剖析定位的 6 处串行/阻塞元凶与改法

| # | 瓶颈项与文件 | 优化前根因 | 并发 / 原生替代改法（严格度零降级） |
| :-: | :--- | :--- | :--- |
| 1 | `probe_geo_via_proxy`（[`preflight/mod.rs`](../../src-tauri/src/preflight/mod.rs)） | 4 个 Geo 源串行、各 5s 超时；`api.ipapi.is` 超时必空等 5000ms 后才请求 `ipinfo.io`（6.4–7.4s） | `JoinSet` 并发竞速 `api.ipapi.is` / `ip-api.com` / `ipinfo.io`（各 2.6s 超时）：主源优先，备选先到后仅给主源 400ms 优先窗口；三源全败再兜底 `api.country.is`（1.8s） |
| 2 | `probe_exit_geo` 后置 `load_bound_workspace_geo`（[`preflight/mod.rs`](../../src-tauri/src/preflight/mod.rs)） | 等 5 路网络 `tokio::join!` 结束后，同步在 Tokio worker 上重跑 `scan_local_profile`（+2.1s），与 `probe_single_account_lock` 重复扫盘 | `probe_single_account_lock` 内部并发扫日志与本地 profile，并通过 `tokio::sync::oneshot` 将 `bound_geo` 零重复扫盘共享给 `probe_exit_geo`；`probe_exit_geo` 复用外层 `endpoint` 并为各子探针设硬超时 |
| 3 | `collect_claude_trace_samples`（[`mihomo/mod.rs`](../../src-tauri/src/mihomo/mod.rs)） | `v0.4.37` 新增 2 轮串行短连接（每轮新建 client + TLS 握手 + 140ms sleep，3.0–3.8s） | 改 `JoinSet` 并发独立短连接（保留 `pool_max_idle_per_host(0)` + `Connection: close` 与 80ms 错峰，单路 2s 超时） |
| 4 | `probe_firewall_ready`（[`killswitch/mod.rs`](../../src-tauri/src/killswitch/mod.rs)） | `has_active_guard_firewall_rules` 每轮执行全量 `netsh advfirewall firewall show rule name=all`（5–10s），且与 helper 检查串行 | 优先毫秒级直读 Windows 防火墙注册表规则库 `HKLM\...\FirewallPolicy\FirewallRules`（<5ms，异常回退 `netsh`），并与 `check_firewall_helper_ready` 并发 + 超时保护 |
| 5 | `tun` / `sysEnv` / `ipv6` / `startup` 多 PowerShell 抢 CPU（[`preflight/mod.rs`](../../src-tauri/src/preflight/mod.rs)、[`startup_audit/mod.rs`](../../src-tauri/src/startup_audit/mod.rs)） | 单轮并发拉起 4–5 个 PowerShell 5.1 CIM 进程；`ipv6` 加载 3 个 CIM 模块直接撞 6s 超时且串行 1.2s TCP 探针 | `inspect_wintun_adapter`、`detect_physical_adapters_with_loopback_dns` 与 `inspect_windows_ipv6_adapters_fast` 优先使用 Win32 `GetAdaptersAddresses` + `Tcpip6\Linkage\Bind` + `NCF_PHYSICAL (0x04)` 注册表（<5ms，异常回退 PS）；`ipv6` 三路并发原生网卡检测、OEM 安全解码 `netsh` Teredo 与 1200ms IPv6 TCP 探针；`startup_audit` 并发快检、共享单次计划任务枚举并排除 `\Microsoft\*` |
| 6 | `probe_proxy_and_ports` & `probe_ntp_drift`（[`preflight/mod.rs`](../../src-tauri/src/preflight/mod.rs)） | 前置串行扫 4 个冲突端口（4×200ms = 820ms）；SNTP 串行轮询 3 台服务器 | 5 路 `JoinSet` 并发 `tokio::net::TcpStream`（前置压至 ~210ms）；3 路 `JoinSet` 并发 `tokio::net::UdpSocket` 竞速（单路 1.5s 超时） |

### 2.3 改动前后耗时对比（同机 5 轮只读 `live_preflight_timing_breakdown`）

| 指标（5 轮中位数） | 优化前（Debug 5 轮） | 优化后（Debug 5 轮） | 降幅 |
| :--- | :---: | :---: | :---: |
| **总耗时 (`totalMs`)** | **9639 ms** (`[9377, 9547, 9639, 11053, 12111]`) | **4181 ms** (`[3976, 4069, 4181, 4786, 6437]`) | **-56.6%**（稳进 5s 内） |
| `exitGeoMs` | 8586 ms | **2946 ms** | **-65.7%** |
| ├ `exitGeoSub.geoApiMs` | 6455 ms | **1615 ms** | **-75.0%** |
| ├ `exitGeoSub.claudeTraceMs` | 3413 ms | **1697 ms** | **-50.3%** |
| └ 后置 `load_bound_workspace_geo` | +2100 ms | **0 ms** | **-100%** |
| `firewallMs` | 6003 ms（首轮 10298 ms） | **50 ms**（首轮 1650 ms） | **-99.2%** |
| `ipv6Ms` | 5375 ms（合入 `3ae3169` 后撞 6000 ms 超时） | **862 ms** | **-84.0%** |
| `tunMs` | 3572 ms | **325 ms** | **-90.9%** |
| `sysEnvMs` | 2936 ms | **40 ms** | **-98.6%** |
| `probeProxyMs`（前置） | 819 ms | **214 ms** | **-73.9%** |
| `ntpMs` | 1100 ms | **953 ms**（最快 170 ms） | **-13.4%** |

> 注：以上为 Debug 未优化构建实测（`banLogMs`/`singleAcctMs` 在 Debug 下各占 ~2.5–3.2s）；Release 优化构建下线上中位数预计可进一步压至 `~3.0–3.5s`，且 `preflight_done` 已永久记录 `meta.timingsMs` 供持续观测。

---

## 三、自动化验证门禁

- `cargo test`：全量单元测试通过（含新增 `startup_stall_watchdog_threshold_and_stage_transitions` 与 `firewall_registry_rule_matcher_handles_active_probe_wake_and_disabled_rules`）。
- `npm run check:contracts`：14 维跨端契约 + 16/16 安全负例单测全绿。
- `npm run check:docs`：7/7 文档守卫（目录同步、体积预算、零断链、零硬编码路径）全绿。

# 2026-12-09 切网预阻断事故复盘与 v0.4.39 可观测性补全结论

> **目标**：复盘 2026-12-09 09:31:39（`-07:00`，UTC `16:31:39Z`）`NotifyIpInterfaceChange` 切网进入预阻断窗仅约 10s 即触发 `FD_ERR_5304` 强杀 20 个 Claude 进程的真实事故，核验 `v0.4.39` 是否真正覆盖该路径，并记录本轮纯观测能力补全口径。
> **现行结论**：
> 1. **窗口仅约 10s 的直接根因**：事故当时运行版本为 `v0.4.38`（commit `6afb42e`），其 15 秒总窗口计时器 `wake_start = Instant::now()` 放在了同步写临时防火墙规则**之前**；写规则实际消耗 **5.049 秒**，导致 `wake_preblock_window` 日志打出时 15s 窗口仅剩 **9.951 秒**（扣除 2s 沉降期后有效探测仅约 **7.95 秒**），且单次 204 探活上限仅 `2000ms`，到期即无条件触发 4 层熔断。
> 2. **`v0.4.39` 覆盖结论（客观分界）**：`v0.4.39` 已将 15s 探测窗起点后移至立墙之后（有效探测由 ~7.95s 扩至 **13s**）、204 超时放宽至 **5000ms**，并对非休眠 `NotifyIpInterfaceChange` 路径在控制面 100% 健康且仅 `Probe204Timeout` 时改为 `WarnSlowAndRelease`（不误杀）。但因 `v0.4.38` 日志未记录具体失败阶段，若当时网卡变更导致 Mihomo 控制面离线、TUN/Rule/Fake-IP 缺失或 IPC 半挂起超过 13s，`v0.4.39` 仍会按 Fail-Closed 安全红线触发 `TriggerKillSwitch`。
> 3. **观测补全**：已在不改动任何熔断/唤醒决策逻辑的前提下，补齐 6 项结构化日志、L2 遥测与心跳指标及 `diag-worker` 增量迁移 `003_add_preflight_latency.sql`，消除后续实证黑箱。

---

## 一、2026-12-09 事故时间线实证（UTC 归一化）

原始日志来源：`%LOCALAPPDATA%\FDClaudeGuard\logs\guard-runtime-20261209.jsonl`（由于宿主机日志时区曾在 `+11` / `-07` / `+08` 间漂移，以下全部先换算为 UTC 并与 `git show 6afb42e:src-tauri/src/lib.rs` 逐行核对；同日 `10:40:40 -07:00` 升级日志确认事故发生时运行版本为 `v0.4.38`）。

| UTC 时间 | 原始日志时间 (`-07:00`) | 事件 / 源码对应点 | 耗时与归因 |
| :--- | :--- | :--- | :--- |
| `16:31:34.598Z` | `09:31:34.598` | 预阻断协程启动，执行 `let wake_start = Instant::now()`（`6afb42e` `lib.rs:5631`） | 由 `wake_preblock_released` 的 `durationMs=25618` 精确反推（`16:32:00.216 - 25.618s`） |
| `16:31:34.598Z → 16:31:39.647Z` | `09:31:34.598 → 09:31:39.647` | `NotifyIpInterfaceChange` 路径（`power_resumed_event == false`）同步执行 `ensure_wake_preblock_rules_all_targets_for_gen(3)`（`lib.rs:5675`） | 写全目标临时防火墙规则耗时 **5.049 秒**，立墙完成后才打印 `wake_preblock_window`（`fw=true, gen=3`） |
| `16:31:39.647Z → 16:31:41.647Z` | `09:31:39.647 → 09:31:41.647` | 固定 2.0s 网卡/Wintun 路由沉降期（`4 × 500ms`，`lib.rs:5700-5709`） | `wake_start` 已被消耗 7.05s，有效探测窗口仅余 **~7.95 秒**；期间 `16:31:41~48Z` 出现 4 条 `ERR_CONNECTION_RESET / 1006` 证实预阻断生效 |
| `16:31:49.629Z` | `09:31:49.629` | `while wake_start.elapsed() < 15s` 到期，进入 `kill_hold_tx_acquired` 并触发 `FD_ERR_5304` 4 层熔断 | 距 `wake_start` 恰好 **15.031 秒**；距 `wake_preblock_window` 日志仅 **9.982 秒** |
| `16:31:52.408Z` | `09:31:52.408` | `killswitch_triggered`（`durationMs=2777`，`closed=3, killed=20, fw=true, rules=6`） | 强杀 20 个 Claude 进程并停止 `CoworkVMService` |
| `16:31:58.906Z` | `09:31:58.906` | `kill_hold_respawn_blocked`（捕获并强杀 20 个复活进程） | 事务盯防锁拦截复活 |
| `16:32:00.216Z` | `09:32:00.216` | `wake_preblock_released`（`durationMs=25618, recovered=false, claudeProcs=20, released=true`） | 与反推起点 `16:31:34.598Z` 毫秒级吻合 |

---

## 二、`v0.4.39` 改动覆盖核验与边界

对照当前 [`src-tauri/src/lib.rs`](../../src-tauri/src/lib.rs) 预阻断安全窗实现：

1. **窗口起点后移（已覆盖）**：
   - `wake_flow_start` 仅保留用于全流程总耗时统计；真正控制 15s 截止的 `probe_window_start = Instant::now()` 已后移至写完防火墙规则并打印 `wake_preblock_window` 之后。
   - 即使立墙耗时 5s，扣除 2s 沉降期后仍有完整 **13s** 有效探测窗口。
2. **204 数据面探活超时（已覆盖）**：
   - 单次超时上限从 `2000ms` 放宽至 `5000ms`（`WAKE_204_PROBE_MAX_MS`）。
3. **纯网卡路径分级动作（有条件覆盖）**：
   - `NotifyIpInterfaceChange` 路径满足 `power_resumed_event=false`、`wall_jump_secs < 15`、`net_shift_eligible=true` 且无睡前 `PBT_APMSUSPEND` 完整锁（`fully_locked=false`）时，`effective_net_shift_only = true`。
   - 若控制面（Mihomo 在线 + TUN + Rule + Fake-IP + 合规非禁区终端节点）实时通过、仅 `Probe204Timeout`，`decide_wake_timeout_action` 返回 `WakeTimeoutAction::WarnSlowAndRelease`，释放临时阻断并推送高延迟提醒，不再误杀存活 Claude。
   - **保留的 Fail-Closed 边界**：若切网引起 `MihomoOffline` / `ConfigIncomplete` / `UnsafeNode` 或 Mihomo IPC 半挂起超时（`resolve_wake_timeout_outer_stage(false) => MihomoOffline`），仍严格走 `TriggerKillSwitch` 防裸连。
4. **表驱动回归单测**：
   - 已在 [`src-tauri/src/lib.rs`](../../src-tauri/src/lib.rs) 补充 `incident_2026_12_09_notify_ip_interface_change_wake_decision_table`，以 12-09 事故参数（`claude_procs=20, wall_jump=0, NotifyIpInterfaceChange`）覆盖全部 5 阶段、外层超时、睡前锁完防降级与真休眠/墙钟 15s 边界。

---

## 三、全链路纯观测补全清单（零决策逻辑改动）

| 编号 | 观测项 | 结构化事件 / 指标 | 落盘与上报位置 |
| :-: | :--- | :--- | :--- |
| 1 | 预阻断安全窗退出观测 | `wake_guard` / `wake_preblock_exit`（`triggerSource`, `stage`, `windowMs`, `setupFirewallMs`, `flowTotalMs`, `killswitchTriggered`, `killedProcesses`, `claudeProcs`, `released`） | 本地 JSONL + L2 遥测 `POST /api/v1/telemetry/batch`（[`telemetry/mod.rs`](../../src-tauri/src/telemetry/mod.rs)） |
| 2 | 唤醒后 10 分钟 `preflight` 统计 | `wake_guard` / `wake_preflight_10m_summary`（`trigger`, `windowSecs: 600`, `preflightCount`, `elapsedMs`, `earlyClosed`） | 本地 JSONL（[`preflight/mod.rs`](../../src-tauri/src/preflight/mod.rs) 唯一入口计数，覆盖全部调用方） |
| 3 | 额度同步主循环按小时汇总 | `quota_sync` / `quota_sync_hourly_summary`（`eventTriggers`, `debounceMerged`, `syncExecuted`, `debounceNoopSkips`, `statuslineSameValueSkips`） | 本地 JSONL；`statusLine` 同值跳过由主程序 [`statusline_bridge.rs`](../../src-tauri/src/account_audit/statusline_bridge.rs) 与 sidecar [`quota-bridge/src/main.rs`](../../src-tauri/quota-bridge/src/main.rs) 双端追加 1 字节至 `metrics/statusline-skip.cnt`（置于子目录避免非递归 OS 假唤醒） |
| 4 | 90s 漂移哨兵 30m 冷却静默计数 | `radar` / `drift_cooldown_suppressed_summary`（`periodSuppressed`, `totalSuppressed`, `affectedKeys`, `windowSecs: 3600`）+ 放行告警附带静默数 | 本地 JSONL（[`lib.rs`](../../src-tauri/src/lib.rs) `DriftCooldownStats`） |
| 5 | `preflight` 耗时 p50 / p95 入心跳 | 心跳载荷新增 `preflight_p50_ms`、`preflight_p95_ms`（UTC 日 128 样本滑动窗口，nearest-rank） | `POST /api/v1/heartbeat`（[`telemetry/mod.rs`](../../src-tauri/src/telemetry/mod.rs)） |
| 6 | `diag-worker` 增量迁移 | `device_daily_activity` 增量追加 `preflight_p50_ms`、`preflight_p95_ms`（零改现有字段） | [`003_add_preflight_latency.sql`](../../diag-worker/migrations/003_add_preflight_latency.sql)、[`schema.sql`](../../diag-worker/schema.sql)、[`index.js`](../../diag-worker/src/index.js) |

# FD Claude Guard：AGY/Gemini 400 推理限区闭环 + 断流隔离分级重构 执行与自验收任务单

> **适用对象**：交由 Gemini（任务模式 / 独立执行代理）按本任务单直接完成编码、自动化测试与自验收；完成后由主审代理做最终严格复核。
> **先读真源**：动手前必读仓库根 [`AGENTS.md`](../../AGENTS.md)、[`scripts/file-size-baseline.json`](../../scripts/file-size-baseline.json)、[`src-tauri/src/protocol.rs`](../../src-tauri/src/protocol.rs) 与 [`src/lib/protocol.ts`](../../src/lib/protocol.ts)。

---

## 0. 背景与真机实证基线（禁止偏离事实）

本任务基于本机 7 天运行日志与实时 Mihomo `/connections` 实测数据收敛，**请直接按实证问题落地，不要另起炉灶或做无证据猜测**：

1. **7 天 19 次 `FAILED_PRECONDITION (code 400): User location is not supported for the API use.` 全貌**：
   - 本地 Clash 规则**未漏分流**，也**无 UDP 443 QUIC 逃逸**（实时 `/connections` 全部为 TCP 443 走 `Claude-Fixed`）。
   - 19 次 400 全部落在系统标为 `AGY ✓` + `verified_ok` + `固定单 IP` 的 3 个出口 IP 段（`38.190.xx.xx` 16 次、`38.34.xx.xx` 2 次、`15.204.xx.xx` 1 次）。
   - 日志铁证：`loadCodeAssist` 与 `fetchAvailableModels`（配额/模型接口）在 400 发生前 1 秒仍返回成功，紧接着 `streamGenerateContent`（推理接口）报 400；`agy.exe usage --json` 通过后 34s~41s 推理照样报 400。
   - 匿名探针 [`agy_probe.rs`](../../src-tauri/src/mihomo/agy_probe.rs) 对 `generativelanguage` 假 Key 返回 `400 API_KEY_INVALID` 直接判 `AGY ✓`，导致缓存 **68/68 节点全部假绿（0 个限区）**。
   - 切节点后存在 Google/AGY 旧长连接残留（实测切点 20 分钟后 `mtalk.google.com` 仍挂在旧节点）。
2. **断流 / 高断连过度隔离实证**：
   - 过去 14 天运行期真正触发 ND-03 断流告警 = 0 次。
   - 但 [`mihomo/mod.rs`](../../src-tauri/src/mihomo/mod.rs) 当前用 `drop_sample_count >= 4 && drop_rate_pct >= DROP_RATE_REDLINE (7.8%)` 且滑窗上限 12 次，导致 **只要 12 次探测偶发失败 1 次（`1/12 = 8.3% >= 7.8%`）就直接硬隔离**；本机 9 个高断连隔离节点中 **7 个（78%）仅失败 1 次**（含主力美区住宅节点 `[A]US PrivateNET 01/02`）。

---

## 1. 工程硬红线（违背任一条即打回）

1. **协议常量红线（严禁修改）**：
   - 严禁修改 [`src-tauri/src/protocol.rs`](../../src-tauri/src/protocol.rs) 与 [`src/lib/protocol.ts`](../../src/lib/protocol.ts) 中的 `DROP_RATE_REDLINE = 7.8`、`LATENCY_WARN_MS = 133` 及四维权重常量（`0.37/0.25/0.24/0.14`）与 `calculate_node_quality_score` 公式；断连隔离分级必须在评估层解耦。
2. **文件与函数体积红线（`npm run check:contracts` 第 16 维强检）**：
   - 新增 `.rs` 文件 ≤ 1000 行、新增 `.ts/.tsx/.js` ≤ 600 行、任意新增/改动函数 ≤ 150 行。
   - [`scripts/file-size-baseline.json`](../../scripts/file-size-baseline.json) 中所有存量超标文件 **只降不升**，严禁上调基线或加 `#[allow]` / `eslint-disable` 绕过：
     - `src-tauri/src/mihomo/mod.rs`（当前 5982 / 基线 6096）：**必须通过外迁纯函数实现净减行数**，严禁净增。
     - `src-tauri/src/lib.rs`（当前 10342 / 基线 11155）：仅留极简委托调用（≤ 15 行）。
     - `clash-scripts/claude-verge-override.js`（当前 593 / 基线 605）：**新增规则必须紧凑排版，总行数严格 ≤ 605**。
     - `src-tauri/src/mihomo/agy_auth_verify.rs`（当前 881 / 上限 1000）：严禁超过 1000 行。
     - `src/types/guard.ts`（当前 930 / 基线 938）：总行数严格 ≤ 938。
     - `src/pages/nodes/NodeQualityRow.tsx`（当前 556 / 上限 600）：总行数严格 ≤ 600，新增纯函数放 `agyStatusHelpers.ts` 或 `nodesTrafficHelpers.ts`。
   - Rust 单测 > 300 行拆独立 `*_tests.rs`。
3. **日志与零吞错红线（第 17 维强检）**：
   - 失败/超时/降级必须走 `logger::log_event` / `logger::log_failure` 记「模块 + 事件 + 原因码 + 耗时」。
   - 严禁对 `Result` 裸用 `.ok()` 或 `let _ =`；确可忽略处必须走 `logger::log_swallow` 或行尾加 `// swallow-ok: <明确理由>`。
4. **中文规范**：所有新增注释、日志文案、UI 文案均使用简洁准确的简体中文；不翻译品牌名（`Google`、`Gemini`、`Claude`、`Antigravity`、`Clash`、`Mihomo`）。

---

## 2. 方案 A：Google / Gemini / AGY 审计、评分与路由闭环

### A1. 新增「AGY 推理 400 被动哨兵」与同 IP 推理受限落盘
- **新建独立模块**：
  - `src-tauri/src/mihomo/agy_infer_guard.rs`（≤ 500 行）
  - `src-tauri/src/mihomo/agy_infer_guard_tests.rs`（单测）
- **核心能力**：
  1. **增量扫描本机 AGY 运行日志**：
     - 定位目录：`%APPDATA%\orca\agy-sessions\*\log\acp-server-*.log`（跨平台/单测必须支持传入自定义 `roots: &[PathBuf]` 注入，禁止硬编码死路径）。
     - 性能约束：仅扫描最近 24 小时内有写入的最多 12 个 `acp-server-*.log`，按 `(path, last_offset, file_len)` 增量读取尾部（单次读取上限 ≤ 256KB；文件截断/轮转时重置 offset），绝不重复全量扫历史旧日志。
     - 特征匹配：精准识别 `FAILED_PRECONDITION (code 400)` 且包含 `User location is not supported`（兼容大小写与 `location_not_eligible`），并解析行首时间戳（如 `E1221 10:26:24...`）与日志文件名年份，去重同分钟重复报错。
  2. **防误判归因与持久化**：
     - 哨兵触发时必须同时满足：
       - 当前 `Claude-Fixed` 锁定了有效代理节点（非 `DIRECT`/`REJECT`/空）；
       - 距离上次软件内主动切节点 > 15 秒（复用 `engines::node_lock::is_any_recent_intentional_node_switch()`，避免把刚切节点前的旧连接 400 错记到新节点身上）；
       - 非批量深度核验/原地单测期间。
     - 持久化路径：`~/.fd-claude-guard/agy-infer-restricted.json`（使用现有 `config::atomic_write_text_safe` 原子写入），数据结构按 **脱敏出口 IP（`masked_ip`）** 和 **节点名（`node_name`）** 索引：
       ```rust
       pub struct AgyInferRestrictionRecord {
           pub node_name: String,
           pub exit_ip: String,          // 如 "38.190.xx.xx"
           pub reason: String,           // 简明摘要，禁止存敏感 token/用户正文
           pub last_seen_unix: i64,
           pub hit_count: u32,
       }
       ```
     - **同 IP 关联与过期策略**：
       - 同一 `exit_ip`（如 `38.190.xx.xx`）下所有节点自动关联为「同出口 IP 曾触发 AGY 推理 400」，有效期 **72 小时**（超过 72h 自动过期，或节点实测出口 IP 变更为新 IP 时自动失效）。
       - **防洗白红线**：在 [`agy_auth_verify.rs`](../../src-tauri/src/mihomo/agy_auth_verify.rs) 中，若某节点当前出口 IP 命中未过期的 `AgyInferRestrictionRecord`，即便 `agy.exe usage --json`（仅配额接口）返回 `verified_ok`，**严禁洗白为绿勾**——必须在 `with_agy_auth` 与 `verify_current_node_agy_auth` 中保留/降级为 `infer_restricted`（并说明「配额可通，但同出口 IP 近期实测推理触发 400 限区」），同时支持用户显式清除该节点/IP 的推理受限标记（若需重测）。
  3. **轻量挂载与提醒**：
     - 在后台雷达循环（[`lib.rs`](../../src-tauri/src/lib.rs) 中极简一行委托调用，节流每 10~15 秒最多扫一次）触发扫描；捕获新 400 实锤时记录 `logger::log_event("WARN", "agy_infer_guard", ...)` 并推送 1 次去重事件/桌面提示（明确告知「当前出口 IP 触发 Google 推理限区 400，非本地分流泄漏，建议切换其他 IP 段节点」）。

### A2. 匿名 AGY 探针去假绿 + 评分纳入 AGY 实测/推理状态
- **匿名探针分层（[`agy_probe.rs`](../../src-tauri/src/mihomo/agy_probe.rs)）**：
  - 保留硬限区拦截（`www.google.com` 送中、`aistudio`/`cloudcode` 返回 `403`/`451` 或跳 `available_regions`/`unavailable`、`generativelanguage` 返回 `user location is not supported`/`failed_precondition`、以及禁区落地国 → 均判 `restricted`/`cn_redirect` / `AGY 限区`）。
  - **去假绿改造**：当 `generativelanguage` 假 Key 仅返回 `400 API_KEY_INVALID` 或 `aistudio`/`cloudcode` 仅返回 `302 -> accounts.google.com` 时，**不再返回高信任的 `AGY ✓` 文案**，改为返回 `("ok", "AGY 连通")`（保持 `gemini_status = "ok"` 兼容既有契约，但文案与前端提示明确区分「仅匿名连通，未验证推理地区准入」；只有在 `agy_auth_status == "verified_ok"` 且无同 IP 推理 400 实锤时才展示绿勾）。
- **评分纳入 AGY 状态**（放到 B1 新建的 `node_health_policy.rs`）：
  - 在节点评分输入中纳入 `agy_effective_restricted: bool`（涵盖 `gemini_status ∈ {"restricted","cn_redirect"}` 或 `agy_auth_status ∈ {"verified_restricted","infer_restricted"}`）：
    - 命中时 **不进 Claude 安全隔离区**（Claude 依然可用），但在 `plat_delta` 扣 **`-12` 分**（若为运行时实锤 `infer_restricted` 扣 **`-15` 分**），推荐文案明确标为 `仅 Claude · AGY 限区` / `仅 Claude · AGY 推理限区`；
    - `pick_best_verified_node` 自动把 `agy_effective_restricted` 节点排在双通节点之后（避免自动选优选中 `38.190.xx.xx` 等推理 400 节点）。

### A3. 切节点时主动清理旧 Google / AGY 残留长连接
- 在 [`src-tauri/src/killswitch/conn_close.rs`](../../src-tauri/src/killswitch/conn_close.rs)（当前仅 46 行，余量极大）新增辅助函数 `close_stale_google_agy_connections_except_node_on(ep, new_node)`：
  - 调 `GET /connections` 解析当前连接，筛选满足任一条件的非 `REJECT` 连接：
    - `host` / `sniffHost` 命中 `googleapis.com`、`google.com`、`gstatic.com`、`antigravity.google`、`ai.google.dev`、`gemini.google.com`、`aistudio.google.com`；
    - 或 `process` 命中 `agy.exe`、`antigravity.exe`、`gemini.exe`、`geminiconnector.exe`、`language_server.exe`、`language_server_windows_x64.exe`。
  - 当连接的 `chains` 不包含 `new_node` 时，通过 `JoinSet` 并发调用 `DELETE /connections/{id}` 关闭，返回关闭条数，异常必须经 `obs::failure` / `obs::swallow` 留痕。
- 在 [`lib.rs`](../../src-tauri/src/lib.rs) `switch_locked_node` 切完策略组后一行调用，并把清理数量记入 `nodes` 日志。

### A4. 补齐 Google / AGY 核心域 QUIC (UDP 443) 禁流规则
- 严格参照 [`src-tauri/src/preflight/gpt_rules.rs`](../../src-tauri/src/preflight/gpt_rules.rs) 风格，新建独立子模块 `src-tauri/src/preflight/agy_quic_rules.rs`（≤ 250 行，含单测）：
  - 定义 `AGY_QUIC_REJECT_RULES`（覆盖 `cloudcode-pa.googleapis.com`、`daily-cloudcode-pa.googleapis.com`、`daily-cloudcode-pa.sandbox.googleapis.com`、`aicode.googleapis.com`、`generativelanguage.googleapis.com`、`gemini.google.com`、`aistudio.google.com`、`agy.exe`、`Antigravity.exe`、`Gemini.exe`、`language_server_windows_x64.exe` 的 `AND,((NETWORK,UDP),(DST-PORT,443),...),REJECT`）。
  - 规则插入顺位：置于 AGY 遥测拦截之后、Google/AGY `DOMAIN-SUFFIX` 规则之前，**绝不抢占 Claude 第 1 顺位**。
  - 同步接入：
    1. `src-tauri/src/preflight/mod.rs` 规则注入处（1 行委托调用）；
    2. `src-tauri/src/rollback/mod.rs` 撤回剥离处（确保回滚时 100% 干净移除，不留残余规则，写撤回单测验证）；
    3. [`clash-scripts/claude-verge-override.js`](../../clash-scripts/claude-verge-override.js) 1:1 同步（**务必精简/紧凑书写，确保总行数 ≤ 605！**）。

---

## 3. 方案 B：断流 / 高断连隔离分级重构与时间衰减自愈

### B1. 外迁评分与健康策略到独立模块，彻底解耦「安全隔离」与「网络波动」
- **新建独立子模块**：
  - `src-tauri/src/mihomo/node_health_policy.rs`（≤ 550 行）
  - `src-tauri/src/mihomo/node_health_policy_tests.rs`（单测）
- **迁出瘦身**：将 [`mihomo/mod.rs`](../../src-tauri/src/mihomo/mod.rs) 中的 `evaluate_strict_node_grade`、`NodeGradeBreakdown`、`compute_recent_drop_stats`、`count_24h_landing_drifts` 等纯函数迁入 `node_health_policy.rs` 并在 `mod.rs` 保持 `pub use` 兼容导出（确保 `mihomo/mod.rs` 净减行数，所有旧调用方和旧单测签名零破坏或平滑适配）。
- **新的分级判据（严禁修改 `protocol.rs` 的 `DROP_RATE_REDLINE = 7.8`）**：
  1. **安全红线硬隔离（仍立即进隔离区，`score <= 25~35`）**：
     - 禁区落地（`asn_verified_blocked`）、双栈禁区（`ipv6_blocked_leak`）、CF 403 拉黑（`cf_blocked`）、高危滥用/共享代理（`risk_level ∈ {"abuser","proxy"}`）。
  2. **高断连硬隔离（修复 `1/12 = 8.3%` 单次误杀）**：
     - 定义清晰纯函数 `classify_drop_health(sample_count, fail_count, drop_rate_pct, consecutive_recent_fails) -> DropHealthTier`：
       - `DropHealthTier::SevereIsolate`（进隔离区，`高断连不可用`，封顶 35）：
         - `(sample_count >= 6 && fail_count >= 3 && drop_rate_pct >= 20.0)` **或** `consecutive_recent_fails >= 2`。
       - `DropHealthTier::FlakyWarn`（**不进隔离区**，留可用区降权扣 `-8` 分，推荐标为 `偶发波动`）：
         - 未达硬隔离，但 `fail_count >= 1 && (drop_rate_pct >= 7.8 || consecutive_recent_fails == 1)`。
       - `DropHealthTier::Healthy`：其余情况无惩罚。
  3. **超时/离线分级（不再单次超时就进安全隔离区）**：
     - 在 `VerifiedNodeRecord` 或稳定性记录中追踪 `consecutive_offline_rounds: u8`（默认 0，向下兼容旧 JSON）：
       - 首次 `claude_status == "offline"` 且 `consecutive_offline_rounds < 2`（且若基础 204 延迟仍可读时更应谨慎）：**软降级**（`node_unusable = false`，`score` 封顶 `52`，推荐标为 `超时待复测`，5 分钟短缓存过期自动复测）；
       - 连续 2 轮独立深度探测均 `offline`（或基础延迟为 `None` 且已确认连续失败 ≥ 2 次）：归入离线异常隔离（`node_unusable = true`，`score <= 35`，标 `持续离线不可用` / `Anthropic 连续超时`）。

### B2. 失败滑窗时间衰减 + 连续成功自愈
- 在 `NodeStabilityRecord`（持久化文件 `node-stability-v2.json`，**必须 `#[serde(default)]` 100% 向下兼容已有 JSON 文件，禁止读取旧文件报错**）新增：
  - `recent_timed_outcomes: Vec<(i64, bool)>`（保存最近最多 12 次 `(unix_secs, ok)`）。
- **衰减与自愈规则（纯函数可单测）**：
  1. 统计近期断连率时，若 `recent_timed_outcomes` 非空，**自动忽略超过 24 小时（86400s）的旧失败样本**（保留 24h 内样本，或若全为 24h 前则视为无近期异常，断连率归零）；
  2. **连续成功自愈**：当最近连续 3 次探测均为 `ok == true`（`tail 3 all true`）时，无论更早历史是否存在 1~2 次失败，**直接解除 `SevereIsolate` 高断连隔离态**（最多降为健康或轻扣分），彻底杜绝「1 次偶发抖动锁死节点几天」的现象；
  3. 对无时间戳的历史旧 `recent_outcomes` 同样适用「新阈值（`samples >= 6 && fails >= 3 && pct >= 20%` 或连续失败 ≥ 2）+ 末尾连续 3 次成功自愈」，**升级重启后你现有的 `[A]US PrivateNET 01`（`1/12`）、`[A]US PrivateNET 02`（`1/10`）、`[A]SG PrivateNET 01/02`（`1/9`）应立即自动走出隔离区！**

---

## 4. 前端 UI 与类型适配（严守文件行数上限）

1. **[`src/types/guard.ts`](../../src/types/guard.ts)**（≤ 938 行）：
   - 在 `NodeItem` 补充可选字段（控制行数增量 ≤ 6 行，可合并注释）：
     - `agyInferRestricted?: boolean;`
     - `agyInferRestrictedDetail?: string;`
     - `networkFlakyWarn?: boolean;`
2. **[`src/pages/nodes/agyStatusHelpers.ts`](../../src/pages/nodes/agyStatusHelpers.ts)**：
   - `resolveAgyDisplayState` 优先识别 `agyAuthStatus === "infer_restricted"` 或 `n.agyInferRestricted === true` → 展示醒目风险胶囊 **`AGY 推理限区`**（tone: `"fail"`，悬停展示命中时间、出口 IP 与“配额可能通过但推理实测 400”说明）。
   - 无真实登录结论且匿名返回 `geminiStatus === "ok"` 时，展示中性灰态 **`AGY 连通`**（而非误导性的绿勾），提示「仅匿名连通，未验推理准入」。
3. **[`src/pages/nodes/nodesTrafficHelpers.ts`](../../src/pages/nodes/nodesTrafficHelpers.ts)** & **[`src/pages/nodes/NodeQualityRow.tsx`](../../src/pages/nodes/NodeQualityRow.tsx)**（≤ 600 行）：
   - 悬停解释与推荐标签清晰区分：
     - 安全隔离（禁区 / CF 403 / 高危代理滥用）vs 离线异常（持续离线 / 连续高断连）vs 软降权（`偶发波动` / `超时待复测`，留在可用区可手动重测或切换）。
   - 确保 `NodeQualityRow.tsx` 保持 ≤ 600 行，无样式回归，浅/暗主题均清晰可读。

---

## 5. 必写自动化测试清单（TDD 覆盖，缺一不可）

### Rust 单元测试（`cargo test`）
1. **`agy_infer_guard_tests.rs`**：
   - 解析含 `FAILED_PRECONDITION (code 400): User location is not supported` 的 `acp-server` 日志提取正确时间戳与报错摘要，同分钟去重，非 400 行不误报；
   - 增量读取只读新增字节、文件截断重置 offset；
   - 主动切节点 15s 宽限期内不归因到新节点；
   - 同 `exit_ip` 关联生效、72h 后自动过期、出口 IP 变更后自动失效；
   - **防洗白测试**：命中同 IP `infer_restricted` 时，`agy.exe usage --json` 返回 `verified_ok` 不得洗白为绿勾。
2. **`node_health_policy_tests.rs`**：
   - `1/12 (8.3%)`、`1/10 (10%)`、`1/9 (11.1%)`、`2/12 (16.7%)` **均不进隔离区**（返回 `FlakyWarn` 软降权）；
   - `3/12 (25%)`、`3/6 (50%)` 或连续 2 次失败 **进入隔离区**（`SevereIsolate`）；
   - 24h 时间衰减过滤过期失败样本；
   - **连续 3 次成功自愈**：即使前面有失败，末尾 3 次连续成功立即解除高断连隔离；
   - 首次 `offline` 进软警告 `超时待复测`（`node_unusable == false`），连续 2 轮 `offline` 才进隔离区；
   - `agy_effective_restricted`（含 `infer_restricted`）扣分且不进 Claude 隔离区、`pick_best_verified_node` 优先选择双通节点；
   - 兼容读取旧版 `node-stability-v2.json`（无 `recentTimedOutcomes` 字段）反序列化成功。
3. **`agy_quic_rules.rs` 测试**：
   - 全部 Google/AGY QUIC 规则在注入顺序中位于对应 `DOMAIN-SUFFIX`/`PROCESS-NAME` 之前且不抢占 Claude 第一顺位；
   - `rollback::strip_claude_from_clash_yaml_with_baseline` 100% 干净剥离所有新增 AGY QUIC 规则；
   - `clash-scripts/claude-verge-override.js` 与 Rust `AGY_QUIC_REJECT_RULES` 1:1 一致。
4. **`conn_close.rs` 测试**：
   - 仅筛选并关闭非目标节点的 Google/AGY/Gemini 连接，绝不误关新节点连接或已 REJECT 连接。

### 前端单元测试（`npx vitest run`）
- 新增或扩展 `src/__tests__/agy_infer_and_flaky_ui.test.tsx`：
  - 验证 `agyInferRestricted` / `infer_restricted` 渲染 `AGY 推理限区` 且不被普通 `verified_ok` 洗白；
  - 验证匿名 `geminiStatus="ok"` 渲染 `AGY 连通`（非绿勾）；
  - 验证 `偶发波动`、`超时待复测` 留在可用区不进隔离区，而安全红线与持续离线正常进隔离区。

---

## 6. 强制自验收门禁（全部退出码为 0 方可交付）

在仓库根目录 `D:\ProgramProject\FDtools` 依次执行并留存真实输出：

```powershell
# 1. Rust 全量单元测试
cargo test --manifest-path src-tauri/Cargo.toml

# 2. TypeScript 类型检查 + 前端全量单测
npx tsc --noEmit
npx vitest run

# 3. 全仓 17 维契约/体积/零吞错守卫（严禁上调基线！）
npm run check:contracts

# 4. 文档守卫
npm run check:docs
```

---

## 7. 交付汇报格式（供主审代理做最终严格验收）

完成后输出精简结构化交付报告，必须包含：
1. **改动文件清单与行数前后对比表**（逐文件列出改前/改后行数及对应基线，证明无一超标）；
2. **A1~A4 与 B1~B2 逐项落地点指针**（`文件路径#L起-L止`）；
3. **全部门禁与测试执行结果**（`cargo test` / `tsc` / `vitest` / `check:contracts` / `check:docs` 的退出码与通过用例数）；
4. **遗留风险或刻意未做项**（如有，客观直陈）。

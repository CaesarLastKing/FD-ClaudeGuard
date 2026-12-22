# FD Claude Guard 内部协议常量、时序边界与评分参数规格

> **用途**：本文件定义后端（Rust）与前端（TypeScript）必须严格统一的工程常量、错误码段、巡检时序与算法边界，以确保前后端契约、诊断包结构及单元测试断言完全一致。请勿随意修改下列既定数值。

---

## 1. 内部错误码规范（IPC 与诊断日志统一）

| 常量名 | 固定编码 | 触发场景 |
| :--- | :--- | :--- |
| `FD_ERR_PROXY_OFFLINE` | `FD_ERR_2152` | 代理命名管道或核心端口不可达 |
| `FD_ERR_RULE_DRIFT` | `FD_ERR_3562` | 策略组节点漂移至禁区或规则未命中 |
| `FD_ERR_IPV6_LEAK` | `FD_ERR_4649` | 三层 IPv6 实测存在泄漏风险 |
| `FD_ERR_KILL_SWITCH` | `FD_ERR_5304` | 紧急断流熔断已激活或防火墙规则写入失败 |
| `FD_ERR_LOG_POLLUTE` | `FD_ERR_6817` | 本地目录检出封号污染残留或跨 orgId 竞态 |
| `FD_ERR_BACKUP_TX` | `FD_ERR_7459` | 原子事务快照备份/还原校验失败 |

---

## 2. 诊断包协议与脱敏格式

- **诊断包 `manifest.json` 协议魔数（`DIAG_MANIFEST_MAGIC`）**：`0x12708F87`
- **敏感字段统一脱敏占位符（`REDACT_PLACEHOLDER`）**：`<REDACTED:2W>`
  - 所有邮箱、OAuth Token、SessionKey、完整公网 IPv4/IPv6 在写入诊断包与 AI 排障提示词前，必须统一替换为 `<REDACTED:2W>`，并由单元测试断言覆盖。

---

## 3. 运行时调度与防抖时序常量

为错开系统整分点时钟毛刺并兼顾后台低功耗，统一采用以下精确毫秒常量：

| 常量名 | 固定值（ms） | 说明 |
| :--- | :--- | :--- |
| `EVENT_DEDUP_WINDOW_MS` | `60489` | 同类事件驱动告警合并去重时间窗（约 60 秒） |
| `LOCAL_HEARTBEAT_MS` | `29121` | 本地命名管道与进程轻量心跳周期（约 30 秒，零外网开销） |
| `FULL_AUDIT_INTERVAL_MS` | `904543` | 自动全量外网巡检兜底周期（约 15 分钟） |

---

## 4. 节点质量评分权重与临界阈值

节点综合质量分（0 ~ 100）采用「防封安全优先、网络体验为辅」五维固定权重加权计算（权重之和严格为 `1.00`）：

- **出口固定与分流一致性权重（`WEIGHT_EXIT_TOPOLOGY`）**：`0.28`（固定单 IP 直出一致 `100` > 同区动态池 `68` > 跨区分流 / 未深度核验 `60` > 跨区动态解锁池 `55`，叠加 AGY 跨区分流 `-12` 与非动态池 24h 漂移扣分 `1次 -20 / ≥2次 -40`，下限 `20`；**动态池（`multi_ip_pool`）已计入拓扑扣分，不重复叠加 24h 漂移扣分与漂移封顶**）
- **IP 纯净度与类型权重（`WEIGHT_IP_PURITY`）**：`0.28`（ISP 原生住宅 `100` > 常规纯净机房 `60` > 未知待验 `50`，ISP `28.0` vs 机房 `16.8` 拉开 `11.2` 分硬档差；高危滥用/共享代理/落地禁区直接硬隔离）
- **平台准入与可用性权重（`WEIGHT_PLATFORM_ACCESS`）**：`0.18`（仅真实通过 AGY 最小推理验真 `agy_infer_verified` 取 `100`，其余双通/旧配额缓存统一 `92` 消除倒挂，未核验 `70`，AGY 匿名限区 `55`，AGY 实锤 400 推理限区 / 首次超时待复测 `40`，网页弹盾再扣 `-35` 下限 `20`）
- **断连稳定表现权重（`WEIGHT_DROP_STABILITY`）**：`0.14`（解耦「隔离资格」与「连续单调扣分」，与 24h 衰减和阶梯自愈联动）：
  - 连续单调子分公式 `calculate_drop_stability_score(rate, tier)`（`rate = clamp(drop_rate_pct, 0, 100)`，非有限值按 `0` 处理；基础分 `base = clamp(100 - rate * 2, 20, 100)`）：
    - `Healthy` 且 `rate <= 0.0`：`100.0`（满分 `14.0/14`）；
    - `Healthy` 且 `rate > 0.0`（已连续成功自愈但 24h 窗口内仍有历史断连）：保留 `DROP_HEALED_PENALTY_RETENTION = 0.6`（60%）历史扣分，即 `100.0 - (100.0 - base) * 0.6`（如 `8.3% → 90.04`、`33.3% → 60.04`）；
    - `FlakyWarn`（观察期）：`min(base, DROP_FLAKY_SCORE_CAP = 82.0)`，确保观察期严格低于同断连率已自愈分且随断连率单调下降；
    - `SevereIsolate`（严重隔离）：`0.0`（进硬隔离区）。
- **延迟与抖动体验权重（`WEIGHT_NET_QUALITY`）**：`0.12`（其中延迟 `WEIGHT_NET_LATENCY = 0.06`、抖动 `WEIGHT_NET_JITTER = 0.06`；抖动警戒线 `JITTER_WARN_MS = 50` ms、高抖动红线 `JITTER_BAD_MS = 150` ms）
- **网络体验分段公式（`calculate_network_experience_score` / `calculateNetworkExperienceScore`，返回 `(lat, jit)` 区间 `0 ~ 100`）**：
  - 延迟子分 `lat`（毫秒 `ms`）：`≤ 80` 为 `100.0`；`(80, 150]` 线性 `100.0 → 88.0`（`100 - (ms - 80) / 70 * 12`）；`(150, 220]` 线性 `88.0 → 70.0`（`88 - (ms - 150) / 70 * 18`）；`(220, 300]` 线性 `70.0 → 50.0`（`70 - (ms - 220) / 80 * 20`）；`(300, 500]` 线性 `50.0 → 25.0`（`50 - (ms - 300) / 200 * 25`）；`> 500` 为 `15.0`；缺失延迟样本（`None` / `null`）兜底 `30.0`（不再高于 300ms 实测节点）
  - 抖动子分 `jit`（`j = max(jitter_ms, 0)`，取消 20 分保底）：`≤ 15` 为 `100.0`；`(15, 50]` 线性 `100.0 → 65.0`（`100 - (j - 15) / 35 * 35`）；`(50, 100]` 线性 `65.0 → 30.0`（`65 - (j - 50) / 50 * 35`）；`(100, 150]` 线性 `30.0 → 10.0`（`30 - (j - 100) / 50 * 20`）；`(150, 250]` 线性 `10.0 → 0.0`（`10 - (j - 150) / 100 * 10`）；`> 250` 为 `0.0`
- **评分上下限与封顶边界（`NODE_SCORE_*`）**：
  - 非隔离节点总分区间：`[NODE_SCORE_NON_ISOLATED_MIN = 36, NODE_SCORE_NON_ISOLATED_MAX = 100]`（高于隔离封顶线且保留低分段区分度；叠加场景封顶：首次超时待复测 ≤ `52`、网页弹盾 ≤ `75`、非动态池 24h 漂移 ≥ 2 次 ≤ `76` / 1 次 ≤ `NODE_SCORE_DRIFT_ONCE_CAP = 86`、常规机房 ≤ `NODE_SCORE_HOSTING_CAP = 86`、同区动态池 ≤ `NODE_SCORE_SAME_REGION_POOL_CAP = 82`、跨区动态池 ≤ `NODE_SCORE_CROSS_REGION_POOL_CAP = 78`、抖动警戒 `>= 50ms` ≤ `NODE_SCORE_JITTER_WARN_CAP = 88`、高抖动 `>= 150ms` ≤ `NODE_SCORE_JITTER_BAD_CAP = 78`、未深度核验流媒体池命名 ≤ `76` / 其他未核验 ≤ `80`；**历史高断连 `rate >= DROP_SEVERE_PCT`（20%）未隔离封顶：已自愈 `NODE_SCORE_HIGH_HISTORICAL_DROP_CAP = 85`、观察期 `NODE_SCORE_HIGH_FLAKY_DROP_CAP = 80`**）
  - 推荐语降级边界：仅固定单 IP ISP 住宅且 `rate < DROP_PREFERRED_MAX_PCT = 10.0`% 且 `jitter_ms < JITTER_WARN_MS` 允许授予「固定首选」；`jitter_ms >= JITTER_BAD_MS` 降级「抖动偏高」，`>= JITTER_WARN_MS` 降级「偶发抖动」；常规机房固定单 IP 最高授予「常规固定」绝不标「固定首选」
  - 硬隔离节点封顶值：常规隔离（拉黑 / 高断连 / 连续离线 / 高危滥用 / 共享代理）`NODE_SCORE_ISOLATED_CAP = 35`；禁区或双栈禁区隔离 `NODE_SCORE_ISOLATED_BLOCKED_CAP = 25`
- **断链分级视觉阈值与单一真源（`resolve_drop_severity`）**：不严重偶发标黄下限 `DROP_WARN_MIN_PCT = 0.5`%、严重断连标红线 `DROP_SEVERE_PCT = 20.0`%（且样本 ≥ 6、失败 ≥ 3 或连续失败 ≥ 2）；`SevereIsolate → "bad"`、`FlakyWarn → "warn"`、`Healthy` 且 `rate >= 20.0% → "warn"`（历史高断连已自愈仍标黄提示），其余（含 `8.3%` 低比例已自愈）为 `"ok"`
- **历史兼容常量**（保留供既有单测与网络参考基准）：`WEIGHT_LATENCY = 0.37`、`WEIGHT_JITTER = 0.25`、`WEIGHT_DROP_RATE = 0.24`、`WEIGHT_STABILITY = 0.14`、`LATENCY_WARN_MS = 133` ms、`DROP_RATE_REDLINE = 7.8`%

---

## 5. 品牌盾牌矢量路径规格（`viewBox="0 0 24 24"`）

主窗口左上角、悬浮窗与关于页统一使用以下校准后的品牌盾牌 SVG 路径：

```html
<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round">
  <path d="M12 22.05s8-4 8-10.02V5.09l-8-3.09-8 3.09v7.06c0 6 8 10.02 8 10.02z"/>
  <path d="m9 12.05 2 2 4-4"/>
</svg>
```

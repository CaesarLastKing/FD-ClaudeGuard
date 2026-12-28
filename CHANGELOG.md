# 更新日志（CHANGELOG）

本项目遵循 [语义化版本规范（SemVer）](https://semver.org/lang/zh-CN/)：
- **修订号（`PATCH`，如 `0.2.8 → 0.2.9`）**：问题修复、真机兼容性优化与小幅改进；
- **次版本号（`MINOR`，如 `0.2.9 → 0.3.0`）**：新增核心功能模块或架构演进；
- **主版本号（`MAJOR`，如 `1.0.0`）**：重大里程碑版本。

---

## [0.5.32] - 2026-12-28

### [重要][修复] 身份验证记录与本机卫生预检同步

- 同组织完成更晚的健康核验后，已通过的历史身份验证记录不再单独阻断启动或标记当前节点。
- 仍保留封禁、其他组织待验证、时间不明及异常核验的保护。

---

## [0.5.31] - 2026-12-27

### [重要][修复] 账户拓扑有效证据单一真源、零计数误点名修复与前后端/单号锁同源对齐
- **账户有效证据单一真源与拓扑后置（`account_audit::effective_evidence` + `account_audit::mod`）**：
  - 将账户拓扑计算后置至云端核验有效性判定之后，与 100/110 评分、`pending_issue_count` 及 `has_danger_issue` 共享同一份 `EffectiveAuditEvidence`，彻底修复同组织已通过严格晚于本地 Portal 的健康云端核验后「评分 110/110 但单号卡仍报高危污染点名」的分裂问题。
  - 彻底隔离无归属封禁残留（`#ban_residue_unattributed` 与无行内 `orgId` 封禁日志）：保留环境残留风险保护（≤55 分）与来源排查提醒，绝不再兜底认领当前健康活跃号点名为封禁号；精确归属封禁（日志与 `#ban_latched`）继续按组织硬锁 ≤15 分且不可被 Portal 通过解除；复合场景逐组织独立消解，绝不整组豁免。
  - 纯云端实锤封禁（`is_banned`）与云端挂起（`portal_hold`）同步并入拓扑有效证据集合并保留原始云端状态（不再覆写为 `local_hold`）。
- **Persona/Portal 日志分类弱线索分层（`log_line_classifier` + `scan_helpers` + `watchdog`）**：
  - 将 `withpersona` CDN/静态资源、纯 CSP 放行策略与精准已通过/否定回调独立归入弱线索（`weak_persona_clue_hits`），不再触发 `portal_verify_hits`、`portal_hold ≤35` 或误点名；真实验证 URL、明确阻断语义与无行内 `orgId` 实锤 Portal 在单/多观测组织下均严格保留拦截并记录观测时间，不凭年龄自动放行。
- **控制台单号锁持久化缓存对齐（`preflight::mod` + `watchdog::mod`）**：
  - 拆分 `watchdog` 的 `banned_org_ids` 与 `portal_org_ids` 并去除无行内 `orgId` 跨行强归属；`probe_single_account_lock` 与 `confirm_single_current_account_from_disk` 接入持久化云端缓存，统一拦截 `#ban_latched` / `#ban_residue_unattributed` / 纯云端封禁挂起，同时自动消解已通过严格云端核验的同组织历史 Portal，避免控制台永久死锁。
- **前端单号卡片分项证据展示与精准操作引导（`HygieneEvidenceSummary` + `AccountAuditPage`）**：
  - 以按来源拆分的「分项风险证据（跨组织 404 · 日志封禁 · 身份验证 · 历史封禁缓存 · 环境残留/云端封禁/弱线索）」替代笼统两零展示；区分「高危污染」「待身份复核」「环境残留提醒」「双端一致」状态与引导按钮，避免将待验证或无归属残留误导为直接双端彻底清理。

---

## [0.5.30] - 2026-12-27

### [重要][安全] 策略组持久化与热重载读回闭环、一键修复 TUN 路由硬化、跨休眠唤醒世代防误熔断与诊断全白名单脱敏
- **策略组持久化与热重载真核验（`preflight::group_readback` + `v0528_helpers` + `fix_flows`）**：
  - 修复全新/迁移环境下全局 `Script.js` 注册异常、同名订阅脚本误替全局 `uid: Script`、含 UTF-8 BOM 或 Windows 大小写 `script.js` 误判冲突，以及写入失败未回滚 `profiles.yaml` 的问题。
  - 热重载提交后新增双阶段读回核验（先核验策略组结构/非空与核心规则未被前序规则遮蔽，同步锁定合规节点后再二次核验最终选择安全）；任一阶段失败自动原子回滚 `clash-verge.yaml`、`Script.js` 与 `profiles.yaml` 并尝试恢复旧运行态，且仅在全量核验通过后才落盘 `config.yaml` 与订阅局部脚本修补。
  - 区分运行态规则计数 `0` 与读取失败 `unknown`，补充脚本与磁盘注册诊断状态；策略组动作报错或转手动指引仍执行统一复检并留存失败证据。
- **一键修复与单项修复 TUN 路由硬化（`preflight::fix_flows`）**：
  - 补齐一键修复路径及单项 `node_tun` 在 TUN 启动后遗漏公网 `route-exclude-address` 清洗的问题；在已在线快路径或同轮已尝试 `node_dns` 时复用结果，避免无谓重复热重载。
- **跨休眠唤醒窗口有界复测与世代复核（`wake_window` + `lib.rs`）**：
  - 引入基于 Windows 清醒时钟（`QueryUnbiasedInterruptTime`）的挂起感知，跨休眠自动丢弃旧探测结果并重新沉降，在进程扫描前后及熔断前双检世代号，杜绝旧任务抢占误杀 Claude 或误撤新世代预阻断防火墙；同时对重测次数设硬上限（`MAX_WAKE_REPROBES = 3`），防止时钟偏差造成预阻断滞留不释放。
- **诊断遥测精准白名单脱敏与证据增强（`fix_telemetry` + `telemetry::diag_trail`）**：
  - `node_group` 失败遥测（`fix_item_failed` / `one_click_fix_auto_failed`）全面收口为精确常量/枚举/数字白名单（严禁透传他组自定义策略组名、私有节点原名、非标 `find-process-mode` 或含 `,`/`→` 的节点名）；一键失败事件补充 `attempted` / `actionOk` / `itemStatuses` 并提高核心归因字段在 3072B 硬预算下的保留优先级。
  - 诊断尾迹 `diagTrail` 补全历史节点 `meta` 掩码与中文切换/词边界 `live=` 节点槽位截断，杜绝历史节点原名外泄。

---

## [0.5.29] - 2026-12-23

### [重要][安全] 全链路六域深度安全与可靠性加固：撤回同键注册表保护、预检 Fail-Closed、出口完整 IP 哈希、事务锁与外部风险隔离、紧急掐断零饥饿与遥测分批
- **历史版本注册表提示**：`v0.5.27` 及更早版本在“禁用 IPv6”或提权写浏览器 WebRTC 策略时，会清空同一注册表键下的其他值；本版已改为仅写入/还原目标值并保护同键既有项。
- **紧急连接掐断防 WMI 慢扫饥饿与鉴权隔离（`mihomo` + `clash_dir` + `killswitch`）**：修复无标准 Clash 目录或 30s 缓存重扫期间，后台 WMI PowerShell 目录探测（最高 3s）可能挤占 `DELETE /connections/<id>` 2s 紧急断流超时预算导致 `v0.5.28` CI 偶发超时失败的问题；为 HTTP 请求内密钥读取增加 `400ms` 预算上限与最近一次已缓存密钥无阻塞兜底（`peek_cached_external_controller_and_secret`），且仅向同源 `external-controller` 附加 `Bearer` 凭证（`v0.5.28` 因上述 CI 单测竞争未产出线上安装包，本 `v0.5.29` 完整交付下方全部加固内容）。
- **域 A · 撤回中心与配置/注册表精准可逆（`rollback` + `preflight::fix_flows` + `hooks.nsh`）**：
  - 保护非 UTF-8 `Script.js` 与离线 Clash 基线不因自动覆盖或误读丢失，补齐写入后回读校验（`restore_verify`）与严格 I/O 原语（`io_strict`），确保撤回动作可验证、可回溯。
  - IPv6 禁用与浏览器 WebRTC 策略写入改为键内单值精准写入与还原，彻底避免覆盖同注册表键下的其他既有项。
- **域 B · 预检 Fail-Closed 与节点深测防污染（`preflight` + `mihomo`）**：
  - 预检链路全面收口为 Fail-Closed，非 Cloudflare 来源的 403/451 阻断不再误放行；节点深测缓存 TTL 与 AI 探针时间戳彻底分离，消除跨探针互相续命或误失效。
  - 出口 IP 关联改为完整 IP 的 SHA-256 哈希，杜绝 `/16` 网段哈希碰撞导致的正常节点连坐封禁。
- **域 C · Killswitch 冷启动清理与事务锁隔离（`killswitch` + `engines` + `process`）**：
  - 冷启动阶段自动识别并清理异常残留的 `Wake*` 防火墙规则；重构事务锁引用计数（`tx_lock_count`）隔离并发修复与切点，配合进程树守卫避免竞态误判。
- **域 D · 账号体检风险保留与 429 冷却保护（`account_audit` + `watchdog`）**：
  - 外部 `sk` 凭据按机器级风险独立保留，不再被其他正常登录覆盖洗白；云端探测新增 429 限流冷却保护，避免短时高频重试触发风控。
- **域 E · 前端诚实提示与并发确认保护（`guardStore` + `ConsolePage` + `AccountAuditPage` + `CleanConfirmModal`）**：
  - 收口前端状态确认并发竞态（`ackConcurrency`）与倒计时拆分，消除静默吞错与失真成功提示。
- **域 F · 备份还原、CoworkVMService 守卫、日志与遥测（`maintenance` + `logger` + `telemetry`）**：
  - 备份还原链路保护最旧安全点不被误覆盖/清理；新增 `CoworkVMService` 守卫防止后台服务残留干扰；日志查看器支持跨归档文件连续续读，云端遥测改为每批 15 条分批上报以防超载丢包。

---

## [0.5.28] - 2026-12-23

### [重要][安全] 全链路六域深度安全与可靠性加固：撤回基线保护、预检 Fail-Closed、出口完整 IP 哈希、事务锁与外部风险隔离、备份最旧安全点与遥测分批
- **历史版本注册表提示**：`v0.5.27` 及更早版本在“禁用 IPv6”或提权写浏览器 WebRTC 策略时，会清空同一注册表键下的其他值；`v0.5.28` 已改为仅写入/还原目标值并保护同键既有项。
- **域 A · 撤回中心与配置/注册表精准可逆（`rollback` + `preflight::fix_flows` + `hooks.nsh`）**：
  - 保护非 UTF-8 `Script.js` 与离线 Clash 基线不因自动覆盖或误读丢失，补齐写入后回读校验（`restore_verify`）与严格 I/O 原语（`io_strict`），确保撤回动作可验证、可回溯。
  - IPv6 禁用与浏览器 WebRTC 策略写入改为键内单值精准写入与还原，彻底避免覆盖同注册表键下的其他既有项。
- **域 B · 预检 Fail-Closed 与节点深测防污染（`preflight` + `mihomo`）**：
  - 预检链路全面收口为 Fail-Closed，非 Cloudflare 来源的 403/451 阻断不再误放行；节点深测缓存 TTL 与 AI 探针时间戳彻底分离，消除跨探针互相续命或误失效。
  - 出口 IP 关联改为完整 IP 的 SHA-256 哈希，杜绝 `/16` 网段哈希碰撞导致的正常节点连坐封禁。
- **域 C · Killswitch 冷启动清理与事务锁隔离（`killswitch` + `engines` + `process`）**：
  - 冷启动阶段自动识别并清理异常残留的 `Wake*` 防火墙规则；重构事务锁引用计数（`tx_lock_count`）隔离并发修复与切点，配合进程树守卫避免竞态误判。
- **域 D · 账号体检风险保留与 429 冷却保护（`account_audit` + `watchdog`）**：
  - 外部 `sk` 凭据按机器级风险独立保留，不再被其他正常登录覆盖洗白；云端探测新增 429 限流冷却保护，避免短时高频重试触发风控。
- **域 E · 前端诚实提示与并发确认保护（`guardStore` + `ConsolePage` + `AccountAuditPage` + `CleanConfirmModal`）**：
  - 收口前端状态确认并发竞态（`ackConcurrency`）与倒计时拆分，消除静默吞错与失真成功提示。
- **域 F · 备份还原、CoworkVMService 守卫、日志与遥测（`maintenance` + `logger` + `telemetry`）**：
  - 备份还原链路保护最旧安全点不被误覆盖/清理；新增 `CoworkVMService` 守卫防止后台服务残留干扰；日志查看器支持跨归档文件连续续读，云端遥测改为每批 15 条分批上报以防超载丢包。

---

## [0.5.27] - 2026-12-22

### [修复][发布] 修复 AGY 被动哨兵单测硬编码时间戳导致 CI 发版阻断，正式发布 `v0.5.26` 全量特性
- **CI 稳定性修复（`mihomo::agy_infer_guard_tests`）**：修复 `r2_p1_4_iso_log_level_variants_rejected_and_staged_bucket_not_consumed_on_discard` 在日志中硬编码 `E1221 20:05` 与实时 `now_unix` 比较、超过 `BUCKET_RETENTION_MINUTES`（10 分钟）后去重桶被自动剪枝导致的跨时间窗口失败；改为基于 `now_unix` 的当前本地分钟动态构造日志文件名与 glog 时间戳，确保任意时间、任意时区运行 CI 均稳定通过。
- **正式发布说明**：`v0.5.26` 因上述单测在 GitHub Actions 失败而未产出线上 Release；本次 `v0.5.27` 完整包含下方 `v0.5.26` 全部重构与安全加固内容（五维防封评分重构、工程诚实契约闭环、AGY 跨区分流与最小推理验真、Google/AGY QUIC 禁流、Killswitch 零真空期原子替换及 22 维安全门禁）。

---

## [0.5.26] - 2026-12-21

### [重要][体验] 全维度防封评分系统重构（28/28/18/14/12）、工程诚实契约闭环（出口证据/稳定性/切点清退与读回）、AGY 跨区分流与最小推理验真、UI 窄视口自适应与 22 维安全门禁
- **工程诚实契约与切点事务闭环（`mihomo` + `node_health_policy` + `killswitch::conn_close` + `lib` + `ipcSanitize` + `NodesTrafficPage` + `guardStore` + `updater` + `diag-worker`）**：
  - **出口证据完整性单一真源**：区分 `claude.ai/cdn-cgi/trace` 成功采样轮数（`exitTraceSuccessCount`）与去重 IP 数（`multiIpSampleCount`），新增 `exitIntegrityVerified` 真源；采样不足（`< 3` 次）或 AGY 归属国未知时不再设 `integrity_verified=true`、不计入「固定单 IP」筛选、不按验证通过计出口满分（0 次封顶 ≤82、部分/AGY 未知封顶 ≤86）且前端诚实展示「出口待复核」/「单 IP · AGY 未知」。
  - **稳定性与抖动数据诚实性**：彻底移除 RTT 样本不足两轮时的 `4ms` 假抖动回退，新增 `stabilitySampleCount`/`jitterSampleCount`/`jitterSource`；零样本显示灰字「待测」（绝不伪造 `±4 ms` 或误标「超时」），单样本显示「单次采样」，2+ 轮按来源如实说明样本数与抖动（保留真实 `±0 ms` 与 `0.0%`），不再从短时样本推断完整 24 小时稳定。
  - **缺字段 Fail-Closed 防假绿**：`ipcSanitize` 与 `nodeRowViewModel` 严格白名单校验 `claudeStatus`/`riskLevel`，缺失、空串、非法类型与 `offline` 无文案时一律绝不回退 `"ok"`/`"Claude ✓"`/「固定单 IP」/「可用」。
  - **切点清退残留拦截与读回一致性**：普通确认「先清零 Claude 进程并切换」校验 `killClaudeProcesses(true)` 返回的 `afterCount` 与异常，残留或失败立即 `danger` 拦停绝不复用强制切换，清零后严格以 `forceIgnoreRisk=false` 发起切点；后端 `conn_close` 区分查询/删除失败（`Err`）与无残留（`Ok(0)`），`switch_locked_node` 捕获同步/写盘/清理失败并在切点后读回核验实际节点，前端 `guardStore.switchNode` 严格核对 `switched`、快照与节点列表读回一致性，读回不一致必报 `danger`、写盘/清理降级单列告警。
  - **验签日志时序与服务端 IP 兜底脱敏**：`updater` 下载完成回调日志改为「下载完成，正在执行 Ed25519 签名校验与安装」，仅在 `download_and_install` 返回成功后记录签名通过；`diag-worker/src/sanitize.js` 补齐线性零 ReDoS 的 IPv4/IPv6 服务端兜底遮盖（`<REDACTED:IP>`，不误杀版本号、回环与时间戳）。
- **全维度防封安全优先评分体系、抗毛刺抖动与选路/排序全面对齐（`mihomo::node_health_policy` + `protocol` + `NodesTrafficPage` + `HoverTooltip`）**：
  - 将节点健康策略与评分纯函数外迁至 `node_health_policy.rs` 并外迁 `quic_audit.rs` 保持核心模块瘦身；三端同步升级为**五维防封安全优先评分体系**（出口固定/分流一致 **28%** + IP 纯净 **28%** + 平台准入 **18%** + 断连稳定 **14%** + 延迟抖动 **12%** [延迟 6% + 抖动 6%]）：
    - **ISP 住宅 vs 常规机房硬档差**：`ISP 住宅 = 100 (28.0分)`、`常规机房 = 60 (16.8分)`（拉开 11.2 分硬档差），且常规机房非隔离总分硬封顶 **86 分**（最高称「常规固定」，「固定首选」专留 ISP 住宅），彻底根除常规机房反超 ISP 住宅倒挂；
    - **消除旧配额缓存倒挂**：仅真实通过最小推理验真（`agy_infer_verified = true`）得平台准入满分 100，旧版仅配额快照与普通连通统一为 92，并在前端明确区分「旧配额缓存」与「AGY 推理✓」；
    - **高抖动惩罚、抗冷毛刺与视觉预警**：取消抖动 20 分保底（`>250ms → 0`）、缺失延迟 `None` 降至 `30` 分；`jitter ≥ 150ms` 封顶 **78 分**标「抖动偏高」且前端标红、`≥ 50ms` 封顶 **88 分**标黄并禁「固定首选」；`compute_real_jitter_ms` 样本 `≥ 4` 时过滤单点极端冷启动毛刺同时保留持续高抖动敏感度；
    - **动态池与 24h 漂移统一封顶**：同区动态池封顶 **82 分**、跨区动态解锁池封顶 **78 分**、固定单 IP 24h 单次漂移封顶 **86 分** / ≥2 次封顶 **76 分**，彻底消除动态池豁免漂移反超固定单 IP；
    - **断链连续单调扣分与 `dropSeverity` 单一真源**：解耦「安全红线硬隔离」与「断连连续单调扣分」，修复 `1/12 = 8.3%` 偶发误隔离，已自愈保留 60% 历史风险折减、`≥ 20%` 历史高断连封顶 **85 分/80 分**并标黄取消「固定首选」，引入 24h 时间衰减与阶梯连续成功自愈；
    - **选路、排序与 Tooltip 对齐**：`pick_best_verified_node` 纳入历史高断连/抖动/无延迟分档；前后端节点列表统一按「当前置顶 → 同区优先 → **综合安全分降序** → 延迟升序」排列；`HoverTooltip` 升级 `useLayoutEffect` 实测真实宽高双向夹紧，彻底消除右栏浮窗贴边裁切。
- **AGY 服务端分流落地检测、事前最小推理验真与 400 被动哨兵闭环（`mihomo::agy_probe` + `agy_infer_probe` + `agy_auth_verify` + `agy_infer_guard`）**：
  - 新增流式有界提取 `www.youtube.com/premium` 的 `INNERTUBE_CONTEXT_GL` 归属国码与欧洲 GDPR 同意页识别，精准发现节点后台跨区分流并在节点列表醒目展示，同时排除出「固定单 IP」筛选；匿名探针去假绿，移除“未见送中”误导文案，改为中性「AGY 连通」。
  - 手动点击「验 AGY」且配额与 Mihomo `/connections` 出口对账通过后，追加本地沙盒 1 次事前最小推理验真（固定无隐私提示词 `"Reply OK only."`，429 限流绝不误判为 400 限区，启动静默模式零推理调用）。
  - 新增 `agy_infer_guard` 增量只读日志哨兵，每 15s 增量扫描本机最近活跃的 `acp-server-*.log`（冷启动预热至 EOF、单次 ≤ 256KB、截断自动重置 offset、支持跨年及闰年 02/29 与无时区 ISO 本地时区解析），捕获 `FAILED_PRECONDITION (code 400)` / `LOCATION_NOT_ELIGIBLE` 并经 `preflight_gate` / 探测单飞锁 / Mihomo 实时 `Claude-Fixed` 锁点双重复核一致后落盘且弹出原生桌面告警；同出口 IP 限区记录关联 72h 并在出口 IP 变更时失效，封堵旧缓存洗白推理限区路径。
- **Google / AGY QUIC (UDP 443) 禁流规则与 Killswitch 零真空期防泄漏（`preflight::agy_quic_rules` + `mihomo::quic_audit` + `killswitch` + `claude-verge-override.js`）**：
  - 补齐 Google / AGY 核心推理域与客户端进程 14 条 QUIC (UDP 443) 禁流规则及 `daily-cloudcode-pa.googleapis.com` / `aicode.googleapis.com` 独立分流规则，与 `claude-verge-override.js`（含 RE2 兼容 `US-MO` 放行）1:1 同步，撤回中心支持 100% 干净剥离。
  - 修复 QUIC 审计连字符剥离域名碰撞假绿（域名段严格保留 `-`）、补齐 JS `\xHH`/`\uHHHH`/`\u{H+}` 转义解码与 `+` 拼接检测防绕过，并扩充安全非 AI 规则集白名单降低误报。
  - `switch_locked_node` 切点成功后紧贴清理非新节点残留 Claude/Google/AGY 长连接（先止血再写盘同步配置），对 AGY 核心域/专属进程直连（`DIRECT`）非回环泄漏不再跳过清理；`apply_defender_block_rule` 升级零 Fail-Open 真空期两阶段原子替换（`_SwapTmp` 保护盾），确保防火墙更新期间永无断档。
- **全链路系统性安全加固与 22 维永久静态门禁（`config::fs_safe` + `win_job` + `diag-worker` + `ipcSanitize` + `check-contracts.mjs`）**：
  - **进程、沙盒与高权限文件原语**：引入 Win32 Job Object 原子清理子进程树、`BCryptGenRandom` 128-bit 独占目录与 `AbortOnDrop`；在 `config::fs_safe` 收口安全文件原语（含 Win32 `GetFileInformationByHandle` 硬链接句柄校验接入 `statusline_bridge` & `fd-quota-bridge`），清空 `rollback`/`logger`/`agy_infer_guard`/`agy_auth_verify` 生产路径裸 `fs::read_to_string` 与裸删除。
  - **并发缓存与探针防绕过**：`dual_ai_cache` 升级毫秒级单调护栏拒绝同刻/旧 `unknown` 覆写确定态，`verified_geo_cache`/`runtime_integrity_cache` 补齐时间戳单调保护；`extract_region_code` 补词边界、`resolve_final_proxy_node` 补环路 `visited`、`mihomo` 9 处代理读体统一流式有界 `read_resp_text_capped`；URL 解码 3 轮收敛封堵 4+ 重编码。
  - **云端脱敏、滑动限流与前端纵深**：`diag-worker` 拆出 `sanitize.js` 与 `rate_limit.js`，修复词法 Header 冒号空白与反斜杠奇偶性转义边界、补齐订阅/邮箱/代理/`sk-proj-` 脱敏，升级两窗滑动限流 + 原子字节预扣 + 畸形包独立防洪桶保护共享 NAT 正常用户；前端 `ipcSanitize.ts` 过滤原型污染键、限制列表上限 2000 并全字段剥离 Bidi 控制符（保留原始节点主键）；`check-contracts.mjs` 升级至 **22 维永久静态门禁**（新增前端 IPC 边界、DOM/`eval` 禁令、Worker `DELETE` SQL、生产裸 `fs::read_to_string` 基线与 `Cargo.lock` 版本守卫）。

---

## [0.5.20] - 2026-12-20

### [重要][稳定性][体验] HUD 主线程零死锁与拖拽防抖加固、靠边脱靠交互修复、ND-02 热重载宽限与 DNS 瞬态抖动复核
- **HUD 主线程串行调度防死锁与零阻塞拖拽防抖（`hud_window` + `lib.rs` + `state.rs`）**：
  - 所有后台/异步悬浮窗几何与平移动画统一收口至 UI 主线程（`AppHandle::run_on_main_thread`）执行，并用 Win32 原生非阻塞 `GetWindowRect` 替代跨线程同步 `SendMessageW`，彻底根除工作线程 `SetWindowPos` 与 UI 主线程持锁或原生模态拖拽相遇引发的消息泵互锁假死；已在 UI 主线程且 `duration_ms == 0`（或位移 `<= 1px`）时直接同步定位，消除 `show()` 首帧旧位置闪现。
  - `WindowEvent::Moved` 升级为 UI 主线程零写锁、零磁盘 I/O 的 64 位原子坐标暂存（`pack_window_pos` / `unpack_window_pos`，完整保留左副屏负坐标）+ 单任务防抖合并，修复防抖协程退出瞬间的 `HUD_MOVE_SCHEDULED` TOCTOU 竞态丢失；`resize_hud_height` 改用非阻塞 `try_read` 防止阻塞 UI 线程；Windows 文本缩放倍率缓存升级为 48 位单调毫秒戳 + `wrapping_sub`，消除 49.7 天 32 位回绕冻死风险；`handle_tray_quit` 主线程唤起确认窗失败时补齐 `logger::log_failure` 留痕并异步回退 `fast_hide_and_exit` 清理退出。
- **悬浮窗靠边/脱靠交互体验与状态一致性修复（`hud_window` + `HudCard.tsx`）**：
  - 修复取消靠边（`set_hud_edge_docked(false)` 及 `update_config` 补丁路径）在滑出动画前误将屏幕外半隐坐标 `peek_x` 持久化到 `config.hud_position` 的问题，统一计算目标展开位置 `open_x` 并经多显示器可见性校验后落盘；修复左侧副屏半隐态切换卡片/圆球形态时先缩尺寸导致 0 重叠跳回主屏的顺序竞态（先采样显示器与最近屏幕兜底再缩放）；`apply_committed_config_effects` 改为在主线程闭包内实时读取 `hud_dock_expanded`。
  - 修复靠边展开/收起动画途中被左键轻点打断后残留 `hud_dock_expanded == true` 却停在半路的问题：未接近目标位时立即按实际坐标同步状态，并在左键释放后按光标是否仍在热区自动补展开或平滑收回；同步修复靠边展开态点击关闭隐藏至托盘后再重新开启显示时 `dockedOpen` 状态未复位导致悬停无法滑出的问题。
  - 前端 `HudCard` 修复长拖拽超过 260ms 松手误触发打开主界面的 `suppressClick` 提前倒计时问题，拦截脱靠异步完成前已松开左键（`mouseup` / `blur`）场景下的误拉起原生拖拽，补齐脱靠 160ms 滑出动画结束后的幂等物理尺寸复核（防动画锁期间首轮 `resizeHudHeight` 丢包），并将异步窗口调用空 `.catch` 补齐上下文告警留痕。
- **ND-02 内部修复热重载 10s 宽限防误封（`engines::node_lock` + `lib.rs`）**：
  - 本工具执行单项修复（`fix_preflight_item`）或一键修复（`one_click_fix_all`）改写 `Script.js` 并热重载 Clash 期间及事务结束后的 10 秒宽限窗口内，豁免非主动切换下 `Claude-Fixed` 瞬时节点回落抖动的 ND-02 外部偷换告警与热熔断（全态阻止瞬时回落节点覆写锁定基线，而修复流程显式主动切换到健康节点时仍正常跟随刷新基线；宽限结束后仍不符的跳变正常恢复监测）。
- **DNS 预检单域瞬态抖动 250ms 二次复核（`preflight::dns_probe`）**：
  - 常规预检并发直查 `DNS_QUERY_BYPASS_CACHE` 命中「至少 1 个核心域已落入 `198.18.0.0/15` Fake-IP、个别核心域瞬态回退物理网卡且无 `RealIpv6` 真实双栈泄漏、无 `Timeout`」时，短延迟 250ms 执行最多 1 次全三域复核并完整记录两轮探测日志，降低并发竞态假红灯同时保持 IPv6 泄漏零容忍。
- **核心大文件减重重构与单测补强（`lib.rs` / `hud_window.rs` / `HudCard.tsx` / `hudPreviewState.ts`）**：
  - 将悬浮窗几何计算、多屏外边缘检测、靠边平滑动画与悬停看门狗从 `lib.rs` 抽离至职责模块 `hud_window.rs`，将预览态 URL 参数与 6 类状态快照映射从 `HudCard.tsx` 拆至 `hudPreviewState.ts`，大幅压降核心文件体积并补齐核心纯函数与拖拽时序回归单测。

---

## [0.5.19] - 2026-12-16

### [重要][安全][体验] AGY 真实登录核验加固、ChatGPT/Codex 纳入 Claude-Fixed 与三平台实时连接监控、节点流量列宽重排
- **AGY 真实登录准入核验与安全加固（`mihomo::agy_auth_verify`）**：
  - 新增主窗隔离命令 `verify_agy_for_current_node`：仅从官方安装目录定位 `agy.exe`（禁用不可信 `PATH` 回退），前置硬校验 **TUN 模式已启用**（未开启 TUN 直接拦截绝不启动子进程，防暴露本机直连 IP）并向子进程显式注入 Mihomo `mixed-port` 代理环境变量及清除 `NO_PROXY`；在独立临时目录无黑窗执行 `agy.exe usage --json`（零对话配额消耗、25s 硬超时 + 仅未退出时强清进程树防 PID 复用误杀、支持无尾部 `\b` 约束的完整 OAuth Token 脱敏）。
  - 并发 120ms 轮询 Mihomo `/connections` 对账策略链：精确限定 `agy`/`agy.exe` 防止 Antigravity IDE 冒充，排除被本产品规则主动 `REJECT` 的非核心遥测域污染，强制要求至少 1 条核心域连接命中 `Claude-Fixed` 锁定落地节点才可点亮绿勾；独立持久化缓存 `~/.fd-claude-guard/agy-auth-cache.json`（与匿名探针隔离）；启动自动验真配置项 `autoVerifyAgyOnStartup` 默认关闭（`false`），且自动静默模式对 `preflight_gate` 采用非阻塞 `try_lock`。
- **ChatGPT / OpenAI / Codex 平台支持与三平台实时连接（Schema `v6 → v7`）**：
  - **路由迁移说明**：Clash 覆写脚本与 Rust 规则同步升级至 `FD-CLAUDE-GUARD-SCHEMA: v7`（位于 Claude 第 1 优先级安全层与本机回环放行之后，绝不抢占 Claude 顺位），将 `openai.com`、`chatgpt.com`、`oaistatic.com`、`oaiusercontent.com`、`chat.com`、`sora.com` 与 `ChatGPT.exe`/`codex.exe` 进程统一锁入 `Claude-Fixed` 与 Anthropic 共用固定出口并禁 UDP 443 QUIC，同时在 `fake-ip-filter` 与 `sniffer.skip-domain` 中清洗上述绕过项（撤回时支持全量对称剥离）。老用户同步规则后，原有独立 OpenAI 分流将被并入 `Claude-Fixed`。
  - **无状态 GPT 节点探针（`mihomo::gpt_probe`）**：零账号凭据并发探测 `api.openai.com/v1/models` 与 `chatgpt.com/`，精准识别 VPN 封禁页（`Unable to load site / If you are using a VPN`）、地区不支持（`unsupported_country_region_territory`）与 Cloudflare 弹盾（仅 403/429/503 或 `cf-mitigated` 头判盾，避免 2xx 内嵌脚本误报），与 Claude/AGY 并行探测零增耗时，且绝不因 GPT 不可用误拉黑可用 Claude 节点。
  - **三平台实时连接区分（`killswitch::ai_platform` + `LiveConnectionsPanel`）**：实时连接收录并区分 **Claude / Gemini / GPT** 三平台连接（过滤普通非 AI Google 杂流量），新增顶部三平台筛选分段与行内三平台色标。**安全边界说明**：GPT / Gemini 脱组泄漏在实时连接表中正常标红提醒并支持手动掐断，而后台 2 秒雷达自动掐流（`auto_cut_severe_leaks_on`）与 Claude 活跃端面统计严格限定仅作用于 Claude 平台，防止规则迁移过渡期误掐非 Claude 流量或击穿共享域护栏。
- **节点质量页列间距均衡重排与三平台纯状态展示**：
  - 严格遵循设计规范 §3.2 实宽紧贴 + `space-between` 均分列距重构 7 列布局（移除当前锁定行操作列冗余的「当前锁定」胶囊，仅保留「测节点」「验 AGY」双按钮，消除原两处大片空白并完整展示节点名）；平台支持列统一为「灰字绿勾」（Claude、GPT 与 AGY 实测通过均使用 `.plat-ok`，仅 AGY 匿名探针可达使用灰色 `.plat-gray-check` 区分）。
  - 经用户明确确认，保留顶栏 Emoji 胶囊更新微标样式与文案（`✨ 新版本发布 ！！` / `🛡️ 安全更新发布 ！！`）。

---

## [0.5.17] - 2026-12-14

### [重要][安全][体验] 隐私出站全链路锁代理、控制端结构化三态发现、Orca 会话额度被动同步、15m 短连接留痕及双端一致性加固
- **隐私红线与日志脱敏加固（`TELEM-01` / `endpoint_probe` / `sanitize_ext`）**：
  - 祈愿投票、L2 遥测、反馈工单与匿名心跳全链路升级为控制端三态发现 `EndpointDiscoveryResult` / `ControllerProbe`（`Present / ConfirmedAbsent / Indeterminate`，Windows 命名管道与 HTTP `/version` 均保留结构化底层错误：仅 `open` 阶段明确 `ErrorKind::NotFound` 且 `raw_os_error == Some(2)` 才判 `ConfirmedAbsent`，彻底杜绝 `os error 230/231/232/233` 误匹配及打开后读写报错误判；目录枚举改用显式逐项校验杜绝 `.flatten()` 吞错，支持多候选部分成功）+ 端口三态探测 `LocalPortProbe`（`Open / Refused / Indeterminate`）+ 出站三态路由 `ProxyRouteState` 与以探测开始时刻起算的 5 分钟离线新鲜度守卫；同步新增 `proxy_obs_seq` 单调代际守卫，雷达观测到代理恢复上线瞬间失效旧离线凭证并阻断旧离线快照晚到倒灌，确保仅控制端明确缺失且端口明确 `ConnectionRefused` 且在新鲜度窗口内才允许直连，任何探测超时/请求错误/信号矛盾/过期旧离线/端口为 0/首检未完成一律 Fail-Closed 拒绝直连（杜绝暴露住宅真 IP），且仅在 HTTP 2xx 且响应 JSON 显式返回 `"ok": true` 时落盘入账；常规唤醒/切网正常恢复不再消耗每日 L2 故障配额；
  - 新增 `logger::sanitize_ext`：对 JSON 实施键名+值及容器（数组/嵌套对象/数字值）递归透传脱敏（命中 `secret`/`password`/`token`/`cookie`/`privateKey`/`cf_clearance` 等强制掩码，安全统计/布尔豁免严格限定数值与布尔类型，拦截 `tokenCode` 字符串与敏感容器内数字并保真 `tokenCount`/`hasToken`），分享 URI 脱敏前置至邮箱/IP 之前消除尖括号截断，支持含空格/括号/标点/末尾 `/Users/<name>` 路径脱敏（不误伤 URL 小写 `/users/`）与按需缓存自定义 `CLAUDE_CONFIG_DIR`；
  - AI 工具箱祈愿池升级为严格云端回执事务 + 跨文档唯一 `nonce` 防跨 iframe 重载串单：提交中防重复点击且不提前扣额落盘，仅收到同源匹配 `requestId` 且 `ok === true` 回执才入账一次，云端拒绝或超时绝不扣减今日次数并保留草稿支持重试。
- **Orca 协同识别、15 分钟短连接留痕与 30 分钟省流巡检**：
  - 实时进程雷达与连接解析识别 Orca 托管 Claude CLI（支持 `Orca.exe`/`orca-sidecar.exe`/`orca-terminal-host.exe`），后代强杀白名单纳入 Orca 进程防止误伤宿主，多端并发防连接串标且纯浏览器连接零 Win32 扫描开销；新增 `account_audit::orca_quota` 零外网被动额度源（零子进程纯只读 `orca-usage-readings.json` 采集 + 重解析点校验 + 多账号 `org_prefix8` 强归属零串账，仅运行 Orca 时触发、复用 20s 尾沿静默防抖与 60s 冷却、严格物理上界与同号择新）；
  - `SnapshotStore` 新增进程观测单调序号 `proc_obs_seq` 防耗时预检旧快照回写覆盖雷达新观察，预检同瞬间原子采集宿主分项并由前后端统一钳位上限；
  - 新增 `killswitch::recent_history` 15 分钟短连接滚动历史（防墙钟回拨与长采集空窗复活失真），解决 CLI/Orca 短连接瞬间归零盲区且严格隔离活跃未确认异常与熔断计数；新增核心域/附属域显示开关与多端筛选 Tab 归零自动回退；
  - 定时全量外网巡检改为锚定 `next_full_audit_epoch_ms`（0 进程+托盘隐藏待机暂停、深度审计自动顺延、活跃/前台每 30 分钟复核），同步对齐控制台倒计时与托盘恢复/外部启动（含 `WarnOnly`）即时过期复检。
- **探针诊断、HUD 工具窗与全站交互体验**：
  - 新增 `hud_window` 模块且 HUD 默认 `visible: false`，通过 Win32 `WS_EX_TOOLWINDOW` 风格就绪后再显隐，彻底消除启动闪框与任务栏残留；
  - 托盘右键菜单隐藏 CPU/内存资源状态项，保持菜单清爽并消除单核 CPU% 与任务管理器口径偏差；
  - API 可达性探针总预算放宽至 7500ms（单轮 3500ms），`node_geo` 持续故障判定增加 120s 抖动窗口（排除 `"非 CF 403"` 反向误判并支持时钟回拨重锚）；Mihomo/Preflight 补齐 `reqwest::Error` 结构化分类、多层 `source()` 原因链与精确耗时埋点，CF 挑战探针改用 8KB 有界流式读取；日志去重键升级至 5 元组并写入摘要 `meta`；
  - 节点列表排序统一为「当前锁定置顶 → 同区优先 → 延迟升序 → 评分降序 → 名称」（修复多无延迟节点 `NaN` 排序与过度标黄）；全站浅/暗主题与状态色克制降噪，账号审计展开行采用通栏微抬升零嵌套边框；
  - 统一双端清理后封号组织锁存失效原语（仅清桌面端时跨阶段幂等保留 CLI 残留被封组织）、升级活跃 `.jsonl` 会话为 64 MiB 流式容错尾扫（消除超大/含非 UTF-8 字节会话反复触发 `local_read_failed` 告警）；前端重构并发已读精准回滚（`AckConcurrencyTracker`）、`excludeCritical` 非危急已读同步及静默更新在途的手动检查更新即时穿透反馈。

---

## [0.5.8] - 2026-12-13

### [重要][安全] 核心防封裁决根治、三端日志单行分类防连坐与云端免日志自闭环诊断回执
- **核心防封与运行态一致性加固（`FIX-01 ~ FIX-07`）**：
  - **修复/重测统一运行时风险处置与规则完整性防护**：`fix_preflight_item`、`one_click_fix_all`、`switch_locked_node`、深检收尾、`retest_current_locked_node`、`reset_node_drift_baseline` 与账号确认入口统一经 `commit_preflight_with_risk_and_telemetry` 提交后评估运行期风险并同步最新快照 `rev`；`current_node_probe` 测速前实时校验 Mihomo 核心分流规则仍在位，防止规则丢失时直连出口污染 72h 节点缓存；
  - **禁区过滤、唤醒安全窗与清理覆盖加固**：`BLOCKED_EXCLUDE_FILTER` 通过 Go RE2 局部大小写 `(?-i:...)` 补齐大写 `BY/CU/MO`（保留 `Powered by`/`CU9929`/`US-MO` 安全边界），纯 `proxy-providers` 展开 0 合规节点时 Fail-Closed 回退 `REJECT`；唤醒 15s 安全窗拆墙前增加核心规则快检并优先经 `mixed_port` 探测 `cdn-cgi/trace` 拦截禁区落地；`maintenance` 将 `service worker`/`blob_storage`/`webstorage`/`transportsecurity`/`network persistent state` 纳入登录态彻底清洗，`local_scan` 补齐 `Claude-Data` 根级与 MSIX 状态目录，封号闩锁按实际双端清理范围精准解锁；
  - **三端统一日志单行分类器与主体精确归属（`account_audit::log_line_classifier`）**：统一修复 UTC 日志 `[2026-...Z]` / `2026-...Z:` 8 小时偏移与 `mcp*.log` 第三方 `orgId` 隔离；严格逐行词法匹配排除布尔假值（如 `"account_banned":false`、`revoked=false`）、紧邻英语否定短语（`not revoked`）、成功续期 `forced_renewal succeeded` 与 `len=1300` 误中（同时保留同行其他独立肯定封禁证据防掩盖），并对 128+ 组超长列表备注及非账号上下文中的 `disabled` 实施主体域隔离（仅紧邻账号/组织主体域才判封禁，杜绝分组/插件禁用备注误封），单独 `400 invalid_grant` 降级为会话失效提醒；封号闩锁严格按行内明确 `orgId` 归属（绝不嫁祸后登录健康组织）并由预检同步消费防日志轮转假绿；`claude_acct` 诚实区分「1 账号多组织」与「多账号混登」，`claude_ban` 与 `cloud_probe` 区分组织停用与个人封禁、明确官方验证/申诉与本机清理边界；
  - **配置原子事务、快照撕裂、在线更新目标绑定与写线程隔离**：`config::tx` 新增 `mutate_config_and_save` 收口防抖与自定义域名局部更新（杜绝跨 `.await` 整包覆盖并发字段）；在线更新下载安装强制绑定用户确认的目标版本号（防后台新版本检查漂移错装未确认版本），并在复检已处最新版时即时同步 `up_to_date` 状态清理陈旧更新提示；清理凭据同步清空快照额度并在写锁内覆盖实时熔断与未重算流量异常；`logger::writer` 按目录隔离淘汰溢出状态消除跨目录 `log_writer_recovery` 污染；官网 `releaseSource.ts` 对齐双源超时预算并强制校验官方 GitHub Release 下载前缀与安全文件名白名单。
- **零 D1 迁移云端免日志根因定位与发版修复配对回执（`DIAG-01 ~ DIAG-02`）**：
  - **60 秒黑匣子尾迹、3KB 硬门禁与 14d 离线补传三端一致（`telemetry::diag_trail` + `diag-worker/src/admin_diag.js` + `resolution_matcher.js`）**：L2 工具故障事件自动挂载近 60s 内最近 10 条白名单强脱敏运行日志尾迹 `diagTrail` 与 `runtimeSnap`（新增必检项连续非离线失败与节点锁恢复失败事件，单条事件硬控 `<= 3072B`）；`diag-worker` 升级二级时间窗限流（单 IP `200/h` + 设备细粒度限流），管理端 `?kind=event`、`?kind=events`、`?kind=device` 三端同源按设备独立 `14d + 5m` 离线补传收件窗口合并拉取恢复记录（覆盖跨周断网补传并支持单设备窗口溢出靶向补查），支持按 `failedClientEventIds` 精确关联同事故周期多次修复尝试并分别返回单次尝试耗时 `elapsed_secs` 与整次事故总耗时 `incident_elapsed_secs`，同时区分客户端真实观测恢复时刻与服务端收件时刻；
  - **本地挂起账本与同事故周期多尝试发版验证回执（`telemetry::incidents`）**：`pending-incidents.json` 支持同标签待补传恢复回执与新发未结故障并存，同一未结事故周期累加 `attempts` 时完整收集同周期全部失败 `failedClientEventIds` 与 `firstFailedAtUnix`，按编入稳定故障短哈希的 `incident_id` 精确销账（根除同批合发、恢复配额耗尽及同秒销账去重碰撞，销账后新发独立复发故障重新起算绝不跨周期串连），后续恢复为 `Ok` 时按严格 SemVer 升级方向与触发入口精确归因 `version_upgrade` / `auto_fix` / `one_click_fix` / `manual_preflight` / `background_preflight`，通过独立恢复日配额发送幂等 `fix_incident_resolved` 回执。

---

## [0.5.7] - 2026-12-13

### [重要][体验][安全] 出口不可达原地重测首选、当前锁定节点零切点原子互斥单测与实时日志黄/红未读联动引导
- **控制台「出口节点真实可达性」未通过主行动分级（`ConsolePage` + `NodeGeoFailActions`）**：
  - 仅在探测超时 / 无法连通 Anthropic API 等瞬时波动导致的未通过状态下，将右侧详情底部首选主蓝 CTA 置为「重新实测当前节点」（直连原地单测通道与节点页缓存口径 100% 同步），次选提供「前往『节点流量』查看与切换节点 →」；
  - 明确实测为禁区落地、Cloudflare 403 拉黑、高危 IP 或本地代理离线时，仍保持「前往更换节点 / 修复前置项」为主按钮，并保留次级「重新实测当前节点」入口。
- **节点流量页当前锁定节点诚实不可用态与原子互斥原地单测通路（`engines::current_node_probe` + `mihomo` + `NodesTrafficPage` + `NodeQualityRow`）**：
  - 新增主窗强隔离命令 `retest_current_locked_node` 与独立模块 `engines::current_node_probe`，与批量深度核验共享 `AtomicU8` 单飞互斥锁与 RAII Guard，彻底封堵并发切节点串 IP 与 72h 缓存污染；全程不调用 `select_proxy_in_group`，在 Claude 运行或节点不可用态下安全放行，探测后复核 `Claude-Fixed.now` 未被外部切走且严格排除 `abuser`/`proxy` 高危 IP 假绿；
  - 修复重测期间 `guard://preflight-updated` 竞态丢包、去除重复第 3 轮外网探测，前端白名单诚实评估 Toast，并在当前节点被名称禁区过滤缺失时诚实标红顶部统计卡；
  - 当前锁定节点不可用时，顶部统计卡与列表行统一切换为柔丹红「当前不可用」状态（默认「可用节点」首行置顶露出），紧邻左侧提供「重测」小按钮一键原地复核，重测期间自动禁用并发批量重测与切换锁定按钮。
- **账户审计「实时日志」三处入口黄/红未读视觉联动（`AccountAuditPage` + `LogMonitorCard` + `account-audit.css`）**：
  - 顶部「实时日志」分段 Tab、左下「日志监控」入口卡与日志列表「全部标为已读」按钮三处统一按红高危 / 黄警告 / 0 未读静默三态联动着色（补齐计数归一化与悬停告警边框保护）；保持普通警告切入自动清零、高危异常须人工确认清除策略不变。

---

## [0.5.6] - 2026-12-13

### [优化][体验] 出口不可达原地重测首选、当前锁定节点零切点安全单测与实时日志黄/红未读联动引导
- **控制台「出口节点真实可达性」未通过主行动分级（`ConsolePage` + `NodeGeoFailActions`）**：
  - 仅在探测超时 / 无法连通 Anthropic API 等瞬时波动导致的未通过状态下，将右侧详情底部首选主蓝 CTA 置为「重新实测当前节点」，次选提供「前往『节点流量』查看与切换节点 →」；
  - 明确实测为禁区落地、Cloudflare 403 拉黑、高危 IP 或本地代理离线时，仍保持「前往更换节点 / 修复前置项」为主按钮，并保留次级「重新实测当前节点」入口。
- **节点流量页当前锁定节点诚实不可用态与原地单测通路（`engines::current_node_probe` + `NodesTrafficPage` + `NodeQualityRow`）**：
  - 新增主窗强隔离命令 `retest_current_locked_node` 与独立模块 `engines::current_node_probe`：全程不调用 `select_proxy_in_group` 切换策略组，在 Claude 进程运行或节点不可用态下安全放行原地深度复核（仅拦截并发批量核验与 DIRECT/GLOBAL 模式），并同步刷新控制台与悬浮窗状态；
  - 当前锁定节点不可用时，顶部统计卡与列表行统一切换为柔丹红「当前不可用」胶囊（不可用时在默认「可用节点」视图首行置顶露出），紧邻左侧提供「重测」按钮支持一键原地复核。
- **账户审计「实时日志」三处入口黄/红未读视觉联动（`AccountAuditPage` + `LogMonitorCard`）**：
  - 顶部「实时日志」分段 Tab、左下「日志监控」入口卡与日志列表「全部标为已读」按钮三处统一按红高危 / 黄警告 / 0 未读静默三态联动着色，明确指示查看与清除位置；保持普通警告切入自动清零、高危异常须人工确认清除策略不变。

---

## [0.5.5] - 2026-12-13

### [重要][安全] 快照写锁原子继承、Windows 代码页防误判回归、历史订阅缓存迁移与单实例二次硬仲裁
- **根治预检并发交错倒退覆盖最新额度快照（`lib.rs` + `snapshot_store.rs`）**：
  - 移除 `merge_killswitch_and_log_triggers` 在写锁外提前预拷贝旧 `quota_*` 字段与预对齐 `snap.rev` 的竞态路径，全部预检/修复/换节点提交统一由 `SnapshotStore::commit_replaced` 在写锁临界区内继承当前最新内存额度并单调递增 `rev`（后台切号清空额度后亦保持空态，旧额度绝不复活）。
- **修复 Windows 代码页繁体/GBK 字节被误判为无 BOM 纯中文 UTF-16LE 的乱码回归（`startup_audit`）**：
  - 严格对齐 `decode_windows_bytes_with_code_page` 与 `decode_windows_cmd_output` 8 级解码优先级（空串 → UTF-16LE BOM → 含 `0x00` 特征无 BOM UTF-16LE → 合法 UTF-8 → 严格 `CP_OEMCP`/`CP_ACP` `MB_ERR_INVALID_CHARS` 且无除 `\t`/`\n`/`\r` 外的非法 C0 控制字符 → `try_decode_cjk_utf16le_no_bom` → 宽松代码页 → `from_utf8_lossy`），修复 CP936 繁体（如 `"測試"` `9C 79 D4 87`）被误判为乱码的问题，同时保留无 BOM 纯中文 UTF-16LE 还原能力。
- **订阅周期修复补齐历史磁盘缓存平滑迁移（`account_audit` + `AccountAuditPage`）**：
  - `CloudProbeSnapshot` 新增 `subscription_created_at_source` 来源标记（新核验命中 `current_period_start` 时显式标记 `"current_period_start"`）；
  - 新增 `sanitize_legacy_cloud_snapshot_subscription_cycle`，在磁盘 `account-audit-cache.json` 加载与审计报告构建双入口清洗 `v0.5.4` 遗留无来源标记的旧 `subscription_created_at` 及派生天数（完整保留套餐、渠道、邮箱掩码、注册时长、KYC、额度与 `subscription_ends_at`），前端 `AccountAuditPage` 同步校验 `subscriptionCreatedAtSource === "current_period_start"` 后才允许回退云端周期起点。
- **日志去重饱和零丢失与 IO 失败恢复（`logger::writer`）**：
  - `LogWriter` 新增按目录隔离的有界待落盘汇总队列（单目录上限 128 条、最多 16 个目录桶，溢出累计非递归计数防 OOM）；64 个去重桶全满淘汰 `suppressed > 0` 旧桶前先格式化入队，且仅在日志文件打开、`write_all` 与 `flush` 全部成功后才弹出队列，目录不可写恢复后自动补写汇总及非递归 `log_writer_recovery` 诊断记录。
- **单实例异常降级二次独占文件锁硬仲裁与可观测性门禁增强（`engines::single_instance` + `diag-worker` + CI）**：
  - 当命名互斥锁创建失败或主/备双互斥锁均被同会话非管理员进程预占时，对 `%LOCALAPPDATA%\FDClaudeGuard\instance.lock`（缺失时回退 `temp_dir`）执行 Win32 `share_mode(0)` 独占读写文件锁二次硬仲裁，抢锁成功随进程生命周期持有句柄，遇共享冲突立即唤醒存活实例并退出，彻底封死双高权实例并发写；
  - `diag-worker` 管理端祈愿池统计精确分离已识别独立设备 `unique_devices` 与匿名提交条数 `anonymous_submissions`，新增 `ranking_sample_limit: 5000` 采样上限元数据；
  - `package.json` 与 `.github/workflows/ci.yml` 正式接入独立 `npm run check:swallow` 吞错留痕门禁及 `tests/website-release-source.test.mjs`、`tests/swallow-guard.test.mjs` 自动化回归。
- **v0.5.5 终审合同缺陷与可观测性门禁闭环修复（`killswitch` + `preflight` + `config::tx` + 前端提示）**：
  - **M-01 诚实熔断文案与证据三态透传**：清理 `lib.rs` 各自动熔断触发路径在执行前预写死「已自动 4 层热熔断」的文案，改为在 `trigger_four_layer_killswitch` 返回真实 `KillSwitchState` 后由 `killswitch::snap_sync` 纯函数按 `firewall_evidence_known` / `firewall_applied` 生成诚实 HUD 与通知文案；`KillSwitchState` 序列化 `firewallEvidenceKnown` 并对齐前端中性分支；
  - **A2 × P-01 单项修复动作结果透传**：保留 `FixResult.success == item_ok` 语义，在 `FixResult` 新增 `actionOk` 字段并由 `finalize_fix_item` 透传，前端 `buildFixItemToast` 在 `res.success && !res.requiresManualStep && res.actionOk === false` 时如实提示「当前项实测已通过（自动写入未生效）」；
  - **M-03 `/connections` 结构校验与 M-06 / 写盘竞态根治**：`parse_live_connections_http_response` 校验顶层 JSON 对象须含 `"connections"` 键且仅允许数组或 `null`（兼容 Mihomo 0 连接 `nil` slice），非法结构记 `parse_error` 保留上轮基线；`config::tx` 仅在 `boot_start` 实际翻转时同步/回滚开机自启，并通过 `append_acked_log_ids_and_save` 在同一写锁临界区合并落盘根除旧克隆覆盖新配置；`api_probe` 补齐客户端构建后 `< 400ms` 剩余预算边界阻断。

---

## [0.5.4] - 2026-12-10

> 本版本是自 `v0.4.39` 之后的首个正式发布版本，完整包含 `v0.4.40 ~ v0.5.4` 内部迭代的全部新功能、优化与修复。

### [重要][安全] 根治 Mihomo v1.19+ 切网/唤醒 Fake-IP 误熔断、锁定节点防漂移、免 UAC 启动器与 AGY 探测升级
- **订阅周期真实化与简约 UI 展示（`account_audit` + `AccountAuditPage`）**：
  - 拆分 `account_audit::subscription_label` 与前端 `src/lib/subscriptionDisplay.ts` 独立纯函数模块，恢复标准格式并同步压缩存量超大文件体积；
  - 补齐 Anthropic `/subscription_details` 候选到期/下次扣款字段（`next_charge_at` / `next_charge_date` / `plan_ending_at` / `plan_ending_before`，按优先级跳过 `null` 提取），严格区分「下次扣款 YYYY-MM-DD」（不参与过期判断）与「到期 YYYY-MM-DD」语义，统一友好日期展示杜绝原始 ISO 时间串渗入标签，彻底移除组织创建日兜底与残留 `% 30` 伪算；
  - 对 Apple / Google 应用商店托管内购（官方网页接口日期字段全 `null`），禁用本地 `.claude.json` 旧订阅时长回退，简约诚实展示「周期见 App Store / Google Play · 扣款日见商店 / 未返回扣款日 · 24h 内新购请自查」。
- **网页端时长统计去噪、AGY 假绿修复与热熔断遥测级别修正（`process::surface` + `mihomo::agy_probe` + `lib.rs`）**：
  - 网页端活跃统计收窄为仅认 `claude.ai` 且按连接累计自上次判活以来的流量增量（达到 `>= 512B` 判活并重置，或新建显著有效连接 `>= 8192B`），并在 `/connections` 瞬态拉取失败时保留追踪基线，兼顾过滤后台空挂/重连噪声与识别缓慢流式输出（涓流）对话；
  - 修复 AGY `cloudcode` 路将 5xx / 429 / 未知状态误判为 `Some(false)` 导致 API 超时时假绿成 `AGY ✓` 的缺陷（抽离 `classify_cloudcode_status`，仅 2xx 及跳转 Google 登录页判可达，403/451 及跳往限区页判限区，5xx/429 等一律归无结论）；
  - `runtime_hot_killswitch` L2 遥测级别由 `error` 修正为 `warn`（防护生效告警而非程序故障）。
- **隐私外发零直连、锁定节点健康切回与退出/监听稳定性加固（`telemetry` + `node_lock` + `log_watch` + `fd-launcher`）**：
  - 本机 Clash 在线时，排障上报、L2 遥测与匿名心跳一律只经本机代理发送，代理失败即放弃本轮，绝不回退直连暴露住宅真实公网 IP；
  - 锁定节点被外部改动后，切回前先经 Mihomo 实测连通性：锁定节点已失效时改为提醒重新选择而不强行切回，同一组切回通知 10 分钟内只弹一次；
  - Mihomo v1.19+ 未上报 `dns.ipv6` / `find-process-mode` 时如实标注「未上报（以实测为准）」，不再默认显示 `(OK)`；
  - 正常退出前先落盘运行日志；Claude 日志监听在持续写入期也会定时发现新目录并可即时停止；复用的命名管道遇空闲回收时切节点与掐连接自动重试（强制重载配置除外）；日志异常去重集合超限裁剪后不再重复弹窗；
  - 管理员安装器不再触碰任何用户可写子目录，旧版 currentUser 安装残留改由免 UAC 启动器以普通权限按固定文件名清理（状态栏仍在引用的旧额度桥接器会保留）。
- **根治休眠唤醒与网卡抖动安全窗误熔断（`wake_policy` + `pipe_client`）**：
  - 修复 Mihomo v1.19+ `GET /configs` 默认不返回 `dns` 字段时被错误回落为 `dns=normal`、导致 15s 唤醒/切网安全窗与 800ms 断连瞬态复查持续判定 `config_incomplete` 并 100% 升级 4 层误熔断的严重缺陷；
  - `parse_configs_body_cached` 对缺失 `dns` 诚实标注 `unreported`；安全窗与瞬态复查接入统一实时 Fake-IP 探针（Windows 下使用 `DnsQuery_W` 绕过本地缓存直查 `DNS_TYPE_A` 并严格过滤 `DnsSectionAnswer`，同步阻断非 Fake-IP IPv4 与混合公网 IPv4，同时规避 `dns.ipv6: false` 下显式强查 `AAAA` 诱发 Windows SMHNR 副网卡回出公网 IPv6 导致误熔断）。
- **锁定节点唯一真源与自动防漂移对账（`engines::node_lock`）**：
  - 用户在 FD 内锁定的节点成为 `Claude-Fixed` 唯一权威真源：Clash 重启、订阅刷新或外部误切导致节点漂移时自动切回锁定节点（与熔断冻结态、Kill-Hold 盯防、深度测速及 15s 唤醒安全窗严格互斥）；
  - `sync_clash_selection_everywhere` 改为显式传播错误并在失败时清理豁免槽，杜绝切换失败仍误写 `profiles.yaml` 或弹假恢复通知；新增无 TTL 依赖的修复事务追踪守卫，确保弱网/多步一键修复后确定性落盘新锁；DNS 热重载与深度核验恢复统一校验 `Claude-Fixed` 白名单并优先恢复有效锁定节点。
- **优化 AGY (Google Antigravity) 节点探测流程与强制重测闭环（`mihomo::agy_probe`）**：
  - 拆分独立 AGY 探针子模块：`www.google.com` 改用 `HEAD` 仅检查 `Location` 送中头，`daily-cloudcode-pa.sandbox.googleapis.com` 改用无跳转模式省去 302 登录页拉取开销，并配备独立代理连接池与 `6s → 7s` 冷握手自动重试，根治高延迟住宅节点因 4s 超时批量误判「AGY 待测」的问题；
  - 强制重测当前分组/固定单 IP 与刷新当前节点前自动清除内存旧缓存，且当前节点磁盘缓存为「AGY 待测」时自动补测（受 5 分钟内存缓存节流，杜绝每次刷新重复外连），仅拿到确定结论时回写 72h 缓存；无跳转模式下 3xx 改按 `Location` 判定，跳往送中/限区页一律判「AGY 限区」，其余跳转视为无结论，绝不误判「AGY ✓」。
- **免 UAC 快捷方式启动器与 NSIS 完整生命周期（`fd-launcher.exe` + `single_instance` + `hooks.nsh`）**：
  - 新增无管理员清单的轻量启动器 `fd-launcher.exe`，桌面与开始菜单快捷方式（含开始屏幕磁贴与 GUI Finish 页创建路径）统一指向启动器：主程序已运行时直接触发命名唤醒事件零 UAC 唤出主控制台，未运行时再经 `ShellExecute` 走正常 UAC 拉起；
  - 唤醒事件采用最小权限 SDDL（优先显式 `O:BA` 兼容域控 `Nodefaultadminowner=1`，交互用户仅 `READ_CONTROL | SYNCHRONIZE | EVENT_MODIFY_STATE`）、`CreateEventW` 后紧接检查 `ERROR_ALREADY_EXISTS` 拒绝复用抢注事件、400ms 节流退避防洪水，启动器端经 `GetSecurityInfo` + `IsWellKnownSid` 验明属主为 `Administrators`/`SYSTEM` 后才置位；
  - NSIS 卸载钩子补齐指向 `fd-launcher.exe` 快捷方式的 `UnpinShortcut` 与删除清理，安装/卸载前同步结束残留 `fd-launcher.exe`，`.onGUIEnd` 校验 `IPersistFile::Load` 返回值防空壳覆写。

### [重要][安全] Windows 外部字节无损解码、熔断状态机全量收口与安装器防 LPE 加固
- **根治 Windows 注册表 UTF-16LE 与中文 GBK 控制台输出解码缺陷**：
  - 修复防火墙残留规则注册表审计按 UTF-8 误解 `REG_SZ` UTF-16LE 原始字节导致的静默漏报，全仓收口至 `decode_reg_sz_utf16le`；
  - 统一升级 `decode_windows_cmd_output`（UTF-16LE BOM → 无 BOM UTF-16LE 启发式 → UTF-8 → 严格 `CP_OEMCP` → 严格 `CP_ACP` → 宽松回退），根治中文 Windows 下 `netsh` / Teredo / 计划任务输出乱码与关键字漏匹配；
  - 新增静态词法守卫（维度 15），在编译/提交前拦截生产代码对 `.stdout` / `.stderr` / `.bytes` 裸用 `from_utf8*`。
- **熔断与唤醒安全状态机深度加固（`SnapshotStore` 全量收口 + 世代号防 TOCTOU）**：
  - 全仓快照写入彻底收口至 `SnapshotStore`（删除公开 `.write()` 入口），所有预检、修复、换节点与 A 级热熔断均在写锁临界区内原子自增单调 `rev` 并保留本地额度，前端 `guardStore` 与悬浮窗 `HudCard` 统一接入 `resolveNextSnapshotByRev`，根除乱序旧快照倒灌吞噬熔断态；
  - 加固休眠/切网唤醒规则释放路径：全过程持 `WAKE_RULE_OP_LOCK` 并在每条规则删除与 PowerShell 清理前复核世代号，杜绝旧释放协程误删新休眠世代防漏墙；分离阶段 1 快路径与阶段 2 全量 MSIX 补齐状态位；
  - 开机自启托盘初始化改为多轮退避重试 + 幂等检查，彻底避免 Windows 登录 Shell 尚未就绪时静默崩溃退出；
  - 安全关键路径（Kill-Hold 盯防、500ms 防裸奔雷达、深度核验防撞、热熔断残留统计）全部强制直读内核实时进程快照（`list_claude_processes_fresh`），常规缓存收紧至 `200ms`；背靠背后台预检改按采样起点时间戳判定，消除事件驱动安全复检 TOCTOU 漏检。
- **安装器与 Sidecar 安全/体验加固**：
  - NSIS 管理员安装钩子移除对用户可控旧安装目录（自定义旧路径与 `%LOCALAPPDATA%\FD Claude Guard`）的文件删除与 `RMDir` 路径（消除安装目录重解析点 / TOCTOU 任意文件删除风险，仅清理旧 currentUser 快捷方式与 HKCU 注册表项），补齐 `HKCU\Software\fdtools\FD Claude Guard` 残留清理，并精准识别双击新版安装包触发的「升级前先卸旧」场景，避免覆盖升级时误拆用户 `statusLine` 与误弹卸载提示；
  - `fd-quota-bridge.exe` 对 `.claude.json` 的读取上限同步提升至 `8 MiB`（与主程序对齐），并新增 `metrics/statusline-skip.cnt` 超 `512 KiB` 按小时自动轮转与卸载清理。

### [性能] 后台常驻 CPU 与磁盘 IO 全面降耗（防封 300ms 检出延迟零劣化）
- **Mihomo 命名管道 Keep-Alive 长连接复用与响应体哈希跳过反序列化**：
  - 后台 300ms 代理哨兵与 1s 流量连接监控改用 HTTP/1.1 Keep-Alive 管道连接池复用（严格校验头部结束、`HTTP/1.0` 连接关闭、`1xx` 跳过、分块尾换行、32 MiB 响应体上限与非幂等写后禁止静默重试），并基于双 64-bit 响应体指纹跳过未变报文的 JSON 重复反序列化（`/connections` 同步合并为单次 JSON 解析），节点或配置一旦变化立即失效重解，保持 300ms 检出延迟不变；
- **事件驱动日志监听、专用异步日志写线程与进程快照复用**：
  - Claude 日志异常监听改用 Windows 原生 `FindFirstChangeNotificationW` 零轮询事件驱动（+ 60s 低频兜底），废除每秒目录扫盘；
  - 诊断日志改由单线程 `BufWriter` 批量异步落盘并复用文件句柄（支持同目录去重隔离、64 桶 FIFO 淘汰、同毫秒归档防覆盖与 5s 轮转退避），大幅降低磁盘写 IOPS；
  - 后台 1s 流量巡检复用 500ms 进程雷达维护的进程计数，多开运行期子进程生灭按分钟聚合记日志，并合并背靠背后台预检刷新；
- **前端不可见暂停轮询与托盘按需资源显示**：
  - 主控制台隐藏到托盘时自动暂停「实时连接」页 3s 轮询与 1s 计时，恢复可见后立即拉取并恢复轮询；托盘菜单新增按需采样（悬停/右键时刷新，0 后台轮询）的本进程 CPU 与内存显示。

### [观测 & 可验证性] 休眠/切网预阻断退出观测、唤醒后巡检统计、额度同步小时汇总与 preflight 延迟分位数遥测
- **预阻断安全窗退出结构化观测与 L2 脱敏遥测**：
  - 每次预阻断安全窗退出均写入结构化 `wake_preblock_exit` 事件（记录 `triggerSource`、`stage`、`windowMs`、`setupFirewallMs`、`flowTotalMs`、`killswitchTriggered`、`killedProcesses` 等字段）并同步复用统一脱敏与配额管线上报 L2 遥测，彻底消除唤醒/切网排障黑箱；
  - 补齐 2026-12-09 `NotifyIpInterfaceChange` 切网事故全分支纯函数表驱动回归单测，覆盖 5 阶段诊断、外层超时 Fail-Closed 及睡前完整锁死防护。
- **唤醒后巡检风暴观测与 90s 漂移冷却静默计数**：
  - 真实系统唤醒（电源恢复 / 墙钟跳变 `>=15s`）后自动追踪 10 分钟内 `preflight` 执行次数并写入 `wake_preflight_10m_summary` 日志，用于实证验证 `MissedTickBehavior::Delay` 防巡检风暴效果；
  - 90s 轻量漂移哨兵为 30 分钟同节点提醒冷却与跨区分流同步冷却新增静默计数，按小时写入 `drift_cooldown_suppressed_summary` 并在放行提醒日志附带静默次数。
- **额度同步主循环按小时可观测汇总**：
  - 主循环每小时输出一条 `quota_sync_hourly_summary` 日志，汇总事件触发数（`eventTriggers`）、20s 防抖合并数（`debounceMerged`）、实际同步数（`syncExecuted`）与双端 `statusLine` 桥接同值跳过数（`statuslineSameValueSkips`，存放于 `metrics/statusline-skip.cnt` 子目录避免触发 OS 假唤醒）。
- **`preflight` 耗时分位数（p50 / p95）入心跳与 `diag-worker` 增量迁移**：
  - 客户端按 UTC 日滑动窗口统计 `preflight` 总耗时 `p50` / `p95`（ms）随匿名心跳上报；
  - `diag-worker` 新增增量迁移 `migrations/003_add_preflight_latency.sql`，为 `device_daily_activity` 追加 `preflight_p50_ms` / `preflight_p95_ms` 列（零破坏现有字段）；同步强化 `migrations/002_telemetry_dedup_unique.sql` 空白值兜底与线上可重入说明。
- **跨语言代码体积守卫与发版防覆写强门禁**：
  - `check:contracts` 升级至 16 维门禁，新增 Rust/TS/JS 文件与函数体积只降不升守卫，并同步校验官网兜底版本与发布工作流防覆写已有 Tag。
- **修正三端活跃时长统计口径（桌面客户端内置 Claude Code 不再误计为 CLI）**：
  - Claude 桌面客户端 Code 标签页内置的 Claude Code（`Claude-Data\claude_<pkg>\claude-code\` 与 `%APPDATA%\Claude\claude-code\`）统一计入「客户端」，仅独立安装的 CLI 及 IDE / 终端拉起的 Claude Code 计入「CLI」；本地进程与实时连接两套识别同源收口至 `process/surface.rs`，并补齐连接侧对 `.claude\local\` 旧版本地安装 CLI 的识别。仅影响时长统计与界面标签，熔断判定口径不变。

---

## [0.4.39] - 2026-12-09

### [重要][安全 & 性能] 低频事件驱动额度同步、休眠唤醒风暴根治与切网防误熔断加固
- **本地额度同步升级为 Windows 内核事件驱动 + 20 秒尾沿静默防抖（零轮询、零外网）**：
  - 废除后台每 20 秒固定扫盘轮询，改用 Windows 原生非递归 `FindFirstChangeNotificationW` + `WaitForMultipleObjects` 零轮询休眠监听（仅保留 10 分钟超低频兜底对账），彻底消除空闲扫盘与 `leveldb`/缓存子目录假唤醒；
  - 目标额度文件变化后走 **20 秒尾沿静默防抖（Trailing Debounce）**，连续写入期间自动顺延，安静满 20 秒后统一低频同步 1 次；
  - `statusLine` 桥接主程序与无 UAC 独立 sidecar（`fd-quota-bridge.exe`）双端同步引入 **5 分钟同值去重节流**（数值未变跳过写盘，链式转发如 Orca 无损透传）及第三方接管识别，同时明确区分桌面端缓存（官方约每 15 分钟落盘）与状态栏实时同步提示。
- **修复休眠/切网预阻断安全窗误熔断与黑箱日志**：
  - 将 15 秒恢复探测窗口起点移至临时防火墙规则写完之后，避免写规则耗时吃掉近半窗口；将 204 数据面探活单次超时从 `2s` 放宽至 `5s` 适配高峰期高延迟合规节点；
  - 拆分 5 阶段精确诊断状态（`mihomo_offline` / `config_incomplete` / `unsafe_node` / `probe_204_timeout` / `recovered`）并写入日志与通知；
  - 严守真休眠唤醒（`S3/S0` / 墙钟跳变 `>=15s` / 睡前已锁死）与控制面异常 100% 熔断防裸连红线（且真电源唤醒绝不被 2.5s 网卡防抖吞噬），仅对**非休眠纯网卡抖动且控制面（TUN/Rule/Fake-IP/合规节点）100% 健康、仅 204 测速超时**场景避免误杀存活 Claude，改为安全释放并推送高延迟提醒。
- **根治系统休眠唤醒后的外网巡检风暴**：
  - 全仓 3 处周期定时器（`500ms` 进程雷达、`15 分钟`全量外网巡检、`90 秒`漂移快检）统一设置 `MissedTickBehavior::Delay`，彻底杜绝电脑睡眠数小时醒来后连发几十次全量外网巡检与 CPU 飙升。

---

## [0.4.38] - 2026-12-08

### [修复][系统对时与提权稳定性] 根治 Windows 管理员一键 NTP 对时报错、PowerShell CLIXML 原始异常清洗与官网免限流下载兜底
- **修复「管理员一键 NTP 校准对时」因服务已启动触发中断（`opt_ntp`）**：
  - 将原有的 `net start w32time 2>$null; w32tm /resync /force` 替换为幂等 PowerShell 脚本 `NTP_RESYNC_PS_SCRIPT`：仅在 `w32time` 为 `Disabled` 时切为 `Manual`，仅在非 `Running` 时调用 `Start-Service`，彻底消除 Windows PowerShell 5.1 在 `$ErrorActionPreference = 'Stop'` 下因服务已运行抛出 `NativeCommandError` 并跳过 `w32tm` 的问题；
  - 在局部 `$ErrorActionPreference = 'Continue'` 作用域执行 `w32tm /resync /force` 并显式校验 `$LASTEXITCODE`，确保真实对时结果准确反馈。
- **消除同源 `netsh ... 2>$null` 误中断隐患与 CLIXML 错误文本清洗**：
  - 同步修复 IPv6 禁用与撤回流程中两处 `netsh interface teredo ... 2>$null` 在 `$ErrorActionPreference = 'Stop'` 下的潜在中断风险；
  - 在 `run_ps_elevated_checked` 统一接入 `sanitize_powershell_error_output`，自动解析并清洗 PowerShell `-EncodedCommand` 失败时的 `#< CLIXML` 包装与噪音栈行，避免弹窗透传满屏 XML 源码。
- **官网下载站 `/api/releases` 免限流兜底与下载白名单加固**：
  - GitHub REST API 触发 403 匿名限流时自动回退至 `latest.json` 静态直链，结合 HEAD 包体大小探测与 24h stale 缓存合并复用 SHA-256 及历史版本，同时强校验官方仓库下载前缀与 NSIS 安装器后缀（Fail-Closed 防外部域名篡改）。

---

## [0.4.37] - 2026-12-08

### [优化][节点出口属性体系 & 风险提示去噪] 节点流量正交 7 列「出口属性」+ 四维安全质量评分 + 控制台风险自主确认 + 90s 漂移提醒 30m 静默
- **节点质量正交 7 列架构与四维安全质量评分（`SCORE-02`）**：
  - 「节点流量 → 节点质量」升级为正交 7 列布局（`节点/出口 IP | 平台支持 | IP 类型 | 出口属性 | 网络质量 | 质量评分 | 操作`）：保持 `IP 类型`（`ISP 住宅` / `常规机房`）与 `网络质量`（延迟 / 断连 / 抖动）职责纯粹，新增专属第 4 列 **「出口属性」** 清晰呈现 `固定单 IP（直出一致）`、`动态解锁池（Claude 分流 → {CC}）`、`动态轮询池（同区多 IP）`、`跨区分流` 与 `近期漂移`；
  - 四维安全锚定评分体系（悬停评分列可透明查看「网络传输基础分 + IP 类型 + 出口属性 + 平台与弹盾」加减分明细）：真正命中禁区（含双栈出口落禁区 `<= 25`）、CF 403 拉黑、高危共享代理或离线的节点移入隔离区；已核验固定单 IP 节点优选高分（`88 ~ 98` 分），无本地 IP 泄漏风险的海外合规动态解锁池/轮询池保持在 `78 ~ 86` 分绿色高可用区间，同时提供 **「固定单 IP」** 筛选胶囊一键筛出直出恒定节点；
  - 探针缓存协议升级至 `v3`：深度核验默认开启 3 次独立连接单 IP 恒定度与 `claude.ai` 实际出口核验，封堵伪住宅 VPS 托管商虚标「ISP 住宅」漏洞。
- **主控制台风险清晰展示与用户自主确认闭环（`DRIFT-02b`）**：
  - `probe_exit_geo` 零额外耗时并发采样 `claude.ai/cdn-cgi/trace`：12 项核心防封项全绿时顶栏保持「守护正常」，建议优化项 `opt_exit_geo` 保持「风险提示」徽标并完整保留跨洲错配、常规与 Claude 出口不一致、同区动态池、24h 落地漂移等 5 类差异化跳转指引；
  - 新增 **「已知悉风险，继续使用当前节点」** 自主确认能力，支持用户确认保留当前合规动态池/分流节点并自动静默该节点的重复换 IP 弹窗。
- **90 秒运行期漂移哨兵智能静默与禁区 0ms 熔断（`DRIFT-02a`）**：
  - 已在控制台确认继续使用的节点自动静默非禁区换 IP 提醒，未确认节点按节点独立执行 **30 分钟通知冷却**，彻底终结机场动态解锁池每 90 秒连环弹窗骚扰；一旦出口落入 `CN/HK/MO/RU/...` 禁区仍保持 **0ms 零冷却 4 层热熔断保护**。

---

## [0.4.36] - 2026-12-08

### [修复][真机验收加固] 重度 CLI 用户 GB 级会话备份预算对称防死锁 + `~/.claude/projects` 项目路径空目录壳清理
- **备份打包与还原硬预算同源对齐（真机 Gate 3 拦截修复）**：
  - 针对重度 Claude Code 用户 `~/.claude/projects` 会话流水可达 `1.7 GB+` 的真机场景，将 ZIP 打包端与 `verify_zip_integrity` / `restore_backup_file` 解压预算同步对齐至 `100,000` 条目 / 单文件 `512 MiB` / 总未压缩 `8 GiB`（预留 `32 MiB` 安全余量），并采用 `Deflated(level=1)` 极速流式压缩；
  - 打包按优先级分层排序，严格保障核心鉴权（`auth` / `cli_auth_and_backups`）与个人 `mcp_sessions` 最先 100% 入包；超出硬预算的超大历史会话流水自动跳过入包并按勾选正常清理，彻底杜绝“打包成功但还原时触发防 ZIP Bomb 超限拦截”的死包问题。
- **CLI 项目路径空子目录指纹清理**：`backup_and_clean` 补齐对 `~/.claude/{projects,todos,plans,shell-snapshots,ide,debug,cache,statsig,session-env}` 的 `prune_empty_subdirs` 递归空目录清理，消除清理后残留本地工作区路径空文件夹名指纹。

---

## [0.4.35] - 2026-12-08

### [重要][安全 & 性能] 4 合 1 内核态 CPU 压降 90%+ + Clash TUN 路由硬化 (v6) + 90s 禁区漂移 0ms 熔断 + 外科级防连坐清洗（3 轮零记忆收敛 0 P0 / 0 P1）
- **4 合 1 内核态 CPU 深度降载（`PERF-01` · 真机实测压降 `86.7% ~ 100%`）**：
  - 300ms 配置哨兵在线期间直接复用 `cached_mihomo_ep`，消除正常在线态每 300ms 枚举全机命名管道与 `CreateToolhelp32Snapshot` 全进程快照（仅在 `clash_exit_event` 或请求报错时即时穿透回退，保持 0ms 退出秒断速度）；
  - 1s 连接监控新增 `mihomo_connections_need_local_port_lookup` 按需懒加载，在 Mihomo `strict` 模式已填满 `metadata.process` 时零开销跳过 4 张 Win32 TCP/UDP 套接字表拷贝；
  - 新增 220ms 共享进程快照缓存（所有热熔断与强杀入口调用 `list_claude_processes_fresh()` 强制穿透）与 `(PID, CreationTime)` / `PROCESS_QUERY_LIMITED_INFORMATION` `O(1)` 内核存活探活，移除旧版冗余退出监听线程。
- **网络防穿透、休眠唤醒零漏窗与 90s 真实出口漂移熔断（`TUN-01` / `WAKE-01` / `DRIFT-01`）**：
  - `claude-verge-override.js` 升级至 `SCHEMA: v6` 并与后端 1:1 同步：置顶 Anthropic 官方直属段（`160.79.104.0/23`、`2607:6bc0::/48`）、`workos.com`/`authkit.app` 与 STUN UDP 管控；默认硬化 `tun.strict-route: true`、`dns-hijack`（`any:53`、`tcp://any:53`）与私网 CIDR `/prefix` 下界强校验（拦截 `/0` 宽掩码旁路，支持 `allowTunRouteExclude` 企业双 VPN 兼容开关）；前置 `RULE-SET` 审计升级为 Fail-Closed 白名单；
  - 四端对称维护双层 `AnthropicCIDR` Windows 防火墙远端 IP 阻断锁（兜底拦截 `node.exe` CLI / 浏览器 / Cowork VM 直连逃逸，绝不写 `program=node.exe`），Win32 PEB `NtQueryInformationProcess` 命令行按 `CommandLineToArgvW` 仅校验入口脚本 Token；
  - 注册 `PowerRegisterSuspendResumeNotification` 捕获 Win11 S0 现代待机，唤醒/切网采用两阶段零 PowerShell 快立墙，800ms 瞬断护盾补齐五元组复核、Make-Before-Break 延迟拆盾与 `ND-02` 节点跳变衔接；新增 90s 运行期 `claude.ai/cdn-cgi/trace` 轻量巡检，落入禁区 0ms 直接热熔断，24h 冷静期同国换 IP 弹出桌面强告警。
- **反探针风控、外科级防连坐清理、安全撤回与线性 $O(N)$ 防 ReDoS 脱敏（`PROBE-01` / `CLEAN-01` / `ROLLBACK-01` / `PRIVACY-01`）**：
  - `cloud_probe` 改为 180ms 节奏化单线程串行探测，单缓冲精确解转义原生 Windows Chrome `Copy as cURL (cmd)`（保留 RFC 8941 `Sec-Ch-Ua*` 引号与 `cf_clearance`）并全程零化，遇 Cloudflare HTML `403/429/503` 或中途 `401` 立即短路退避不污染本地健康缓存；移除首次启动静默注入 `statusLine`（改为显式开启并联动 4 项官方隐私降噪变量）；
  - 拆分 `account_sessions`（默认清理并备份会话历史）与 `mcp_sessions`（默认保留个人 MCP/Skills），接入 Win32 `CredEnumerateW`/`CredDeleteW` 清理凭据管理器 OAuth 令牌，引入 `latched_banned_at_ms` 封号闩锁与双源 `contaminated` 污染备份硬拦截；
  - `Script.js` 撤回强制校验 `.pre-rollback.bak` 并保留自定义脚本标记壳支持无损再修复，`claude_settings` 与 `sys_env` 回滚统一拦截第三方中转网关 URL 重注入；遥测优先走本地代理，客户端与 `diag-worker` 全面升级纯线性 $O(N)$ 防 ReDoS 脱敏引擎。

---

## [0.4.34] - 2026-12-07

### [重要][安全] 方案 A+ 毫秒级代理失守热熔断 + 全链路防封红队加固（7 轮零记忆收敛 0 P0 / 0 P1）+ 订阅续费真源与日志降噪
- **方案 A+ 代理失守极速热熔断与防泄露防线升级**：
  - 新增 Windows 原生进程退出内核事件守望线程（`OpenProcess(PROCESS_SYNCHRONIZE)` + `WaitForMultipleObjects`，内核进程前置置顶 + 64 句柄上限 + `HandleGuard` RAII 零泄漏 + Service Mode `SYSTEM` 内核 `ERROR_ACCESS_DENIED` 250ms PID 差集快检），退出/崩溃 Clash Verge 或 Mihomo 内核时 `<1ms` 唤醒雷达；
  - 死内核 + 无管道时 0ms 直接短路跳过已关闭 Loopback 端口探测，同时将 `discover_endpoint()` 的 HTTP 候选探测改为并发 350ms 短超时，彻底消除 Windows TCP Loopback SYN 重传硬卡 `4.2s+` 的真空窗口；已知 Mihomo 内核全部消失时跳过 800ms 复核直接 0ms 触发 4 层热熔断（未知非白名单客户端与重载订阅保留防误杀复核）；
  - Claude 运行且代理在线时超轻量配置哨兵提频至 300ms（日志扫盘与连接流巡检继续按 `≥950ms` 节流不增耗）；修复 Windows 冷开机 `<2s` 下 `Instant` 减法 Panic。
- **全链路防 Claude 封号安全红队高危加固**：
  - 云端 `sessionKey` 核验前置无条件实时 Mihomo 路由门禁（Fail-Closed 递归展开嵌套策略组，拦截 `DIRECT`、`REJECT`、`REJECT-DROP`、`COMPATIBLE`、`PASS`、禁区节点、空组、`LoadBalance` 无 `now` 聚合组与缺失 `claude.ai -> Claude-Fixed` 规则）；
  - 禁区节点过滤三端 1:1 同步加固（覆盖 `HKG`/`MFM`/`CHN`/`PRC`/`RUS`/`BLR`/`PRK`/`DPRK`/`IRN`/`SYR`/`CUB` 与 `深港`/`广港`/`沪港`/`粤港`/`京港`/`港\d`/`澳\d`/`俄\d`/大陆实体城市并入 `proxy-providers`，保护 `🇨🇳台湾` 与合规海外专线），双端同步补齐 `sniffer.skip-domain` 通配与 `geosite:`/`rule-set:` 清洗；
  - 休眠唤醒 15 秒预阻断安全窗升级为「2 秒沉降 + 真实叶子节点 204 数据面探活 + 整轮 `15s` 总墙钟硬截止」；热熔断与唤醒两阶段立墙统一复用 `allocate_incremental_block_rule_names` + `WAKE_RULE_OP_LOCK` 临界区与世代号保护，消除规则名碰撞反向删墙与并发清空漏锁。
- **订阅续费单一真源与日志静默降噪体验优化**：
  - 统一 `SubscriptionAnchorSource`（`Cli / Cloud / InferredReupgrade / InferredFallback`），修复断订复购场景下历史首次订阅时间或过期旧周期 `subscription_ends_at` 覆盖新复购估算导致的「订阅时长 vs 预计续费」分裂，修复 31 日订阅在 2 月/小月月末当天不翻页及未来时钟保护；
  - 新增共用 `LocalPreviewBlockTracker` 精确降噪 `[PreviewContext]` 本地预览连接重置（严格保护 `127.0.0.1:7897` 等本地代理端口断连不被误吞）；
  - 30 秒内自动重连 `authenticated` 且 0 次 403 的 `[remote-tools-device] socket closed: 1006` 同步自动降级归档（含 72h 归因快照、统计卡与账户审计），并停止推送普通 `warn` 日志的打扰型系统原生通知（高危 `fail`、24h 冷静期、ND-03 真断流与方案 A+ 热熔断继续 100% 强告警）；未知 HTTP 403 保守保留 `Warn` 不降级，噪音表顶部接入唯一封号/带凭证 403 真源。

---

## [0.4.32] - 2026-12-07

### [重要][安全] 多轮零记忆红队收敛（0 P0 / 0 P1）+ 系统命令绝对路径锁死 + 跨端观察窗与状态机全闭环
- **高权限安全边界与安装器纵深加固（P0 根治）**：
  - 全仓 Rust 后端统一收口至基于 `GetSystemDirectoryW` / `GetWindowsDirectoryW` 的 `config::system_command(...)` 绝对路径原语，NSIS 管理员安装/卸载钩子（`hooks.nsh`）全部 22 处系统命令同步锁定 `"$SYSDIR\..."`，`fd-quota-bridge` 同步锁定 `System32\cmd.exe` / `taskkill.exe`，彻底封堵管理员 High IL 与仓库 CWD / Downloads 目录劫持 LPE/RCE；
  - `maintenance` 与 `statusline_bridge` 全面接入 `config::is_safe_claude_config_dir` 与重解析点校验，`fd-quota-bridge` 同步升级 `is_safe_local_dir`（祖先 `canonicalize` 拦截 `PROGRA~1`/`PROGRA~3` 8.3 短路径、尾随点号空格与 UNC/系统目录）；
  - 封堵无 UUID 封号 `sessionKey` 误绑污染本机健康主号（未确认前触发二次确认且不落盘；二次确认后同步覆写 `org_snapshots` 防重载回弹）；`process::is_windows_explorer_running` 升级为 Fail-Closed 精确镜像路径校验；ZIP 备份校验与原子还原补齐条目数/单文件/总解压硬预算防 ZIP Bomb DoS；
  - `hooks.nsh` 修复读取 `config.json` 的 `bootStart` camelCase 字段同步防自启复活；`scripts/contract-lexer.mjs` 与 `scripts/check-contracts.mjs` 升级拦截 CSP3 重复指令覆写、NSIS 裸名命令/参数换序、`xmlns` 跨空白吞噬与 `CLAUDE_CONFIG_DIR` 全量扫描，新增 14 项安全负例证伪单测。
- **跨端高敏观察窗、额度物理上界与日志时区统一**：
  - 精确收紧支付复审 `<24h` / 过 KYC 复核 `<72h` / 本地升级 `<86_400_000ms` 边界，`<7 天` 统一显示 `X 天 Yh`（含 `0h`）；引入全仓唯一 `elapsed_ms_checked` 与 `disambiguate::is_kyc_verified_status`（统一识别 `verified`/`approved`）；
  - `AccountAuditReport` 透出后端观察窗真源并与前端实时时钟推进严格合取，杜绝挂机跨 24h 文案矛盾；Free 套餐强制清零残留额度缓存、HUD 异号 CLI Free 不误伤桌面老付费主号、物理重置时间上界校验改为 Fail-Closed；`watchdog` 统一解析 UTC `Z` / `±HH:MM` 时区偏移与按 `orgId` 严格隔离跨文件重登恢复；
  - 云端致命高危态同步计入 `pendingIssueCount`，杜绝侧边栏绿灯 `OK` 与账户卡误显「状态安全」；修复顶部档案卡已过期文案遮蔽。
- **前端状态机与顶栏安全更新降噪**：
  - `WindowChrome` 顶栏更新微标剥离固定 `SECURITY-AUDIT.md` 页脚防常规补丁误亮，支持半角/全角 `[安全]`/`【安全】`/`[重要]`/`【重要】` 并分级提示安全更新；
  - `guardStore` 全量 `snapshot` 写入补齐 `snapshotEventGen` 守卫；`RiskModal` 接入单调归属 `id` 与覆写前 `onCancel` 清理，确保跨端确认弹窗在取消/切页/被顶替/异步结束时 100% 清零内存 `sessionKey` 且绝不误关无辜全局弹窗；`SettingsModal` 清理恢复同步刷新账户审计。

## [0.4.31] - 2026-12-07

### [重要][安全] 7 轮红队终审收敛（0 P0 / 0 P1）+ 小时级精细时长展示 + 真机稳定性收口
- **真机启动稳定性修复**：
  - `is_windows_explorer_running` 改用原生 `ProcessIdToSessionId` 同会话非 0 Session 校验替代 `GetShellWindow()`，既杜绝多用户/RDP 跨会话与 Session 0 提权，又彻底消除后台线程下误判导致无法安全拉起 Claude Desktop 或唤起 Clash Verge 的隐患。
- **精细化小时级账号/订阅/连接时长展示与严格单号隔离**：
  - 全链路升级 `accountAgeHours` / `subscriptionAgeHours` / `localDeviceAgeHours` 与 `formatDurationAge` 统一格式化原语（`<24h` 精确显示 `不足 1h` / `Xh`，`1–6 天` 显示 `X 天 Yh`，`≥7 天` 显示 `X 天`），消除「0 天」粗糙显示；同步升级节点实时连接超 24h、核验时间与 7d 重置倒计时精细格式；
  - 后端抽离 `pick_age_pair` 按源成对锁源，阻断旧版缓存升级后 `days`/`hours` 跨源穿透及未核验异号串用 CLI 时间戳，Free 账号顶层强制清零订阅时长。
- **Windows 系统层、NSIS 安装器与跨端纵深安全加固**：
  - 加固 `is_safe_claude_config_dir`（拒相对路径/`.`/`..`/UNC/`\\.\`/8.3 短路径 + HKLM 权威系统目录黑名单）；`bring_clash_verge_to_front` 与 `launch_claude_desktop_unelevated` 锁定 `%SystemRoot%\explorer.exe` 绝对路径降权执行；
  - 加固备份 ZIP 原子还原（`msix/` 与 `claude-data/<pkg>__<State>` 强制 Claude/Anthropic 包名白名单 + 独占 Staging + 非 Junction 安全清理）；
  - 统一官方 API 端点防反代唯一真源 `config::is_non_official_anthropic_url`（强制 `https://`、拒 `@` userinfo、限空端口或 `:443`）；消除 `settings.json` 双基线写入；`statusLine` 手动关闭/撤回同步置位防重启回写；
  - NSIS `hooks.nsh` 使用 `RegistryView::Registry64` 消除 32/64 位 WOW64 注册表视图分裂，确保手工双击新版升级绝不复活已禁用自启任务；被动卸载补齐 `$PassiveMode <> 1`；
  - 修复/切节点/启动补发 `guard://preflight-updated` 防事件抢跑丢报告；`AccountAuditPage` 消费 `kycProbeOk: false` 消除假绿灯；`SettingsModal` 统一探测与撤回请求序号；
  - `diag-worker` 修复 `adm_fail` 前置 10 次/小时熔断、`JSON.parse` 后递归脱敏并截断 >32 层嵌套、支持含空格 Windows 用户名与标量安全转换；`scripts/contract-lexer.mjs` 对齐 WHATWG §4.3 与 HTML5 §13.2.5 并接入 13 项安全负例门禁；精简已结案历史文档对齐真源。

## [0.4.30] - 2026-12-07

### [7 轮零记忆红队终审收敛至 0 P0 / 0 P1 纵深安全加固 + 小时级精细时长展示]
- **精细化小时级账号/订阅/连接时长展示与文档体系精简**：
  - 后端（`cloud_probe` / `local_scan` / `account_audit`）与前端统一升级 `accountAgeHours` / `subscriptionAgeHours` / `localDeviceAgeHours` 精确小时推算与 `formatDurationAge` 原语（`<24h` 精确显示 `不足 1h` / `Xh`，`1–6 天` 显示 `X 天 Yh`，`≥7 天` 显示 `X 天`），彻底消除「0 天」粗糙文案；同步升级节点实时连接超 24h 显示 `X 天 Yh`、核验时间与 7d 重置倒计时精细格式，并严格遵守单号隔离绝不跨号串用 CLI 时间戳；
  - 精简清理已完结历史文档与废弃草稿，全量对齐 `AGENTS.md` 目录真源与文档零断链守卫。
- **Windows 系统层与提权边界零漏洞收口**：
  - 加固 `is_safe_claude_config_dir`：严格拦截相对路径、`.`/`..` 穿越、UNC/`\\.\`/`\\?\`、连续斜杠与 8.3 短路径绕过，并结合 HKLM 权威系统目录黑名单校验；
  - `bring_clash_verge_to_front` 与 `launch_claude_desktop_unelevated` 统一锁定受保护的 `%SystemRoot%\explorer.exe` 绝对路径，并通过 Win32 `GetShellWindow()` + `GetWindowThreadProcessId` 核验当前会话桌面外壳，彻底根除 High IL LPE 与 CWD 劫持；
  - 加固备份 ZIP 原子还原：`msix/` 与 `claude-data/`（含 `<pkg>__<State>` 二次拆分）强制单一普通段与 Claude/Anthropic 包名白名单校验，Staging 目录改用 `PID + nanos + seq` 独占创建并经安全非 Junction 清理释放；
  - 统一官方 API 端点防反代校验单一真源 `config::is_non_official_anthropic_url`（强制 `https://`、拒绝 `@` userinfo、限定空端口或 `:443`），消除 `preflight` 与 `account_audit` 口径分裂；消除 `settings.json` 端点双基线重复写入；
  - 补齐 `is_known_safe_free_org_from_cache` 的 `org_snapshots` 同源查找与桌面端 `plan-usage-history` Free→Pro 升级信号校验；手动开关或撤回 `statusLine` 桥接同步置位 `statusline_bridge_auto_init_done` 防重启回写。
- **NSIS 安装器 WOW64 注册表对齐与升级体验**：
  - `hooks.nsh` 使用 `RegistryView::Registry64` 读写 `HKLM\Software\FD Claude Guard\AutoStartOptOut`，彻底消除 32 位安装器与 64 位应用视图分裂，确保手工双击新版按默认「先卸载旧版」升级绝不复活用户已禁用的自启任务；被动卸载模式补齐 `$PassiveMode <> 1` 守卫。
- **前端状态机、Cloudflare Worker 与静态契约门禁深化**：
  - `lib.rs` 在单项修复、一键全修、安全启动与切节点后同步推送 `guard://preflight-updated` 消除事件抢跑丢报告；`AccountAuditPage` 消费 `kycProbeOk: false` 消除假绿灯；`SettingsModal` 统一桌面端探测与清理恢复撤回请求序号，杜绝乱序覆写与红条残留；
  - `diag-worker` 修复 `adm_fail` 10 次/小时前置熔断，将脱敏移至 `JSON.parse` 之后递归清洗并截断 >32 层嵌套，修复带空格 Windows 用户名脱敏与无原型对象标量安全转换；
  - `scripts/contract-lexer.mjs` 对齐 WHATWG §4.3 与 HTML5 §13.2.5 规范，将 13 项安全负例单测直接串联入 `npm run check:contracts` 与 CI/Release 流水线。

## [0.4.29] - 2026-12-07

### [架构级安全边界、额度物理校验与全链路自动化门禁收口]
- **NSIS 安装与卸载安全边界彻底收口**：
  - `hooks.nsh` 改写 `$INSTDIR` 锁定 `$PROGRAMFILES64\FD Claude Guard` 后立即重设 `SetOutPath "$INSTDIR"`，清理旧非法目录前用 `GetFileAttributesW` 校验非 NTFS Junction 且严禁管理员态执行 `$LOCALAPPDATA` 卸载器或递归 `RMDir /r`；
  - 覆盖升级刷新快捷方式同步保留 `AppUserModelId`；卸载前经内置无窗 `--uninstall-cleanup` 安全还原 `~/.claude/settings.json` 的 `statusLine` 桥接配置。
- **额度窗口物理上界与来源透明化（后端 + Sidecar + 前端单一标准）**：
  - 全链路强制校验物理窗口上界（5h 窗口重置不得超 `now + 5h15m`，7d 不得超 `now + 7d1h`），拦截异常/过期缓存并自动回退有效源；UI 显式标明「Claude」与本地来源标签，彻底修复 Max 仅 7D 5h 过窗误退化与常规 5h 过窗「待刷新」回退。
- **账户审计与云端 Worker/契约门禁深化**：
  - 抽离 `resolve_local_paid_override_for_cloud_free` 单一原语统一主报告、HUD 与后台 watchdog 的 Free→付费跃迁识别；
  - 抽离独立 Rust 词法扫描器 `scripts/contract-lexer.mjs` 并补齐 8 项安全门禁负例单测 `tests/check-contracts-security.test.mjs`（覆盖 `'\''` / `cr#` / 花括号 Fail-Closed / `#[cfg(test)]` 防截断 / userinfo 外连绕过 / NSIS 提权守卫 / `diag-worker` 防原型污染与超大流式包 OOM）。

## [0.4.28] - 2026-12-07

### [系统性红队纵深加固] 锁定受保护安装目录、单一规则/路径原语、1s 雷达回环豁免、额度/封号语义闭环与前端状态机重构
- **安装目录锁死与原子写盘/Sidecar 安全边界**：
  - NSIS `hooks.nsh` 在 `NSIS_HOOK_PREINSTALL` 强制锁定 `$PROGRAMFILES64\FD Claude Guard` 禁止自定义安装目录，覆盖升级仅刷新非禁用状态计划任务；`startup_audit` 启用自启强制校验受保护 `Program Files` 路径并实证校验卸载结果，彻底堵死 `/RL HIGHEST` 低权限目录提权面。
  - `atomic_write_text_safe` 升级不可预测随机后缀 + `OpenOptions::create_new(true)` 独占创建；公共系统目录豁免废除单段目录名碰撞改精确规范路径比对；`fd-quota-bridge` 透传 `cmd.exe` 改用 `CommandExt::raw_arg` 且原样透传 stdout 原始字节防 GBK 乱码。
- **Mihomo 规则 / 1s 雷达 / 预检 / 撤回单一真源**：
  - 抽取全仓唯一规则归一化与遥测匹配原语（兼容 Mihomo 真机无连字符规则，逐进程核验 `REQUIRED_CLAUDE_PROCESSES` 并排除 UDP 443），写入、预检、旧版 14 条全局遥测规则清洗与撤回 100% 对称。
  - 1s 连接雷达精准豁免 IPv4/IPv6 本机回环（`127.0.0.0/8` / `::1` / `localhost`）防误杀本地 MCP 与 OAuth 回调；区分永久熔断与临时 `WakeWindow*` 防火墙规则并绑定唤醒世代锁 + 2.5s 去抖；紧急熔断改并发 `DELETE` 跳过空 `id`；统一 `ALL_ANTHROPIC_ENDPOINT_ENV_KEYS`、`resolve_claude_cli_dir()` 与 `resolve_claude_json_path()`；防裸奔决策改结构化判定禁扫节点名。
- **遥测与心跳事件驱动 + 账号审计 / 额度语义闭环**：
  - 遥测与极简活跃心跳收敛为默认开启单开关，冷启/升级由「12 项必须项全部通过」事件驱动补报 `start`（无盲目高频重试），`Schema v2 → v3` 仅恢复 v0.4.25/26 被误关用户并尊重早期手动关闭用户；云端业务数据长期留存，心跳升级双层限流（per-IP + `ip:installHash`）与可选加盐。
  - `cloud_probe` 区分 `chat_probe_state`（`ok` / `restricted` / `unknown`），网络/CF/5xx 波动不再误判半封号 ≤15 分；保留无 org 封号实锤快照；透传 `quota_five_hour_expired` 精准区分过窗「待刷新」与 Max 仅 7D；HUD 悬停窗控改左上角品牌区原地切换防误点关闭，日志胶囊优先直出红危异常数并以 `aria-label` 承载完整明细。
- **前端单向状态机与发版门禁**：
  - `guardStore` 引入 `preflightInFlightCount` 与事件世代号根治后端先 emit 再返回 invoke 锁死 `checking` 或吞 Toast；实时连接页 `finally` 必清 loading、3s 轮询单飞锁、失联顶部告警并冻结计时；日志自动已读按 ID 签名防 >500 死循环；撤回/探测失败不再假绿；6 项核心防线前后端永久锁死。
  - CI 发布管线改用独立 `scripts/extract-release-notes.mjs`（强断言 Git Tag 与 `package.json` 版本一致），`scripts/check-contracts.mjs` 补齐 4 处扫描盲区达成 14 维零漏网静态守卫。

## [0.4.27] - 2026-12-06

### [实机红队对抗深度根治] 防裸奔分级去误杀、单号安全持久化确认、残留防火墙零失忆同步、深测并发互斥与笔记本自启电源修复
- **根治「重启后拉起 Claude 会话反复被误熔断」（架构正本清源）**：
  - **防裸奔入口分级原语 `evaluate_anti_naked_launch_action`**：彻底摒弃一刀切 `must_passed < must_total` 误杀策略，精准区分为「致命红灯（代理离线 / 任意必须项 Fail / 核心代理出口命中禁区·DIRECT·GLOBAL·DRIFT）」与「软性黄灯（单号待确认 / 旧版 Script.js 建议升级 / 隐私变量软提醒）」；仅致命红灯触发 4 层热熔断强杀，软性黄灯温和提醒并放行正常 Claude 会话（如 Orca / 终端创建 Claude Code 会话）。
  - **单号卫生锁安全持久化记忆（`confirmedSingleAccountKey`）**：用户确认当前唯一健康单号后持久化记忆，重启电脑或升级版本后只要本机依然为同一唯一健康单号且 0 混登 0 封号，直接绿灯免重复黄灯；换号、多账号混登或清理登录态时立即失效拦截。
- **P0 根治：跨重启/在线升级残留防火墙规则零失忆（杜绝「12/12 全绿却启动死锁」）**：
  - 冷启动与首轮预检新增 `sync_residual_killswitch_firewall_if_present`，一旦检测到 Windows 防火墙仍生效本工具 `FDClaudeGuard_KillSwitch_BlockOut*` 阻断规则，立即将内存熔断态同步还原为 `active = true` 并广播熔断横幅与「解除熔断并放行出站」按钮；`opt_fw` 探针同步在残留阻断态下禁报假绿。
- **P1 根治：Mihomo 写操作与后台静默节点深测全仓统一互斥（杜绝主策略组被切偏）**：
  - 抽取全仓唯一 `cancel_and_wait_deep_audit_idle()` 原语接入 `switch_claude_node`、`fix_preflight_item`、`one_click_fix_all`、`rollback_*` 与 `run_network_emergency_rescue`；`apply_clash_rules_directly_and_reload_with_custom` 优先采用持久化锁定合规节点 `locked_node_for_ip`，彻底根治点击规则修复时误读后台深测临时节点并把主策略组切到超时/限区节点的竞态问题。
- **P1 根治：Windows 开机自启计划任务禁用电池拦截、拔电强杀与 72h 超时终止**：
  - `startup_audit` 改用显式 Task Scheduler 1.2 XML（`DisallowStartIfOnBatteries=false`、`StopIfGoingOnBatteries=false`、`ExecutionTimeLimit=PT0S`），启动期自动静默校准存量旧任务；NSIS `hooks.nsh` 全新安装同步应用相同电源与超时策略。

## [0.4.26] - 2026-12-06

### [发版终审收口] v0.4.24 存量 `Script.js` 漂移检测补盲、Schema v2 迁移日志精准化与 NSIS 路径规范化加固
- **存量 `Script.js` 漂移检测与升级补盲（P2-A）**：`detect_script_js_drift` 新增「本机回环规则必须位于 `PROCESS-NAME,Claude.exe` 之前」与「标准内置脚本包含 `rewriteRuleTargetGroup` 无损重写函数」双项校验，`merge_clash_override_script_full` 同步触发标准脚本全量升级，确保从 v0.4.24 原地升级的存量用户第一时间感知漂移并一键更新至最新规则模板。
- **配置 Schema 迁移日志准确化（P2-B）**：`src-tauri/src/lib.rs` 按实际迁移前后版本号区分 `schema v0 → v2` 与 `v1 → v2` 日志文案，消除将 v0.4.25 隐私默认关闭迁移误记为 v0.4.1 开启悬浮窗文案的排障误导。
- **NSIS 安装路径规范化加固（P2-C）**：`src-tauri/nsis/hooks.nsh` 在校验受保护 `Program Files` 目录并注册高权限自启任务前，使用 NSIS 原生 `GetFullPathName` 解析并消除 `..` / `.` 路径穿越段，进一步堵死自定义安装路径绕过前缀校验的边界隐患。

## [0.4.25] - 2026-12-06

### [发布前红队终审系统性根治] 生产 CSP 同源 iframe 修复、Mihomo 规则语法改写与事务热重载、全仓零裸 `fs::write` 与全量反白名单 IPC 隔离
- **生产包 CSP 与同源内嵌兼容（P0 根治）**：
  - 将 `src-tauri/tauri.conf.json` 中的 `frame-ancestors 'none'` 修正为 `frame-ancestors 'self'; frame-src 'self'`，根治 Tauri v2 HTTP 响应头拦截生产包「AI 工具箱」（封号骑士传 + 功能祈愿池）同源 `<iframe>` 白屏的阻断缺陷，并固化为 `scripts/check-contracts.mjs` 第 14 维静态门禁（含 `public/aitools-game/index.html` 零内联脚本/事件校验）。
- **Clash 规则语法单一原语、独立策略组硬隔离与事务性热重载（P0/P1 系统性收口）**：
  - 抽取全仓唯一规则目标解析与改写原语（Rust `rewrite_clash_rule_target_group` / `rule_references_group` 与 `Script.js` 1:1 镜像），完整兼容 `,no-resolve`、`,src`、前后空白与 `AND/OR/NOT`/`MATCH` 语法，先完成全部规则改写并确认无残余引用后再移除冗余 `Google-Fixed` 组，彻底消除 Mihomo 配置加载报错断网风险；
  - 将 `IP-CIDR,127.0.0.0/8,DIRECT,no-resolve` 与 `IP-CIDR6,::1/128,DIRECT,no-resolve` 上移至 Claude 域名规则之后、`PROCESS-NAME,Claude.exe` 之前，同步保护 Claude Desktop / CLI（本地 MCP Server、OAuth 本地回调）与 AGY 本地 LSP IPC 通信零绕代理；
  - 抽取全仓唯一主策略组选择与独立分流组隔离原语 `pick_primary_user_selector_group`，切节点仅同步订阅唯一主 Selector 组，严格隔离 `Binance-Proxy` / `币安` / `OKX` / `交易所` / `Netflix` 等全部独立业务分流组；
  - 新增 `has_valid_geosite_dat`（拦截 0 字节损坏文件与 `geodata-mode: false`）与事务性热重载：带 `GEOSITE` 重载失败自动剥离降级重试并同步更新 `Script.js`，最终失败无条件原子回滚磁盘 `clash-verge.yaml`（同步覆盖一键网络急救 4b 与 Fake-IP DNS 注入）；
  - 收口重复清洗逻辑为唯一 `harden_dns_and_sniffer_in_yaml_value`，扩充清洗机场高频 Google/AGY 绕过项（`mtalk.google.com`/`+.gstatic.com`/`+.l.google.com`/`services.googleapis.cn`/`antigravity.google`）；`audit_claude_rules` 补齐运行态 v5 规则核验杜绝“磁盘更新未重载”假绿；撤回引擎扩展首次基线完整对称还原原 `Google-Fixed` 组与规则、回环规则、`fake-ip-filter-mode`、`fallback-filter.domain` 与 `sniffer.enable`。
- **全仓零裸 `fs::write`、全量 IPC 反白名单隔离、配置 Schema v2 与发布管线同步**：
  - 全仓生产源码关键落盘 100% 收敛至 `atomic_write_text_safe`（覆盖 `preflight`、`maintenance`、`telemetry`、`rollback`、`config`、`updater`、`mihomo`），并在 `check-contracts.mjs` 第 12 维全局禁绝裸 `fs::write`；
  - 升级第 11 维为反白名单默认受控（全部 77 个 IPC 除显式只读/HUD 窗控外全部 48 个受控命令 100% 强接 `ensure_main_window_caller`），补齐 `quit_app` / `start_deep_node_audit` / `submit_wishlist_vote` 等 13 条命令主窗口隔离；
  - `is_protected_program_files_exe` 补拦 PS 5.1 弯引号与控制字符、`install_firewall_helper_task` 改走 Base64 传参、NSIS `NSIS_HOOK_POSTINSTALL` 增加 `Program Files` 受保护目录校验；
  - `CURRENT_CONFIG_SCHEMA_VERSION` 升至 `2`，确保 v0.4.13~17 老用户磁盘遗留 `true` 的遥测与心跳开关升级后一次性迁移为默认关闭；修复 `RiskModal` 单测 `act(...)` 警告达成 Gate 1 零警告；同步更新 `.github/workflows/ci.yml` 与 `release.yml`（全目标 Clippy 零警告门禁 + 最新 v5 发布日志）与 `SECURITY-AUDIT.md`。

## [0.4.24] - 2026-12-06

### [策略合一升级 · SCHEMA v5] Google 全系与 AGY（Google Antigravity）并入 `Claude-Fixed`，严格保留独立 `Binance-Proxy`
- **优先级铁律（Claude 绝对第一顺位）**：`Claude-Fixed` 规则严格分层排序——Claude QUIC (UDP 443) 禁流 / 第 3 层纯遥测拦截 / 官方全家桶与 KYC / 可选 CF·Stripe·OAuth / 出口监测 / Claude 进程永远置顶第一顺位，绝不被任何新增 Google/AGY 规则干扰或遮蔽。
- **AGY（Google Antigravity）与 Google 全系并入 `Claude-Fixed`**：
  - 紧随 Claude 安全层之后，新增 AGY 精准进程遥测拦截（仅限 `Antigravity.exe` / `antigravity.exe` / `agy.exe` / `language_server.exe` / `language_server_windows_x64.exe` 访问 `play.googleapis.com` / `csp.withgoogle.com` / `businessaicode.googleapis.com` → `REJECT`，绝不误伤浏览器正常 Google 服务）；
  - 并入 Google 防漏直连 7 域覆写（置顶并清理原订阅中指向 `DIRECT` 的同名冲突规则）、AGY/Google AI 核心域、Google 全生态与 YouTube 及云/开发者生态域，以及本机回环保护（`127.0.0.0/8`、`::1/128`）+ AGY 进程兜底；
  - 仅在本地检测到 `geosite.dat` 存在时按需追加 `GEOSITE,google,Claude-Fixed` 与 `GEOSITE,youtube,Claude-Fixed`（缺失 `geosite.dat` 环境零报错）；无外部引用的冗余 `Google-Fixed` 策略组自动平滑合并移除。
- **严格隔离 `Binance-Proxy` & DNS 加固**：
  - `Script.js` 与运行态注入绝不触碰 `Binance-Proxy` 策略组与 Binance/AiCoin 规则；`sync_clash_selection_everywhere` 新增独立交易所策略组豁免，切 Claude 节点绝不串改 `Binance-Proxy`；
  - `dns.fake-ip-filter` 新增清洗 `stun.*` 防 Google STUN 绕过 Fake-IP；若原订阅已配置 `dns.fallback-filter`，自动补充 `+.goog` / `+.googleapis.com` / `+.gstatic.com` / `+.gstatic.cn`（仍严禁凭空注入海外 DoH `fallback`）；撤回引擎同步支持对称剥离新增 AGY 精准遥测拦截规则。

## [0.4.23] - 2026-12-06

### [真机验收闭环修复] 一键网络急救双故障时序自愈、IPv6/DoH 漏检收口与敏感凭证即时清零
- **一键网络急救（5 步）双故障时序收口**：统一抽取 `is_mihomo_global_direct_trap` 唯一判定原语，修复同时命中「旧版 DoH fallback 死锁 + `GLOBAL→DIRECT` 跌落陷阱」时，步骤 `4b` 热重载覆盖运行态导致步骤 `4c` 漏同步磁盘 `config.yaml`（`mode: rule`）与漏报自愈摘要的问题，真机闭环 `live_v048_network_rescue_5steps_deadlock_and_global_trap_audit` 全链路通过。
- **IPv6 Teredo 旁路与浏览器缺省 DoH 检出加固**：`sys_ipv6` 正式将活跃 `Teredo` 隧道纳入拦截（未置 `0x21` 掩码且实测无泄漏时在证据栏如实标注不误红）；`detect_browsers_with_doh_enabled` 识别全新 Chromium 缺失 `dns_over_https.mode` 的默认自动 DoH 态，仅显式 `"off"` 放行。
- **账户核验凭证零滞留**：`RiskModal` 新增取消/关闭回调 `onCancel`，用户在 `ORG_MISMATCH_CONFIRM` 跨端确认弹窗点取消、点遮罩、点关闭或按 `Esc` 放弃时立即清空内存中的 `skInput`。

## [0.4.22] - 2026-12-06

### [系统性架构收口与防复发门禁] 6 大底层原语收口、13 维跨界静态契约升级与全链路稳定性加固
- **安全写盘与提权通道唯一原语**：
  - 全仓关键配置落盘统一收敛至 `atomic_write_text_safe`（强制目标及各级父目录符号链接 / Windows NTFS Junction 重解析点校验 + Win32 `MoveFileExW` 真原子替换，删除不安全 `fs::write` 回退）；
  - 彻底封堵 `rollback` 提权 PowerShell 5.1 Unicode 弯引号（`‘`/`’`）命令注入（管理员态直走原生 `winreg`，非管理员提权走纯 ASCII Base64 解码表达式，`sys_location` 强制 `Allow/Deny` 白名单）；`settings.json` 回滚增加环境变量键名白名单；
  - 统一备份文件名安全校验（拦截 Windows 盘符 `:` 穿越），`ProgramFiles` 受保护目录校验改读 `HKLM` 权威键值防环境变量投毒并覆盖开机自启 `RL HIGHEST` 任务；换号清理兼容 `CLAUDE_CONFIG_DIR` 并收紧 MSIX 官方包名匹配，CLI 清理补齐循环 0 进程与事务防复活锁。
- **IPC 权限边界与配置/更新/遥测契约唯一守卫**：
  - 全仓 35 个高危/写操作 Tauri IPC 统一接入 `ensure_main_window_caller` 主窗口隔离，并固化进 `scripts/check-contracts.mjs`（第 11 维守卫）永久防漏；
  - 移除 `AppConfig` 遥测字段残留的 `#[serde(default = "default_true")]`，确保全新安装与旧版升级后遥测与心跳均严格默认关闭；补齐 `updater` 直连回退下载白名单与官方仓库路径/443 端口校验、`telemetry` 严格主机边界校验防前缀绕过。
- **休眠/熔断/卸载/Sidecar 单一状态机**：
  - 修复 `src-tauri/nsis/hooks.nsh` 单引号内 `''` 词法分裂导致卸载通配清动态防火墙规则失效与栈失衡问题（改用反引号包裹并固化进静态契约守卫）；
  - 启动即异步预热防火墙目标缓存并校验 30 分钟 TTL，睡前 2s 硬超时窗口严禁跑 PowerShell；重构 `WAKE_SESSION_GEN` 世代锁彻底隔离连续休眠与唤醒释放失败重试告警；非管理员态「一键网络急救」与「撤回防火墙」支持提权通配清理彻底打破自锁死循环；
  - 实时连接雷达仅在存在活跃 Claude 会话/进程时自动掐断共享第三方基础设施域，防止空闲态误伤浏览器正常访问；`quota-bridge` 与 `statusline_bridge` 升级异步写 `stdin`、fail-closed 提权检测、环境变量防递归与超时清杀整棵子进程树。
- **规则/节点/切点/撤回单一真源**：
  - 修复 `Google-Fixed` 合组后撤回产生空 `proxies: []` 破坏 YAML 且静默吞错的缺陷（自动安全回填并确保热重载失败回滚磁盘且保留基线）；
  - 校准禁区节点正则（放行 `CU9929/4837`、`Powered by`、`US-MO` 与海外直连，严格拦截裸 `🇨🇳` + 大陆/制裁国城市与裸 `CN2`）；运行态 YAML 注入统一同步加固 `sniffer` 与 `fake-ip-filter` 清洗；统一自定义 `Script.js` 判定防二次覆写与死循环；`node_group` 拦截 `REJECT` 假绿、`node_dns` 拦截公网 AAAA 双栈并在重载后保原节点、全部切节点路径前后并发掐旧连并刷新 DNS；Mihomo HTTP 模式按文件元数据缓存 `secret` 避免反复同步解析大 YAML。
- **审计时序、KYC 全链路与脱敏引擎收口**：
  - 修复日志时间戳提取遇 `Z` 吞尾随冒号与不认 `+0800` 的时序绕过缺陷，新增未解析时间戳保守阻断；`latest_log_org` 与 `latest_signed_plan` 统一采用 `epoch_ms` 比较消灭 UTC+8 升级 8 小时锁死；隔离 `mcp-*.log` 杜绝第三方 MCP 报错误杀主号永封；
  - 解耦 `kyc_*` 与 `has_monitoring_notice` 消除 KYC 阻塞态重复扣 `-10`，`is_known_safe_free_org` 补齐 `kyc_probe_ok` 校验；升级脱敏引擎保留 JSON 引号结构且为 `re_ipv6` 补齐左边界防止 `node:2408:...` 完整公网 IPv6 逃逸；同步补全全仓前端兜底版本号（含 `Sidebar.tsx`）与 13 维静态契约门禁。

---

## [0.4.21] - 2026-12-06

### [发版前深度视觉验收修复] 根治 4 项界面遮挡、语义冲突与硬裁切瑕疵
- **全局 Toast 定位升级**：由右下角迁至右上角安全区（`top: 66px; right: 18px`），彻底消除 Toast 遮挡模态弹窗底部确认按钮、账户审计底部卡片与小游戏底部装备栏的问题；
- **无痕换号清理危险态对齐**：勾选「无痕换号清理（跳过凭据明文 ZIP 备份）」后，顶栏提示、分项徽章（由绿色「先备份 ZIP」动态切为红色「无痕跳过备份」）、无痕选项卡与底部主确认按钮（切为危险红 `.guard-btn-danger-hero`）全链路联动警示，彻底消除与「预计备份 0 B」的语义矛盾；
- **账户审计 4 列指标卡防裁切与对齐**：优化 `.audit-pstat` 内边距与内部文字 `min-width: 0` 省略号约束，标题强制单行齐平、状态行基线对齐，彻底根治 `Persona 实名 KYC` 硬裁切并统一历史评分空格格式；
- **AI 工具箱小游戏防重叠**：在 `scripts/build-aitools-game.mjs` 嵌入式样式中将顶部战术条锁定于左右角卡安全走廊（`left: 214px; right: 214px`）并下移寓言浮幕基准高度，彻底消除左上角英雄状态卡压盖剧情横幅的碰撞。

---

## [0.4.20] - 2026-12-06

### [安全里程碑] 两轮超规格双路红队深度加固、动态 100/110 评分体系、OAuth 同源合组与全链路防泄漏升级
- **真机 Gate 2 发布前终验热修**：
  - 修复将存量 `,Google-Fixed` 规则平滑并入 `Claude-Fixed` 时对含中文/Emoji 策略组名（如 `天悦云`、`🐟 漏网之鱼`）执行后缀字节切片触发 UTF-8 字符边界 Panic 的严重缺陷，改用安全 ASCII 字节后缀匹配并补齐中文/Emoji 回归单测；
  - 补齐 `fd-quota-bridge` Windows Release 链接 `advapi32` 以确保 Win32 `TokenElevation` 提权拦截在生产 Sidecar 中正常链接生效。
- **动态 100 / 110 分制安全评分与风控时序防伪**：
  - 免 KYC 账号上限 100 分，过 Persona 实名或实证过 Portal 即刻解锁 `+10` 护城河（上限 110，高敏观察窗正常扣 `-4` 得 `106/110`）；拆清 `portal_hold ≤ 35`、`Persona KYC 待完成/过期 ≤ 55`（去除重复 `-10`），并按基础风险分定档防止实名 `+10` 掩盖跨洲扣分；
  - 修复本地日志丢弃 UTC `Z` 后缀导致 UTC+8 用户 8 小时内新 Portal 被旧 `clear` 反杀的时序缺陷（优先按完整 RFC3339 解析）；`chat_restricted` 排除 `portal_hold` 防止 3xx/403 被误判为永久封号 `≤ 15`；新增 `kyc_probe_ok` 约束 `kyc_source` 与 Free 缓存防降噪。
- **网络路由、OAuth 同源与防泄漏纵深加固（`Script.js` v4）**：
  - 按「零泄露」标准将 `accounts.google.com`、`oauth2.googleapis.com`、`appleid.apple.com` 及旧 `Google-Fixed` 平滑并入 `Claude-Fixed`（含 QUIC UDP 443 禁用），同步补齐 `anthropic.ai`/`anthropic.org`/`claude.gg`/`persona.co`/`hcaptcha.com`/`hcaptcha.net`/`stripecdn.com`/`link.com`/`servd-anthropic-website.b-cdn.net`、`chrome-native-host.exe` 与 `cowork-svc.exe`；
  - `Script.js` 节点为空改为 Fail-Closed `["REJECT"]` 绝不回退 `DIRECT`，默认开启安全版 Mihomo `sniffer`（确保 TLS 443 并清洗 `skip-domain`）+ `fake-ip-filter-mode: blacklist` 彻底清洗通配绕过，支持存量 v2/v3 标准模板零死循环一键升 v4；
  - `GLOBAL` 模式改为强阻断红灯并支持一键切回 `rule` 模式；`audit_claude_rules` 补齐 `GEOSITE,category-ai-!cn`/`DOMAIN-WILDCARD`/`DOMAIN-REGEX`/`RULE-SET` 前置截胡检测与全类型 QUIC 顺序校验；禁区正则精确拦截 `HK01`/`HK-TW`/`RU-TW` 及全部制裁国同时放行 `🇺🇸 美国 CN2 GIA` 与 `🇨🇳台湾`；
  - `node_dns` 并行实测 `claude.ai`/`api.anthropic.com`/`console.anthropic.com` 三域全落 `198.18.0.0/15`；`sys_ipv6` 升级 `DisabledComponents = 0x21`（同步禁用 Teredo/6to4/ISATAP 隧道，可一键撤回）+ 非 Clash 虚拟网卡全球单播 IPv6 提醒；只读检测浏览器 DoH 并提供小白 2 步手动关闭指引（不写浏览器注册表组策略）。
- **4 层热熔断、休眠唤醒与切节点防双 IP 零竞态**：
  - 接入 Win32 `WM_POWERBROADCAST` 睡前 0ms 读进程内缓存目标预挂防火墙锁 + 单调递增唤醒世代锁，彻底根治休眠 2s 硬超时竞态自锁与唤醒裸连窗；
  - 修复多路径动态 `_<hash8>` 防火墙规则清理、单次前缀全扫状态检测、「一键网络急救」无条件清理及 NSIS 卸载通配清理，杜绝跨路径残留自锁；
  - `switch_locked_node` 切节点后主动调用 Mihomo `DELETE /connections/{id}` 掐断旧 WebSocket/SSE/HTTP2 长连接并静默 `ipconfig /flushdns`；`safe_launch_claude` 拉起前同步刷新 DNS 缓存；实时连接雷达补齐纯网页端保活与 `DIRECT`/禁区连接毫秒级自动掐流。
- **账号防连坐、提权注入封堵与隐私脱敏**：
  - 新增「无痕换号清理（跳过凭据明文 ZIP 备份）」开关；`~/.claude.json` 白名单清洗彻底抹除 `machineID`/`userID`/`anonymousId`/`customApiKeyResponses`/`projects.*.lastSessionId`；补全 MSIX `*State`、`Claude-Data` 根级文件、`~/.claude/{debug,cache,statsig,session-env}` 与对称还原；
  - 彻底封堵 `rollback/mod.rs` WebRTC/HKLM 环境变量/settings.json 软链回滚提权注入面，并对运行中回滚/网络急救强制执行「Claude 0 进程」门禁；`quota-bridge` 补 Win32 `TokenElevation` 提权拦截与独立线程读 `stdout` 防 4KB 管道死锁；
  - `cloud_probe` 锁死 `%SystemRoot%\System32\curl.exe -q --noproxy ""` 并清空全部 `NO_PROXY`/`*_PROXY`/`SSLKEYLOGFILE` 环境变量；11 个高危 Tauri 命令校验 `window.label() == "main"`、`updater` 下载 URL 锁死 GitHub 官方 HTTPS 白名单、高权限计划任务校验程序位于 `Program Files` 受保护目录；前端 `sk` 输入改密码掩码、仅传提取的最小 `sk` 并核验后自动清理剪贴板残留；遥测默认关闭，补齐压缩 IPv6（含前导 `:` / 尾 `.` / `:port`）、`***@corp.com`、`lastActiveOrg`、`_cfuvid` 强脱敏。

## [0.4.17] - 2026-12-06

### 桌面端 Pro 升级与 v2 额度零 `sk` 自动识别、24h 支付敏感期预警与旧会话重登自动消解
- **桌面端套餐升级与 v2 压缩额度零 `sk` 实时识别**：
  - 修复 `local_scan.rs` 解析 Claude Desktop `plan-usage-history.json` 时漏认 v2 压缩键名 `"fh"`（5h）与 `"sd"`（7d）的问题，纯桌面端付费账号无需登录 CLI 或粘贴 `sessionKey` 即可正常同步 5h / 7d 实时额度；
  - 新增解析桌面端 `main.log` 中的 `the signed-in plan (pro/max/...)` 套餐信号，当本地新付费证据严格晚于旧 `Free` 云端核验快照时，自动解除旧 `Free` 缓存锁死并刷新套餐展示；后续执行 `sk` 云端核验仍无缝切换为官方精确账单数据；
  - 同步加固 `is_known_safe_free_org_in_cache_path`，账号升级付费后不再沿用旧 `Free` 缓存静默降噪。
- **零 `sk` 24h 支付复审高敏窗口自动预警（防老号误报）**：
  - 通过比对同组织 `plan-usage-history.json` 由 `u: {}`（Free）首次跃迁为非空 `fh`/`sd`（付费）的采样时间戳，在纯桌面端即可推算刚升级时间（约 `0` 天）、粗估续费日期（标注 `~`）并自动点亮「高敏观察窗（支付复审 ≤24h）」及日志页「套餐变更 / `pb_24h`」预警；老 Pro 号无 Free 前态样本不误报。
- **日志分析 `session_stale_relogin` 文案拆分与重登恢复自动消解**：
  - 将 `session_stale_relogin` 与 `auth_error` 文案独立拆清，明确提示为「本地登录会话过旧，需重新登录（非封号非 403）」；
  - 检测到后续日志已出现 `clearing latched session_stale_relogin` / `using cached token` / `[remote-tools-device] authenticated` 等重登恢复信号时，自动将重登前的历史旧告警降级归档，不再持续误报。

## [0.4.16] - 2026-12-03

### 双栏像素级对齐精修、节点流量纯白表头、CI 门禁全量对齐与安全白皮书脱敏收口
- **UI 双主题细节与像素级对齐优化**：
  - **控制台与账户审计双栏首卡 `0px` 顶齐**：统一控制台左栏两级标题区（`partHd 20+8px` + 分类副头 `16+6px` = `50px`）与右栏无外框详情标题头（`minHeight 38px + gap 12px` = `50px`），以及账户审计左右 `.audit-pane-hd`（固定 `20px`）与首卡分组容器（`gap 8px`），浅/暗双主题下双栏首张卡片顶边实测 `Δtop = 0px` 严格对齐；
  - **节点流量表头改纯白通透底色**：`.node-col-head` 与 `.conn-col-head` 背景统一为 `var(--bg-card)`（浅色 `#ffffff`、暗色 `#15151a`），消除表头一行发灰发暗的视觉断层；
  - **精简清理恢复页冗余标签**：移除「系统设置 → 清理恢复 → 配置撤回」标题旁与右侧按钮重复的「已改动 N 项」胶囊，界面更清爽。
- **工程质量、CI/CD 与开源卫生加固**：
  - 拆分 `probe_group_and_rules_with_script` 显式注入 `Script.js`，根治干净 GitHub Actions `windows-latest` Runner 上 `ipv6_virtual_adapter_filter_and_group_boundary_rules` 因缺失宿主机 Clash 配置而误报失败的问题；
  - 修复 `scripts/check-contracts.mjs` 的 `stripRustTests` 截断盲区（不再被文件头部 `#[cfg(test)] use ...` 截断），确保 10 维安全契约门禁 100% 扫描 `preflight/mod.rs` 等全部核心生产代码；
  - 对齐 `.github/workflows/ci.yml` 与 `release.yml` 门禁（双向覆盖 `check:contracts`、`quota-bridge` 单测与 `cargo clippy`）；
  - `startup_audit` 计划任务 XML 读取升级兼容 UTF-16LE BOM / CP_ACP 解码；
  - 修正 `SECURITY-AUDIT.md` 作者外链与防火墙规则前缀口径，并彻底清理公开 `docs/` 中残留的本机绝对路径（全仓 `0` 处个人路径泄露）。

## [0.4.15] - 2026-12-02

### [重要] 全仓红队安全审计深度加固、Claude Desktop 商店直达与双主题视觉一致性修复
- **「系统设置 → 版本更新」Claude Desktop 状态与微软商店直达**：
  - 已安装态左侧芯片展示 `已就绪`（运行中 `已运行`）、右侧按钮与上方 Clash Verge Rev 完全对齐为禁用态 `✓ 已安装`（消除左右重复）；未安装态主蓝按钮改为「商店下载」，通过 `ms-windows-store://pdp/?ProductId=9P6K58THS811` 原生直达微软商店 Anthropic 官方页面（精简版无商店系统自动降级打开 `https://claude.ai/download`）；
  - 修复浅色模式下 `:root .guard-btn-flat:disabled` 串色污染问题，浅/暗双主题禁用态统一采用透明底配清晰柔和外边框；修复 AI 工具箱「功能祈愿池」卡片左下角 `+8` 标签裁切并清理废弃死 CSS。
- **上线前 3 轮全仓红队审查（P0/P1/P2 全清 + 4 项系统底层重构）**：
  - **4 项底层重构**：Mihomo 命名管道升级为原生异步 IOCP（`tokio::net::windows::named_pipe`，彻底消除超时阻塞线程泄漏）；`schtasks`/`netsh` 新增 Win32 `MultiByteToWideChar(CP_ACP)` 解码消灭中文系统 GBK 乱码；5 大核心持久化模块统一收敛至 Win32 `MoveFileExW(MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)` 原子落盘；`local_scan` 杜绝含 `org` 样本文件中旧无标签用量样本跨号串账；
  - **11 项 P0 阻断缺陷根治**：消除 `RwLock` 同线程写锁重入读锁永久自死锁与整快照覆盖竞态；补齐 NSIS 卸载钩子全部 4 条 CLI / NativeHost 防火墙规则清理并固化进 `scripts/check-contracts.mjs`；改用 Windows 共享只读 `read_text_shared_strict` 保护 `~/.claude/settings.json` 不被占锁清空；收紧 `open_file_folder` 为受控目录白名单；移除 `cloud_probe` `curl.exe --location` 防跨站重定向泄露 `sessionKey` 并内存清零与只读解析 3xx 提示；加固脱敏正则并验证紧凑 JSON 语法保真，`claude-settings.json` 改最小白名单提取，`diag-worker` 祈愿表改存脱敏 IP、纳入 14 天清理并补心跳限流；拆分 `capabilities/hud.json` 最小权限并收紧 CSP 为 `script-src 'self'`；修复 `mixed-port: 0`、UTF-8 字节切片 Panic、官方外链白名单与 20s 额度事件锁死刷新按钮；
  - **全部 P1/P2 口径统一与体验打磨**：统一 `sys_ipv6` `-Physical` 物理网卡口径与 `global` 模式 `Script.js` 修复口径；传统 Squirrel 版防火墙按数字版本号精准锁定最高 `app-*\claude.exe` 且绝不与 MSIX 双压 `"main"` 互删规则；账户审计缓存全部写路径收敛至单锁事务 `mutate_audit_cache_store` + 损坏先留 `.corrupt` 备份；收敛 4 处 KYC 阻塞枚举；修复时钟回拨溢出、`quota-bridge` 4s 链式子进程超时、`opt_fw` 非管理员态诚实标记、悬浮窗拖拽首击 Pin/X 失灵、撤回防火墙后侧边栏红点同步、版本更新未查态防假绿与日志上传 Toast 重复拼接。

## [0.4.14] - 2026-12-02

### 诊断日志降噪与主动排障工单防连点双保险加固
- **消除机场坏节点巡检导致的「异常工单」误报噪音（双层过滤）**：
  - 源头降噪：`src-tauri/src/mihomo/mod.rs` 将单节点探测 `api.anthropic.com` 的常规失败/重试日志由 `WARN` 降级为 `INFO`，保留完整排障轨迹的同时不再污染工具告警级别；
  - 采集兜底：`src-tauri/src/telemetry/mod.rs` 新增 `is_actionable_tool_error_log` 过滤，工单采集 `recentToolErrors` 时自动排除 `module == "node_probe"` 的普通 `WARN`（保留真正 `ERROR`），避免旧日志残留的坏节点探活记录把 12/12 全绿工单误标为异常。
- **主动一键排障工单前后端 60 秒防连点与并发互斥**：
  - 后端新增 `FeedbackInFlightGuard` 并发互斥与进程级 60 秒成功冷却窗口（失败不锁冷却，冷却期内返回最近已生成的排障单号与剩余秒数）；
  - 前端系统设置「主动上传」按钮同步进入 60 秒禁用倒计时（跨弹窗开关保持状态，失败不锁冷却），彻底杜绝短时间连点产生重复工单。

## [0.4.13] - 2026-12-01

### 极简匿名活跃心跳（双维度时长统计）、祈愿全有效计票与开源透明白皮书同步
- **克制版匿名活跃心跳（`POST /api/v1/heartbeat`）**：
  - 在「允许自动上传脱敏诊断日志」开关与 `FD_TELEMETRY_API_URL=off` 严格约束下，新增冷启动、每 30 分钟运行期间及正常退出前的极简匿名心跳（仅含 8 位匿名安装哈希、版本号、系统架构及当日双维度分钟数：`guard_minutes` 常驻在线时长与 `claude_minutes` 实际护航 Claude 时长）；
  - 服务端 `diag-worker` 对来源 IP 执行不可逆网段脱敏（IPv4 抹去末段为 `x.x.x.*`、IPv6 仅保留前三组前缀 `x:x:x::*`），绝不落盘明文 IP、账号、节点名或任何对话正文；退出上报设置 1.2 秒硬超时兜底，确保隐藏窗口后零体感卡顿。
- **功能祈愿池计票口径优化**：
  - 修正服务端 `?kind=wishlist` 汇总口径：同一设备投递的不同功能全部有效计票，仅对「同设备 + 同功能项」去重，避免多选/分次投票丢票。
- **开源安全审计与契约门禁同步**：
  - 同步更新 `SECURITY-AUDIT.md` 与「系统设置 → 常规开关」说明文案，完整公开心跳频率、最小载荷、IP 脱敏规则与关闭方式；
  - 升级 `scripts/check-contracts.mjs` Worker SQL 校验器支持聚合函数与别名列名校验。

## [0.4.12] - 2026-12-01

### [重要] 发布前严格人机验收收口：HUD 离线态语义统一、控制台 KV 防折行、发布工作流与安全审计文档校准
- **桌面悬浮窗（HUD）代理离线态「流量」磁贴语义修复**：
  - 修复 Clash 代理离线（`!clashOnline`）时，卡片底部「流量」磁贴出现「琥珀告警框 + 绿色状态点 + 橙字『纯净』」三处语义冲突的缺陷；现统一展示为琥珀告警圆点 + 简洁文案「离线」，并补齐前端精准回归单测。
- **控制台详情卡 KV 列表排版优化**：
  - 优化 `.c-kv-k` 键名列布局（`flex: 0 0 auto; max-width: 56%; white-space: nowrap`），消除「环境变量与系统代理」等 9 字键名末字孤字折行问题。
- **发布管线与开源安全审计文档同步校准**：
  - 全面更新 `.github/workflows/release.yml` 的 `releaseBody`，完整覆盖 `v0.4.7 ~ v0.4.12` 全部核心功能与防封加固亮点，确保 GitHub Release 与客户端自动更新弹窗展示准确版本摘要；
  - 修正 `SECURITY-AUDIT.md` 中 First-Write-Wins 首次基线快照路径为实际落盘位置 `%USERPROFILE%\.fd-claude-guard\system-baseline.json`；
  - 新增并沉淀《产品发布上线前最后一次严格人机验收审查提示词》（`docs/prompts/final-release-human-machine-uat-prompt.md`）。
- **真机测试守卫加固**：
  - 为 `live_v035_bidirectional_clash_hardening_and_rollback_audit` 补齐测试前后 `GLOBAL` 与 `Claude-Fixed` 运行态策略组指针无条件还原，防止真机测试结束后遗留 `GLOBAL` 脱离 `Claude-Fixed`；
  - 为 `live_m2_real_machine_settings_and_audit_bidirectional` 补齐 RAII `Drop` 还原守卫并兼容本机已开启 `statusLine` 桥接场景；优化 `live_full_node_report_probe` 对真实超时断流节点的容错断言。

## [0.4.11] - 2026-12-01

### [重要] 设置页代理依赖行精修齐平、账户审计展开选中态同心圆角修复与下半段简约排版统一
- **设置页「代理核心依赖 · Clash Verge Rev」视觉对齐优化**：
  - 标题行拆分为纯版本号灰胶囊（去除冗余 `Mihomo` 前缀）+ 绿色 `已运行` 徽章，与下方 `FD Claude 安全启动器` 保持 100% 镜像对称；
  - 在线运行态右侧补齐柔和禁用状态按钮 `已安装`，恢复版本更新页 3 张卡片 6 按钮严格两列齐平。
- **账户审计展开选中样式修复（边缘 + 颜色 + 零跳动）**：
  - 恢复设计稿 `4px` 呼吸边距与 `8px` 同心圆角，通过展开态左右 `padding` 精准补偿（`16px → 12px` / `56px → 52px`）实现 **0px 零水平跳动**；
  - 浅色主题展开态底色与边框调优为克制柔和的 `#f7f9fc` / `rgba(37, 99, 235, 0.14)`，彻底消除贴边生硬发蓝感。
- **账户审计上下两段标签规范与简约排版全面统一**：
  - 严格恢复并统一全页 9 项前置分级标签为标准三类（`官方红线` / `社区经验` / `隐私降噪`），消除上下段混用自造分类词的问题；
  - 将下半段「二、工具可介入防御与修复」5 项标题精炼对齐新版简约风格（`归属地与出口一致`、`单号与设备纯净`、`官方原生 API 端点`、`断连防漏与 403 防护`、`CLI 隐私降噪与缓存`）。

## [0.4.10] - 2026-12-01

### [重要] 发布前 3 遍全链路交叉审查修复、节点纵深防线加固、AI 工具箱卡片比例优化与节点 Tab 状态角标补齐
- **界面协调性与状态标识完善**：
  - 优化「AI 工具箱」双入口卡片比例为精致 16:10 横向画幅（`268~312px × 196px`，`11px` 圆角），收紧内部空白与字号层级，与全站四页视觉比例协调统一；
  - 侧边栏「节点流量」Tab 补齐正常态绿色 `OK` 标识与严密异常计数（区分 `liveFlowAnomalies` 与 `nodeDown` / `nodeDriftWarn` / `clashOnline` / `killSwitchActive` / 预检失败，杜绝假绿与重复计数）。
- **节点纵深防线（`ND-01 ~ ND-07`）交叉耦合根治与可逆性收口**：
  - **ND-01 漂移闭环**：`detect_script_js_drift` 新增 QUIC (`UDP 443`) 禁用规则必检项，防止老版本升级或订阅刷新后静默丢失防双出口分裂规则；
  - **ND-02 运行中基线防击穿**：修复运行中非预期换节点 `WarnAndAudit` 分支紧随其后被 `persist_baseline_if_needed` 静默覆写基线的严重漏洞，补齐进程存活态基线保护与告警降级；
  - **ND-03 / ND-04 / ND-05 / ND-06 / ND-07 全面加固**：修复 5 处 Clash 覆写/修复/急救路径漏传自定义域名问题、消除 `chrome-native-host.exe` 重复 slot 防火墙规则互相覆盖、改用纯 Win32 原生 `TerminateProcess`（<2ms 零子进程）保障关机前先杀 Claude、修复空闲态消耗 45s 探活冷却与全量核验覆盖单节点轻验伤结果；
  - **撤回可逆性闭环**：CLI `statusLine` 额度桥接改为仅首次自动初始化一次，用户在「清理恢复」主动撤回后重启绝不再静默写回。
- **AI 工具箱安全通信与跨日重置**：
  - 宿主页与嵌入式 iframe 双向 `postMessage` 收紧同源 `targetOrigin` 与 `ev.source === window.parent` 校验，消除极速切走竞态；
  - 常驻挂载态下祈愿池「每日 3 次自定义额度」在打开弹窗与提交时自动校验日期跨午夜归零。
- **深度验收清单（`QA-01 ~ QA-09` + `ENG-01 ~ ENG-03`）与 10 维静态契约全量收口**：
  - 同步登记 `cloudflare.com`（ND-06 轻验伤）至 `SECURITY-AUDIT.md` 与 `ALLOWED_RUST_OUTBOUND_HOSTS`，并将 `quota-bridge/Cargo.toml` 纳入版本真源自动校验；前后端全量测试 0 失败、Rust Clippy 0 警告。

## [0.4.9] - 2026-11-30

### [重要] 根治真机 CSP 点击封杀与页面闪黑、修复祈愿池全链路并统一四页商业级 UI 标准
- **彻底解决真机「AI 工具箱」两个入口无法点击的 CSP 致命故障**：
  - 根因：Tauri 2 打包会对 HTML 内联 `<script>` 自动追加 `sha256` 哈希至 `script-src`，从而使 `'unsafe-inline'` 失效并封杀全部 67 处内联 `onclick=` / `oninput=` / `onkeydown=`；
  - 根治：构建管线（`scripts/build-aitools-game.mjs`）彻底抽离外部 `theme-init.js` 与 `game.js`，并将全部 51 处静态 + 16 处动态内联事件编译为零 `eval` 白名单事件委托，构建期强断言 0 内联脚本与 0 内联事件属性。
- **彻底根治冷启动与切页「闪回黑」**：
  - 新增外置首帧同步脚本 `public/theme-boot.js` 与 `public/aitools-game/theme-init.js`，在首帧绘制前同步对齐用户主题；
  - `App.tsx` 保持 `AiToolsPage` 首次进入后常驻挂载（切走自动隐藏并暂停游戏，切回 0ms 瞬切绝不重载闪黑）。
- **重构并修复「功能祈愿池」交互与上报全链路**：
  - 改为严格单选提交机制：点选预设项仅作高亮待提交（绝不立即投票），聚焦下方输入框自动清除上方选中态，仅在有选中选项或输入有效心愿时才启用「提交祈愿」按钮，每次仅提交 1 个祈愿，且任何情况下均可通过「取消祈愿」丢弃草稿安全关闭；
  - 修复桥接映射变量名与字段名错误（`WISH_HEROES.service` → `HUB_WISH_SERVICES.name`），确保 D1 落库为准确中文服务名，并按日持久化 `wishCustomQuotaUsed`；
  - `submit_wishlist_vote` 补齐结构化诊断日志、本地 Clash 混合端口代理兜底重试与 `fd-wishlist-ack` 回执。
- **四页 UI 设计标准像素级统一与细节修复**：
  - 彻底清除 AI 工具箱 `.preview-stage` 残余外边距缝隙（顶部 9px / 左侧 18px），统一四页 `58px` 页头与 `14px / 12px` 主内容区边距（修复「节点流量」左侧 24px 过宽留白与「AI 工具箱」左侧 42px 错位）；
  - 100% 保留定稿全画幅沉浸渐隐双入口卡，修复浅色模式下右卡左上角「生态需求投票」在深色云雾底图上文字隐身问题；
  - 上移小游戏暂停浮条避免遮挡底部 `Clash护甲` 进度条，修复圆形悬浮球离线态文案截断为简洁 `离线`；
  - 给修改真实 Clash 状态的 `#[ignore]` 真机测试补齐「运行中 Claude 进程前置保护守卫」，防止误触发宿主热熔断。

## [0.4.8] - 2026-11-30

### [重要] 根治 Clash DNS 死锁断流、运营商海外专线误杀与全链路「一键网络急救」联动闭环
- **彻底根治节点/策略组修复引发的全节点不可用与 `tls handshake eof` 断流故障**：
  - `Script.js`（升级至 `SCHEMA v3`）与 `inject_fake_ip_dns_into_yaml_value()` 彻底移除强行向原无 `fallback` 订阅注入 `1.1.1.1/8.8.8.8` 海外 DoH 的缺陷，避免激活机场原有 `fallback-filter` 触发 DNS 鸡生蛋死锁；
  - 注入与撤回均自动排雷历史残留的毒瘤海外 DoH `fallback`，并为自有 `fallback` 订阅自动兜底国内直连 `proxy-server-nameserver`。
- **修复国内运营商前缀的海外专线节点误杀（TW / 移动 / 联通 / 电信 / 广电海外专线）**：
  - Rust 端与 JS 覆写脚本同步升级无状态 `CARRIER_PREFIX_RE` 判定，安全纳入 `🇨🇳台湾` 与 `🇸🇬/🇺🇸中国移动|广电专用` 等海外专线节点，同时继续严拦截 `HK/MO/CN/RU` 与回国/大陆硬禁区节点。
- **举一反三补齐全部修复与撤回不对称漏洞**：
  - 撤回 `clash_rules` 同步按 First-Write-Wins 基线还原 `dns.fallback` / `dns.ipv6` / `dns.enhanced-mode` / `find-process-mode`、热还原 TUN 与 WinINET `ProxyEnable`，并在移除 `Claude-Fixed` 后自动防止 `GLOBAL` 跌落为 `DIRECT`；
  - 修复 `sys_ipv6` / `sys_location` / `opt_webrtc` 取消 UAC 产生幽灵基线、`sys_env` 提权失败误写 HKLM 脏基线及 `sync_clash_mode_to_disk` 写盘前漏捕基线问题。
- **「一键网络急救」升级为 5 步并与主控制台 / 侧边栏全面联动**：
  - 新增步骤 4「自愈 Clash DNS 死锁与 `GLOBAL→DIRECT` 跌落陷阱」（绝不触碰用户订阅）；
  - 命中 Clash DNS 死锁、模式跌落或热重载后出口探测失败时，侧边栏、设置清理恢复页与控制台详情区联动高亮并一键直达自愈。

## [0.4.7] - 2026-11-30

### [重要] 「AI 工具箱」嵌入式双沉浸大厅上线与发布质检全链路收口
- **「AI 工具箱」正式上线（「封号骑士传」三章防封试炼 + 「功能祈愿池」）**：
  - 支持与主应用深/浅双主题实时联动、切页自动挂起暂停，并支持祈愿投票静默上报；
  - 精准适配 Tauri 生产 CSP（`script-src 'self' 'unsafe-inline'`），保障打包后嵌入式页面内联脚本与交互 100% 可用。
- **发布前全链路质量与 CI 门禁加固**：
  - CI 发布流水线补齐 9 维静态契约校验（`check:contracts`）与前后端全量 `cargo test`；
  - 清理主包与 `fd-quota-bridge` 42 处 Rust Clippy 警告并消除前端测试 `act(...)` 警告，完成 Gate 2 真机双向热重载与 MSIX 降权目标实测。

## [0.4.6] - 2026-11-30

### [重要] 悬浮窗多屏智能贴边、安全启动降权拉起 MSIX、Free 套餐 403 统一降噪与规则漂移误判根治
- **桌面悬浮窗（HUD）多屏外缘自动贴边收起与紧凑重构**：
  - 卡片形态紧凑精修至 `250×116`，新增 `hud_dock_side`（左侧 / 右侧）配置与多显示器外缘识别，精准避开双屏接缝误吸附；
  - 支持拖动至屏幕外缘自动停靠收起、原生低开销鼠标悬停感应平滑滑出与离开自动收回。
- **安全启动降权拉起 Claude（MSIX AppX 官方激活 + 经典 exe）**：
  - 修复管理员态直接拉起微软商店 MSIX 版 Claude 触发 `WindowsApps` 权限拦截或子进程权限过高问题：动态查询合法 MSIX `AppUserModelId`（强制 UTF-8 + 白名单防注入校验）并经由普通权限外壳 `explorer.exe` 安全激活；
  - 新增「纯净 0 号未登录态安全启动」会话标记：刚从纯净环境拉起并登录唯一健康单号后自动确认，不再被单号卫生锁误拦。
- **Free 套餐背景 OAuth 403 / `auth_error` 全链路统一安全降噪**：
  - 后台 `watchdog` 日志扫描与账户审计页「7 类 403 消歧引擎」口径 100% 对齐，仅对已云端核验为「安全 Free 套餐」（无封禁、无 Portal 拦截、无 KYC 异常）静默降噪背景 403/鉴权日志；Pro/Max、KYC 异常、`session_stale_relogin` 与封号实锤绝不放水。
- **根治新装/重装冷启动 `FD_ERR_3562` 持久化 `Script.js` 漂移误报**：
  - 修复 `detect_script_js_drift()` 误将新版 `Script.js` 头部注释说明（`绝不误杀 🇨🇳台湾`）判为旧版裸 `🇨🇳` 正则的缺陷，改为仅扫描非注释代码行，真机双向闭环（撤回 → 正向重注入）一次热重载变绿。

## [0.4.5] - 2026-11-29

### [重要] 零风控实时额度融合、双形态同心套环悬浮窗与实时连接端来源识别
- **Claude `5h / 7D` 实时额度零风控融合方案（`F-12`）**：
  - 严格遵守零后台外网轮询红线（绝不解密浏览器 Cookie、绝不复用 `sk-ant-oat01` 调用未公开接口、绝不落盘明文 `sessionKey`）；
  - 4 路官方本地源（Claude Code 原生 `statusLine` 无窗桥接 / Desktop `plan-usage-history.json` / CLI `~/.claude.json` / 历史手动核验快照）按同 `orgPrefix8` + 最新时间戳择优，叠加 Desktop 主日志最近活跃时间杜绝纯桌面端用户被误归零；后台每 `20s` 轻量 `stat` 监听变动秒级推送；
  - 账户审计页仅对已安装 CLI 的用户展示可一键开启/撤回的「CLI 实时额度桥接」开关，支持 First-Write-Wins 基线快照与链式透传原有自定义 `statusLine`。
- **桌面悬浮窗重构（卡片 `276×132` ↔ 纯圆玻璃球 `106×106` 双形态）**：
  - 两种形态统一采用同心套环仪表：常规账号「外圈灰色 `7D` + 内圈蓝色 `5h`」，仅展示 `5h` 实时百分比与重置倒计时（不显示 `7D` 数值）；Max 无 `5h` 限制账号自动隐去内环切换为单外环蓝色 `7D`；
  - 圆形悬浮球左列展示 `延迟 + ● 归属地`（去重不重复显示 `US`），右列展示 `5h / 7D` 额度，底部 3 颗微状态点；轻点直接返回主界面、按住拖动仅移动位置不误触打开主界面；
  - 系统设置「常规开关」新增「桌面悬浮窗样式：卡片 / 圆形」二选一控件，与悬浮窗本体悬停切换实时同步并持久化。
- **节点 → 实时连接区分「客户端 / CLI / 网页端」来源（`F-20`）**：
  - 结合 Mihomo `metadata.process`、Windows 原生端口反查与 `processPath` 路径识别，显性展示克制中性灰来源微徽标（`客户端` / `CLI` / `网页端` / `未识别`）、顶部端来源实时拆解与一键按端筛选胶囊，并去除异常行规则/链路列冗余红字染色。
- **控制台、安全策略与系统设置体验精修（`F-10`）**：
  - 「代理引擎在线与端口独占」按钮更新为「安装 / 启动 Clash Verge 并探测端口状态」，检测到未安装 Clash Verge Rev 时自动跳转系统设置安装入口，已安装则直接启动探测；
  - 修复「Windows 系统定位服务关闭」因键名含注册表子路径 `\` 导致无法显示结构化「字段 + 安全说明」的解析缺陷；
  - 将「安全策略」L1~L4 的 6 项核心防封安全保护统一升级为「常驻开启（不可关闭）」；统一「版本更新」页 6 颗操作按钮为严格同高同宽对齐；统一全站列表悬停/选中/展开背景为更清透的 `#f5f9ff`（浅色）/ `#191a21`（暗色）；微调侧边栏左下角间距比例。

## [0.4.4] - 2026-11-28

### [重要] 控制台清理放行口径校准、误卡会话目录根治与左下角间距还原
- **「本地封号污染残留审查」换节点改为非阻断建议项**：本地封号与身份认证记录清理干净后即判定通过（`Ok`），不再因尚未更换节点而卡死 `12/12` 启动按钮；右侧详情保留温和建议文案与「前往「节点流量」更换节点 →（建议）」快捷按钮；若存在真实未清封号日志仍严格 `Fail` 拦截。
- **「单号卫生锁」根治默认清理后仍误报残留死锁**：默认受防误删保护保留的 `%LOCALAPPDATA%\Claude-Data\...\sessions` 历史工作会话目录（不含 Cookie / OAuth Token / 登录凭据）不再触发「存在旧凭据或历史会话目录残留」警告；桌面端与 CLI 登录态及旧凭据清空后直接放行 `Ok`，并透明提示按需洗白路径；若存在真实 CLI 旧凭据备份残留仍严格 `Warn` 拦截。
- **还原侧边栏左下角状态卡间距**：将左下角「Claude 进程 / Clash Verge」两张状态卡间距与底部分割线间距严格恢复为原版舒适比例（`12px` / `10px`）。

## [0.4.3] - 2026-11-28

### [重要] 智能更新调度优化：重启首检后即刻检测 + 4 小时常驻周期
- **解除冷启动重启 4 小时磁盘死锁**：每次冷启动或重启软件后，等待首检（19 项真实探针，约 5~6 秒，兜底最长 30 秒）结束即自动执行 1 次真实联网更新检查（不再傻等 3 分钟，也不再被旧会话留下的 4h 磁盘缓存死锁），及时点亮顶栏新版本提示；
- **保持常驻 4 小时零打扰频率**：首次检查完成后，进程持续运行期间仍按每 4 小时一次的频率静默巡检，并完整保留 10 分钟断网退避与 15 秒防连点保护。

## [0.4.2] - 2026-11-28

### [重要] 全量真机验收收口、控制台单号/实锤闭环与账户审计重构
- **控制台核心防线闭环（`F-01` / `F-02`）**：
  - 「本地封号污染残留审查」精准区分实锤（封号/禁区/Persona/Portal，`Fail` 拦截并引导清理+换节点）与模糊 `len=164`（不误拦截）；
  - 「单号卫生锁」落地 0 号 / 1 号确认 / ≥2 号清理三态闭环，全量去除组织号外露并将「主号」统一改称「当前号」，右上角「一键处理全部」区分自动与人工项杜绝空转。
- **账户审计拆分、重排与口径统一（`F-05` / `F-07`）**：
  - 将原混合观察窗拆分为 **「高敏感观察窗（新号 / KYC / 套餐跳变）」** 与 **「支付方式与账单风控」** 2 张独立体检卡；
  - 按官方红线严重度重排「二、工具可介入防御与修复」5 项先后顺序（归属地与出口 → Clash 断连防护 → 多号混登残留 → API 防反代 → CLI 遥测降噪）；统一顶部与下方卡片的 `Persona 实名已过期` 口径。
- **全量真机深度排查 5 项根治与体验精修（`F-10` / `BUG-42-01~03`）**：
  - 根治非管理员态遇到高权限 `verge-mihomo.exe` 服务进程时内核守望者每 2 秒循环刷屏日志的隐患；
  - 后端为「清理恢复」基线状态查询新增 15 秒内存 TTL 缓存与全写点自动失效联动，切页秒开；
  - 补全桌面悬浮窗（HUD）冷启动防首帧闪白与主窗深浅主题实时同步；微调侧边栏左下角两卡间距（`16px`）与底栏收紧对齐；
  - 全面清理控制台与节点列表中 Windows 退化灰字国旗 Emoji、补齐「内核 DNS 解析模式」中文键，并优化节点隔离区失配文案（`实测香港（名标 TW）· AnyTLS` 一字不截）。

## [0.4.1] - 2026-11-27

### 实机问题全面修复与体验优化
- **开机自启与安装默认状态同步修复**：
  - NSIS 安装器新装时直接注册高权限开机任务 `FDClaudeGuard_AutoStart`，安装即与界面开关一致生效；启动阶段自动对齐 `bootStart` 与计划任务并实时推送刷新，不再出现“上面蓝开、下面未开启”。
  - 开机启动项检查新增 Windows 计划任务 XML 扫描，准确识别 `Clash Verge (Admin)` 等高权限自启状态。
  - 引入一次性的配置架构迁移（`config_schema_version = 1`），将升级前的旧默认关闭态（悬浮窗、桌面预警消息、开机自启）统一开启并遵循绿标推荐默认。
- **账户审计历史快照、归属标识与未读状态修复**：
  - 保留历史归档账号（如 `jaso***11@gmail.com`）曾用 `sk` 实证过的套餐、归属地、KYC 与额度字段；用另一个号的 `sk` 探测时也在触发跨端确认前持久化云端快照，绝不再丢字段。
  - 修正实时探针已有明确出口国家时错误回退拼入历史 `sk` 边缘码（如美国洛杉矶节点被标为 `US(TPE)`）的问题；预检完成自动刷新审计徽标并修正脉冲卡「0 条未读」与「历史确认留档」文案冲突。
- **控制台实测数据防重叠与 100% 中文可读性优化**：
  - 修复 `.c-kv-row` 在限高盒内被垂直压扁导致的文字重叠；全面汉化左右键名并消除 IPv6 冒号/`len=164` 拆行截断、去除 64 位管道哈希与代码枚举噪声、修正「`0 冲突`」/「`已阻断 (OK)`」误标红色与「免 UAC 守护任务」直写打架提示。
  - 统一将旧版页面引用更新为「系统设置 → 安全策略 / 清理恢复」与「账户审计 → 实时日志」。
- **实时连接浏览器网页端归属识别 & 调高系统设置窗口**：
  - `killswitch` 结合本地 TCP/UDP 端口所属进程反查，准确识别 `chrome.exe` / `msedge.exe` 等浏览器网页端 `claude.ai` 长连接，不再兜底伪造为 `"Claude"` 引发“0 进程仍有连接”恐慌。
  - 调高「系统设置」弹窗高度让「常规开关」底部「手动排查与日志工具（日志目录 / 导出 AI 诊断包 / 主动上传）」首屏可见，并统一全仓协议标识为 `GPL-3.0 开源`。
- **更新检查退避与远端排障字段修复**：
  - 后台更新检查失败新增 10 分钟静默退避冷却；同步修复 Cloudflare Worker (`diag-worker`) 对 `installIdHash` 与 `appVersion` 字段名的兼容解析。

## [0.4.0] - 2026-11-27

### 重大版本升级：UI v3.0 极简雪白视觉体系 + 毫秒级内核热熔断 + 云端脱敏排障通道
- **全站 UI v3.0 商业级视觉重构**：
  - 浅色主题定稿「Vercel / Linear 极简雪白 + Apple 清透冰蓝」选中/悬浮一致态，暗色主题同步柔和打磨；侧边栏精简为 4 项主导航（控制台 / 账户审计 / 节点流量 / AI 工具箱），原「环境维护」「守卫配置」统一收口至左下角居中双栏「系统设置」模态弹窗（`Ctrl+,` 快捷键与分层 `Esc` 关闭）；
  - 全新「联系作者 (X)」名片弹窗（`@Caesar_LastKing`），「系统设置 → 版本更新」智能检测本机 Clash Verge Rev 安装状态并集成一键下载/启动与 GitHub 官网入口；
  - 控制台探针实测数据 100% 全量中文化与层次重构；账户审计顶部身份区重构并完整记录展示历史账号订阅方式；「Clash 断连回传 Cookie 403 防护」正式升级为「官方红线」。
- **毫秒级零开销混合热熔断守护**：
  - 新增 Win32 原生内核进程退出监听（`OpenProcess + WaitForSingleObject`，0 轮询 0 CPU，Clash/Mihomo 退出 `<10ms` 唤醒熔断）与 Windows 网卡变更事件监听（`NotifyIpInterfaceChange`，Wintun 虚拟网卡掉线 `<10ms` 唤醒），并将策略/模式/禁区配置雷达提速至 `1s`。
- **节点性质 / ISP 72h 长效缓存**：
  - 健康节点的 ISP、归属地与双平台可达性磁盘/内存缓存从 24h 延长至 72h（3 天），显著降低重复探测频次、减少节点被频繁标记风险。
- **云端脱敏日志上报与排障单号闭环（Cloudflare Worker + D1）**：
  - 正式接入 `https://diag.rookiebird.org` 强脱敏诊断服务（单 IP 限流、客户端+服务端双重脱敏、14 天自动清理），在「系统设置 → 常规开关」开放「允许自动上传脱敏诊断日志」与一键「主动上传（生成唯一排障单号 `FD-YYYYMMDD-XXXXXXXX`）」。
- **智能更新降噪与细节打磨**：
  - 顶栏更新微标实现大/小版本分级降噪（仅主/次版本更新或含 `[重要]/[安全]/[紧急]` 标记才在顶栏亮灯）；新增版本平滑升级后首次启动轻量确认 Toast；清理 `docs/` 中残留本机路径隐私与废弃页面主入口挂载。

---

## [0.3.7] - 2026-11-27

### 严格验收加固与补丁
- **加固 NSIS 安装前旧版自动卸载钩子（`hooks.nsh`）**：显式切换 `SetShellVarContext current` 定位历史 `currentUser` 残留目录（`%LOCALAPPDATA%\FD Claude Guard`）与 HKCU 卸载项，并用 `${If} ${FileExists}` 替代相对跳转，清理完毕后严格恢复 `SetShellVarContext all`。
- **补齐 Gate 3 破坏性故障注入与去重单测**：覆盖 `account-audit-cache.json` 截断损坏冷启动自愈、超 30 条历史上限淘汰、空/不存在 org 查询与删除安全、以及自动更新检查 25s 单飞 TTL 去重；Rust 单测增至 138 项全绿（0 警告）。
- **精修历史档案卡片排版并完成终版双主题 1:1 复拍**：左栏历史归档卡片第二行改为 `归属 XX · orgPrefix8` 与右侧独立状态/分数短签，消除重复分数展示。

---

## [0.3.6] - 2026-11-26

### 新增与体验升级
- **账户审计多历史账号档案永久保留、点击切换与手动删除**：
  - `account-audit-cache.json` 升级至 `v2`，按 `orgPrefix8` 独立持久化每个审计过账号的脱敏评分、云端 4 项本体状态、额度、属地与 7 项评估快照（严禁落盘任何明文 `sk` / Cookie；执行清理登录态/换号仅清本机登录目录与内存，绝不丢弃历史记录）；
  - 账户审计左栏新增「历史归档 (N)」分区，支持在「当前本机激活账号」与任意历史归档账号间一键切换回溯查看当时评分与账户状态（右侧顶部叠加只读快照提示条并保护本机修复按钮防误操作），并支持单条二次确认删除；
  - 向下兼容 `v1` 历史缓存，自动找回旧版缓存中的老号归档记录。

### 核心修复与质量收口
- **修复第 1 项「新号、支付与 KYC 后高敏观察窗」假绿与 KYC 状态未联动 Bug**：
  - 未读到注册/订阅/KYC 时间时不再误标「已过观察」，改为诚实提示「待核观察」；
  - 当云端核验查出 `personaKycStatus` 为 `expired` / `pending` / `required` / `failed` 时，右上角联动标示「实名已过期 / 待实名核验」，下方「过 KYC 后复核窗」子格立即更新为具体实名状态与高敏提醒，彻底消除「当前无实名复核观察记录」误导；
  - `Free` 无订阅账号的「支付/升级复审窗」明确标注「Free 无订阅（不适用支付复审）」。
- **修复多账号缓存覆写与核验次数串号 Bug**：
  - 覆盖默认主档案前自动抢救原有旧号快照至历史归档，且各账号 `verifyCount` 按 `orgPrefix8` 独立计数，消除新号首验显示老号累计次数的问题。
- **修复左栏「实时异常日志流」未读角标与正文自相矛盾**：
  - 存在未读或非降噪异常事件（如 OAuth 403 / 令牌交换失败）时如实呈现待核异常摘要，不再显示「近 24 小时日志平稳」。
- **NSIS 安装前自动静默卸载旧版 `currentUser` 残留**：
  - 保持 `perMachine`（带 UAC 盾）安装模式，新增 `NSIS_HOOK_PREINSTALL` 在安装前自动结束旧实例并清理 `%LOCALAPPDATA%\FD Claude Guard` 残留与 HKCU 旧卸载项，杜绝新旧双份共存。
- **其他实机体验与工程优化**：
  - 修复 `cargo test` 单元测试向真实 `%LOCALAPPDATA%\FDClaudeGuard\logs\guard-runtime-*.jsonl` 写入测试噪音的问题；
  - 为自动更新检查增加 25 秒进程级单飞缓存去重，消除启动 1.5s 内双窗重复检查与双写日志；
  - 修复账户审计左栏底部免责声明微裁切问题，优化多档案流式滚动体验。

---

## [0.3.5] - 2026-11-26

### 新增与体验升级
- **实时连接域名用途精准区分与纯自动「未收录新域」雷达**：
  - 「节点流量 → 实时连接监控」逐条标注每个域名的业务用途胶囊与大白话说明（`核心 API`、`主站与会话`、`开发者控制台`、`功能开关`、`资源 / 沙箱`、`KYC 身份核验`、`CF 人机盾`、`Stripe 支付`、`遥测 · 行为监控 / 崩溃上报 / 埋点配置 / 链路追踪` 等），并修正已被 `REJECT` 拦截的遥测连接状态为中性「已拦截」；
  - 零用户配置自动雷达：当 `Claude.exe` 等进程访问不在已知清单的陌生外部域名时，进程规则自动兜底走 `Claude-Fixed`，列表自动标出琥珀黄「未收录新域」胶囊并按需出现「未收录新域 (N)」筛选按钮。
- **守卫配置新增 Cloudflare 人机盾 & Stripe 支付同源同步开关**：
  - 默认开启「同步锁定 Cloudflare 人机盾与 Stripe 支付至 Claude-Fixed」，切换后经 `sync_clash_rule_policy` 自动热同步分流规则与 `Script.js` 并实时刷新控制台与账户审计；关闭开关后若发生跨组双 IP 串线，于建议项 `opt_exit_geo` 与账户审计槽位 12 温和提醒，不阻断启动。

### 核心修复与安全加固（C1~C7 + E1~E7）
- **彻底修复 `🇨🇳台湾` 合规节点误杀 Bug（兼容 Go RE2）**：移除三处禁区正则中的裸 `🇨🇳`（补充 `回国|回國`），并在 Rust/JS 过滤中显式保护台湾合规节点不被剔除。
- **补齐 Anthropic / Claude 规则单真源与 DNS 深度加固**：
  - 补齐 14 条第 3 层遥测拦截（根治 `browser-intake-datadoghq.com` 连字符后缀逃逸，新增 `datadoghq.eu`、`statsigcdn.com`、`featureassets.org`、`prodregistryv2.org`、`segment.io`、`api.segment.com`、`honeycomb.io`，刻意不拦截 `statsig.anthropic.com` 功能开关）；
  - 补齐 `anthropic.org`、`clau.de`、`servd-anthropic-website.b-cdn.net`、`withpersona.com` 及官方桥接进程 `chrome-native-host.exe` 至 `Claude-Fixed`（严守不锁 `accounts.google.com` 与 `node.exe` 边界）；
  - 新增 `dns.ipv6: false`、无 `fallback` 时海外加密 DoH + `fallback-filter(geoip: CN)` 与基础 `fake-ip-filter`（保护局域网与 `time.windows.com` NTP）。
- **升级运行态首命中体检引擎与持久化 `Script.js` 漂移检测（根治假绿灯）**：
  - 自上而下首命中校验核心域截胡、14 条遥测逃逸、递归解包策略组链的跨组双 IP 冲突、`find-process-mode: off`、`dns.ipv6: true` 与磁盘 `Script.js` 版本漂移，并同步联动账户审计槽位 12。
- **`Script.js` 标记块无损增量合并、回滚去痕与实时监控闭环**：
  - 升级 `Script.js` 时原地更新 `FD-CLAUDE-GUARD` 标记块，100% 保留用户自定义的 `AGY_TELEMETRY_RULES` / Google 扩展段；
  - 修复 `rollback` 撤回 Clash 规则时漏删本工具注入的 14 条 `REJECT` 遥测规则问题，实现正向升级与反向撤回 100% 双向还原；
  - 修复实时流量监控漏抓 `withpersona.com` / `clau.de` / `anthropic.org`、命中机场规则的非 `MATCH` 脱组漏报，以及启动器自身进程（`fd-claude-guard.exe`）NTP 校时探测自报风险/新域误报（E8）。

---

## [0.3.4] - 2026-11-26

### 新增与体验升级
- **账户审计多档案检测与动态天数实时演进**：
  - 账户审计左栏升级为极简多档案卡片列表，自动识别本机新登录/多端账号并在检测到多份档案时展示紧凑警示胶囊；新账号登录不再被旧账号云端缓存覆盖，主账号自动切换；
  - 注册天数、订阅天数、本机天数及过 KYC 小时数按当前时间戳实时动态递增，无需等待重验 `sessionKey` 才刷新；
  - 订阅卡片同步兼容 `Free` 胶囊展示，跨端不同号或 Free 账号绝不借用 CLI 续费日与额度。
- **守卫配置单入口自动更新卡片与真实进度**：
  - 合并双份更新入口为「客户端版本与自动更新」卡片内清晰的状态徽章（只读）+ 单一操作按钮（「检查更新 / 立即更新」），消除页面同时出现两个转圈按钮的困惑；
  - 新增 `guard://update-progress` 实时下载进度推送与 300s 网络超时、原子防重入锁，修复 NSIS 安装器启动时与 `handle.restart()` 冲突导致升级卡死的问题。
- **移除未配置后端必报错的匿名上报入口**：
  - 移除「一键匿名上报排障诊断」与无效后台遥测开关，排障统一收口至 100% 本地可控的「导出脱敏 AI 诊断包」。

### 核心修复与安全加固（46 项全仓缺陷闭环）
- **真高权限开机自启、NSIS 安装权限与守护生命周期**：
  - 开机自启改用带 `/RL HIGHEST` 的 Windows 计划任务 `FDClaudeGuard_AutoStart`，彻底修复 `requireAdministrator` 应用被系统静默拦掉无法开机自启的问题；
  - `tauri.conf.json` 切换 `installMode: "perMachine"` 并升级 `nsis/hooks.nsh` 卸载钩子（递归结束进程、移除自启任务）；
  - 修复 Kill-Hold 250ms 押运漏拦、安全启动熔断/防火墙强门禁、状态哨兵 `/configs` 瞬抖误熔断、休眠唤醒尊重 `auto_kill_switch`、单实例仅 HUD 态唤醒、退出清防火墙失败硬阻断，以及 PowerShell UTF-16LE `-EncodedCommand` 提权防取消假成功与环境变量/WinINET 实时广播生效。
- **代理引擎、禁区过滤与深度核验防误杀**：
  - 三处禁区正则（`claude-verge-override.js` / `mihomo` / `preflight`）100% 同步覆盖 `HK01`/`HK_01`/国旗 Emoji/`Macao`/`Syria`/`Cuba`；
  - `node_dns` 升级为真正注入 Fake-IP DNS 配置并热重载验收；全禁区订阅直接拦截拒写不再降级写入禁区节点；
  - 深度核验引入原子单飞锁、前置防脱组与二次代际校验；补齐 GeoIP 失败 5m 短 TTL、12 次滑动丢包窗口、`opt_webrtc` HKLM 优先、`serde_yaml` 解析 `external-controller` 及多处 Windows 中文路径/网卡 UTF-8 编码。
- **账户审计同源、原子备份还原与前端状态机稳定性**：
  - 账户审计与控制台 6 态拓扑 100% 同源；原子还原新增清理非保护区脏 WAL/LDB 并拦截目标软链穿越、保留 VM/MCP 保护区；云端探针仅 `r.ok` 判可用且网络/CF 失败撤销 60s 冷却；脱敏引擎补齐驼峰凭据与代理 URL 账密；
  - 修复深度核验迟到响应锁死主按钮、账户审计失败无限白屏、HUD 跳节点/日志被劫持回控制台、实时流量「全部标为已处理」同步后端清角标、熔断态主按钮优先级倒置、多处 `guardStore` 异步竞态与撤回中心失败提示/弹窗文案冲突。

---

## [0.3.3] - 2026-11-26

### 修复与优化
- **彻底消灭 Portal 风控门户假绿误判（多路探测 + 本地实锤融合）**：
  - `cloud_probe` 在 `portal_resp` 不可达/404/未返回明确 `"hold_notice": null` 时不再假绿为 `clear`，改为诚实返回 `unknown`（前端展示灰色「接口未返回」并提示结合本地日志与实发对话核实）；
  - 扩充云端响应全路径检测，同步扫描 `chat_conversations`/`organizations`/`account`/`kyc` 响应体与错误文案中的 `portal.anthropic.com/verify`、`can't receive replies`、`verification_required`、`account_restricted`，增补 `active_flags` 扩展词（`verif`/`portal`/`compliance`/`lock`/`review`）、`api_disabled_reason`、`billable_usage_paused_until` 与 `kyc_status` 待核验/失败态监控；
  - `account_audit` 新增按精确 `orgId` 融合本地 `claude.ai-web.log` Portal 实锤：命中当前主号的本地 Portal 验证记录且云端非明确 `clear` 时自动提升为 `local_hold`（触发挂起 · 本地日志实锤）并触发致命熔断（总分 `≤ 15`），跨号绝不误伤。
- **修复 Portal URL 归因张冠李戴与半封对话受限漏熔断**：
  - `watchdog` 与 `local_scan` 的 `RE_ORG` 正则新增匹配 URL 查询参数 `[?&]org=`，修复 `portal.anthropic.com/verify?org=B` 错归前文 `last_seen_org`（账号 A）的问题；
  - `score.rs` 新增 `chat_restricted`（`!chat_available && !is_banned`）致命熔断判定，同步覆盖桌面端审计与外部 `build_check_sk_response` 契约。
- **修复脱敏日志二次打码截断已脱敏邮箱**：
  - `maintenance::sanitize_sensitive_text` 保留已含 `***` 的可读脱敏邮箱（如 `demo***88@example.com`）不二次截断域名，同时继续严格打码明文邮箱。

---

## [0.3.2] - 2026-11-26

### 安全加固与高危缺陷修复
- **云端 `sessionKey` 零命令行明文暴露（`BUG-09`）**：将 `account_audit::cloud_probe` 调用 Windows 原生 `curl.exe` 的 `Cookie: sessionKey=...` 与代理配置改为 `--config -` 经 stdin 管道传入，严格转义并剥离控制字符防注入，彻底消除进程命令行明文可见风险。
- **备份 ZIP 还原全量防 Zip Slip（`BUG-10`）**：新增 `is_safe_zip_entry_name` 严格约束相对路径组件，阻断 Windows 盘符绝对路径（`C:\...`）、反斜杠、UNC 前缀与 `..` 路径穿越。
- **官方外链白名单精确校验 & Tauri 安全收紧（`BUG-04` / `OPT-02`）**：收紧 `open_external_url` 防前缀拼接/`@` 绕过；在 `tauri.conf.json` 启用精确 WebView CSP，并移除前端未使用的通用 `shell:allow-open` 权限。
- **修复离线检查更新死循环与更新下载直连回退（`BUG-01` / `BUG-02`）**：修复守卫配置页离线/网络失败时静默检查更新陷入无限重试循环的问题；补齐 `download_and_install_app_update` 经代理拉取元数据或下载失败自动回退直连逻辑。

### 逻辑缺陷修复与运行态优化
- **修复夏令时（DST）期间同城时区误报差 1h（`BUG-03`）**：`probe_system_timezone_consistency` 优先比对 Windows 注册表 `TimeZoneKeyName` 与推荐 Windows 时区键名，免疫悉尼/美西/英国夏令时 ±1h 偏移误报。
- **运行态交互与状态诚实化（`BUG-05` / `BUG-06` / `BUG-07` / `FIX-01` / `FIX-02`）**：
  - 节点流量页悬浮解释靠近窗口顶部时自动向下翻转防裁剪；未连接 Mihomo（0 节点）诚实显示「暂无评估节点」与未连接流量提示；
  - 环境维护分项清理确认弹窗补齐 `Esc` 键关闭支持（执行清理中禁用防误中断）；
  - 桌面悬浮窗（HUD）在 Clash 未连接时诚实展示「等待连接 Clash · 尚未锁定」与预警态，不再亮绿灯误报「稳定锁定」；
  - 正式 Release 构建隐藏日志分析调试按钮「+ 模拟高并发 429 异常」，「防封宝典」抽屉补齐 `role="dialog"` 语义；
  - 控制台接入 `guard://naked-launch-intercepted` 拦截即时危险 Toast 提醒，并补齐运行中 B 级非断链必须项横幅警示、5 重防护严防漏链、未装 CLI 自动豁免遥测与后端全量 `ack_all_log_events` 归零。
- **主窗口几何尺寸记忆与工程减负（`O-04` / `O-06` / `OPT-01`）**：
  - 持久化记住主窗口手动调整后的宽高与坐标（恢复前自动校验落在当前可用显示器工作区内防多屏拔插丢失）；
  - 移除空挂重依赖 `@heroui/react` 与 `framer-motion`（共削减 237 个冗余 npm 包）；
  - 通过构建期 `__APP_VERSION__` 统一前端版本号单一真源，补齐 `.gitattributes` 与 PR 自动 CI 门禁，并清零全部 Vitest React `act(...)` 测试警告噪音。

---

## [0.3.1] - 2026-11-26

### 新增
- **顶栏新版本提醒与官网直达入口**：
  - 后台静默检测到 GitHub Releases 新版本后，顶栏展示 `NEW · 新版发布啦` 胶囊直达升级；
  - 「守卫配置 → 客户端版本与自动更新」卡片右侧新增「立即更新 / 已是最新版本」状态按钮与「GitHub 官网」直达按钮（经白名单异步命令打开系统浏览器）；
  - 品牌副标题增加悬停气泡 `Claude is awesome, but fuck Dario!`。
- **节点流量隔离区与精确账目拆解**：
  - 顶部统计卡严格按 `订阅总数 = 名称禁区 + 评估可用 + 落地禁区 + 其他不可用` 拆账对齐；
  - 新增独立可折叠「隔离区：不可用与落地禁区节点」列表，彻底与可用节点视觉隔离。
- **节点落地州/城市与精准时区识别**：
  - 三源 GeoIP 探针同步解析落地州/城市与 IANA 时区，并给出对应 Windows 时区微调建议；判定口径明确为「同国时区即显示通过，具体州仅供精细对齐参考」。

### 修复与优化
- **高危号误判修复与全端脱敏账号展示**：
  - 修复 `watchdog` 将桌面端 Free 号背景 OAuth 403 (`len=156/164`) 误判为高危受限号的问题，与 7 类 403 消歧引擎 100% 同源；
  - 控制台单号卫生锁、冲突确认弹窗、账户审计与清理弹窗全面展示脱敏账号与来源端，不再仅显示 8 位组织号前缀。
- **清理弹窗默认全清（桌面端 + CLI）且可自主保留**：
  - 默认同时勾选桌面端与 CLI 登录态，并在对应项醒目展示各自脱敏账号，取消勾选即可明确保留指定端登录态。
- **解耦主力档案对 CLI 的强绑定 & 本地缓存诚实化**：
  - 全面兼容桌面客户端/网页端主力用户，云端 `sessionKey` 核验不再被旧 CLI 组织死锁，跨端时弹出双账号脱敏对比确认；
  - 补齐 7d 过期额度缓存校正、未核验套餐标注「本地缓存」，并将未核验态 Portal 风控门户统一为「待 sk 实证」。
- **定时任务按真实行为分级 & `sessionKey` 引导升级**：
  - 拆分近期活跃定时任务（`0~5` 绿灯，`≥ 6` 轻度黄灯 `-5` 分）与超过 72h 未变动的历史留存脚本（0 扣分不标红），仅真实跨夜机刷（`≥ 16h` 高轮次）/ 高频 429 (`≥ 3`) / 高并发判红，并附只读「打开目录查看」；
  - `sessionKey` 复制教程升级为 `F12 → Application（应用）→ Storage（存储）→ Cookies → https://claude.ai → sessionKey` + 自适应深浅主题 SVG 引导图，粘贴无效链接时即时红字纠错。

---

## [0.3.0] - 2026-11-26

### 新增
- **账户审计双层融合体系（`T-058`）**：
  - 左侧主导航升级为「控制台 → 账户审计 → 节点流量 → 环境维护 → 守卫配置」，原「日志分析」合并为账户审计第 2 分段「实时异常日志流」并支持一键切入完整取证日志台。
  - **第一层本地非侵入只读扫描**：按 `ProfileContext` 路径参数化只读解析 `~/.claude.json`、`~/.claude/.credentials.json`（编译期白名单结构体，绝不反序列化令牌）、`~/.claude/settings.json`（4 项官方隐私降噪与官方端点防反代）、`~/.claude/projects/**/*.jsonl` 增量行为节律监测及传统/MSIX 桌面端日志尾读扫描，支持 7 类 HTTP 403 精准消歧（自动降噪无害背景 OAuth 403）。
  - **第二层按需一次性云端只读核验**：支持粘贴 `sessionKey` 或整段 `Copy as cURL` 自动正则提取，复用本机 Clash 动态代理经 Windows 原生 `curl.exe` 只读查询 `/api/organizations`，智能识别 `chat` 主组织、`orgId` 防串号拦截、永久绑定工作区注册属地并长期对照出口地区，明文 `sk` 用完即焚零落盘，内置 60 秒 SHA-256 内存冷却锁。
  - **100 分纯函数风险评分与防封宝典**：8 项权重严格求和 100 分（未核/超 7 天诚实封顶 85 分，致命熔断封顶 15 分，Persona 实名过 72h 抗封加分），桌面端与预留外部 `POST /v1/audit/check-sk` 极简只读脱敏 API 契约共用同一评分内核；配套右侧滑出「防封宝典」与可折叠 100 分权重明细表。
- **客户端自动检查与一键签名更新（`T-059`）**：
  - 接入 `tauri-plugin-updater` 与 Ed25519 公钥验签（Key ID `524DD4CBF003E3FD`），优先复用本机 Clash 动态代理检查 GitHub Releases `latest.json`，代理不可用时自动回退直连。
  - 在「守卫配置」新增版本与自动更新卡片（支持手动检查与一键下载验签升级），并在 `.github/workflows/release.yml` 落地 tag 触发的 Windows NSIS 签名打包发布流水线。

### 改进与修复
- **控制台与账户审计同源联动**：
  - `claude_acct` 同源检出 CLI 与桌面端跨端混登组织差异；
  - `claude_tel` 升级为严格 4/4 官方隐私降噪项校验（补齐 `DISABLE_TELEMETRY` / `DISABLE_BUG_COMMAND`）并支持 First-Write-Wins 基线快照与 `claude_settings` 单项精准撤回；
  - 新增第 12 项必须检测项 `claude_endpoint`（官方 API 端点防反代校验与一键备份还原），`node_geo` 接入工作区归属地跨洲错配联动预警；
  - 环境维护分项清理弹窗新增第 6 项可选「CLI 凭据与历史备份清理」（默认不勾选，清理前强制 ZIP 原子备份并支持完整还原）。
- **节点稳定性与核心功能维度加固**：
  - Anthropic API 节点探测新增单次网络抖动 / 冷握手超时 450ms 自动重试，避免健康节点被瞬时毛刺误杀为离线；
  - 修复「已自动屏蔽禁区节点」统计漏算订阅中被覆写剔除节点及跨维度重复计数问题，提供去重后的真实统计；
  - 修复熔断生效期间误报防火墙残留告警、解除熔断后快照健康态与事务级防复活锁联动复位，以及多处 UI 细节修复。

---

## [0.2.9] - 2026-11-25

### 变更
- **产品定位正式转型为免费开源**：全面移除商业激活锁、付费墙门禁、未激活遮罩、锁图标与加密脚本分支，全部 17 项真实防封检测、节点质量评估、日志分析、环境维护与守卫配置默认全量开放。
- 同步规范化三处版本号清单（`package.json` / `src-tauri/Cargo.toml` / `src-tauri/tauri.conf.json`）并固化自动化版本号一致性单测门禁。

### 修复
- **Clash Mihomo `ipv6: false` 持久化（`T-053`）**：修复关闭 Mihomo IPv6 仅热改内存未写盘 `config.yaml` 导致重启 Clash Verge 或切换服务模式后 `node_group` 反复变红的问题，补齐 `originalConfigIpv6` First-Write-Wins 基线捕获与精准撤回还原，并补充规则模式隔离说明。
- **开机启动项徽章文案语义（`T-054`）**：修复守卫配置页「Clash Verge Rev 未开启开机自启」错误显示「已开启（有风险）」的问题，精准区分「未开启（建议开启）」与「已开启（有风险）」。
- **日志分析未读角标永久卡 `1`（`T-055`）**：修复无行首时间戳的多行 Error 堆栈子行（如 `[message]: 'net::ERR_CONNECTION_CLOSED'`）回退使用 `Local::now()` 参与稳定事件 ID 哈希导致跨秒漂移、已读游标失效的问题。

---

## [0.2.8] - 2026-11-25

### 新增
- **三层安全网**：First-Write-Wins 系统基线快照、6 项精准单项/批量撤回引擎（100% 保留用户后续新增订阅）与无门槛「一键网络急救」。

### 修复
- 根治重装 Clash Verge v2.x 服务模式 5 项真机故障：排除 `clash-verge-service` 沙箱目录、中文网卡名 UTF-8/纯数字 `InterfaceIndex` 检出并重置 `127.0.0.1` 死 DNS、防脱组直连 `CN` 栽赃海外节点、废除 `taskkill /F` 强杀 Clash 改走 Mihomo API 热开 TUN。

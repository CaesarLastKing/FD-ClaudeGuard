//! 动态 100 / 110 分制纯函数安全评分引擎（无状态、零 I/O、桌面端与外部 `POST /v1/audit/check-sk` 共用）。
//!
//! 严格基础权重总和（6 项可实测基础分 = 100 分，只扣不加）：
//! 1. 出口属地与 IP 质量/漂移：26 分
//! 2. 多号连坐与额度用尽接替：24 分
//! 3. 官方 API 端点防反代：18 分
//! 4. 云端本体状态与风控标：16 分
//! 5. 人机节律与断连防漏：10 分
//! 6. 高敏观察窗与隐私降噪：6 分
//!
//! 合计 = 26 + 24 + 18 + 16 + 10 + 6 = 100 分（免 KYC 账号上限为 100 分）。
//!
//! 身份认证护城河与硬封顶梯度：
//! - 致命熔断：`account_banned` / `chat_restricted` → 一票锁死 `≤ 15 / 100`；
//! - Portal 身份认证挂起：`portal_hold` → 硬封顶 `≤ 35 / 100`（高危待验证，与永久封号拆开）；
//! - 严重限制标：`cloud_severe_flag_active` → 硬封顶 `≤ 50 / 100`；
//! - 封号残留 / 跨 Org 连坐：`ban_residue_or_cross_org_404` → 硬封顶 `≤ 55 / 100`；
//! - Persona KYC 待完成或过期：`persona_kyc_pending_or_expired` → 单条硬封顶 `≤ 55 / 100`（无重复扣分）；
//! - 非官方 API 反代：`non_official_endpoint` → 硬封顶 `≤ 60 / 100`；
//! - 实名 / 过 Portal 护城河：已通过 Persona KYC（`verified`）或实证过 Portal 恢复 → 立即 `+10` 并解锁上限至 `110`（无硬封顶且无云端盲区时生效；刚过验 72h 或刚订阅 24h 高敏窗正常扣 `-4` 得 `106 / 110`）；
//! - 信息盲区诚实封顶：`LocalOnly`（未核验 `sk`）或 `Stale7d`（超 7 天衰减）→ 上限封顶 `76 / 100`。

use serde::{Deserialize, Serialize};

pub const WEIGHT_GEO_AND_IP: i32 = 26;
pub const WEIGHT_MULTI_ACCT: i32 = 24;
pub const WEIGHT_ENDPOINT: i32 = 18;
pub const WEIGHT_CLOUD_STATUS: i32 = 16;
pub const WEIGHT_RHYTHM_AND_DISCONNECT: i32 = 10;
pub const WEIGHT_WINDOW_AND_PRIVACY: i32 = 6;

pub const BASE_MAX_SCORE: i32 = 100;
pub const KYC_BUFFER_BONUS: i32 = 10;
pub const VERIFIED_MAX_SCORE: i32 = BASE_MAX_SCORE + KYC_BUFFER_BONUS;
pub const LOCAL_BLIND_SPOT_CAP: i32 = 76;
pub const CLOUD_ONLY_BLIND_SPOT_CAP: i32 = 82;
pub const BLOCKED_EXIT_REGION_CAP: i32 = 45;
pub const FATAL_MELTDOWN_CAP: i32 = 15;
pub const PORTAL_HOLD_CAP: i32 = 35;
pub const SEVERE_FLAG_CAP: i32 = 50;
pub const BAN_RESIDUE_CAP: i32 = 55;
pub const KYC_PENDING_CAP: i32 = 55;
pub const PROXY_ENDPOINT_CAP: i32 = 60;

/// 评估置信度模式（桌面端本地估 / 桌面端云端超 7 天衰减 / 桌面端完整综合 / 外部纯云端 API）
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScoreConfidenceMode {
    LocalOnly,
    Stale7d,
    FullCombined,
    CloudOnly,
}

/// 评分纯函数输入信号（全部由上游扫描或云端探针构造，零 I/O）
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RiskScoreInput {
    pub confidence_mode: Option<ScoreConfidenceMode>,
    pub stale_days: Option<u64>,

    // 致命熔断信号（硬封顶 <= 15）
    pub account_banned: bool,
    pub portal_hold: bool,
    /// 对话域明确受限（能拉组织但 chat_conversations 返回 403/400，典型半封号/待验证拦截）
    #[serde(default)]
    pub chat_restricted: bool,

    // 维度 1（26 分）：出口属地与 IP 质量/漂移
    /// 出口落入官方禁区国家/地区（CN/HK/MO/RU/BY/KP/IR/SY/CU，重扣 -26 且硬封顶 <= 45 红灯）
    #[serde(default)]
    pub geo_blocked_exit_region: bool,
    pub geo_cross_continent_mismatch: bool,
    /// 同大洲但不同合法国家（如 JP 号走 SG 出口，扣 -8 提醒跨国漂移）
    #[serde(default)]
    pub geo_same_continent_diff_country: bool,
    pub geo_mismatch_detail: Option<String>,
    /// 本机系统时区暴露禁区 IANA 标识（如 Asia/Shanghai）或与出口时差 >4h（扣 -5 诚实提示）
    #[serde(default)]
    pub timezone_iana_mismatch: bool,
    #[serde(default)]
    pub timezone_mismatch_detail: Option<String>,
    /// 出口 IP 风险等级：`"hosting"`（常规机房 -4）/ `"proxy"`（共享代理 -10）/ `"abuser"`（高危滥用 -16）
    #[serde(default)]
    pub exit_ip_risk_level: Option<String>,
    /// 近 24h 落地 IP 频繁漂移（>=2 次，-6）
    #[serde(default)]
    pub ip_frequent_hop: bool,
    /// 兼容旧字段：当未传入 `exit_ip_risk_level` 与 `ip_frequent_hop` 时按常规机房兜底处理
    #[serde(default)]
    pub datacenter_or_frequent_hop: bool,
    pub datacenter_or_hop_detail: Option<String>,

    // 维度 2（24 分）：多号连坐与额度用尽接替
    pub ban_residue_or_cross_org_404: bool,
    /// 本机多号额度用尽高频接替痕迹（-16）
    #[serde(default)]
    pub multi_acct_quota_relay: bool,
    #[serde(default)]
    pub multi_acct_quota_relay_detail: Option<String>,
    pub cross_client_or_multi_org_mix: bool,
    /// 单端存在失效凭据 / 同文件跨号交叉污染 / 旧号会话目录残留（-8）
    #[serde(default)]
    pub stale_or_polluted_cli_residue: bool,
    pub multi_acct_detail: Option<String>,

    // 维度 3（18 分）：官方 API 端点防反代
    pub non_official_endpoint: bool,
    pub non_official_endpoint_detail: Option<String>,

    // 维度 4（16 分）：云端本体状态与风控标
    /// 严重限制 / 账单冻结 / 欺诈拒付等官方高危标（-16，且硬封顶 <= 50）
    #[serde(default)]
    pub cloud_severe_flag_active: bool,
    pub cloud_warning_active: bool,
    pub cloud_warning_detail: Option<String>,
    /// Persona KYC 待验证或已过期（仅触发单条硬封顶 <= 55，不重复扣分）
    #[serde(default)]
    pub persona_kyc_pending_or_expired: bool,

    // 维度 5（10 分）：人机节律与断连防漏
    pub severe_automation_or_429: bool,
    pub mild_rate_limit_429: bool,
    #[serde(default)]
    pub mild_scheduled_tasks: bool,
    pub rhythm_detail: Option<String>,
    pub quit_cookie_403_hit: bool,
    pub proxy_or_hold_unready: bool,
    pub disconnect_detail: Option<String>,

    // 维度 6（6 分）：高敏观察窗与隐私降噪
    pub in_high_risk_window: bool,
    pub high_risk_window_detail: Option<String>,
    pub telemetry_env_missing_count: usize,
    pub telemetry_dir_bytes: u64,

    // 实名 / 过 Portal 护城河（通过即 +10 并解锁上限 110，不突破硬封顶与云端盲区）
    pub persona_kyc_verified_over_72h: bool,
    /// 本机历史实证曾触发 Portal 验证并已恢复 clear 且对话可用（与 Persona 实名同享 +10 护城河，不重复叠加）
    #[serde(default)]
    pub portal_verified_passed: bool,
}

/// 单条扣分 / 加分 / 封顶明细
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScoreDeductionItem {
    pub id: String,
    pub weight_max: i32,
    pub delta: i32,
    /// 前端展示文案标签（例如 "-20" / "+5" / "封顶 76" / "锁死 ≤15"）
    pub delta_label: String,
    /// "danger" | "warn" | "muted" | "ok"
    pub tone: String,
    pub title: String,
    pub desc: String,
}

/// 100 分制评分结果（桌面端与外部 `POST /v1/audit/check-sk` 100% 共享同一 DTO）
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScoreResult {
    pub score: i32,
    pub max_score: i32,
    /// "safe" | "watch" | "mid_high" | "critical"
    pub level: String,
    pub level_label: String,
    /// "green" | "amber" | "orange" | "red"
    pub color_token: String,
    /// "local_only" | "stale_7d" | "full_combined" | "cloud_only"
    pub confidence: String,
    pub confidence_label: String,
    pub disclaimer: String,
    pub blind_spot_note: Option<String>,
    pub deductions: Vec<ScoreDeductionItem>,
}

/// 校验 6 项可实测总权重严格为 100 分
pub const fn total_dimension_weight() -> i32 {
    WEIGHT_GEO_AND_IP
        + WEIGHT_MULTI_ACCT
        + WEIGHT_ENDPOINT
        + WEIGHT_CLOUD_STATUS
        + WEIGHT_RHYTHM_AND_DISCONNECT
        + WEIGHT_WINDOW_AND_PRIVACY
}

/// 判定云端活跃风控标是否命中严重限制/账单异常类别（触发硬封顶 <= 50）
pub fn has_severe_cloud_flag(flag_types: &[String]) -> bool {
    flag_types.iter().any(|raw| {
        let lower = raw.trim().to_ascii_lowercase();
        lower.contains("access_block")
            || lower.contains("subscription_pause")
            || lower.contains("billing_issue")
            || lower.contains("billable_usage_paused")
            || lower.contains("api_disabled")
            || lower.contains("chargeback")
            || lower.contains("fraud")
            || lower.contains("payment_failed")
            || lower.contains("suspension")
            || lower.contains("restricted")
    })
}

/// 纯函数：计算 100 分制防御参考分
pub fn compute_risk_score(input: &RiskScoreInput) -> ScoreResult {
    let mode = input.confidence_mode.unwrap_or(ScoreConfidenceMode::LocalOnly);
    let is_cloud_only = mode == ScoreConfidenceMode::CloudOnly;

    let mut score: i32 = 100;
    let mut deductions: Vec<ScoreDeductionItem> = Vec::new();

    // =========================================================================
    // 1. 出口属地与 IP 质量/漂移（权重 26 分）
    //    关键原则：机房/共享/滥用分级扣分与跨洲错配独立累加，绝不 else if 互斥吞分
    // =========================================================================
    let mut geo_deducted: i32 = 0;
    if input.geo_blocked_exit_region {
        geo_deducted += WEIGHT_GEO_AND_IP;
        deductions.push(ScoreDeductionItem {
            id: "geo_blocked_region".into(),
            weight_max: WEIGHT_GEO_AND_IP,
            delta: -WEIGHT_GEO_AND_IP,
            delta_label: format!("-{WEIGHT_GEO_AND_IP}"),
            tone: "danger".into(),
            title: "当前出口位于不支持/禁区地区（属地与 IP · 26 分）".into(),
            desc: input.geo_mismatch_detail.clone().unwrap_or_else(|| {
                "当前代理出口位于官方不支持或高危禁区（如 HK/CN/MO/RU 等），极易触发 region_unavailable 或封号，请立即切换合规节点".into()
            }),
        });
    } else if input.geo_cross_continent_mismatch {
        geo_deducted += 20;
        deductions.push(ScoreDeductionItem {
            id: "geo_mismatch".into(),
            weight_max: WEIGHT_GEO_AND_IP,
            delta: -20,
            delta_label: "-20".into(),
            tone: "danger".into(),
            title: "归属地与出口跨洲错配（属地与 IP · 26 分）".into(),
            desc: input.geo_mismatch_detail.clone().unwrap_or_else(|| {
                "账号属地与当前代理出口跨洲，强烈建议切回同区稳定节点".into()
            }),
        });
    } else if input.geo_same_continent_diff_country {
        geo_deducted += 8;
        deductions.push(ScoreDeductionItem {
            id: "geo_same_continent_diff".into(),
            weight_max: WEIGHT_GEO_AND_IP,
            delta: -8,
            delta_label: "-8".into(),
            tone: "warn".into(),
            title: "归属地与出口同洲异国（属地与 IP · 26 分）".into(),
            desc: input.geo_mismatch_detail.clone().unwrap_or_else(|| {
                "账号属地与当前出口同属一大洲但并非同一国家，长期使用建议优先固定至归属地同国节点".into()
            }),
        });
    }
    if input.timezone_iana_mismatch {
        geo_deducted += 5;
        deductions.push(ScoreDeductionItem {
            id: "geo_tz_iana_mismatch".into(),
            weight_max: WEIGHT_GEO_AND_IP,
            delta: -5,
            delta_label: "-5".into(),
            tone: "warn".into(),
            title: "系统时区与代理出口跨层不一致".into(),
            desc: input.timezone_mismatch_detail.clone().unwrap_or_else(|| {
                "网页版/桌面端 JS 会读取本机系统 IANA 时区（如 Asia/Shanghai），新号首周注册或绑卡建议对齐目标国时区（日常切忌频繁横跳）".into()
            }),
        });
    }

    let normalized_ip_risk = input
        .exit_ip_risk_level
        .as_deref()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty());

    let ip_quality_penalty: Option<(&'static str, i32, &'static str, &'static str, &'static str)> =
        match normalized_ip_risk.as_deref() {
            Some("abuser") => Some((
                "geo_ip_abuser",
                16,
                "danger",
                "出口 IP 命中高危滥用段（abuser）",
                "当前出口 IP 处于公开黑名单或高危滥用 ASN，极易触发弹盾或连坐风控，请立即更换干净节点",
            )),
            Some("proxy") => Some((
                "geo_ip_proxy",
                10,
                "warn",
                "出口 IP 属共享代理段（proxy）",
                "当前出口 IP 标记为公共共享代理/匿名节点，同出口并发用户偏多，建议换更纯净的独享或住宅节点",
            )),
            Some("hosting") => Some((
                "geo_ip_hosting",
                4,
                "warn",
                "出口 IP 属常规机房段（hosting）",
                "当前出口为常见云机房 ASN（如常规 VPS/机场段），日常可用但抗抽检能力弱于住宅 IP",
            )),
            _ if input.datacenter_or_frequent_hop && !input.ip_frequent_hop => Some((
                "geo_ip_hosting",
                4,
                "warn",
                "出口 IP 属常规机房段（hosting）",
                "当前出口标记为机房段，抗抽检能力弱于住宅 IP，建议锁定低噪稳定节点",
            )),
            _ => None,
        };

    if let Some((id, pts, tone, title, default_desc)) = ip_quality_penalty {
        geo_deducted += pts;
        deductions.push(ScoreDeductionItem {
            id: id.into(),
            weight_max: WEIGHT_GEO_AND_IP,
            delta: -pts,
            delta_label: format!("-{pts}"),
            tone: tone.into(),
            title: title.into(),
            desc: if !input.ip_frequent_hop {
                input
                    .datacenter_or_hop_detail
                    .clone()
                    .unwrap_or_else(|| default_desc.into())
            } else {
                default_desc.into()
            },
        });
    }

    if input.ip_frequent_hop {
        geo_deducted += 6;
        deductions.push(ScoreDeductionItem {
            id: "geo_ip_hop".into(),
            weight_max: WEIGHT_GEO_AND_IP,
            delta: -6,
            delta_label: "-6".into(),
            tone: "warn".into(),
            title: "近 24h 落地 IP 频繁漂移".into(),
            desc: input.datacenter_or_hop_detail.clone().unwrap_or_else(|| {
                "近期检测到多次出口落地 IP 跳变，建议锁死单一稳定节点并避免自动测速切换".into()
            }),
        });
    }
    score -= geo_deducted.min(WEIGHT_GEO_AND_IP);

    // =========================================================================
    // 2. 多号连坐与额度用尽接替（权重 24 分，仅桌面端评估）
    // =========================================================================
    if !is_cloud_only {
        let mut multi_deducted: i32 = 0;
        if input.ban_residue_or_cross_org_404 {
            multi_deducted += 24;
            deductions.push(ScoreDeductionItem {
                id: "ban_residue_or_cross_org".into(),
                weight_max: WEIGHT_MULTI_ACCT,
                delta: -24,
                delta_label: "-24".into(),
                tone: "danger".into(),
                title: "存在封禁残留或跨组织 404 竞态（多号连坐 · 24 分）".into(),
                desc: input.multi_acct_detail.clone().unwrap_or_else(|| {
                    "本机残留旧号封禁或跨组织竞态记录，触发硬封顶 ≤55，请先原子备份并彻底清理残留"
                        .into()
                }),
            });
        } else if input.cross_client_or_multi_org_mix {
            multi_deducted += 16;
            deductions.push(ScoreDeductionItem {
                id: "multi_account_mix".into(),
                weight_max: WEIGHT_MULTI_ACCT,
                delta: -16,
                delta_label: "-16".into(),
                tone: "warn".into(),
                title: "CLI 与桌面端混登不同组织（多号连坐 · 24 分）".into(),
                desc: input.multi_acct_detail.clone().unwrap_or_else(|| {
                    "本机检测到多个不同组织混登，存在跨端残留连坐风险".into()
                }),
            });
        } else if input.stale_or_polluted_cli_residue {
            multi_deducted += 8;
            deductions.push(ScoreDeductionItem {
                id: "cli_stale_or_cross_residue".into(),
                weight_max: WEIGHT_MULTI_ACCT,
                delta: -8,
                delta_label: "-8".into(),
                tone: "warn".into(),
                title: "CLI 残留失效凭据或旧号会话目录".into(),
                desc: input.multi_acct_detail.clone().unwrap_or_else(|| {
                    "检测到 CLI 旧号失效凭据或同文件跨号残留，登录新号前建议一键备份清理防连坐"
                        .into()
                }),
            });
        }

        if input.multi_acct_quota_relay {
            multi_deducted += 16;
            deductions.push(ScoreDeductionItem {
                id: "multi_acct_quota_relay".into(),
                weight_max: WEIGHT_MULTI_ACCT,
                delta: -16,
                delta_label: "-16".into(),
                tone: "danger".into(),
                title: "检测到本机多号额度用尽高频接替痕迹".into(),
                desc: input.multi_acct_quota_relay_detail.clone().unwrap_or_else(|| {
                    "近 7 天内同设备在前号 5h/7d 额度耗尽或软锁后切换其他组织继续使用，属典型多号接力高敏特征"
                        .into()
                }),
            });
        }
        score -= multi_deducted.min(WEIGHT_MULTI_ACCT);
    }

    // =========================================================================
    // 3. 官方 API 端点防反代（权重 18 分，仅桌面端评估）
    // =========================================================================
    if !is_cloud_only && input.non_official_endpoint {
        score -= WEIGHT_ENDPOINT;
        deductions.push(ScoreDeductionItem {
            id: "non_official_endpoint".into(),
            weight_max: WEIGHT_ENDPOINT,
            delta: -WEIGHT_ENDPOINT,
            delta_label: format!("-{WEIGHT_ENDPOINT}"),
            tone: "danger".into(),
            title: "检出非官方 API 端点反代改写（防反代 · 18 分）".into(),
            desc: input.non_official_endpoint_detail.clone().unwrap_or_else(|| {
                "消费级订阅叠加第三方共享反代易引发连坐，触发硬封顶 ≤60，强烈建议还原官方原生端点"
                    .into()
            }),
        });
    }

    // =========================================================================
    // 4. 云端本体状态与风控标（权重 16 分）
    // =========================================================================
    let mut cloud_deducted: i32 = 0;
    if input.cloud_severe_flag_active {
        cloud_deducted += 16;
        deductions.push(ScoreDeductionItem {
            id: "cloud_severe_flag".into(),
            weight_max: WEIGHT_CLOUD_STATUS,
            delta: -16,
            delta_label: "-16".into(),
            tone: "danger".into(),
            title: "云端命中严重限制或账单异常标（云端风控 · 16 分）".into(),
            desc: input.cloud_warning_detail.clone().unwrap_or_else(|| {
                "账号命中官方严重限制或账单冻结标记，触发硬封顶 ≤50，请先停止高频操作并排查账单与风控状态"
                    .into()
            }),
        });
    } else if input.cloud_warning_active {
        cloud_deducted += 10;
        deductions.push(ScoreDeductionItem {
            id: "monitoring_notice".into(),
            weight_max: WEIGHT_CLOUD_STATUS,
            delta: -10,
            delta_label: "-10".into(),
            tone: "warn".into(),
            title: "云端命中后台静默观察标（云端风控 · 16 分）".into(),
            desc: input.cloud_warning_detail.clone().unwrap_or_else(|| {
                "对话仍可用，但账号已进官方观察队列，容错率下降".into()
            }),
        });
    }

    score -= cloud_deducted.min(WEIGHT_CLOUD_STATUS);

    // =========================================================================
    // 5. 人机节律与断连防漏（权重 10 分，仅桌面端评估）
    // =========================================================================
    if !is_cloud_only {
        let mut rhythm_disc_deducted: i32 = 0;
        if input.severe_automation_or_429 {
            rhythm_disc_deducted += 8;
            deductions.push(ScoreDeductionItem {
                id: "automation_rhythm".into(),
                weight_max: WEIGHT_RHYTHM_AND_DISCONNECT,
                delta: -8,
                delta_label: "-8".into(),
                tone: "danger".into(),
                title: "自动化脚本机刷或高频 429 限流（节律与防漏 · 10 分）".into(),
                desc: input.rhythm_detail.clone().unwrap_or_else(|| {
                    "检测到定时脚本、跨夜连续循环或高频 429 并发，建议恢复常规人工节奏".into()
                }),
            });
        } else if input.mild_rate_limit_429 || input.mild_scheduled_tasks {
            rhythm_disc_deducted += 3;
            let (id, title, default_desc) =
                if input.mild_rate_limit_429 && input.mild_scheduled_tasks {
                    (
                        "mild_rhythm_and_tasks",
                        "近期偶发 429 且活跃定时任务较多",
                        "日志存在偶发 429 限流且活跃定时任务达 6 个及以上，建议适当错峰并降低并发",
                    )
                } else if input.mild_scheduled_tasks {
                    (
                        "mild_scheduled_tasks",
                        "活跃定时任务偏多（≥6 个 · 轻微提醒）",
                        "检测到较多近期活跃定时任务，建议控制执行频率与并发，避免压线触发限流",
                    )
                } else {
                    (
                        "mild_429",
                        "近期偶发 429 限流提醒",
                        "近期日志捕获偶发 429 限流，建议适当降低并发会话数",
                    )
                };
            deductions.push(ScoreDeductionItem {
                id: id.into(),
                weight_max: WEIGHT_RHYTHM_AND_DISCONNECT,
                delta: -3,
                delta_label: "-3".into(),
                tone: "warn".into(),
                title: title.into(),
                desc: input
                    .rhythm_detail
                    .clone()
                    .unwrap_or_else(|| default_desc.into()),
            });
        }

        if input.quit_cookie_403_hit {
            rhythm_disc_deducted += 8;
            deductions.push(ScoreDeductionItem {
                id: "disconnect_cookie_403".into(),
                weight_max: WEIGHT_RHYTHM_AND_DISCONNECT,
                delta: -8,
                delta_label: "-8".into(),
                tone: "danger".into(),
                title: "断连退出回传 Cookie 403 风险".into(),
                desc: input.disconnect_detail.clone().unwrap_or_else(|| {
                    "日志命中退出回传 Cookie 403 前兆，切代理前建议先开启 45s 防复活盯防".into()
                }),
            });
        } else if input.proxy_or_hold_unready {
            rhythm_disc_deducted += 5;
            deductions.push(ScoreDeductionItem {
                id: "disconnect_guard_unready".into(),
                weight_max: WEIGHT_RHYTHM_AND_DISCONNECT,
                delta: -5,
                delta_label: "-5".into(),
                tone: "warn".into(),
                title: "断连防漏链保护存在缺口".into(),
                desc: input.disconnect_detail.clone().unwrap_or_else(|| {
                    "TUN 代理、规则锁死、Fake-IP DNS 或运行中自动热熔断未完整就绪，存在断连回传隐患"
                        .into()
                }),
            });
        }
        score -= rhythm_disc_deducted.min(WEIGHT_RHYTHM_AND_DISCONNECT);
    }

    // =========================================================================
    // 6. 高敏观察窗与隐私降噪（权重 6 分）
    // =========================================================================
    let mut win_priv_deducted: i32 = 0;
    if input.in_high_risk_window {
        win_priv_deducted += 4;
        deductions.push(ScoreDeductionItem {
            id: "high_risk_window".into(),
            weight_max: WEIGHT_WINDOW_AND_PRIVACY,
            delta: -4,
            delta_label: "-4".into(),
            tone: "warn".into(),
            title: "处于高敏观察窗（观察窗与降噪 · 6 分）".into(),
            desc: input.high_risk_window_detail.clone().unwrap_or_else(|| {
                "新号(<7天)、支付/升级(<24h)或过 KYC 前 72h 容错率偏低，建议稳健低频使用".into()
            }),
        });
    }

    if !is_cloud_only {
        if input.telemetry_env_missing_count > 0 && input.telemetry_dir_bytes > 0 {
            win_priv_deducted += 2;
            deductions.push(ScoreDeductionItem {
                id: "telemetry_env_missing".into(),
                weight_max: WEIGHT_WINDOW_AND_PRIVACY,
                delta: -1,
                delta_label: "-1".into(),
                tone: "muted".into(),
                title: "隐私遥测降噪开关未补齐".into(),
                desc: format!(
                    "settings.json 缺少 {} 项降噪变量，可一键补齐并支持撤回",
                    input.telemetry_env_missing_count
                ),
            });
            deductions.push(ScoreDeductionItem {
                id: "telemetry_dir_nonempty".into(),
                weight_max: WEIGHT_WINDOW_AND_PRIVACY,
                delta: -1,
                delta_label: "-1".into(),
                tone: "muted".into(),
                title: "待传遥测目录有残留".into(),
                desc: format!(
                    "telemetry 目录含 {} B 待传文件，可一键清空",
                    input.telemetry_dir_bytes
                ),
            });
        } else if input.telemetry_env_missing_count > 0 {
            win_priv_deducted += 2;
            deductions.push(ScoreDeductionItem {
                id: "telemetry_env_missing".into(),
                weight_max: WEIGHT_WINDOW_AND_PRIVACY,
                delta: -2,
                delta_label: "-2".into(),
                tone: "muted".into(),
                title: "隐私遥测降噪开关未补齐".into(),
                desc: format!(
                    "settings.json 缺少 {} 项降噪变量，可一键补齐并支持撤回",
                    input.telemetry_env_missing_count
                ),
            });
        } else if input.telemetry_dir_bytes > 0 {
            win_priv_deducted += 1;
            deductions.push(ScoreDeductionItem {
                id: "telemetry_dir_nonempty".into(),
                weight_max: WEIGHT_WINDOW_AND_PRIVACY,
                delta: -1,
                delta_label: "-1".into(),
                tone: "muted".into(),
                title: "待传遥测目录有残留".into(),
                desc: format!(
                    "telemetry 目录含 {} B 待传文件，可一键清空",
                    input.telemetry_dir_bytes
                ),
            });
        }
    }
    score -= win_priv_deducted.min(WEIGHT_WINDOW_AND_PRIVACY);

    // =========================================================================
    // 致命熔断、身份/风险硬封顶与实名/过 Portal 护城河（动态上限 100 / 110）
    // =========================================================================
    let fatal_banned = input.account_banned || input.chat_restricted;
    let hit_portal_hold = !fatal_banned && input.portal_hold;
    let hit_severe_flag = input.cloud_severe_flag_active;
    let hit_ban_residue = !is_cloud_only && input.ban_residue_or_cross_org_404;
    let hit_kyc_pending = input.persona_kyc_pending_or_expired;
    let hit_proxy_endpoint = !is_cloud_only && input.non_official_endpoint;
    let hit_any_hard_cap = fatal_banned
        || hit_portal_hold
        || hit_severe_flag
        || hit_ban_residue
        || hit_kyc_pending
        || hit_proxy_endpoint
        || input.geo_blocked_exit_region;
    let is_blind_spot = matches!(
        mode,
        ScoreConfidenceMode::LocalOnly | ScoreConfidenceMode::Stale7d
    );
    let verified_moat = input.persona_kyc_verified_over_72h || input.portal_verified_passed;

    let mut max_score: i32 = BASE_MAX_SCORE;
    // P2：记录加实名 +10 护城河前的基础得分，保证分档严格反映风险本身（如实名 +10 绝不把跨洲 -20 基础分 80 洗成「低危稳健」绿灯）
    let base_score_before_bonus = score.clamp(0, BASE_MAX_SCORE);

    if fatal_banned {
        score = score.min(FATAL_MELTDOWN_CAP);
        deductions.insert(
            0,
            ScoreDeductionItem {
                id: if input.account_banned {
                    "fatal_account_banned".into()
                } else {
                    "fatal_chat_restricted".into()
                },
                weight_max: BASE_MAX_SCORE,
                delta: -(BASE_MAX_SCORE - score),
                delta_label: format!("锁死 ≤{FATAL_MELTDOWN_CAP}"),
                tone: "danger".into(),
                title: if input.account_banned {
                    "致命熔断：官方实锤封号 (account_banned)".into()
                } else {
                    "致命熔断：官方对话域拒绝访问（半封号/受限）".into()
                },
                desc: "触发高危红线一票触底，强烈建议彻底备份并清理本机残留前勿同机切换备用号"
                    .into(),
            },
        );
    } else if hit_portal_hold {
        score = score.min(PORTAL_HOLD_CAP);
        deductions.insert(
            0,
            ScoreDeductionItem {
                id: "hard_cap_portal_hold".into(),
                weight_max: PORTAL_HOLD_CAP,
                delta: 0,
                delta_label: format!("封顶 ≤{PORTAL_HOLD_CAP}"),
                tone: "danger".into(),
                title: "Portal 身份认证挂起（高危待核验）".into(),
                desc: "账号已触发官方 Portal 身份验证拦截（hold_notice / verify），评分硬封顶 ≤35；保持单一纯净节点完成验证后可恢复正常".into(),
            },
        );
    } else {
        // 仅在无高危硬封顶且无云端盲区时，通过 Persona 实名或实证过 Portal 即刻解锁 +10 护城河（上限 110）
        if verified_moat && !hit_any_hard_cap && !is_blind_spot {
            max_score = VERIFIED_MAX_SCORE;
            score = (score + KYC_BUFFER_BONUS).min(VERIFIED_MAX_SCORE);
            let (title, desc) = if input.persona_kyc_verified_over_72h {
                (
                    "已通过 Persona 实名认证（护城河上限 110）",
                    "实名通过即解锁 +10 护城河（总分上限升至 110）；若处于 72h 复核或 24h 支付高敏窗仍正常扣减，不会抵消掩盖风险",
                )
            } else {
                (
                    "已通过 Portal 身份验证（护城河上限 110）",
                    "历史实证已过官方 Portal 身份核验并恢复可用，解锁 +10 护城河（总分上限升至 110）",
                )
            };
            deductions.push(ScoreDeductionItem {
                id: "persona_kyc_buffer".into(),
                weight_max: KYC_BUFFER_BONUS,
                delta: KYC_BUFFER_BONUS,
                delta_label: format!("+{KYC_BUFFER_BONUS}"),
                tone: "ok".into(),
                title: title.into(),
                desc: desc.into(),
            });
        }

        // 硬封顶：严重限制标 <= 50
        if hit_severe_flag && score > SEVERE_FLAG_CAP {
            score = SEVERE_FLAG_CAP;
            deductions.push(ScoreDeductionItem {
                id: "hard_cap_severe_flag".into(),
                weight_max: SEVERE_FLAG_CAP,
                delta: 0,
                delta_label: format!("封顶 ≤{SEVERE_FLAG_CAP}"),
                tone: "danger".into(),
                title: "严重限制标硬封顶".into(),
                desc: "云端存在严重限制或账单异常标，评分硬封顶 ≤50".into(),
            });
        }

        // 硬封顶：封号残留 / 跨 Org 连坐 <= 55
        if hit_ban_residue && score > BAN_RESIDUE_CAP {
            score = BAN_RESIDUE_CAP;
            deductions.push(ScoreDeductionItem {
                id: "hard_cap_ban_residue".into(),
                weight_max: BAN_RESIDUE_CAP,
                delta: 0,
                delta_label: format!("封顶 ≤{BAN_RESIDUE_CAP}"),
                tone: "danger".into(),
                title: "封号残留 / 跨组织连坐硬封顶".into(),
                desc: "本机存在封禁残留或跨 Org 404 连坐痕迹，评分硬封顶 ≤55".into(),
            });
        }

        // 硬封顶：Persona KYC 待核验或已过期 <= 55（单条硬封顶不重复 -10；即使当前分数已 <=55 仍必须显式列出该项）
        if hit_kyc_pending {
            if score > KYC_PENDING_CAP {
                score = KYC_PENDING_CAP;
            }
            deductions.push(ScoreDeductionItem {
                id: "persona_kyc_pending_or_expired".into(),
                weight_max: KYC_PENDING_CAP,
                delta: 0,
                delta_label: format!("封顶 ≤{KYC_PENDING_CAP}"),
                tone: "danger".into(),
                title: "Persona 实名 KYC 待核验或已过期".into(),
                desc: "检测到实名核验未完成或链接已过期，评分硬封顶 ≤55；请保持单一干净节点尽快完成认证".into(),
            });
        }

        // 硬封顶：出口位于官方禁区地区 <= 45 红灯
        if input.geo_blocked_exit_region && score > BLOCKED_EXIT_REGION_CAP {
            score = BLOCKED_EXIT_REGION_CAP;
            deductions.push(ScoreDeductionItem {
                id: "hard_cap_blocked_exit".into(),
                weight_max: BLOCKED_EXIT_REGION_CAP,
                delta: 0,
                delta_label: format!("封顶 ≤{BLOCKED_EXIT_REGION_CAP}"),
                tone: "danger".into(),
                title: "禁区出口高危硬封顶".into(),
                desc: "代理出口落入官方禁区（如 HK/CN/MO/RU 等），无论账号属地是否同在亚洲均触发硬封顶 ≤45".into(),
            });
        }

        // 硬封顶：非官方 API 反代 <= 60
        if hit_proxy_endpoint && score > PROXY_ENDPOINT_CAP {
            score = PROXY_ENDPOINT_CAP;
            deductions.push(ScoreDeductionItem {
                id: "hard_cap_proxy_endpoint".into(),
                weight_max: PROXY_ENDPOINT_CAP,
                delta: 0,
                delta_label: format!("封顶 ≤{PROXY_ENDPOINT_CAP}"),
                tone: "danger".into(),
                title: "非官方 API 反代硬封顶".into(),
                desc: "存在非官方 API 反代改写，评分硬封顶 ≤60，强烈建议还原官方原生端点".into(),
            });
        }
    }

    // 信息盲区诚实封顶（未核验 sk 或超 7 天衰减上限 76；外部纯云端 CloudOnly 缺本机 48 分实测上限 82）
    let mut blind_spot_note = None;
    if !fatal_banned && !hit_portal_hold {
        match mode {
            ScoreConfidenceMode::LocalOnly => {
                if score > LOCAL_BLIND_SPOT_CAP {
                    score = LOCAL_BLIND_SPOT_CAP;
                }
                let note = "当前仅基于本地数据评估（封顶 76）；云端核验后可补全官方警告、KYC 与真实属地，评分更真实完整".to_string();
                blind_spot_note = Some(note);
                deductions.push(ScoreDeductionItem {
                    id: "local_blind_spot_cap".into(),
                    weight_max: LOCAL_BLIND_SPOT_CAP,
                    delta: 0,
                    delta_label: format!("封顶 {LOCAL_BLIND_SPOT_CAP}"),
                    tone: "muted".into(),
                    title: "尚未完成云端核验（存在云端盲区）".into(),
                    desc: "暂无法读取官方静默标、KYC 与隐藏属地，本地评估上限诚实封顶 76 分".into(),
                });
            }
            ScoreConfidenceMode::Stale7d => {
                if score > LOCAL_BLIND_SPOT_CAP {
                    score = LOCAL_BLIND_SPOT_CAP;
                }
                let days = input.stale_days.unwrap_or(8);
                let note = format!(
                    "上次云端核验已超过 7 天（{days} 天前）；重新核验可刷新实时状态，评分更准确"
                );
                blind_spot_note = Some(note);
                deductions.push(ScoreDeductionItem {
                    id: "stale_cloud_cap".into(),
                    weight_max: LOCAL_BLIND_SPOT_CAP,
                    delta: 0,
                    delta_label: format!("封顶 {LOCAL_BLIND_SPOT_CAP}"),
                    tone: "muted".into(),
                    title: "云端核验已超 7 天时效".into(),
                    desc: format!(
                        "属地绑定永久有效，但云端状态为 {days} 天前旧快照，建议重验刷新"
                    ),
                });
            }
            ScoreConfidenceMode::CloudOnly => {
                if score > CLOUD_ONLY_BLIND_SPOT_CAP {
                    score = CLOUD_ONLY_BLIND_SPOT_CAP;
                    let note = format!(
                        "仅基于云端快照评估（封顶 {CLOUD_ONLY_BLIND_SPOT_CAP}）；未包含本机多号混登、非官方反代与出口 IP 纯净度审计"
                    );
                    blind_spot_note = Some(note);
                    deductions.push(ScoreDeductionItem {
                        id: "cloud_only_blind_spot_cap".into(),
                        weight_max: CLOUD_ONLY_BLIND_SPOT_CAP,
                        delta: 0,
                        delta_label: format!("封顶 {CLOUD_ONLY_BLIND_SPOT_CAP}"),
                        tone: "muted".into(),
                        title: "纯云端评估（不含本机环境盲区）".into(),
                        desc: format!(
                            "未检测本机连坐残留、反代环境变量与 ASN 纯净度，诚实封顶 {CLOUD_ONLY_BLIND_SPOT_CAP} 分"
                        ),
                    });
                }
            }
            ScoreConfidenceMode::FullCombined => {}
        }
    }

    score = score.clamp(0, max_score);

    // P2 + Zone-B P1-5：110 分制按基础风险分与最终封顶分中的较低者定档；禁区出口硬封顶 <=45 必锁入 critical 红灯
    let level_score = base_score_before_bonus.min(score);
    let (level, level_label, color_token) =
        if level_score < 45 || input.geo_blocked_exit_region {
            ("critical", "高危警报", "red")
        } else if level_score < 70 {
        ("mid_high", "中高风险", "orange")
    } else if level_score < 85 {
        ("watch", "建议优化", "amber")
    } else {
        ("safe", "低危稳健", "green")
    };

    let (confidence, confidence_label, disclaimer) = match mode {
        ScoreConfidenceMode::LocalOnly => (
            "local_only",
            "本地评估",
            "防御参考分（非 Anthropic 官方黑盒风控分）；仅基于本地环境评估，补验云端后更完整。",
        ),
        ScoreConfidenceMode::Stale7d => (
            "stale_7d",
            "超 7 天衰减",
            "防御参考分（非 Anthropic 官方黑盒风控分）；云端核验已超 7 天，建议重验刷新。",
        ),
        ScoreConfidenceMode::FullCombined => (
            "full_combined",
            "本地+云端综合",
            "防御参考分（非 Anthropic 官方黑盒风控分）；高分不承诺永不封号，低分代表存在可优化隐患。",
        ),
        ScoreConfidenceMode::CloudOnly => (
            "cloud_only",
            "云端评估（不含本机混登/日志项）",
            "防御参考分（非 Anthropic 官方黑盒风控分）；外部 API 仅评估云端维度，不含本机环境审计。",
        ),
    };

    ScoreResult {
        score,
        max_score,
        level: level.into(),
        level_label: level_label.into(),
        color_token: color_token.into(),
        confidence: confidence.into(),
        confidence_label: confidence_label.into(),
        disclaimer: disclaimer.into(),
        blind_spot_note,
        deductions,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dimension_weights_strictly_sum_to_100() {
        assert_eq!(total_dimension_weight(), 100);
        assert_eq!(WEIGHT_GEO_AND_IP, 26);
        assert_eq!(WEIGHT_MULTI_ACCT, 24);
        assert_eq!(WEIGHT_ENDPOINT, 18);
        assert_eq!(WEIGHT_CLOUD_STATUS, 16);
        assert_eq!(WEIGHT_RHYTHM_AND_DISCONNECT, 10);
        assert_eq!(WEIGHT_WINDOW_AND_PRIVACY, 6);
    }

    #[test]
    fn local_only_caps_at_76_and_applies_local_deductions() {
        // 纯净本地环境：满分 100 但受云端盲区诚实封顶 76
        let clean_local = compute_risk_score(&RiskScoreInput {
            confidence_mode: Some(ScoreConfidenceMode::LocalOnly),
            ..Default::default()
        });
        assert_eq!(clean_local.score, 76);
        assert_eq!(clean_local.level, "watch");

        // 本机实测态：跨端混登(-16) + 缺 2 项降噪(-2) = 82 -> 诚实封顶 76
        let real_local = compute_risk_score(&RiskScoreInput {
            confidence_mode: Some(ScoreConfidenceMode::LocalOnly),
            cross_client_or_multi_org_mix: true,
            telemetry_env_missing_count: 2,
            ..Default::default()
        });
        assert_eq!(real_local.score, 76);
        assert!(real_local.blind_spot_note.is_some());
    }

    #[test]
    fn ip_quality_tiers_do_not_get_swallowed_by_cross_continent() {
        // 常规机房 -4、共享代理 -10、高危滥用 -16
        let hosting = compute_risk_score(&RiskScoreInput {
            confidence_mode: Some(ScoreConfidenceMode::FullCombined),
            exit_ip_risk_level: Some("hosting".into()),
            ..Default::default()
        });
        assert_eq!(hosting.score, 96);

        let proxy = compute_risk_score(&RiskScoreInput {
            confidence_mode: Some(ScoreConfidenceMode::FullCombined),
            exit_ip_risk_level: Some("proxy".into()),
            ..Default::default()
        });
        assert_eq!(proxy.score, 90);

        let abuser = compute_risk_score(&RiskScoreInput {
            confidence_mode: Some(ScoreConfidenceMode::FullCombined),
            exit_ip_risk_level: Some("abuser".into()),
            ..Default::default()
        });
        assert_eq!(abuser.score, 84);

        // 跨洲错配(-20) + 常规机房(-4) = 独立累加 -24（不再 else if 吞分），总分 76
        let cross_plus_hosting = compute_risk_score(&RiskScoreInput {
            confidence_mode: Some(ScoreConfidenceMode::FullCombined),
            geo_cross_continent_mismatch: true,
            exit_ip_risk_level: Some("hosting".into()),
            ..Default::default()
        });
        assert_eq!(cross_plus_hosting.score, 76);
        assert!(cross_plus_hosting
            .deductions
            .iter()
            .any(|d| d.id == "geo_mismatch"));
        assert!(cross_plus_hosting
            .deductions
            .iter()
            .any(|d| d.id == "geo_ip_hosting"));

        // 跨洲(-20) + 高危滥用(-16) + 漂移(-6) -> 单维度封顶扣 26 -> 总分 74
        let capped_geo = compute_risk_score(&RiskScoreInput {
            confidence_mode: Some(ScoreConfidenceMode::FullCombined),
            geo_cross_continent_mismatch: true,
            exit_ip_risk_level: Some("abuser".into()),
            ip_frequent_hop: true,
            ..Default::default()
        });
        assert_eq!(capped_geo.score, 74);
    }

    #[test]
    fn hard_caps_enforce_upper_bounds_and_disable_kyc_moat() {
        // 严重限制标：硬封顶 <= 50（取消 +10 护城河，分母回落 100）
        let severe_flag = compute_risk_score(&RiskScoreInput {
            confidence_mode: Some(ScoreConfidenceMode::FullCombined),
            cloud_severe_flag_active: true,
            persona_kyc_verified_over_72h: true,
            ..Default::default()
        });
        assert_eq!(severe_flag.score, 50);
        assert_eq!(severe_flag.max_score, 100);

        // 封号残留 / 跨 Org 连坐：硬封顶 <= 55
        let ban_residue = compute_risk_score(&RiskScoreInput {
            confidence_mode: Some(ScoreConfidenceMode::FullCombined),
            ban_residue_or_cross_org_404: true,
            persona_kyc_verified_over_72h: true,
            ..Default::default()
        });
        assert_eq!(ban_residue.score, 55);
        assert_eq!(ban_residue.max_score, 100);

        // 非官方反代：硬封顶 <= 60
        let proxy_endpoint = compute_risk_score(&RiskScoreInput {
            confidence_mode: Some(ScoreConfidenceMode::FullCombined),
            non_official_endpoint: true,
            persona_kyc_verified_over_72h: true,
            ..Default::default()
        });
        assert_eq!(proxy_endpoint.score, 60);
        assert_eq!(proxy_endpoint.max_score, 100);

        // Persona KYC 待验或过期：仅单条硬封顶 <= 55（无冗余 -10 重复扣分）
        let kyc_expired = compute_risk_score(&RiskScoreInput {
            confidence_mode: Some(ScoreConfidenceMode::FullCombined),
            persona_kyc_pending_or_expired: true,
            ..Default::default()
        });
        assert_eq!(kyc_expired.score, 55);
        assert_eq!(kyc_expired.max_score, 100);
        assert_eq!(
            kyc_expired
                .deductions
                .iter()
                .filter(|d| d.id == "persona_kyc_pending_or_expired")
                .count(),
            1
        );
        assert!(
            kyc_expired
                .deductions
                .iter()
                .all(|d| d.delta != -10),
            "KYC 待核验/过期不应同时再叠加冗余 -10 扣分"
        );
    }

    #[test]
    fn verified_kyc_or_portal_unlocks_110_cap_and_shows_106_in_high_risk_window() {
        // 1. 免 KYC 全绿账号：上限 100，满配 100/100
        let clean_no_kyc = compute_risk_score(&RiskScoreInput {
            confidence_mode: Some(ScoreConfidenceMode::FullCombined),
            ..Default::default()
        });
        assert_eq!(clean_no_kyc.score, 100);
        assert_eq!(clean_no_kyc.max_score, 100);

        // 2. 已过实名 + 处于 24h 支付/72h 复核高敏观察窗(-4)：100 - 4 + 10 = 106 / 110
        let verified_in_window = compute_risk_score(&RiskScoreInput {
            confidence_mode: Some(ScoreConfidenceMode::FullCombined),
            in_high_risk_window: true,
            persona_kyc_verified_over_72h: true,
            ..Default::default()
        });
        assert_eq!(verified_in_window.score, 106);
        assert_eq!(verified_in_window.max_score, 110);
        assert_eq!(verified_in_window.level, "safe");

        // 3. 已过实名全绿无敏感期：110 / 110
        let verified_clean = compute_risk_score(&RiskScoreInput {
            confidence_mode: Some(ScoreConfidenceMode::FullCombined),
            persona_kyc_verified_over_72h: true,
            ..Default::default()
        });
        assert_eq!(verified_clean.score, 110);
        assert_eq!(verified_clean.max_score, 110);

        // 4. 实证过 Portal 恢复：同样解锁 +10 上限 110（且与 KYC 同时为 true 时不重复 +20）
        let portal_passed = compute_risk_score(&RiskScoreInput {
            confidence_mode: Some(ScoreConfidenceMode::FullCombined),
            portal_verified_passed: true,
            persona_kyc_verified_over_72h: true,
            in_high_risk_window: true,
            ..Default::default()
        });
        assert_eq!(portal_passed.score, 106);
        assert_eq!(portal_passed.max_score, 110);
    }

    #[test]
    fn multi_account_quota_relay_deducts_16_points() {
        let res = compute_risk_score(&RiskScoreInput {
            confidence_mode: Some(ScoreConfidenceMode::FullCombined),
            multi_acct_quota_relay: true,
            ..Default::default()
        });
        assert_eq!(res.score, 84);
        assert!(res
            .deductions
            .iter()
            .any(|d| d.id == "multi_acct_quota_relay" && d.delta == -16));
    }

    #[test]
    fn cloud_only_ignores_local_dimensions_and_applies_kyc_moat() {
        // 100 - 20(跨洲) - 10(静默观察标) + 10(过实名护城河) = 80 / 110 (watch / amber)
        let res = compute_risk_score(&RiskScoreInput {
            confidence_mode: Some(ScoreConfidenceMode::CloudOnly),
            geo_cross_continent_mismatch: true,
            cloud_warning_active: true,
            persona_kyc_verified_over_72h: true,
            // 外部 API 不扣本地项
            cross_client_or_multi_org_mix: true,
            multi_acct_quota_relay: true,
            telemetry_env_missing_count: 4,
            ..Default::default()
        });
        assert_eq!(res.score, 80);
        assert_eq!(res.max_score, 110);
        assert_eq!(res.level, "watch");
        assert_eq!(res.confidence, "cloud_only");
    }

    #[test]
    fn fatal_meltdown_locks_15_and_portal_hold_caps_35() {
        let banned = compute_risk_score(&RiskScoreInput {
            confidence_mode: Some(ScoreConfidenceMode::FullCombined),
            account_banned: true,
            persona_kyc_verified_over_72h: true,
            ..Default::default()
        });
        assert!(banned.score <= 15);
        assert_eq!(banned.max_score, 100);
        assert_eq!(banned.level, "critical");
        assert_eq!(banned.color_token, "red");

        let portal = compute_risk_score(&RiskScoreInput {
            confidence_mode: Some(ScoreConfidenceMode::FullCombined),
            portal_hold: true,
            ..Default::default()
        });
        assert_eq!(portal.score, 35);
        assert_eq!(portal.max_score, 100);
        assert_eq!(portal.level, "critical");

        let chat_restricted = compute_risk_score(&RiskScoreInput {
            confidence_mode: Some(ScoreConfidenceMode::CloudOnly),
            chat_restricted: true,
            persona_kyc_verified_over_72h: true,
            ..Default::default()
        });
        assert!(chat_restricted.score <= 15);
        assert_eq!(chat_restricted.max_score, 100);
        assert_eq!(chat_restricted.level, "critical");
        assert_eq!(chat_restricted.color_token, "red");
    }

    #[test]
    fn stale_7d_caps_score_at_76() {
        let res = compute_risk_score(&RiskScoreInput {
            confidence_mode: Some(ScoreConfidenceMode::Stale7d),
            stale_days: Some(12),
            persona_kyc_verified_over_72h: true,
            ..Default::default()
        });
        assert_eq!(res.score, 76);
        assert_eq!(res.max_score, 100);
        assert_eq!(res.confidence, "stale_7d");
        assert!(res.blind_spot_note.unwrap().contains("12 天前"));

        // Zone-B P1-5：禁区出口硬封顶 <=45 必须锁入 critical 红灯，且绝不享受 +10 实名护城河（max_score 保持 100）
        let blocked_kyc = compute_risk_score(&RiskScoreInput {
            confidence_mode: Some(ScoreConfidenceMode::FullCombined),
            geo_blocked_exit_region: true,
            persona_kyc_verified_over_72h: true,
            ..Default::default()
        });
        assert!(blocked_kyc.score <= 45);
        assert_eq!(blocked_kyc.max_score, 100);
        assert_eq!(blocked_kyc.level, "critical");
        assert_eq!(blocked_kyc.color_token, "red");
    }
}

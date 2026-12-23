//! AGY 推理限区完整 IP SHA-256 哈希索引与手动切节点时间窗归因纯函数（B7 / B8）。
//!
//! 职责边界：
//! - B8：使用标准 FIPS 180-4 SHA-256 对规范化后的完整出口 IP（IPv4/IPv6）计算 128-bit 哈希键 `sha256:<32hex>`
//!   （不落明文，但可被穷举，不作为匿名化手段），避免脱敏 IP（`a.b.xx.xx`）连坐整个 `/16`；
//! - B7：在 `should_fast_forward_on_live_recovery` 保持“未断联换节点不快进”既有语义的前提下，
//!   按节点切换时间窗拆分待归因 400 命中：明确早于上一轮旧节点确认时间的归旧节点，切换模糊窗口内 Fail-Closed 丢弃，
//!   仅明确晚于新节点观测时间的才归新节点。

use std::net::IpAddr;

use super::agy_infer_guard::AgyInfer400Hit;

const IP_HASH_DOMAIN_SEP: &str = "fd-agy-exit-ip-v1:";
pub const EXIT_IP_HASH_PREFIX: &str = "sha256:";

/// 标准 FIPS 180-4 SHA-256（零外部依赖实现），返回 32 字节摘要。
pub(crate) fn sha256_bytes(input: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
        0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
        0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
        0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
        0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    ];

    let bit_len = (input.len() as u64).wrapping_mul(8);
    let mut padded = Vec::with_capacity(input.len() + 72);
    padded.extend_from_slice(input);
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    let mut w = [0u32; 64];
    for chunk in padded.as_chunks::<64>().0 {
        for (i, word) in w.iter_mut().take(16).enumerate() {
            let base = i * 4;
            *word = u32::from_be_bytes([chunk[base], chunk[base + 1], chunk[base + 2], chunk[base + 3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh.wrapping_add(s1).wrapping_add(ch).wrapping_add(K[i]).wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    let mut out = [0u8; 32];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

/// 判断字符串是否已是 `sha256:<32hex>` 格式的完整 IP 哈希键。
pub fn is_exit_ip_hash_key(raw: &str) -> bool {
    let Some(hex) = raw.trim().strip_prefix(EXIT_IP_HASH_PREFIX) else {
        return false;
    };
    hex.len() == 32 && hex.bytes().all(|b| b.is_ascii_hexdigit())
}

/// 对规范化的完整 IPv4/IPv6 地址计算索引哈希 `sha256:<32hex>`（不落明文，但可被穷举，不作为匿名化手段）。
/// - 脱敏值（如 `38.190.xx.xx`、`38.190.*.*`、`2606:4700:****`）或非法文本返回 `None`；
/// - 若传入已是 `sha256:<32hex>`，归一化为小写返回 `Some(...)`。
pub fn compute_exit_ip_hash(raw_ip: &str) -> Option<String> {
    let trimmed = raw_ip.trim();
    if trimmed.is_empty() {
        return None;
    }
    if is_exit_ip_hash_key(trimmed) {
        return Some(trimmed.to_ascii_lowercase());
    }
    let parsed: IpAddr = trimmed.parse().ok()?; // swallow-ok: 脱敏 IP 或非标准地址合法返回 None
    let canonical = parsed.to_string();
    let mut payload = Vec::with_capacity(IP_HASH_DOMAIN_SEP.len() + canonical.len());
    payload.extend_from_slice(IP_HASH_DOMAIN_SEP.as_bytes());
    payload.extend_from_slice(canonical.as_bytes());
    let digest = sha256_bytes(&payload);
    let mut hex = String::with_capacity(EXIT_IP_HASH_PREFIX.len() + 32);
    hex.push_str(EXIT_IP_HASH_PREFIX);
    for b in &digest[..16] {
        use std::fmt::Write;
        let _ = write!(&mut hex, "{b:02x}"); // swallow-ok: 写入 String 永不失败
    }
    Some(hex)
}

/// 将任意出口 IP 输入拆分为 `(脱敏展示值, 可选完整 IP 哈希键)`，保证下游与落盘 JSON 绝不出现明文 IP。
pub fn split_exit_ip_display_and_hash(raw_ip: &str, explicit_hash: Option<&str>) -> (String, Option<String>) {
    let trimmed = raw_ip.trim();
    let explicit = explicit_hash.and_then(compute_exit_ip_hash);
    if is_exit_ip_hash_key(trimmed) {
        return (String::new(), Some(trimmed.to_ascii_lowercase()));
    }
    if trimmed.parse::<IpAddr>().is_ok() {
        let masked = crate::preflight::mask_ip_address(trimmed);
        let hash = explicit.or_else(|| compute_exit_ip_hash(trimmed));
        return (masked, hash);
    }
    (trimmed.to_string(), explicit)
}

/// 节点切换前后的 400 命中归因拆分结果（B7）。
#[derive(Debug)]
pub struct SwitchAttributedHits<T> {
    /// 命中时间 `<= prev_confirmed_at_unix`：明确发生在旧节点在线期间，归因给旧节点
    pub for_prev_node: Vec<T>,
    /// 命中时间 `> switched_observed_at_unix`（或未发生切换）：明确发生在新节点生效之后，归因给当前节点
    pub for_current_node: Vec<T>,
    /// 命中时间落在 `(prev_confirmed_at_unix, switched_observed_at_unix]` 模糊切换窗口内：Fail-Closed 丢弃
    pub ambiguous_discarded: usize,
}

/// 纯函数：按节点切换时间窗归因 400 命中，在不推翻“未断联换节点不快进”的前提下彻底防止旧节点 400 错嫁新节点。
pub fn partition_infer_hits_by_switch_window<T>(
    items: Vec<(AgyInfer400Hit, T)>,
    prev_confirmed_node: Option<&str>,
    prev_confirmed_at_unix: Option<i64>,
    switched_observed_at_unix: Option<i64>,
) -> SwitchAttributedHits<(AgyInfer400Hit, T)> {
    let mut out = SwitchAttributedHits {
        for_prev_node: Vec::new(),
        for_current_node: Vec::new(),
        ambiguous_discarded: 0,
    };
    let Some(switch_ts) = switched_observed_at_unix else {
        out.for_current_node = items;
        return out;
    };
    let can_attr_prev = prev_confirmed_node
        .map(|n| super::agy_infer_guard::can_attribute_infer_400(n, false, false))
        .unwrap_or(false);
    for (hit, meta) in items {
        if hit.seen_unix > switch_ts {
            out.for_current_node.push((hit, meta));
        } else if can_attr_prev && prev_confirmed_at_unix.is_some_and(|prev_ts| hit.seen_unix <= prev_ts) {
            out.for_prev_node.push((hit, meta));
        } else {
            out.ambiguous_discarded += 1;
        }
    }
    out
}

const UNKNOWN_IP_HINT: &str = "（出口 IP 未知，换 IP 后需手动清除）";

pub(crate) fn append_unknown_ip_hint_if_needed(reason: &str, exit_ip: &str) -> String {
    if exit_ip.trim().is_empty() && !reason.contains("出口 IP 未知") {
        format!("{reason}{UNKNOWN_IP_HINT}")
    } else {
        reason.to_string()
    }
}

/// 纯函数：记录一条推理 400 限区命中（B8：按完整 IP SHA-256 哈希写入 `by_ip` 防止 /16 连坐，绝不落明文 IP）
pub fn record_infer_restriction_with_hash_in_store(
    store: &mut super::agy_infer_guard::AgyInferRestrictionStore,
    node_name: &str,
    exit_ip: &str,
    exit_ip_hash: Option<&str>,
    reason: &str,
    seen_unix: i64,
) -> super::agy_infer_guard::AgyInferRestrictionRecord {
    let node = node_name.trim().to_string();
    let (masked_ip, hash_opt) = split_exit_ip_display_and_hash(exit_ip, exit_ip_hash);
    let ip_hash = hash_opt.clone().unwrap_or_default();
    let hint_key = if ip_hash.is_empty() { &masked_ip } else { &ip_hash };
    let annotated_reason = append_unknown_ip_hint_if_needed(reason, hint_key);
    let prev = if let Some(ref hk) = hash_opt {
        store
            .by_ip
            .get(hk)
            .or_else(|| store.by_node.get(&node).filter(|r| r.exit_ip_hash == *hk))
    } else {
        store.by_node.get(&node)
    };
    let (last_seen_unix, merged_reason, hit_count) = match prev {
        Some(prev) => {
            let (ts, rsn) = if seen_unix >= prev.last_seen_unix {
                (seen_unix, annotated_reason)
            } else {
                (prev.last_seen_unix, append_unknown_ip_hint_if_needed(&prev.reason, hint_key))
            };
            (ts, rsn, prev.hit_count.saturating_add(1))
        }
        None => (seen_unix, annotated_reason, 1),
    };
    let rec = super::agy_infer_guard::AgyInferRestrictionRecord {
        node_name: node.clone(),
        exit_ip: masked_ip,
        exit_ip_hash: ip_hash,
        reason: merged_reason,
        last_seen_unix,
        hit_count,
    };
    if !node.is_empty() {
        store.by_node.insert(node, rec.clone());
    }
    if let Some(hk) = hash_opt {
        store.by_ip.insert(hk, rec.clone());
    }
    rec
}

/// 纯函数：按节点名与完整 IP 哈希查询未过期（≤ 72h）限区记录，同时向下兼容读取旧存储中的脱敏 `by_ip` 键
pub fn lookup_active_restriction_with_hash_in_store(
    store: &super::agy_infer_guard::AgyInferRestrictionStore,
    node_name: &str,
    current_exit_ip: &str,
    current_exit_ip_hash: Option<&str>,
    now_unix: i64,
) -> Option<super::agy_infer_guard::AgyInferRestrictionRecord> {
    let ttl = super::agy_infer_guard::AGY_INFER_RESTRICT_TTL_SECS;
    let (masked_ip, hash_opt) = split_exit_ip_display_and_hash(current_exit_ip, current_exit_ip_hash);
    let fresh = |r: &&super::agy_infer_guard::AgyInferRestrictionRecord| {
        now_unix.saturating_sub(r.last_seen_unix) <= ttl
    };
    if let Some(ref hk) = hash_opt {
        if let Some(rec) = store.by_ip.get(hk).filter(fresh) {
            return Some(rec.clone());
        }
    }
    if !masked_ip.is_empty() {
        // 兼容旧版 agy-infer-restricted.json（仅有脱敏键、无 exit_ip_hash）
        if let Some(rec) = store
            .by_ip
            .get(&masked_ip)
            .filter(|r| r.exit_ip_hash.is_empty() && fresh(r))
        {
            return Some(rec.clone());
        }
    }
    let node = node_name.trim();
    if let Some(rec) = (!node.is_empty())
        .then(|| store.by_node.get(node))
        .flatten()
        .filter(fresh)
    {
        if let Some(ref hk) = hash_opt {
            if !rec.exit_ip_hash.is_empty() && rec.exit_ip_hash != *hk {
                return None;
            }
        }
        if !masked_ip.is_empty() && !rec.exit_ip.is_empty() && masked_ip != rec.exit_ip {
            return None;
        }
        let mut out = rec.clone();
        let hint_key = if out.exit_ip_hash.is_empty() {
            &out.exit_ip
        } else {
            &out.exit_ip_hash
        };
        out.reason = append_unknown_ip_hint_if_needed(&out.reason, hint_key);
        return Some(out);
    }
    None
}

/// 纯函数：清除指定节点/完整 IP 哈希（及旧存储脱敏键）的推理受限标记，同步清理同出口兄弟节点残留
pub fn clear_infer_restriction_with_hash_in_store(
    store: &mut super::agy_infer_guard::AgyInferRestrictionStore,
    node_name: &str,
    exit_ip: &str,
    exit_ip_hash: Option<&str>,
) -> bool {
    let (mut removed, node) = (false, node_name.trim());
    let (masked_ip, mut target_hash) = split_exit_ip_display_and_hash(exit_ip, exit_ip_hash);
    let mut target_legacy_ip = (!masked_ip.is_empty()).then_some(masked_ip);
    if !node.is_empty() {
        if let Some(old) = store.by_node.remove(node) {
            removed = true;
            if target_hash.is_none() && !old.exit_ip_hash.is_empty() {
                target_hash = Some(old.exit_ip_hash);
            }
            if target_legacy_ip.is_none() && !old.exit_ip.is_empty() {
                target_legacy_ip = Some(old.exit_ip);
            }
        }
    }
    if let Some(ref hk) = target_hash {
        if store.by_ip.remove(hk).is_some() {
            removed = true;
        }
        let before = store.by_node.len();
        store.by_node.retain(|_, r| r.exit_ip_hash != *hk);
        if store.by_node.len() != before {
            removed = true;
        }
    }
    if let Some(ref leg) = target_legacy_ip {
        if store.by_ip.remove(leg).is_some() {
            removed = true;
        }
        if target_hash.is_none() {
            let before = store.by_node.len();
            store
                .by_node
                .retain(|_, r| !r.exit_ip_hash.is_empty() || r.exit_ip != *leg);
            if store.by_node.len() != before {
                removed = true;
            }
        }
    }
    removed
}

/// 纯函数（B4 离线短 TTL 回归修复）：判定持久化深度核验记录是否在有效期内
pub(crate) fn is_verified_record_fresh(
    rec: &super::VerifiedNodeRecord,
    now: i64,
    latest_claude_probe_ts: Option<i64>,
) -> bool {
    if rec.probe_schema_version < super::CURRENT_PROBE_SCHEMA_VERSION {
        return false;
    }
    if now.saturating_sub(rec.verified_at_unix) > super::VERIFIED_DISK_TTL_SECS {
        return false;
    }
    if (rec.masked_ip.is_empty() || rec.risk_level == "unknown")
        && now.saturating_sub(rec.verified_at_unix) > super::OFFLINE_DISK_TTL_SECS
    {
        return false;
    }
    if rec.claude_status == "offline" {
        let claude_ts = rec
            .effective_ai_probed_at_unix()
            .max(latest_claude_probe_ts.unwrap_or(0));
        if now.saturating_sub(claude_ts) > super::OFFLINE_DISK_TTL_SECS {
            return false;
        }
    }
    true
}

/// 纯函数（B8）：在同一 `NodeStabilityRecord` 临界区内同步更新脱敏出口历史与完整 IP 哈希
pub(crate) fn apply_geo_observation_to_stability_entry(
    entry: &mut super::NodeStabilityRecord,
    sig: String,
    masked_ip: &str,
    full_ip_hash: Option<&str>,
    now_secs: i64,
) -> (u32, bool) {
    entry.landing_history.retain(|(ts, _)| now_secs - *ts <= super::DRIFT_WINDOW_SECS);
    let prev_masked = entry
        .landing_history
        .last()
        .and_then(|(_, last_sig)| last_sig.split_once(':').map(|(_, ip)| ip))
        .unwrap_or("");
    let masked_changed = !masked_ip.is_empty() && !prev_masked.is_empty() && prev_masked != masked_ip;
    let should_push = entry
        .landing_history
        .last()
        .map(|(ts, last_sig)| last_sig != &sig || now_secs - *ts > 900)
        .unwrap_or(true);
    let mut changed = false;
    if let Some(h) = full_ip_hash.map(str::trim).filter(|s| is_exit_ip_hash_key(s)) {
        let norm = h.to_ascii_lowercase();
        if entry.last_exit_ip_hash != norm {
            entry.last_exit_ip_hash = norm;
            changed = true;
        }
    } else if masked_changed && !entry.last_exit_ip_hash.is_empty() {
        entry.last_exit_ip_hash.clear();
        changed = true;
    }
    if should_push && !masked_ip.is_empty() {
        entry.landing_history.push((now_secs, sig));
        entry.legacy_glitch_sanitized = true;
        if entry.landing_history.len() > 64 {
            let excess = entry.landing_history.len() - 64;
            entry.landing_history.drain(0..excess);
        }
        changed = true;
    }
    (super::count_24h_landing_drifts(&entry.landing_history, now_secs), changed)
}

/// 独立 Claude 探针合并入参结构体（消除过多参数并统一封装 451/未归类 403 状态语义）
pub(crate) struct ClaudeProbeMergeInput<'a> {
    pub node_name: &'a str,
    pub probe_ts: i64,
    pub now_secs: i64,
    pub claude_status: &'a str,
    pub claude_label: &'a str,
    pub cf_blocked: bool,
    pub web_cf_challenge: bool,
    pub blocked_country: bool,
    pub delay_ms: Option<u32>,
}

/// 纯函数：将 preflight 探测结果分类为持久化 Claude 状态（451→blocked、未归类 403→unknown 不推离线轮次、其他失败→offline）
pub(crate) fn classify_preflight_claude_probe_status(
    anthropic_ok: bool,
    cf_blocked: bool,
    web_cf_challenge: bool,
    blocked_country: bool,
    anthropic_label: &str,
) -> (&'static str, &'static str, bool) {
    if blocked_country || (!anthropic_ok && !cf_blocked && anthropic_label.contains("HTTP 451")) {
        ("blocked", "落地禁区", true)
    } else if cf_blocked {
        ("cf_403", "Claude 拉黑", true)
    } else if !anthropic_ok && anthropic_label.contains("HTTP 403") {
        ("unknown", "Claude 待测", false)
    } else if !anthropic_ok {
        ("offline", "Claude 超时", false)
    } else if web_cf_challenge {
        ("cf_challenge", "Claude 弹盾", false)
    } else {
        ("ok", "Claude ✓", false)
    }
}

/// B8：出口地理与同次完整 IP 哈希观测入参结构体
pub struct GeoProbeObservation<'a> {
    pub node_name: &'a str,
    pub country_code: &'a str,
    pub masked_ip: &'a str,
    pub full_ip_hash: Option<&'a str>,
    pub asn_purity: &'a str,
    pub risk_level: &'a str,
    pub risk_detail: &'a str,
    pub blocked_country: bool,
    pub group_locked: bool,
}

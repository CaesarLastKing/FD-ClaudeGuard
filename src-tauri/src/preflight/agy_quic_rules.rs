//! Google / AGY 核心域与客户端进程 QUIC (UDP 443) 禁流规则（方案 A4）。
//!
//! 职责边界：
//! - 强制 Google / AGY 核心推理域与客户端回落 TCP/TLS 1.3，消除 UDP 443 绕行或长连接逃逸；
//! - 插入顺位严格置于 AGY 遥测拦截之后、Google/AGY `DOMAIN-SUFFIX` 规则之前，绝不抢占 Claude 第一顺位；
//! - 与 `clash-scripts/claude-verge-override.js` 保持 1:1 同步，且回滚时 100% 干净剥离。

use std::collections::HashSet;

use crate::mihomo::normalize_clash_rule_compact;
use crate::mihomo::quic_audit::normalize_clash_domain_value;

/// Google / AGY 核心域与进程的 QUIC (UDP 443) 禁流规则
pub const AGY_QUIC_REJECT_RULES: &[&str] = &[
    "AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,cloudcode-pa.googleapis.com)),REJECT",
    "AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,daily-cloudcode-pa.googleapis.com)),REJECT",
    "AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,daily-cloudcode-pa.sandbox.googleapis.com)),REJECT",
    "AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,aicode.googleapis.com)),REJECT",
    "AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,generativelanguage.googleapis.com)),REJECT",
    "AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,gemini.google.com)),REJECT",
    "AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,aistudio.google.com)),REJECT",
    "AND,((NETWORK,UDP),(DST-PORT,443),(PROCESS-NAME,agy.exe)),REJECT",
    "AND,((NETWORK,UDP),(DST-PORT,443),(PROCESS-NAME,Antigravity.exe)),REJECT",
    "AND,((NETWORK,UDP),(DST-PORT,443),(PROCESS-NAME,antigravity.exe)),REJECT",
    "AND,((NETWORK,UDP),(DST-PORT,443),(PROCESS-NAME,Gemini.exe)),REJECT",
    "AND,((NETWORK,UDP),(DST-PORT,443),(PROCESS-NAME,gemini.exe)),REJECT",
    "AND,((NETWORK,UDP),(DST-PORT,443),(PROCESS-NAME,language_server.exe)),REJECT",
    "AND,((NETWORK,UDP),(DST-PORT,443),(PROCESS-NAME,language_server_windows_x64.exe)),REJECT",
];

/// 按顺序追加 Google / AGY QUIC 禁流规则
pub(crate) fn append_agy_quic_reject_rules(push_unique: &mut impl FnMut(String)) {
    for &rule in AGY_QUIC_REJECT_RULES {
        push_unique(rule.to_string());
    }
}

/// 从规则的括号子句中抽取 `(PROCESS-NAME,<exact_name>)` 的原始大小写进程名（不区分键名大小写与连字符）
fn extract_exact_process_name_in_rule(rule: &str) -> Option<String> {
    let mut rest = rule;
    while let Some(open_idx) = rest.find('(') {
        let after_open = &rest[open_idx + 1..];
        let Some(close_idx) = after_open.find(')') else {
            break;
        };
        let inner = &after_open[..close_idx];
        if let Some(nested_open) = inner.find('(') {
            rest = &after_open[nested_open..];
            continue;
        }
        if let Some((k, v)) = inner.split_once(',') {
            if normalize_clash_rule_compact(k) == "processname" {
                let exact = v.trim();
                if !exact.is_empty() {
                    return Some(exact.to_string());
                }
            }
        }
        rest = &after_open[close_idx + 1..];
    }
    None
}

/// 从规则的括号子句中抽取 `(DOMAIN-SUFFIX,<dom>)` 或 `(DOMAIN,<dom>)` 的规范化域名值（严格保留连字符 `-`）
fn extract_normalized_domain_in_rule(rule: &str) -> Option<(String, String)> {
    let mut rest = rule;
    while let Some(open_idx) = rest.find('(') {
        let after_open = &rest[open_idx + 1..];
        let Some(close_idx) = after_open.find(')') else {
            break;
        };
        let inner = &after_open[..close_idx];
        if let Some(nested_open) = inner.find('(') {
            rest = &after_open[nested_open..];
            continue;
        }
        if let Some((k, v)) = inner.split_once(',') {
            let key = normalize_clash_rule_compact(k);
            if key == "domainsuffix" || key == "domain" {
                let dom = normalize_clash_domain_value(v);
                if !dom.is_empty() {
                    return Some((key, dom));
                }
            }
        }
        rest = &after_open[close_idx + 1..];
    }
    None
}

/// 将紧凑 QUIC 规则体中的 `(domainsuffix|domain,<raw>)` 值段替换为保留连字符的规范化域名
fn replace_compact_domain_clause(base: &str, dom_key: &str, norm_dom: &str) -> String {
    let needle = format!("({dom_key},");
    if let Some(start) = base.find(&needle) {
        let val_start = start + needle.len();
        if let Some(rel_end) = base[val_start..].find(')') {
            let mut out = String::with_capacity(base.len() + 8);
            out.push_str(&base[..val_start]);
            out.push_str(norm_dom);
            out.push_str(&base[val_start + rel_end..]);
            return out;
        }
    }
    format!("{base},dom:{dom_key}:{norm_dom}")
}

/// 规则去重键：
/// - 对 QUIC (UDP 443) `REJECT`/`REJECT-DROP` 规则执行紧凑归一化（忽略关键字大小写、空格、连字符并将 `REJECT-DROP` 归并为 `REJECT`）；
/// - 若含 `(PROCESS-NAME,<exact_name>)`，保留进程名原始大小写，确保 `Antigravity.exe`/`antigravity.exe` 等成对规则不被误合并；
/// - 若含 `(DOMAIN-SUFFIX/DOMAIN,<dom>)`，保留域名连字符 `-` 仅做 `normalize_clash_domain_value`，彻底根治 `cloud-code-pa` 与 `cloudcode-pa` 碰撞；
/// - 非 QUIC 规则保留 trim 后原样。
pub(crate) fn rule_dedup_key(rule: &str) -> String {
    let compact = normalize_clash_rule_compact(rule);
    if compact.contains("(network,udp)") && compact.contains("(dstport,443)") {
        if let Some(base) = compact
            .strip_suffix(",rejectdrop")
            .or_else(|| compact.strip_suffix(",reject"))
        {
            if compact.contains("(processname,") {
                if let Some(exact_name) = extract_exact_process_name_in_rule(rule) {
                    return format!("quic:{base},proc:{exact_name},reject");
                }
            }
            if let Some((dom_key, norm_dom)) = extract_normalized_domain_in_rule(rule) {
                let normalized_base = replace_compact_domain_clause(base, &dom_key, &norm_dom);
                return format!("quic:{normalized_base},reject");
            }
            return format!("quic:{base},reject");
        }
    }
    rule.trim().to_string()
}

/// 判断已归一化且剥离 `,reject` / `,rejectdrop` 后缀的紧凑规则体是否属于 AGY QUIC 禁流规则（供撤回精准剥离）
pub(crate) fn is_agy_quic_reject_rule_compact(compact_base: &str) -> bool {
    AGY_QUIC_REJECT_RULES.iter().any(|&r| {
        let target = normalize_clash_rule_compact(r);
        target
            .strip_suffix(",rejectdrop")
            .or_else(|| target.strip_suffix(",reject"))
            == Some(compact_base)
    })
}

/// 判断单条原始规则是否为受管的 AGY QUIC 禁流规则（兼容大小写/空格/`REJECT-DROP`，域名段严格保留连字符）
pub(crate) fn is_agy_quic_reject_rule(rule_line: &str) -> bool {
    let compact = normalize_clash_rule_compact(rule_line);
    let Some(base) = compact
        .strip_suffix(",rejectdrop")
        .or_else(|| compact.strip_suffix(",reject"))
    else {
        return false;
    };
    if !is_agy_quic_reject_rule_compact(base) {
        return false;
    }
    if let Some(actual_dom) = extract_normalized_domain_in_rule(rule_line) {
        return AGY_QUIC_REJECT_RULES
            .iter()
            .any(|&r| extract_normalized_domain_in_rule(r).as_ref() == Some(&actual_dom));
    }
    true
}

/// 从 YAML 节点提取用户原有的受管 AGY QUIC 禁流规则（供 First-Write-Wins 基线捕获，按紧凑去重键保序去重）
pub(crate) fn extract_agy_quic_rules_from_yaml(doc: Option<&serde_yaml::Value>) -> Vec<String> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    let Some(seq) = doc
        .and_then(|d| d.get("rules"))
        .and_then(|v| v.as_sequence())
    else {
        return out;
    };
    for item in seq {
        let Some(s) = item.as_str().map(str::trim) else {
            continue;
        };
        if is_agy_quic_reject_rule(s) && seen.insert(rule_dedup_key(s)) {
            out.push(s.to_string());
        }
    }
    out
}

/// 旧版基线单次安全补采：仅在未发现本工具完整 14 条 AGY QUIC 注入块、且 `Script.js` 未含本工具已托管完整 QUIC 块时，
/// 才将当前 YAML 中的受管 AGY QUIC 规则视为用户原生规则采集保留，防止把本工具已注入规则误当成用户原值。
pub(crate) fn safe_backfill_original_agy_quic_rules(
    doc: Option<&serde_yaml::Value>,
    script_raw: Option<&str>,
) -> Vec<String> {
    let current = extract_agy_quic_rules_from_yaml(doc);
    if current.is_empty() || current.len() >= AGY_QUIC_REJECT_RULES.len() {
        return Vec::new();
    }
    let script_has_managed_quic = script_raw.is_some_and(|s| {
        s.contains("FD Claude Guard") && detect_agy_quic_script_drift(s).is_none()
    });
    if script_has_managed_quic {
        return Vec::new();
    }
    current
}

/// 撤回判定：若该规则属于基线中记录的用户原生 AGY QUIC 规则（按归一化去重键匹配），返回 `true` 予以保留
pub(crate) fn should_preserve_original_agy_quic_rule(
    rule_line: &str,
    original_rules: &[String],
) -> bool {
    if original_rules.is_empty() || !is_agy_quic_reject_rule(rule_line) {
        return false;
    }
    let key = rule_dedup_key(rule_line);
    original_rules.iter().any(|orig| rule_dedup_key(orig) == key)
}

/// 撤回判定组合原语：应剥离本工具注入的 QUIC 规则，但保留基线中记录的用户原生 AGY QUIC 规则
pub(crate) fn should_strip_guard_quic_on_rollback(
    rule_line: &str,
    original_agy_quic: &[String],
) -> bool {
    crate::mihomo::is_guard_quic_reject_rule(rule_line)
        && !should_preserve_original_agy_quic_rule(rule_line, original_agy_quic)
}

/// 判断前导非空白单字节是否允许后接 JS 正则字面量 `/.../`
#[inline]
fn is_js_regex_prefix_byte(b: u8) -> bool {
    matches!(
        b,
        b'=' | b'(' | b',' | b'[' | b'!' | b'&' | b'|' | b'?' | b':' | b';'
            | b'{' | b'}' | b'~' | b'^' | b'+' | b'-' | b'*' | b'%' | b'<' | b'>'
    )
}

/// 判断前导关键字是否允许后接 JS 正则字面量 `/.../`
#[inline]
fn is_js_regex_prefix_keyword(ident: &str) -> bool {
    matches!(
        ident,
        "return" | "case" | "throw" | "in" | "of" | "typeof" | "void"
            | "delete" | "new" | "yield" | "await" | "else" | "do"
    )
}

#[inline]
fn is_js_ident_start(b: u8) -> bool { b.is_ascii_alphabetic() || b == b'_' || b == b'$' }

#[inline]
fn is_js_ident_continue(b: u8) -> bool { b.is_ascii_alphanumeric() || b == b'_' || b == b'$' }

/// 词法扫描正则字面量 `/.../`（支持 `\` 转义与字符类 `[...]` 内的 `/`），返回正则结束后的字节偏移
fn scan_js_regex_literal(src: &str, start_slash: usize) -> usize {
    let bytes = src.as_bytes();
    let (mut i, mut in_char_class) = (start_slash + 1, false);
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\\' && i + 1 < bytes.len() {
            i += 1;
            i += src[i..].chars().next().map_or(1, char::len_utf8);
            continue;
        }
        if b == b'\n' || b == b'\r' { return i; }
        if b == b'[' { in_char_class = true; i += 1; continue; }
        if b == b']' { in_char_class = false; i += 1; continue; }
        if b == b'/' && !in_char_class { return i + 1; }
        let Some(ch) = src[i..].chars().next() else { break; };
        i += ch.len_utf8();
    }
    bytes.len()
}

/// 解码 JS 字符串/模板字面量中的 `\` 转义序列（支持 `\xHH`、`\uHHHH` 含代理对、`\u{H+}`、标准转义与折行续行符）；
/// 遇到非法 hex/unicode 转义时保守按原样保留字符而不崩溃，返回消费后的下一字节偏移。
fn decode_js_escape(src: &str, after_bs: usize, val: &mut String) -> usize {
    let bytes = src.as_bytes();
    if after_bs >= bytes.len() {
        return bytes.len();
    }
    match bytes[after_bs] {
        b'\n' => after_bs + 1,
        b'\r' => {
            if after_bs + 1 < bytes.len() && bytes[after_bs + 1] == b'\n' {
                after_bs + 2
            } else {
                after_bs + 1
            }
        }
        b'n' => { val.push('\n'); after_bs + 1 }
        b'r' => { val.push('\r'); after_bs + 1 }
        b't' => { val.push('\t'); after_bs + 1 }
        b'b' => { val.push('\u{0008}'); after_bs + 1 }
        b'f' => { val.push('\u{000C}'); after_bs + 1 }
        b'v' => { val.push('\u{000B}'); after_bs + 1 }
        b'0' if after_bs + 1 >= bytes.len() || !bytes[after_bs + 1].is_ascii_digit() => {
            val.push('\0');
            after_bs + 1
        }
        b'x' => {
            if after_bs + 2 < bytes.len()
                && bytes[after_bs + 1..after_bs + 3].iter().all(|b| b.is_ascii_hexdigit())
            {
                if let Ok(cp) = u32::from_str_radix(&src[after_bs + 1..after_bs + 3], 16) {
                    if let Some(ch) = char::from_u32(cp) {
                        val.push(ch);
                        return after_bs + 3;
                    }
                }
            }
            val.push_str("\\x");
            after_bs + 1
        }
        b'u' => {
            if after_bs + 1 < bytes.len() && bytes[after_bs + 1] == b'{' {
                if let Some(rel_close) = src[after_bs + 2..].find('}') {
                    let hex = &src[after_bs + 2..after_bs + 2 + rel_close];
                    if !hex.is_empty() && hex.bytes().all(|b| b.is_ascii_hexdigit()) {
                        if let Ok(cp) = u32::from_str_radix(hex, 16) {
                            if let Some(ch) = char::from_u32(cp) {
                                val.push(ch);
                                return after_bs + 2 + rel_close + 1;
                            }
                        }
                    }
                }
                val.push_str("\\u");
                return after_bs + 1;
            }
            if after_bs + 4 < bytes.len()
                && bytes[after_bs + 1..after_bs + 5].iter().all(|b| b.is_ascii_hexdigit())
            {
                if let Ok(unit) = u16::from_str_radix(&src[after_bs + 1..after_bs + 5], 16) {
                    if (0xD800..=0xDBFF).contains(&unit)
                        && after_bs + 10 < bytes.len()
                        && bytes[after_bs + 5] == b'\\'
                        && bytes[after_bs + 6] == b'u'
                        && bytes[after_bs + 7..after_bs + 11].iter().all(|b| b.is_ascii_hexdigit())
                    {
                        if let Ok(lo) = u16::from_str_radix(&src[after_bs + 7..after_bs + 11], 16) {
                            if (0xDC00..=0xDFFF).contains(&lo) {
                                let cp = 0x10000
                                    + (((unit as u32 - 0xD800) << 10) | (lo as u32 - 0xDC00));
                                if let Some(ch) = char::from_u32(cp) {
                                    val.push(ch);
                                    return after_bs + 11;
                                }
                            }
                        }
                    }
                    if let Some(ch) = char::from_u32(unit as u32) {
                        val.push(ch);
                        return after_bs + 5;
                    }
                }
            }
            val.push_str("\\u");
            after_bs + 1
        }
        _ => {
            if let Some(ch) = src[after_bs..].chars().next() {
                val.push(ch);
                after_bs + ch.len_utf8()
            } else {
                bytes.len()
            }
        }
    }
}

/// 扫描单/双引号 JS 字符串字面量（支持完整 `\` 转义与 `\xHH`/`\uHHHH`/`\u{H+}` 解码），返回 `(闭合后字节偏移, 解析后的文本, 是否闭合)`
fn scan_js_quoted_literal(src: &str, start_quote: usize) -> (usize, String, bool) {
    let bytes = src.as_bytes();
    let (q, mut i, mut val) = (bytes[start_quote], start_quote + 1, String::new());
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\\' && i + 1 < bytes.len() {
            i = decode_js_escape(src, i + 1, &mut val);
            continue;
        }
        if b == q { return (i + 1, val, true); }
        let Some(ch) = src[i..].chars().next() else { break; };
        val.push(ch);
        i += ch.len_utf8();
    }
    (bytes.len(), val, false)
}

/// 扫描模板字符串文本段（直到遇到 `${` 或闭合 `` ` ``），返回 `(结束字节偏移, 文本内容, 是否遇到插值)`
fn scan_js_template_segment(src: &str, start: usize) -> (usize, String, bool) {
    let bytes = src.as_bytes();
    let (mut i, mut val) = (start, String::new());
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\\' && i + 1 < bytes.len() {
            i = decode_js_escape(src, i + 1, &mut val);
            continue;
        }
        if b == b'$' && i + 1 < bytes.len() && bytes[i + 1] == b'{' { return (i + 2, val, true); }
        if b == b'`' { return (i + 1, val, false); }
        let Some(ch) = src[i..].chars().next() else { break; };
        val.push(ch);
        i += ch.len_utf8();
    }
    (bytes.len(), val, false)
}

/// JS 大括号语义分类：区分代码块（闭合 `}` 后 `/` 可启正则）、表达式对象/函数（闭合 `}` 后 `/` 为除法）与模板插值边界
#[derive(Clone, Copy, PartialEq, Eq)]
enum JsBraceKind { Block, Expr, TemplateInterp }

/// JS 轻量化词法状态机（供注释剥离与字符串提取共用，精准处理正则、模板嵌套与 `}` 后除法 `/`）
struct JsLexState {
    in_template: bool,
    brace_stack: Vec<JsBraceKind>,
    can_start_regex: bool,
    /// 下一个 `{` 是否处于表达式位置（如 `= {`、`return {`、`({`、`[{`、`, {`、`? {`、`: {`）
    expect_expr_brace: bool,
    /// 在表达式位置看到 `function` 时记录，使函数表达式体 `{ ... }` 闭合后 `/` 仍判为除法
    pending_fn_expr: bool,
}

impl JsLexState {
    fn new() -> Self {
        Self { in_template: false, brace_stack: Vec::new(), can_start_regex: true, expect_expr_brace: false, pending_fn_expr: false }
    }
    fn on_literal_end(&mut self) {
        self.can_start_regex = false;
        self.expect_expr_brace = false;
        self.pending_fn_expr = false;
    }
    fn on_template_interp_enter(&mut self) {
        self.brace_stack.push(JsBraceKind::TemplateInterp);
        self.can_start_regex = true;
        self.expect_expr_brace = true;
        self.pending_fn_expr = false;
    }
    /// 推进非字面量 JS 代码态，返回新字节偏移
    fn advance_non_literal(&mut self, src: &str, i: usize) -> usize {
        let bytes = src.as_bytes();
        let b = bytes[i];
        if b == b'=' && i + 1 < bytes.len() && bytes[i + 1] == b'>' {
            self.can_start_regex = true;
            self.expect_expr_brace = false;
            self.pending_fn_expr = false;
            return i + 2;
        }
        if b == b'{' {
            let kind = if self.expect_expr_brace || self.pending_fn_expr { JsBraceKind::Expr } else { JsBraceKind::Block };
            self.brace_stack.push(kind);
            self.can_start_regex = true;
            self.expect_expr_brace = false;
            self.pending_fn_expr = false;
            return i + 1;
        }
        if b == b'}' {
            self.expect_expr_brace = false;
            self.pending_fn_expr = false;
            match self.brace_stack.pop() {
                Some(JsBraceKind::TemplateInterp) => {
                    self.in_template = true;
                    self.can_start_regex = true;
                }
                Some(JsBraceKind::Expr) => { self.can_start_regex = false; }
                Some(JsBraceKind::Block) | None => { self.can_start_regex = true; }
            }
            return i + 1;
        }
        if is_js_ident_start(b) {
            let mut end = i + 1;
            while end < bytes.len() && is_js_ident_continue(bytes[end]) { end += 1; }
            let ident = &src[i..end];
            if ident == "function" && self.expect_expr_brace {
                self.pending_fn_expr = true;
                self.can_start_regex = false;
                self.expect_expr_brace = false;
            } else {
                let re_kw = is_js_regex_prefix_keyword(ident);
                self.can_start_regex = re_kw;
                self.expect_expr_brace = re_kw && !matches!(ident, "else" | "do");
                if !self.pending_fn_expr { self.pending_fn_expr = false; }
            }
            return end;
        }
        if b.is_ascii_whitespace() { return i + 1; }
        if b == b';' {
            self.can_start_regex = true;
            self.expect_expr_brace = false;
            self.pending_fn_expr = false;
            return i + 1;
        }
        if is_js_regex_prefix_byte(b) || b == b'/' {
            self.can_start_regex = true;
            self.expect_expr_brace = true;
            if !matches!(b, b'(' | b',' | b'=') { self.pending_fn_expr = false; }
            return i + 1;
        }
        self.can_start_regex = false;
        self.expect_expr_brace = false;
        if b != b')' { self.pending_fn_expr = false; }
        if let Some(ch) = src[i..].chars().next() { i + ch.len_utf8() } else { bytes.len() }
    }
}

/// 词法安全地剥离 JS 单行（含整行与行尾 `//`）与块级 `/* ... */` 注释：
/// - 严格保留单/双引号字符串与模板字符串内容（含 `https://...`）；
/// - 通过大括号语义栈区分代码块 `}`（可接正则）、表达式 `}`（后接除法 `/` 不误吞代码）与模板插值 `${...}`。
pub(crate) fn strip_js_comments_safe(src: &str) -> String {
    let bytes = src.as_bytes();
    let mut out = String::with_capacity(src.len());
    let mut i = 0usize;
    let mut st = JsLexState::new();

    while i < bytes.len() {
        if st.in_template {
            let (end, _, hit_interp) = scan_js_template_segment(src, i);
            out.push_str(&src[i..end]);
            i = end;
            st.in_template = false;
            if hit_interp { st.on_template_interp_enter(); } else { st.on_literal_end(); }
            continue;
        }
        let b = bytes[i];
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' { i += 1; }
            continue;
        }
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                if bytes[i] == b'\n' { out.push('\n'); }
                i += 1;
            }
            i = (i + 2).min(bytes.len());
            continue;
        }
        if b == b'/' && st.can_start_regex {
            let end = scan_js_regex_literal(src, i);
            out.push_str(&src[i..end]);
            i = end;
            st.on_literal_end();
            continue;
        }
        if b == b'\'' || b == b'"' {
            let (end, _, _) = scan_js_quoted_literal(src, i);
            out.push_str(&src[i..end]);
            i = end;
            st.on_literal_end();
            continue;
        }
        if b == b'`' {
            out.push('`');
            i += 1;
            st.in_template = true;
            continue;
        }
        let next_i = st.advance_non_literal(src, i);
        out.push_str(&src[i..next_i]);
        i = next_i;
    }
    out
}

/// 从已去注释的 JS 代码中提取所有字符串字面量及其起始字节偏移：
/// - 同步跳过正则字面量与嵌套模板插值，精准处理 `}` 后除法 `/`；
/// - 遇到含 `${...}` 插值的模板字面量时不再丢弃，而是按栈拼接保留完整静态段与 `${...}` 占位符，防止动态拼接绕过漂移检测；
/// - 合并紧邻的字面量 `+` 拼接（如 `"DOMAIN-SUFFIX,google" + "apis.com,PROXY"`），阻断常量拆段绕过顺位倒置检查。
fn extract_js_string_literals(code: &str) -> Vec<(usize, String)> {
    let bytes = code.as_bytes();
    let mut raw_spans: Vec<(usize, usize, String)> = Vec::new();
    let mut template_bufs: Vec<(usize, String)> = Vec::new();
    let mut i = 0usize;
    let mut st = JsLexState::new();

    while i < bytes.len() {
        if st.in_template {
            let (end, val, hit_interp) = scan_js_template_segment(code, i);
            i = end;
            st.in_template = false;
            if hit_interp {
                if let Some((_, buf)) = template_bufs.last_mut() {
                    buf.push_str(&val);
                    buf.push_str("${...}");
                }
                st.on_template_interp_enter();
            } else {
                if let Some((start, mut buf)) = template_bufs.pop() {
                    buf.push_str(&val);
                    raw_spans.push((start, end, buf));
                }
                st.on_literal_end();
            }
            continue;
        }
        let b = bytes[i];
        if b == b'/' && st.can_start_regex {
            i = scan_js_regex_literal(code, i);
            st.on_literal_end();
            continue;
        }
        if b == b'\'' || b == b'"' {
            let start = i;
            let (end, val, closed) = scan_js_quoted_literal(code, i);
            if closed {
                raw_spans.push((start, end, val));
            }
            i = end;
            st.on_literal_end();
            continue;
        }
        if b == b'`' {
            let start = i;
            let (end, val, hit_interp) = scan_js_template_segment(code, i + 1);
            if hit_interp {
                template_bufs.push((start, format!("{val}${{...}}")));
                st.on_template_interp_enter();
            } else {
                raw_spans.push((start, end, val));
                st.on_literal_end();
            }
            i = end;
            continue;
        }
        i = st.advance_non_literal(code, i);
    }

    let mut merged: Vec<(usize, usize, String)> = Vec::with_capacity(raw_spans.len());
    for (start, end, val) in raw_spans {
        if let Some((_, prev_end, prev_val)) = merged.last_mut() {
            if *prev_end <= start && code[*prev_end..start].trim() == "+" {
                prev_val.push_str(&val);
                *prev_end = end;
                continue;
            }
        }
        merged.push((start, end, val));
    }
    merged.into_iter().map(|(s, _, v)| (s, v)).collect()
}

/// 判断 Clash / Mihomo 规则尾部可选标志（`no-resolve` / `src`），用于从右剥离目标策略前的清理
#[inline]
fn is_clash_rule_tail_flag(seg: &str) -> bool {
    seg.eq_ignore_ascii_case("no-resolve") || seg.eq_ignore_ascii_case("src")
}

/// 从非 `MATCH` 规则的 `rest`（首逗号后内容）右侧剥离可选尾部标志后，用 `rsplit_once(',')` 拆出 `(payload, target)`：
/// 彻底根治 `DOMAIN-REGEX` 中含 `,REJECT` 或 `{1,3}` 量词逗号导致的前向截断绕过。
fn split_rule_payload_and_target(rest: &str) -> Option<(&str, &str)> {
    let mut cur = rest.trim();
    while let Some((left, right)) = cur.rsplit_once(',') {
        if is_clash_rule_tail_flag(right.trim()) && left.contains(',') {
            cur = left.trim();
        } else {
            break;
        }
    }
    let (payload_raw, target_raw) = cur.rsplit_once(',')?;
    let (payload, target) = (payload_raw.trim(), target_raw.trim());
    if payload.is_empty()
        || target.is_empty()
        || target.eq_ignore_ascii_case("REJECT")
        || target.eq_ignore_ascii_case("REJECT-DROP")
    {
        return None;
    }
    Some((payload, target))
}

/// 判断字符串是否为带 `${...}` 插值的动态 Clash 规则模板（Fail-Closed 拦截绕过）
fn is_dynamic_clash_rule_template(lit: &str) -> bool {
    if !lit.contains("${") {
        return false;
    }
    let upper = lit.trim_start().to_ascii_uppercase();
    if upper.starts_with("DOMAIN-") || upper.starts_with("PROCESS-") {
        return true;
    }
    const RULE_PREFIXES: &[&str] = &[
        "DOMAIN",
        "GEOSITE",
        "RULE-SET",
        "NETWORK",
        "DST-PORT",
        "PROCESS",
        "AND",
        "OR",
        "NOT",
        "MATCH",
    ];
    RULE_PREFIXES.iter().any(|kw| {
        upper
            .strip_prefix(kw)
            .is_some_and(|rest| rest.trim_start().starts_with(','))
    })
}

/// 解析非 `REJECT`/`REJECT-DROP` 放行规则的 `(类型, 参数)`（从右剥离目标策略，与 `quic_audit` 规则集 1:1 对齐）
fn parse_non_reject_allow_rule(rule: &str) -> Option<(&'static str, String)> {
    let trimmed = rule.trim();
    let (head, rest) = trimmed.split_once(',')?;
    let head = head.trim();
    if head.eq_ignore_ascii_case("MATCH") {
        let target = rest.split(',').next().unwrap_or("").trim();
        if target.is_empty()
            || target.eq_ignore_ascii_case("REJECT")
            || target.eq_ignore_ascii_case("REJECT-DROP")
        {
            return None;
        }
        return Some(("MATCH", String::new()));
    }
    let (payload, _target) = split_rule_payload_and_target(rest)?;
    if head.eq_ignore_ascii_case("AND")
        || head.eq_ignore_ascii_case("OR")
        || head.eq_ignore_ascii_case("NOT")
    {
        if !payload.contains('(') {
            return None;
        }
        let kind = if head.eq_ignore_ascii_case("AND") {
            "AND"
        } else if head.eq_ignore_ascii_case("OR") {
            "OR"
        } else {
            "NOT"
        };
        return Some((kind, payload.to_string()));
    }
    if head.eq_ignore_ascii_case("DOMAIN-REGEX") {
        return Some(("DOMAIN-REGEX", payload.to_string()));
    }
    let kind = if head.eq_ignore_ascii_case("DOMAIN-SUFFIX") {
        "DOMAIN-SUFFIX"
    } else if head.eq_ignore_ascii_case("DOMAIN") {
        "DOMAIN"
    } else if head.eq_ignore_ascii_case("DOMAIN-KEYWORD") {
        "DOMAIN-KEYWORD"
    } else if head.eq_ignore_ascii_case("DOMAIN-WILDCARD") {
        "DOMAIN-WILDCARD"
    } else if head.eq_ignore_ascii_case("DOMAIN-SET") {
        "DOMAIN-SET"
    } else if head.eq_ignore_ascii_case("GEOSITE") {
        "GEOSITE"
    } else if head.eq_ignore_ascii_case("RULE-SET") {
        "RULE-SET"
    } else if head.eq_ignore_ascii_case("NETWORK") {
        "NETWORK"
    } else if head.eq_ignore_ascii_case("DST-PORT") {
        "DST-PORT"
    } else if head.eq_ignore_ascii_case("PROCESS-NAME") || head.eq_ignore_ascii_case("PROCESS") {
        "PROCESS-NAME"
    } else if head.eq_ignore_ascii_case("PROCESS-NAME-REGEX") {
        "PROCESS-NAME-REGEX"
    } else if head.eq_ignore_ascii_case("PROCESS-PATH") {
        "PROCESS-PATH"
    } else if head.eq_ignore_ascii_case("PROCESS-PATH-REGEX") {
        "PROCESS-PATH-REGEX"
    } else if head.eq_ignore_ascii_case("GEOIP") {
        "GEOIP"
    } else if head.eq_ignore_ascii_case("IP-CIDR") {
        "IP-CIDR"
    } else if head.eq_ignore_ascii_case("IP-CIDR6") {
        "IP-CIDR6"
    } else {
        return None;
    };
    Some((kind, payload.to_ascii_lowercase()))
}

fn geosite_or_ruleset_covers_google_agy(kind: &str, val: &str, dom_low: &str) -> bool {
    if kind == "GEOSITE" {
        crate::mihomo::quic_audit::geosite_may_hijack_quic_domain(val)
    } else {
        crate::mihomo::quic_audit::ruleset_may_hijack_quic_domain(val, dom_low)
            || crate::mihomo::quic_audit::geosite_may_hijack_quic_domain(val)
            || val.contains("agy")
            || val.contains("antigravity")
    }
}

/// 检查 `AND` 放行表达式是否可能先于目标 AGY QUIC (UDP 443) 规则命中同一流量（统一复用 `quic_audit` 单一真源，杜绝端口区间/嵌套 `AND`/`OR`/`NOT`/正则绕过）
fn and_allow_expr_can_preempt_quic(expr: &str, dom_low: Option<&str>, proc_low: Option<&str>) -> bool {
    use crate::mihomo::quic_audit::{
        and_allow_rule_may_hijack_domain_quic, dst_port_clause_excludes_443,
        extract_and_top_level_clauses, geoip_may_hijack_overseas_quic,
        ip_cidr_is_private_or_loopback, split_and_clause_type_arg,
    };
    if let Some(dom) = dom_low {
        return and_allow_rule_may_hijack_domain_quic(expr, dom, &normalize_clash_rule_compact(dom));
    }
    let Some(p) = proc_low else { return false; };
    let Some(clauses) = extract_and_top_level_clauses(expr) else { return true; };
    let (mut explicit_non_udp, mut explicit_non_443, mut non_target_proc) = (false, false, false);
    let (mut matched_proc, mut has_nested, mut has_specific) = (false, false, false);
    let target_proc = normalize_clash_rule_compact(p);
    for c in &clauses {
        let Some((rtype, arg)) = split_and_clause_type_arg(c) else {
            has_nested = true;
            continue;
        };
        match rtype.as_str() {
            "network" if arg == "tcp" => explicit_non_udp = true,
            "dstport" if dst_port_clause_excludes_443(&arg) => explicit_non_443 = true,
            "geoip" if !geoip_may_hijack_overseas_quic(&arg) => return false,
            "ipcidr" | "ipcidr6" if ip_cidr_is_private_or_loopback(&arg) => return false,
            "processname" | "process" => {
                has_specific = true;
                if normalize_clash_rule_compact(&arg) == target_proc {
                    matched_proc = true;
                } else {
                    non_target_proc = true;
                }
            }
            "processnameregex" | "processpath" | "processpathregex" => {
                has_specific = true;
                matched_proc = true;
            }
            "and" | "or" | "not" => has_nested = true,
            "domain" | "domainsuffix" | "domainkeyword" | "domainwildcard" | "domainregex"
            | "domainset" | "geosite" | "ruleset" => has_specific = true,
            _ => {}
        }
    }
    if explicit_non_udp || explicit_non_443 || non_target_proc {
        return false;
    }
    matched_proc || has_nested || !has_specific
}

/// 判断单条前置放行规则是否可能抢占指定域名型 AGY QUIC 规则（与 `quic_audit::has_ordered_domain_quic_reject` 100% 同源）
fn allow_rule_preempts_domain_quic(kind: &str, val: &str, dom_low: &str, dot_dom: &str) -> bool {
    use crate::mihomo::quic_audit::{
        dst_port_clause_excludes_443, geoip_may_hijack_overseas_quic, ip_cidr_is_catch_all,
        is_agy_or_gemini_process,
    };
    match kind {
        "DOMAIN-SUFFIX" => val == dom_low || dom_low.ends_with(&format!(".{val}")),
        "DOMAIN" => val == dom_low || val.ends_with(dot_dom),
        "DOMAIN-KEYWORD" => !val.is_empty() && dom_low.contains(val),
        "DOMAIN-WILDCARD" => crate::mihomo::match_domain_wildcard(val, dom_low),
        "DOMAIN-REGEX" => regex::RegexBuilder::new(val)
            .case_insensitive(true)
            .size_limit(1 << 20)
            .build()
            .map(|re| re.is_match(dom_low))
            .unwrap_or(true),
        "GEOSITE" | "RULE-SET" => geosite_or_ruleset_covers_google_agy(kind, val, dom_low),
        "NETWORK" => val != "tcp",
        "DST-PORT" => !dst_port_clause_excludes_443(val),
        "PROCESS-NAME" => is_agy_or_gemini_process(val),
        "GEOIP" => geoip_may_hijack_overseas_quic(val),
        "IP-CIDR" | "IP-CIDR6" => ip_cidr_is_catch_all(val),
        "AND" => and_allow_expr_can_preempt_quic(val, Some(dom_low), None),
        "OR" | "NOT" | "PROCESS-NAME-REGEX" | "PROCESS-PATH" | "PROCESS-PATH-REGEX"
        | "DOMAIN-SET" => true,
        _ => false,
    }
}

/// 判断单条前置放行规则是否可能抢占指定进程型 AGY QUIC 规则
fn allow_rule_preempts_process_quic(kind: &str, val: &str, proc_low: &str) -> bool {
    use crate::mihomo::quic_audit::{
        dst_port_clause_excludes_443, geoip_may_hijack_overseas_quic, ip_cidr_is_catch_all,
    };
    match kind {
        "PROCESS-NAME" => val == proc_low,
        "NETWORK" => val != "tcp",
        "DST-PORT" => !dst_port_clause_excludes_443(val),
        "GEOIP" => geoip_may_hijack_overseas_quic(val),
        "IP-CIDR" | "IP-CIDR6" => ip_cidr_is_catch_all(val),
        "AND" => and_allow_expr_can_preempt_quic(val, None, Some(proc_low)),
        "OR" | "NOT" | "PROCESS-NAME-REGEX" | "PROCESS-PATH" | "PROCESS-PATH-REGEX" => true,
        _ => false,
    }
}

/// 强化版 AGY QUIC 脚本文本漂移检测：
/// 1) 先词法安全剥除注释（保留字符串/正则/模板与 `}` 后除法）；
/// 2) 校验 `AGY_QUIC_REJECT_RULES` 全部以真实 JS 字符串形式存在；
/// 3) Fail-Closed 拦截任意置前的动态模板插值规则（含 `${...}`）；
/// 4) 与 `quic_audit` 同源校验每条 AGY QUIC 规则顺位严格早于可能抢占它的放行规则。
pub(crate) fn detect_agy_quic_script_drift(script_raw: &str) -> Option<&'static str> {
    let code = strip_js_comments_safe(script_raw);
    let literals = extract_js_string_literals(&code);

    for &expected in AGY_QUIC_REJECT_RULES {
        let expected_key = rule_dedup_key(expected);
        let Some((quic_pos, _)) = literals.iter().find(|(_, lit)| rule_dedup_key(lit) == expected_key) else {
            return Some(if expected.contains("cloudcode-pa.googleapis.com") {
                "AGY QUIC 禁流(cloudcode-pa.googleapis.com UDP 443)"
            } else {
                "AGY QUIC 禁流规则不完整(Google/AGY UDP 443)"
            });
        };
        if literals
            .iter()
            .any(|(pos, lit)| *pos < *quic_pos && is_dynamic_clash_rule_template(lit))
        {
            return Some("AGY QUIC 禁流规则前存在动态模板放行规则（需移除模板插值或后移至 QUIC 禁流之后）");
        }
        if literals.iter().any(|(pos, lit)| {
            *pos < *quic_pos && parse_non_reject_allow_rule(lit).is_some_and(|(k, _)| k == "MATCH")
        }) {
            return Some("AGY QUIC 禁流规则顺位倒置（需置于 MATCH 兜底规则之前）");
        }
        if let Some(dom) = expected.split("(DOMAIN-SUFFIX,").nth(1).and_then(|s| s.split(')').next()) {
            let dom_low = dom.to_ascii_lowercase();
            let dot_dom = format!(".{dom_low}");
            let allow_before = literals.iter().any(|(pos, lit)| {
                *pos < *quic_pos
                    && parse_non_reject_allow_rule(lit)
                        .is_some_and(|(k, v)| allow_rule_preempts_domain_quic(k, &v, &dom_low, &dot_dom))
            });
            if allow_before {
                return Some("AGY QUIC 禁流规则顺位倒置（需置于 DOMAIN / DOMAIN-SUFFIX / GEOSITE / RULE-SET / AND 放行规则之前）");
            }
        } else if let Some(proc_name) = expected.split("(PROCESS-NAME,").nth(1).and_then(|s| s.split(')').next()) {
            let proc_low = proc_name.to_ascii_lowercase();
            let allow_before = literals.iter().any(|(pos, lit)| {
                *pos < *quic_pos
                    && parse_non_reject_allow_rule(lit)
                        .is_some_and(|(k, v)| allow_rule_preempts_process_quic(k, &v, &proc_low))
            });
            if allow_before {
                return Some("AGY QUIC 禁流规则顺位倒置（需置于 PROCESS-NAME / AND 放行规则之前）");
            }
        }
    }
    None
}

#[cfg(test)]
#[path = "agy_quic_rules_tests.rs"]
mod tests;

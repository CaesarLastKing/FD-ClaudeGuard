/**
 * diag-worker 词法级与结构化敏感信息脱敏模块
 *
 * 独立拆出以控制 index.js 体积（<= 600 行），同时保持全量纯函数可单测与零 ReDoS 线性复杂度。
 */

/** 安全元数据键白名单（仅对布尔/数值标量放行，避免误杀 install_id_hash、token_count 等） */
export const SAFE_META_KEY_RE =
  /^(?:install_id_hash|unique_org_hash_count)$|(?:^|_)(?:count|len|length|size|exists|enabled|configured|present)$|^(?:has|is)_/;

/** 结构化 JSON 敏感键名正则（不区分大小写，覆盖驼峰/下划线/短横线形态及词尾数字后缀；短词根 auth/session/sid 锚定键尾防误杀 *AuthLog/*AuthStatus） */
export const SENSITIVE_KEY_RE =
  /(?:^|_)(?:password|passwd|pwd|passphrase|pass|secret|token|cookie|cookies|authorization|apikey|api_key|anthropic_key|openai_key|claude_key|access_key|accesskey|private_key|privatekey|priv_key|secret_key|secretkey|signing_key|master_key|encryption_key|session_key|sessionkey|session_id|sessionid|jwt|pat|credential|credentials|cf_clearance|cf_bm|auth_str|auth_header|bearer|email|sub_?url|subscription|proxy_?url|webhook|dsn)(?:$|\d+|_)|(?:^|_)(?:auth|session|sid)(?:$|\d+)/;

/** 判断 JSON 对象属性键是否属于敏感凭据键（仅对布尔/数值标量放行 SAFE_META_KEY_RE，字符串/对象/数组仍强制按 SENSITIVE_KEY_RE 脱敏） */
export function isSensitiveJsonKey(key, val) {
  const norm = String(key || "")
    .replace(/([A-Z]+)([A-Z][a-z])/g, "$1_$2")
    .replace(/([a-z0-9])([A-Z])/g, "$1_$2")
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "_")
    .replace(/^_|_$/g, "");
  if (!norm) return false;
  if ((typeof val === "boolean" || typeof val === "number") && SAFE_META_KEY_RE.test(norm)) return false;
  if (norm === "install_id_hash") return false;
  return SENSITIVE_KEY_RE.test(norm);
}

/** 安全将外部 JSON 标量值转为字符串（仅接受 string/number/boolean，彻底避免无原型对象 Object.create(null) 触发 String() TypeError 500） */
export function safeScalarStr(val, fallback = "") {
  if (typeof val === "string") return val;
  if (typeof val === "number" && Number.isFinite(val)) return String(val);
  if (typeof val === "boolean") return String(val);
  return fallback;
}

/**
 * 词法级单遍 O(N) 线性扫描脱敏敏感 HTTP Header（无回溯零 ReDoS）：
 * - 支持键名与冒号之间存在空白（如 `cookie : a=1; custom_sid=secret`）；
 * - 引号内严格计算紧邻引号前连续反斜杠数量 `bs`：
 *   - 非转义引号开启时：`bs % 2 === 1` 为被转义引号、`bs % 2 === 0`（含 `\\"`、`\\\\"`）为真实闭合引号；
 *   - 单层转义引号开启（`\"`）时：`bs % 4 === 1`（`\"`、`\\\\\"`）为真实闭合引号，`bs % 4 === 3`（`\\\"`）为内部转义引号；
 * - 裸 HTTP Header（键名未带引号）在闭合引号后同行若存在 `;` 或 `,` 续段，一并脱敏至行尾，防 `Set-Cookie: "foo=bar\\"; sid=leak` 残留泄露。
 */
export function scrubSensitiveHeaders(text) {
  if (!/(?:cookie|authorization)/i.test(text)) return text;
  const keyRe = /(?:set-cookie|cookie|proxy-authorization|authorization)[ \t]*(\\?["'])?[ \t]*:[ \t]*/gi;
  let out = "", pos = 0, m;
  while ((m = keyRe.exec(text)) !== null) {
    if (m.index > 0 && /[A-Za-z0-9_-]/.test(text[m.index - 1])) continue;
    const keyQuoted = Boolean(m[1]);
    const valStart = m.index + m[0].length;
    if (valStart >= text.length) break;
    const ch = text[valStart];
    if (ch === "\r" || ch === "\n") continue;
    const esc = ch === "\\" && (text[valStart + 1] === '"' || text[valStart + 1] === "'");
    if (esc || ch === '"' || ch === "'") {
      const q = esc ? text[valStart + 1] : ch;
      const cStart = valStart + (esc ? 2 : 1);
      let i = cStart, closed = false, closeEnd = cStart, contentEnd = cStart;
      while (i < text.length && text[i] !== "\r" && text[i] !== "\n") {
        if (text[i] === "\\") {
          let bs = 0;
          while (i + bs < text.length && text[i + bs] === "\\") bs++;
          if (text[i + bs] === q) {
            const isRealClose = esc ? bs % 4 === 1 : bs % 2 === 0;
            if (isRealClose) {
              closed = true;
              contentEnd = esc ? i + bs - 1 : i + bs;
              closeEnd = i + bs + 1;
              break;
            }
            i += bs + 1;
            continue;
          }
          i += bs;
          continue;
        }
        if (!esc && text[i] === q) {
          closed = true;
          contentEnd = i;
          closeEnd = i + 1;
          break;
        }
        i++;
      }
      if (!closed) contentEnd = i;
      if (closed && !keyQuoted) {
        let rest = closeEnd;
        while (rest < text.length && (text[rest] === " " || text[rest] === "\t")) rest++;
        if (rest < text.length && (text[rest] === ";" || text[rest] === ",")) {
          let lineEnd = rest;
          while (lineEnd < text.length && text[lineEnd] !== "\r" && text[lineEnd] !== "\n") lineEnd++;
          out += text.slice(pos, valStart) + "<REDACTED:HEADER>";
          pos = lineEnd;
          keyRe.lastIndex = pos;
          continue;
        }
      }
      out +=
        text.slice(pos, cStart) +
        (contentEnd > cStart ? "<REDACTED:HEADER>" : "") +
        (closed ? (esc ? `\\${q}` : q) : "");
      pos = closed ? closeEnd : i;
    } else {
      let i = valStart;
      while (i < text.length && text[i] !== "\r" && text[i] !== "\n") i++;
      out += text.slice(pos, valStart) + "<REDACTED:HEADER>";
      pos = i;
    }
    keyRe.lastIndex = pos;
  }
  return pos === 0 ? text : out + text.slice(pos);
}

/** 校验 4 段十进制 IPv4 是否合法（每段 0-255） */
function isValidIpv4Parts(a, b, c, d) {
  return Number(a) <= 255 && Number(b) <= 255 && Number(c) <= 255 && Number(d) <= 255;
}

/** 校验候选 IPv6 字面量是否合法且需要脱敏（跳过 ::1 / 未指定 :: / 时间戳 / 纯字母符号） */
function shouldRedactIpv6Candidate(raw) {
  const pct = raw.indexOf("%");
  const base = pct >= 0 ? raw.slice(0, pct) : raw;
  if (!base.includes(":") || base.includes(":::")) return false;
  const lower = base.toLowerCase();
  if (lower === "::1" || lower === "::" || lower === "0:0:0:0:0:0:0:1" || lower === "0:0:0:0:0:0:0:0") {
    return false;
  }
  const dcParts = base.split("::");
  if (dcParts.length > 2) return false;
  const hasCompression = dcParts.length === 2;
  const left = dcParts[0] === "" ? [] : dcParts[0].split(":");
  const right = hasCompression && dcParts[1] !== "" ? dcParts[1].split(":") : [];
  // 排除单冒号首尾异常形态（如 :1::2 或 1::2:）
  if (left.some((g) => g === "") || right.some((g) => g === "")) return false;
  const groups = [...left, ...right];
  let hasEmbeddedV4 = false;
  if (groups.length > 0 && groups[groups.length - 1].includes(".")) {
    const tail = groups.pop();
    const v4 = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(tail);
    if (!v4 || !isValidIpv4Parts(v4[1], v4[2], v4[3], v4[4])) return false;
    hasEmbeddedV4 = true;
  }
  if (!groups.every((g) => /^[0-9A-Fa-f]{1,4}$/.test(g))) return false;
  const totalSlots = groups.length + (hasEmbeddedV4 ? 2 : 0);
  if (hasCompression) {
    if (totalSlots < 1 || totalSlots > 7) return false;
    // 防纯英文双冒号标识符（如 dead::beef）误杀：仅 2 组且无嵌入 IPv4 时要求至少含数字
    if (!hasEmbeddedV4 && groups.length <= 2 && !/[0-9]/.test(base)) return false;
  } else if (totalSlots !== 8) {
    return false;
  }
  return true;
}

/** 服务端兜底遮盖文本中的 IPv4 与 IPv6 地址（保留回环 127.0.0.1/0.0.0.0/::1、版本号与 ISO 时间戳） */
export function scrubSensitiveIps(text) {
  let out = text;
  if (out.includes(":")) {
    out = out.replace(
      /(^|[^0-9A-Za-z:])((?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}(?:\.\d{1,3}\.\d{1,3}\.\d{1,3})?(?:%[A-Za-z0-9_.-]{1,16})?)(?![0-9A-Za-z:])/g,
      (full, pre, cand) => (shouldRedactIpv6Candidate(cand) ? `${pre}<REDACTED:IP>` : full)
    );
  }
  if (out.includes(".")) {
    out = out.replace(
      /(^|[^0-9A-Za-z.])(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?![0-9A-Za-z.])/g,
      (full, pre, a, b, c, d) => {
        if (!isValidIpv4Parts(a, b, c, d)) return full;
        const ip = `${a}.${b}.${c}.${d}`;
        if (ip === "127.0.0.1" || ip === "0.0.0.0") return full;
        return `${pre}<REDACTED:IP>`;
      }
    );
  }
  return out;
}

/** 服务端兜底二次脱敏（词法级 Header 扫描 + 零回溯线性正则；覆盖 sk-proj/sk-svcacct/sk-ant、敏感词根、URL 编码 Bearer/Basic、IPv4/IPv6 与跨平台用户目录） */
export function scrubSensitiveText(raw) {
  let out = scrubSensitiveHeaders(
    safeScalarStr(raw, "")
      .replace(/(?:sk-proj-[A-Za-z0-9_-]{16,}|sk-svcacct-[A-Za-z0-9_-]{16,}|sk-ant-[A-Za-z0-9_-]{8,})/g, "<REDACTED:SK>")
      .replace(/(^|[^A-Za-z0-9-]|%[0-9A-Fa-f]{2})(sk-[a-zA-Z0-9_-]{16,})/g, "$1<REDACTED:SK>")
      .replace(/(^|[^A-Za-z0-9])(?:ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|AIza[0-9A-Za-z_-]{25,}|AKIA[0-9A-Z]{16}|xox[baprs]-[0-9A-Za-z-]{10,})/g, "$1<REDACTED:SECRET>")
      .replace(/(^|[^A-Za-z0-9])(Bearer|Basic)(?:\s+|%20|\+)(?:[A-Za-z0-9._~+/=-]|%[0-9A-Fa-f]{2}){8,}/gi, "$1$2 <REDACTED:TOKEN>")
      .replace(/(^|[^A-Za-z0-9-]|%[0-9A-Fa-f]{2})(eyJ[a-zA-Z0-9_-]{10,}\.[a-zA-Z0-9_-]{6,}(?:\.[a-zA-Z0-9_-]{4,})?)/g, "$1<REDACTED:JWT>")
      .replace(/((?:[?&]|%3[fF]|%26)(?:[A-Za-z0-9_-]{0,32}[_-])?(?:access_token|id_token|refresh_token|api_key|apikey|sub_token|sessionkey|session_id|access_key|private_key|credential|token|key|secret|auth|password|passwd|pass|pwd)(?:=|%3[dD]))(?:[^%&\s"'}#\\]|%[^2\s"'}#\\&]|%2[^36\s"'}#\\&])+/gi, "$1<REDACTED:PARAM>")
  )
    .replace(/((?:^|[^A-Za-z0-9_-])(?:[A-Za-z0-9_-]{0,32}[_-])?(?:anthropic[_-]?key|openai[_-]?key|claude[_-]?key|sessionKey|session[_-]?key|session[_-]?id|cf_clearance|__cf_bm|access[_-]?token|refresh[_-]?token|id[_-]?token|auth[_-]?token|api[_-]?key|apikey|access[_-]?key|private[_-]?key|secret[_-]?key|password|passwd|pwd|pass|secret|credential|uuid|auth[_-]?str|auth|token|cookie|jwt|session|sid|pat)\d*\\?["']?\s*[:=]\s*\\?["']?)(?!<REDACTED:[A-Z]+>)([^"'\s,;}\\]+)/gi, "$1<REDACTED:KV>")
    .replace(/[A-Za-z]:\\\\Users\\\\[^\\/\r\n"'}]+/gi, "<USER_HOME>")
    .replace(/[A-Za-z]:\\Users\\[^\\/\r\n"'}]+/gi, "<USER_HOME>")
    .replace(/[A-Za-z]:\/Users\/[^\\/\r\n"'}]+/gi, "<USER_HOME>")
    .replace(/(\/(?:home|Users)\/)[^/\s"'},;()[\]]+/g, "$1<USER_HOME>");
  // 先做 O(N) 字面量子串短路，再用有界无 `%` 字符类线性匹配邮箱，彻底杜绝 512KB 无 `@` 文本触发 ReDoS 拒绝服务
  if (out.includes("@") || /%40/i.test(out)) {
    out = out.replace(
      /(^|[^A-Za-z0-9._+*-])([A-Za-z0-9._+*-]{1,64}(?:@|%40)[A-Za-z0-9.-]{1,253}\.[A-Za-z]{2,24})/gi,
      (_full, pre, addr) => pre + (addr.includes("***") ? addr : "<REDACTED:EMAIL>")
    );
  }
  return scrubSensitiveIps(out);
}

/** 递归对已解析 JSON 对象树执行深度脱敏（在 JSON.parse 之后运行，封堵敏感键明文值、\uXXXX 转义与超深嵌套逃逸） */
export function scrubSensitiveValue(val, depth = 0) {
  if (depth > 32) return "[TRUNCATED_DEPTH]";
  if (typeof val === "string") return scrubSensitiveText(val);
  if (Array.isArray(val)) return val.map((item) => scrubSensitiveValue(item, depth + 1));
  if (val && typeof val === "object") {
    const out = Object.create(null);
    for (const [k, v] of Object.entries(val)) {
      if (k === "__proto__" || k === "constructor" || k === "prototype") continue;
      out[scrubSensitiveText(k)] = isSensitiveJsonKey(k, v) ? "[REDACTED]" : scrubSensitiveValue(v, depth + 1);
    }
    return out;
  }
  return val;
}

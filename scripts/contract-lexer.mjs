/**
 * FD Claude Guard 静态契约词法扫描与安全校验原语（被 scripts/check-contracts.mjs 与负例证伪单测共同引用）
 *
 * 设计原则：
 * 1. 单一词法步进原语 `skipRustLiteralAt` 完整覆盖 Rust 字符串/原始串（r/br/cr）、转义字符字面量（含 '\''、'\u{...}'）与生命周期；
 * 2. 所有花括号块提取严格 Fail-Closed（失衡返回 null，绝不静默吞噬后续函数）；
 * 3. `stripRustTests` 先剥离注释再按块移除 `#[cfg(test)] mod`，绝不因注释或中部测试声明截断后续生产代码。
 */

/**
 * 若 `src[i]` 位于 Rust 字符串字面量（"...", b"...", c"...", r#"..."#, br#"..."#, cr#"..."#）
 * 或字符/字节字面量（'a', '\'', b'a', b'\x7f', '\u{1F600}'）起点，返回消费后的下一个下标；否则返回 -1。
 */
export function skipRustLiteralAt(src, i) {
  const n = src.length;
  const ch = src[i];
  const next = i + 1 < n ? src[i + 1] : "";
  const prevIsIdent = i > 0 && /[A-Za-z0-9_]/.test(src[i - 1]);

  // 1. 原始字符串：r"..." / r#"..."# / br#"..."# / cr#"..."#
  if (
    !prevIsIdent &&
    (ch === "r" || ((ch === "b" || ch === "c") && next === "r"))
  ) {
    let j = ch === "r" ? i + 1 : i + 2;
    let hashes = 0;
    while (j < n && src[j] === "#") {
      hashes++;
      j++;
    }
    if (j < n && src[j] === '"') {
      j++;
      while (j < n) {
        if (src[j] === '"') {
          let h = 0;
          while (h < hashes && j + 1 + h < n && src[j + 1 + h] === "#") h++;
          if (h === hashes) {
            return j + 1 + hashes;
          }
        }
        j++;
      }
      return n;
    }
  }

  // 2. 普通字符串 / 字节串 / C 字符串："..." / b"..." / c"..."
  if (ch === '"' || (!prevIsIdent && (ch === "b" || ch === "c") && next === '"')) {
    let j = ch === '"' ? i + 1 : i + 2;
    while (j < n) {
      if (src[j] === "\\") {
        j += 2;
        continue;
      }
      if (src[j] === '"') {
        return j + 1;
      }
      j++;
    }
    return n;
  }

  // 3. 字符字面量与字节字符字面量：'...' / b'...'（严格区分 'static / 'a 生命周期与标签）
  const isByteChar = !prevIsIdent && ch === "b" && next === "'";
  if (ch === "'" || isByteChar) {
    const q = isByteChar ? i + 1 : i;
    if (q + 1 >= n) return -1;
    if (src[q + 1] === "\\") {
      // 转义字符字面量：必须先无条件消费转义前缀 "\" 和被转义的第一个字符（如 '\'' 中的 '）
      let j = q + 3;
      while (j < n && src[j] !== "'" && src[j] !== "\n") j++;
      if (j < n && src[j] === "'") return j + 1;
      return -1;
    }
    const cp = src.codePointAt(q + 1);
    if (cp === undefined || cp === 0x0a /* \n */ || cp === 0x27 /* ' */) {
      return -1;
    }
    const charLen = cp > 0xffff ? 2 : 1;
    if (q + 1 + charLen < n && src[q + 1 + charLen] === "'") {
      return q + 2 + charLen;
    }
    return -1;
  }

  return -1;
}

// 词法感知剥离 Rust 行注释（//）与嵌套块注释，保留换行以维持准确行号
export function stripRustCommentsLexical(src) {
  let out = "";
  const n = src.length;
  let i = 0;
  while (i < n) {
    const ch = src[i];
    const next = i + 1 < n ? src[i + 1] : "";
    if (ch === "/" && next === "/") {
      i += 2;
      while (i < n && src[i] !== "\n") i++;
      continue;
    }
    if (ch === "/" && next === "*") {
      i += 2;
      let depth = 1;
      while (i < n && depth > 0) {
        if (src[i] === "/" && src[i + 1] === "*") {
          depth++;
          i += 2;
        } else if (src[i] === "*" && src[i + 1] === "/") {
          depth--;
          i += 2;
        } else {
          if (src[i] === "\n") out += "\n";
          i++;
        }
      }
      out += " ";
      continue;
    }
    const litEnd = skipRustLiteralAt(src, i);
    if (litEnd !== -1) {
      out += src.slice(i, litEnd);
      i = litEnd;
      continue;
    }
    out += ch;
    i++;
  }
  return out;
}

/**
 * 从已剥离注释的 Rust 源码的 `openBraceIdx`（必须是 `{`）起精确提取配对花括号块。
 * 严格 Fail-Closed：若未匹配到闭合 `}`，返回 `null`（绝不返回文件末尾导致跨函数吞噬）。
 */
export function extractRustBraceBlock(srcNoComments, openBraceIdx) {
  if (openBraceIdx < 0 || openBraceIdx >= srcNoComments.length || srcNoComments[openBraceIdx] !== "{") {
    return null;
  }
  const n = srcNoComments.length;
  let depth = 0;
  let i = openBraceIdx;
  while (i < n) {
    const litEnd = skipRustLiteralAt(srcNoComments, i);
    if (litEnd !== -1) {
      i = litEnd;
      continue;
    }
    const ch = srcNoComments[i];
    if (ch === "{") {
      depth++;
    } else if (ch === "}") {
      depth--;
      if (depth === 0) {
        return {
          body: srcNoComments.slice(openBraceIdx + 1, i),
          endIdx: i,
        };
      }
    }
    i++;
  }
  return null;
}

/**
 * 将已剥离注释的 Rust 源码中的所有字符串与字符字面量内容掩码为空格（严格保持字符长度与换行不变），
 * 供锚点/关键字/函数签名扫描使用，彻底杜绝字符串字面量内伪造 `#[cfg(test)] mod`、函数签名或安全守卫调用逃逸。
 */
export function maskRustStrings(srcNoComments) {
  const n = srcNoComments.length;
  let out = "";
  let i = 0;
  while (i < n) {
    const litEnd = skipRustLiteralAt(srcNoComments, i);
    if (litEnd !== -1) {
      out += srcNoComments.slice(i, litEnd).replace(/[^\n]/g, " ");
      i = litEnd;
      continue;
    }
    out += srcNoComments[i];
    i++;
  }
  return out;
}

/**
 * 精准剔除 Rust 文件中的注释与全部 `#[cfg(test)] mod ... { ... }` / `#[cfg(test)] mod ...;` 测试段，
 * 保留所有后续生产代码与原始行号，杜绝注释、字符串字面量或文件中部测试模块误截断生产代码。
 */
export function stripRustTestsAndComments(rawSrc) {
  const noComments = stripRustCommentsLexical(rawSrc);
  const masked = maskRustStrings(noComments);
  const re =
    /#\[\s*cfg\s*\(\s*test\s*\)\s*\](?:\s*#\[[^\]]*\])*\s*(?:pub(?:\s*\([^)]*\))?\s+)?mod\s+[A-Za-z_][A-Za-z0-9_]*\s*([;{])/g;
  let out = "";
  let cursor = 0;
  let m;
  while ((m = re.exec(masked)) !== null) {
    const start = m.index;
    if (start < cursor) continue;
    out += noComments.slice(cursor, start);
    const delim = m[1];
    const delimIdx = start + m[0].length - 1;
    let endExclusive = delimIdx + 1;
    if (delim === "{") {
      const blk = extractRustBraceBlock(noComments, delimIdx);
      if (!blk) {
        throw new Error(`#[cfg(test)] mod 块在偏移 ${start} 处花括号未闭合`);
      }
      endExclusive = blk.endIdx + 1;
    }
    // 用等量换行占位，保持生产代码后续行号 100% 不偏移
    const removed = noComments.slice(start, endExclusive);
    out += removed.replace(/[^\n]/g, " ");
    cursor = endExclusive;
    re.lastIndex = endExclusive;
  }
  out += noComments.slice(cursor);
  return out;
}

/**
 * 按函数名在已剥离注释的 Rust 源码中精确提取目标函数体（含参数/泛型/where 子句跨行跳过）。
 * 在字符串掩码副本上匹配签名，彻底杜绝前置字符串伪造函数劫持提取；若找不到函数或花括号失衡，返回 `null`（Fail-Closed）。
 */
export function extractRustFnBodyByName(srcNoComments, fnName, requireTauriCommand = false) {
  const masked = maskRustStrings(srcNoComments);
  const escaped = fnName.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const prefix = requireTauriCommand
    ? `#\\[tauri::command(?:\\([^)]*\\))?\\](?:\\s*#\\[[^\\]]*\\])*\\s*`
    : ``;
  const re = new RegExp(
    `${prefix}(?:pub(?:\\s*\\([^)]*\\))?\\s+)?(?:async\\s+)?fn\\s+${escaped}\\b`,
    "g"
  );
  const n = srcNoComments.length;
  let m;
  while ((m = re.exec(masked)) !== null) {
    let i = m.index + m[0].length;

    // 1. 跳过可选泛型 <...> 并定位参数列表 '('
    let angleDepth = 0;
    let aborted = false;
    while (i < n) {
      const litEnd = skipRustLiteralAt(srcNoComments, i);
      if (litEnd !== -1) {
        i = litEnd;
        continue;
      }
      const ch = srcNoComments[i];
      if (ch === "<") angleDepth++;
      else if (ch === ">" && angleDepth > 0) angleDepth--;
      else if (ch === "(" && angleDepth === 0) break;
      else if (ch === ";" && angleDepth === 0) {
        aborted = true;
        break;
      }
      i++;
    }
    if (aborted || i >= n || srcNoComments[i] !== "(") continue;

    // 2. 配对参数列表 (...)
    let parenDepth = 0;
    while (i < n) {
      const litEnd = skipRustLiteralAt(srcNoComments, i);
      if (litEnd !== -1) {
        i = litEnd;
        continue;
      }
      const ch = srcNoComments[i];
      if (ch === "(") parenDepth++;
      else if (ch === ")") {
        parenDepth--;
        if (parenDepth === 0) {
          i++;
          break;
        }
      }
      i++;
    }
    if (parenDepth !== 0) return null;

    // 3. 越过返回类型与 where 子句，定位函数体开括号 '{'
    while (i < n) {
      const litEnd = skipRustLiteralAt(srcNoComments, i);
      if (litEnd !== -1) {
        i = litEnd;
        continue;
      }
      const ch = srcNoComments[i];
      if (ch === "{") {
        const blk = extractRustBraceBlock(srcNoComments, i);
        return blk ? blk.body : null;
      }
      if (ch === ";") break;
      i++;
    }
  }
  return null;
}

/** 解码普通 Rust 字符串字面量内容（处理行延续 \<newline>、\xNN、\u{...} 与常见转义） */
function decodeRustNormalStringInner(inner) {
  let out = "";
  const n = inner.length;
  let i = 0;
  while (i < n) {
    if (inner[i] !== "\\") {
      out += inner[i++];
      continue;
    }
    if (i + 1 >= n) break;
    const esc = inner[i + 1];
    // 行延续：反斜杠紧跟换行符，吃掉后续空白（Rust Reference 字符串行延续语义）
    if (esc === "\n" || (esc === "\r" && inner[i + 2] === "\n")) {
      i += esc === "\r" ? 3 : 2;
      while (i < n && (inner[i] === " " || inner[i] === "\t" || inner[i] === "\n" || inner[i] === "\r")) {
        i++;
      }
      continue;
    }
    if (esc === "x" && i + 3 < n && /^[0-9a-fA-F]{2}$/.test(inner.slice(i + 2, i + 4))) {
      out += String.fromCharCode(parseInt(inner.slice(i + 2, i + 4), 16));
      i += 4;
      continue;
    }
    if (esc === "u" && inner[i + 2] === "{") {
      const close = inner.indexOf("}", i + 3);
      if (close !== -1) {
        const hex = inner.slice(i + 3, close).replace(/_/g, "");
        const cp = parseInt(hex, 16);
        if (Number.isFinite(cp) && cp >= 0 && cp <= 0x10ffff) {
          out += String.fromCodePoint(cp);
          i = close + 1;
          continue;
        }
      }
    }
    const simpleMap = { n: "\n", r: "\r", t: "\t", "\\": "\\", '"': '"', "'": "'", "0": "\0" };
    if (esc in simpleMap) {
      out += simpleMap[esc];
      i += 2;
      continue;
    }
    out += esc;
    i += 2;
  }
  return out;
}

/** 从已剥离注释的 Rust 源码中按词法提取所有字符串字面量及其解码文本与起始行号 */
function extractDecodedRustStrings(srcNoComments) {
  const items = [];
  const n = srcNoComments.length;
  let i = 0;
  let line = 1;
  while (i < n) {
    const litEnd = skipRustLiteralAt(srcNoComments, i);
    if (litEnd !== -1) {
      const startLine = line;
      const raw = srcNoComments.slice(i, litEnd);
      for (let k = i; k < litEnd; k++) {
        if (srcNoComments[k] === "\n") line++;
      }
      // 跳过单字符字面量 '...' / b'...'
      if (!(raw.startsWith("'") || raw.startsWith("b'"))) {
        const firstQuote = raw.indexOf('"');
        const lastQuote = raw.lastIndexOf('"');
        if (firstQuote !== -1 && lastQuote > firstQuote) {
          const prefix = raw.slice(0, firstQuote);
          const inner = raw.slice(firstQuote + 1, lastQuote);
          const isRaw = prefix.includes("r");
          const decoded = isRaw ? inner : decodeRustNormalStringInner(inner);
          items.push({ line: startLine, text: decoded });
        }
      }
      i = litEnd;
      continue;
    }
    if (srcNoComments[i] === "\n") line++;
    i++;
  }
  return items;
}

/**
 * 扫描已剥离注释与测试的 Rust 生产源码中的所有 http(s):// 外连 URL：
 * - 词法解码全部 Rust 字符串字面量（封堵 \xNN / \u{...} / 行延续 \<newline> 绕过）+ 大小写不敏感 + 支持 [IPv6]；
 * - 精准剥离静态 XML 命名空间声明（不整行跳过）；
 * - 使用标准 WHATWG `new URL(...)` 解析真实 hostname，同时拒绝携带 userinfo (`user@host`) 的混淆 URL。
 */
export function findDisallowedOutboundUrls(prodNoComments, allowedHosts) {
  const violations = [];
  const seen = new Set();

  const scanText = (text, baseLine, stripWhatwgCtl = false) => {
    // 仅替换精确的微软 XML 命名空间字面量（禁止跨空白吞噬同一引号内后续外连 URL）
    let sanitized = text.replace(
      /xmlns\s*=\s*"http:\/\/schemas\.microsoft\.com\/[^\s"']*"/gi,
      ""
    );
    // WHATWG URL Standard §4.3：解析前会剥离 ASCII TAB (0x09) / LF (0x0A) / CR (0x0D)，
    // 对已词法提取出的单个 Rust 字符串字面量同步执行剥离，封堵 `https://github.com\t.evil.example` 截断绕过
    if (stripWhatwgCtl) {
      sanitized = sanitized.replace(/[\t\r\n]+/g, "");
    }
    // 匹配 special scheme 后 1 个及以上 '/' 或 '\'，且用负向前瞻 (?!https?:[\\/]) 禁止单条 URL 吞并紧邻的下一条 URL
    // （从根源彻底杜绝控制符剥离后前置白名单 URL 将后续未授权 URL 吞入 path，同时消除合法多行白名单 URL 拼接误报）
    const urlMatches = sanitized.matchAll(
      /https?:[\\/]+(?:(?:\[[0-9a-fA-F:.%]+\])|(?:(?!https?:[\\/])[^\s"'`<>()[\]{}]))+/gi
    );
    for (const m of urlMatches) {
      const rawUrl = m[0].replace(/[.,;:]+$/, "");
      if (/^https?:[\\/]+$/i.test(rawUrl)) continue;
      const lineOffset = stripWhatwgCtl
        ? 0
        : sanitized.slice(0, m.index).split("\n").length - 1;
      const lineNo = baseLine + lineOffset;

      // WHATWG URL 与 Rust reqwest 会把 scheme 后的任意 '/' / '\' 序列归一化为 '//'
      const normalizedUrl = rawUrl.replace(/^(https?:)[\\/]+/i, "$1//");
      const afterScheme = normalizedUrl.replace(/^https?:\/\//i, "");
      const authority = afterScheme.split(/[/?#\\]/)[0];
      const dedupLine = stripWhatwgCtl ? baseLine : lineNo;
      if (authority.includes("@")) {
        const realHostPort = authority.slice(authority.lastIndexOf("@") + 1);
        const realHost = realHostPort.replace(/:\d+$/, "").toLowerCase();
        const dedup = `${baseLine}:at:${realHost || rawUrl}`;
        if (!seen.has(dedup)) {
          seen.add(dedup);
          violations.push({
            line: dedupLine,
            host: realHost || rawUrl,
            reason: `URL 含 userinfo '@'（真实目标 "${realHost}"），禁止在生产源码中硬编码凭据或混淆主机`,
          });
        }
        continue;
      }

      let host = "";
      try {
        host = new URL(normalizedUrl).hostname.toLowerCase();
      } catch {
        host = authority.replace(/:\d+$/, "").toLowerCase();
      }
      if (!host) continue;
      if (!allowedHosts.has(host)) {
        const dedup = `${baseLine}:host:${host}`;
        if (!seen.has(dedup)) {
          seen.add(dedup);
          violations.push({
            line: dedupLine,
            host,
            reason: `未登记在安全白名单的外连域名 "${host}"`,
          });
        }
      }
    }
  };

  // 1. 词法提取并解码全部 Rust 字符串字面量：
  //    先按原始边界扫描（防多行/TAB 分隔清单中前置白名单 URL 吞并后续未授权 URL），
  //    若含 ASCII TAB/CR/LF 再补扫 WHATWG §4.3 剥离态（封堵单 URL 内嵌控制符拆段绕过）
  for (const item of extractDecodedRustStrings(prodNoComments)) {
    scanText(item.text, item.line, false);
    if (/[\t\r\n]/.test(item.text)) {
      scanText(item.text, item.line, true);
    }
  }
  // 2. 额外扫描掩码外的非字符串源码区（防止极端宏参数字面 URL 漏检）
  scanText(maskRustStrings(prodNoComments), 1, false);

  return violations;
}

/**
 * 标准 HTML5 开始标签与属性词法状态机：
 * - 严格按 HTML5 Tokenizer 区分「`=` 后带引号属性值」与「无引号属性值」（无引号值内部的 `'`/`"` 为普通字符，遇空白或 `>` 立即终止）；
 * - 彻底免疫 `<img alt=don't><script>alert(1)</script>`、`<script title=a"b"src="x">`、`<img title="a>b" onerror=...>`、`<img src="x"onerror=...>` 全部变体。
 */
function extractHtmlStartTags(html) {
  const tags = [];
  const n = html.length;
  let i = 0;
  const isSpace = (c) => c === " " || c === "\t" || c === "\n" || c === "\r" || c === "\f";

  while (i < n) {
    if (html[i] !== "<") {
      i++;
      continue;
    }
    // 跳过 HTML5 注释（完整支持 <!-->、<!--->、<!-- ... --> 与 <!-- ... --!>）
    if (html.startsWith("<!--", i)) {
      if (html[i + 4] === ">") {
        i += 5;
        continue;
      }
      if (html.startsWith("->", i + 4)) {
        i += 6;
        continue;
      }
      const closeRe = /--!?>/g;
      closeRe.lastIndex = i + 4;
      const cm = closeRe.exec(html);
      i = cm ? cm.index + cm[0].length : n;
      continue;
    }
    const nameMatch = /^<([a-z][a-z0-9-]*)(?=[\s/>]|$)/i.exec(html.slice(i));
    if (!nameMatch) {
      i++;
      continue;
    }
    const tagName = nameMatch[1].toLowerCase();
    const attrNames = [];
    let j = i + nameMatch[0].length;

    while (j < n) {
      // 跳过空白与自闭合斜杠
      while (j < n && (isSpace(html[j]) || html[j] === "/")) j++;
      if (j >= n || html[j] === ">") {
        j++;
        break;
      }
      // 读取属性名（HTML5 §13.2.5.32：若以独立 '=' 开头，'=' 属于属性名首字符，不进入赋值引号态）
      const nameStart = j;
      if (html[j] === "=") {
        j++;
      }
      while (j < n && !isSpace(html[j]) && html[j] !== "=" && html[j] !== "/" && html[j] !== ">") {
        j++;
      }
      const attrName = html.slice(nameStart, j).toLowerCase();
      if (attrName) attrNames.push(attrName);

      // 跳过属性名后空白
      while (j < n && isSpace(html[j])) j++;
      if (j < n && html[j] === "=") {
        j++; // 跳过 '='
        while (j < n && isSpace(html[j])) j++;
        if (j < n && (html[j] === '"' || html[j] === "'")) {
          // 带引号属性值：仅遇到匹配闭合引号才退出（内部 '>' 和空白均为普通字符）
          const q = html[j++];
          while (j < n && html[j] !== q) j++;
          if (j < n && html[j] === q) j++;
        } else {
          // 无引号属性值：内部引号只是普通字符，遇空白或 '>' 即结束
          while (j < n && !isSpace(html[j]) && html[j] !== ">") j++;
        }
      }
    }

    tags.push({ tagName, attrNames });
    i = j;
  }
  return tags;
}

/** 校验 HTML 是否存在无独立 `src` 属性的内联 `<script>` 或任意 `on*` 内联事件属性（基于 HTML5 属性状态机） */
export function findUnsafeInlineScriptsInHtml(html) {
  const issues = [];
  let hasInlineScript = false;
  let hasInlineEvent = false;
  for (const { tagName, attrNames } of extractHtmlStartTags(html)) {
    if (tagName === "script" && !hasInlineScript) {
      if (!attrNames.includes("src")) {
        hasInlineScript = true;
        issues.push("存在内联 <script>（生产 CSP script-src 'self' 下将被拦截）");
      }
    }
    if (!hasInlineEvent && attrNames.some((a) => /^on[a-z]+$/.test(a))) {
      hasInlineEvent = true;
      issues.push("存在内联 on*= 事件处理器（生产 CSP 下将被拦截）");
    }
  }
  return issues;
}

/** 严格按指令拆解并校验 Tauri 生产 CSP */
export function validateCspDirectives(cspStr) {
  const issues = [];
  const directives = new Map();
  for (const rawPart of String(cspStr || "").split(";")) {
    const trimmed = rawPart.trim();
    if (!trimmed) continue;
    const tokens = trimmed.split(/\s+/);
    const name = tokens[0].toLowerCase();
    const values = tokens.slice(1).map((v) => v.toLowerCase());
    if (directives.has(name)) {
      issues.push(`CSP 存在重复指令 '${name}'（按 W3C CSP3 规范仅首次生效，严禁重复声明造成校验绕过）`);
      continue;
    }
    directives.set(name, values);
  }
  const scriptSrc = directives.get("script-src") || [];
  if (!scriptSrc.includes("'self'")) {
    issues.push("缺少 script-src 'self' 指令");
  }
  if (scriptSrc.includes("'unsafe-inline'") || scriptSrc.includes("'unsafe-eval'")) {
    issues.push("script-src 禁止包含 'unsafe-inline' 或 'unsafe-eval'");
  }
  const objSrc = directives.get("object-src") || [];
  if (!objSrc.includes("'none'")) {
    issues.push("缺少 object-src 'none' 指令");
  }
  const baseUri = directives.get("base-uri") || [];
  if (!baseUri.includes("'none'")) {
    issues.push("缺少 base-uri 'none' 指令");
  }
  const frameAnc = directives.get("frame-ancestors") || [];
  if (frameAnc.includes("'none'")) {
    issues.push("禁止设置 frame-ancestors 'none'（会阻断同源 AI 工具箱 iframe），请使用 frame-ancestors 'self'");
  } else if (!frameAnc.includes("'self'")) {
    issues.push("缺少 frame-ancestors 'self' 点击劫持防护");
  }
  return issues;
}

/** 校验 NSIS 管理员安装/卸载钩子安全底线（禁词法分裂、禁以管理员执行 $LOCALAPPDATA 下任意 exe、禁对用户可写目录 RMDir /r） */
export function checkNsisHooksSafety(nsisHooks) {
  const issues = [];
  const lines = String(nsisHooks || "").split(/\r?\n/);
  // 线性跟踪 SetShellVarContext 上下文：current 上下文下 $DESKTOP/$SMPROGRAMS 指向用户可写目录
  let inCurrentCtx = false;
  for (let idx = 0; idx < lines.length; idx++) {
    const raw = lines[idx];
    const trimmed = raw.trim();
    if (!trimmed || trimmed.startsWith(";") || trimmed.startsWith("#")) continue;
    const ctxMatch = /^SetShellVarContext\s+(current|all)\b/i.exec(trimmed);
    if (ctxMatch) {
      inCurrentCtx = ctxMatch[1].toLowerCase() === "current";
    } else if (inCurrentCtx) {
      if (/^RMDir\b/i.test(trimmed)) {
        issues.push(
          `[NsisCurrentCtxRmdir] hooks.nsh:${idx + 1} SetShellVarContext current 上下文下严禁任何 RMDir（用户可写目录 TOCTOU / Junction 任意删除红线）`
        );
      }
      const del = /^Delete\b(?:\s+\/REBOOTOK)?\s+(?:"([^"]*)"|`([^`]*)`|'([^']*)'|(\S+))/i.exec(trimmed);
      if (del) {
        const target = del[1] ?? del[2] ?? del[3] ?? del[4] ?? "";
        // 仅允许 "$VAR\固定文件名" 形式的根部单文件；变量之后再出现路径分隔符即视为穿过子目录
        const rest = target.replace(/^\$\{?\w+\}?/, "");
        if (!/^\\[^\\/]+$/.test(rest)) {
          issues.push(
            `[NsisCurrentCtxSubdirDelete] hooks.nsh:${idx + 1} SetShellVarContext current 上下文下 Delete 仅限用户目录根部单个固定文件，严禁带子目录路径`
          );
        }
      }
    }
    if (/nsExec::ExecToStack\s+'[^']*''/.test(trimmed)) {
      issues.push(
        `[NsisLexicalSplit] hooks.nsh:${idx + 1} 在 NSIS 单引号参数内使用 '' 会触发参数分裂与栈失衡，请改用反引号包裹命令`
      );
    }
    if (/(?:nsExec::Exec\w*|ExecWait|ExecShellWait|ExecShell|Exec)\b[^;\r\n]*(?:\$LOCALAPPDATA|\$APPDATA|\$TEMP|\$DESKTOP|\$SMPROGRAMS|\$DOCUMENTS)\b/i.test(trimmed)) {
      issues.push(
        `[NsisLpeGuard] hooks.nsh:${idx + 1} 严禁管理员安装器执行用户可写目录（$LOCALAPPDATA/$APPDATA/$TEMP/$DESKTOP/$SMPROGRAMS/$DOCUMENTS）下的程序（LPE 高危红线）`
      );
    }
    if (/RMDir\b(?=[^;\r\n]*\/r\b)[^;\r\n]*(?:\$LOCALAPPDATA|\$SMPROGRAMS|\$APPDATA|\$DESKTOP|\$TEMP|\$DOCUMENTS)\b/i.test(trimmed)) {
      issues.push(
        `[NsisJunctionGuard] hooks.nsh:${idx + 1} 严禁管理员安装器对用户可写目录执行 RMDir /r（NTFS Junction 任意目录删除红线）`
      );
    }
    if (
      /(?:nsExec::Exec\w*|ExecWait|ExecShellWait|ExecShell|Exec)(?:\s+\/TIMEOUT=\d+)?\s+['"`]+\s*(?:taskkill|powershell|schtasks|netsh|cmd|sc|reg|icacls|wmic)(?:\.exe)?\b/i.test(
        trimmed
      )
    ) {
      issues.push(
        `[NsisSystemExeAbsolutePath] hooks.nsh:${idx + 1} 管理员安装器严禁裸名调用系统命令（Downloads/CWD 劫持 LPE 红线），请显式锁定 "$SYSDIR\\..." 绝对路径`
      );
    }
  }
  return issues;
}

/** 提取已剥离注释的 Rust 源码中各顶层/嵌套函数的名称与函数体偏移区间，供函数级白名单精准收敛 */
function collectRustFnSpans(srcNoComments, masked) {
  const spans = [];
  const re = /(?<![A-Za-z0-9_])fn\s+([A-Za-z_][A-Za-z0-9_]*)\b/g;
  const n = srcNoComments.length;
  let m;
  while ((m = re.exec(masked)) !== null) {
    const name = m[1];
    let i = m.index + m[0].length;
    let angle = 0;
    let ok = true;
    while (i < n) {
      const ch = masked[i];
      if (ch === "<") angle++;
      else if (ch === ">" && angle > 0 && masked[i - 1] !== "-") angle--;
      else if (ch === "(" && angle === 0) break;
      else if ((ch === ";" || ch === "{") && angle === 0) {
        ok = false;
        break;
      }
      i++;
    }
    if (!ok || i >= n || masked[i] !== "(") continue;
    let paren = 0;
    while (i < n) {
      if (masked[i] === "(") paren++;
      else if (masked[i] === ")") {
        paren--;
        if (paren === 0) {
          i++;
          break;
        }
      }
      i++;
    }
    if (paren !== 0) continue;
    let bracket = 0;
    while (i < n) {
      const ch = masked[i];
      if (ch === "[") bracket++;
      else if (ch === "]" && bracket > 0) bracket--;
      else if (ch === "{" && bracket === 0) {
        const blk = extractRustBraceBlock(srcNoComments, i);
        if (blk) {
          spans.push({ name, start: i, end: blk.endIdx });
        }
        break;
      } else if (ch === ";" && bracket === 0) {
        break;
      }
      i++;
    }
  }
  return spans;
}

/**
 * 扫描已剥离注释与测试的 Rust 生产源码：
 * 禁止对 `.stdout` / `.stderr` / `.bytes` 直接调用 `from_utf8_lossy` / `from_utf8` / `from_utf8_mut` / `from_utf8_unchecked` / `from_utf8_unchecked_mut`
 * （防止 Windows OEM/GBK 命令输出或注册表 REG_SZ UTF-16LE 原始字节被误按 UTF-8 解码导致静默漏报）。
 *
 * 白名单项格式：`{ file: string, fnName?: string, argPattern: RegExp, reason: string }`，且 `reason` 必须非空。
 */
export function findDirectUtf8OnWinBytes(prodNoComments, relPath = "", allowlist = []) {
  const masked = maskRustStrings(prodNoComments);
  const normRel = String(relPath || "").replace(/\\/g, "/");
  const needFnSpans = allowlist.some((item) => item && typeof item.fnName === "string" && item.fnName.length > 0);
  const fnSpans = needFnSpans ? collectRustFnSpans(prodNoComments, masked) : [];
  const violations = [];
  const callRe = /\bfrom_utf8(?:_lossy|_unchecked(?:_mut)?|_mut)?\s*\(/g;
  const fieldRe = /\.\s*(stdout|stderr|bytes)(?!\s*\()(?![A-Za-z0-9_])/;
  const n = masked.length;

  let m;
  while ((m = callRe.exec(masked)) !== null) {
    const openParen = m.index + m[0].length - 1;
    let depth = 0;
    let i = openParen;
    let closeParen = -1;
    while (i < n) {
      const ch = masked[i];
      if (ch === "(") depth++;
      else if (ch === ")") {
        depth--;
        if (depth === 0) {
          closeParen = i;
          break;
        }
      }
      i++;
    }
    const argSlice =
      closeParen !== -1
        ? masked.slice(openParen + 1, closeParen)
        : masked.slice(openParen + 1, Math.min(n, openParen + 240));
    const fm = argSlice.match(fieldRe);
    if (!fm) continue;

    const compactArg = argSlice.replace(/\s+/g, " ").trim();
    const enclosingFns = needFnSpans
      ? fnSpans.filter((s) => m.index >= s.start && m.index <= s.end).map((s) => s.name)
      : [];
    const allowed = allowlist.some(
      (item) =>
        item &&
        typeof item.reason === "string" &&
        item.reason.trim().length > 0 &&
        String(item.file || "").replace(/\\/g, "/") === normRel &&
        (!item.fnName || enclosingFns.includes(item.fnName)) &&
        item.argPattern instanceof RegExp &&
        item.argPattern.test(compactArg)
    );
    if (allowed) continue;

    const line = masked.slice(0, m.index).split("\n").length;
    const fnName = m[0].replace(/\s*\($/, "");
    violations.push({
      line,
      fnName,
      field: `.${fm[1]}`,
      snippet: `${fnName}(${compactArg})`,
    });
  }
  return violations;
}

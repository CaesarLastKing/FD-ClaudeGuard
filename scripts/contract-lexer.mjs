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

  const scanText = (text, baseLine) => {
    const sanitized = text.replace(
      /xmlns\s*=\s*"http:\/\/schemas\.microsoft\.com\/[^"]*"/gi,
      ""
    );
    const urlMatches = sanitized.matchAll(
      /https?:\/\/(?:\\*(?:\[[0-9a-fA-F:.%]+\]|[^\s"'`<>()[\]{}\\])+)/gi
    );
    for (const m of urlMatches) {
      const rawUrl = m[0].replace(/[.,;:]+$/, "");
      if (/^https?:\/\/\\*$/i.test(rawUrl)) continue;
      const lineOffset = sanitized.slice(0, m.index).split("\n").length - 1;
      const lineNo = baseLine + lineOffset;

      // WHATWG URL 与 Rust reqwest 会把 scheme 后的反斜杠等价视作 '/'（如 https://\evil.example -> evil.example）
      const normalizedUrl = rawUrl.replace(/^(https?:\/\/)[\\/]+/i, "$1");
      const afterScheme = normalizedUrl.replace(/^https?:\/\//i, "");
      const authority = afterScheme.split(/[/?#\\]/)[0];
      if (authority.includes("@")) {
        const realHostPort = authority.slice(authority.lastIndexOf("@") + 1);
        const realHost = realHostPort.replace(/:\d+$/, "").toLowerCase();
        const dedup = `${lineNo}:at:${realHost || rawUrl}`;
        if (!seen.has(dedup)) {
          seen.add(dedup);
          violations.push({
            line: lineNo,
            host: realHost || rawUrl,
            reason: `URL 含 userinfo '@'（真实目标 "${realHost}"），禁止在生产源码中硬编码凭据或混淆主机`,
          });
        }
        continue;
      }

      let host = "";
      try {
        host = new URL(rawUrl).hostname.toLowerCase();
      } catch {
        host = authority.replace(/:\d+$/, "").toLowerCase();
      }
      if (!host) continue;
      if (!allowedHosts.has(host)) {
        const dedup = `${lineNo}:host:${host}`;
        if (!seen.has(dedup)) {
          seen.add(dedup);
          violations.push({
            line: lineNo,
            host,
            reason: `未登记在安全白名单的外连域名 "${host}"`,
          });
        }
      }
    }
  };

  // 1. 词法提取并解码全部 Rust 字符串字面量（精确拦截 \xNN / \u{...} / 行延续 / 原始串）
  for (const item of extractDecodedRustStrings(prodNoComments)) {
    scanText(item.text, item.line);
  }
  // 2. 额外扫描掩码外的非字符串源码区（防止极端宏参数字面 URL 漏检）
  scanText(maskRustStrings(prodNoComments), 1);

  return violations;
}

/** 词法提取所有 HTML 开始标签（正确跳过单/双引号属性值内部的 `>`，杜绝 `title="a>b" onerror=...` 提前截断绕过） */
function extractHtmlStartTags(html) {
  const tags = [];
  const n = html.length;
  let i = 0;
  while (i < n) {
    if (html[i] !== "<") {
      i++;
      continue;
    }
    // 跳过 HTML 注释 <!-- ... -->
    if (html.startsWith("<!--", i)) {
      const endComment = html.indexOf("-->", i + 4);
      i = endComment === -1 ? n : endComment + 3;
      continue;
    }
    const nameMatch = /^<([a-z][a-z0-9-]*)(?=[\s/>]|$)/i.exec(html.slice(i));
    if (!nameMatch) {
      i++;
      continue;
    }
    const tagName = nameMatch[1].toLowerCase();
    let j = i + nameMatch[0].length;
    let quote = "";
    while (j < n) {
      const ch = html[j];
      if (quote) {
        if (ch === quote) quote = "";
      } else if (ch === '"' || ch === "'") {
        quote = ch;
      } else if (ch === ">") {
        break;
      }
      j++;
    }
    const attrs = html.slice(i + nameMatch[0].length, j);
    tags.push({ tagName, attrs });
    i = j + 1;
  }
  return tags;
}

/** 校验 HTML 是否存在无独立 `src=` 属性的内联 `<script>`（严防 `data-src=` 或属性值内伪造 `src=` 绕过）或内联 `on*=` 事件（含 `<img/onerror=...>`, `<img src="x"onerror=...>`, `<img title="a>b" onerror=...>`） */
export function findUnsafeInlineScriptsInHtml(html) {
  const issues = [];
  let hasInlineScript = false;
  let hasInlineEvent = false;
  for (const { tagName, attrs } of extractHtmlStartTags(html)) {
    // 剥离引号属性值内容并在末尾补空格，确保紧邻闭合引号的下一属性（如 src="x"onerror=...）可被准确边界识别
    const attrsClean = attrs.replace(/"[^"]*"|'[^']*'/g, '"" ');
    if (tagName === "script" && !hasInlineScript) {
      if (!/(?:^|[\s/])src\s*=/i.test(attrsClean)) {
        hasInlineScript = true;
        issues.push("存在内联 <script>（生产 CSP script-src 'self' 下将被拦截）");
      }
    }
    if (!hasInlineEvent && /(?:^|[\s/"'])on[a-z]+\s*=/i.test(attrsClean)) {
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
  for (let idx = 0; idx < lines.length; idx++) {
    const raw = lines[idx];
    const trimmed = raw.trim();
    if (!trimmed || trimmed.startsWith(";") || trimmed.startsWith("#")) continue;
    if (/nsExec::ExecToStack\s+'[^']*''/.test(trimmed)) {
      issues.push(
        `[NsisLexicalSplit] hooks.nsh:${idx + 1} 在 NSIS 单引号参数内使用 '' 会触发参数分裂与栈失衡，请改用反引号包裹命令`
      );
    }
    if (/(?:nsExec::Exec|ExecWait|ExecShell|Exec)\b[^;\r\n]*\$LOCALAPPDATA\b/i.test(trimmed)) {
      issues.push(
        `[NsisLpeGuard] hooks.nsh:${idx + 1} 严禁管理员安装器执行用户可写目录 $LOCALAPPDATA 下的程序（LPE 高危红线）`
      );
    }
    if (/RMDir\s+\/r\s+[^;\r\n]*(?:\$LOCALAPPDATA|\$SMPROGRAMS|\$APPDATA|\$DESKTOP)\b/i.test(trimmed)) {
      issues.push(
        `[NsisJunctionGuard] hooks.nsh:${idx + 1} 严禁管理员安装器对用户可写目录执行 RMDir /r（NTFS Junction 任意目录删除红线）`
      );
    }
  }
  return issues;
}

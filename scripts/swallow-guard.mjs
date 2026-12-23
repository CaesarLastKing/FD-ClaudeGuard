/**
 * FD Claude Guard 第 17 维静态守卫：吞错留痕（AGENTS.md 第 5 节「禁静默吞错」的增量门禁）
 *
 * 统计口径（宁可少报不要误报；只统计「明确丢弃结果的语句形态」）：
 *   A. `let _ = <rhs>;`  语句整体以 `let _` 开头（排除 `if let _` / `while let _`），
 *      且 rhs 含函数/方法/宏调用（`name(`、`name!(`）或 `.await`；纯标识符 `let _ = x;` 不计。
 *   B. `<chain>.ok();`   语句以 `.ok();` 结尾直接丢弃。语句以 let / return / break / 赋值 开头的不计；
 *      `.ok()?`、`.ok().and_then(..)`、`.ok().unwrap_or(..)`、`let v = x.ok();` 均不计。
 *   C. `<fallible>.unwrap_or_default()`：仅当接收者是已知返回 Result 的调用时计入
 *      （read_to_string / read_to_end / from_str / from_slice / from_value / from_reader /
 *      to_string / to_string_pretty / to_vec / parse / output / text().await / json().await / bytes().await）；
 *      Option 链上的 unwrap_or_default 不计。
 *   同一语句只计 1 次（`let _ = x.ok();` 计 1）。
 *
 * 生产代码范围：src-tauri/src 与 src-tauri/quota-bridge/src 下 .rs，排除 #[cfg(test)] mod 段、tests/ 目录、tests.rs / *_tests.rs，
 * 并剥离注释与字符串字面量内容后再匹配（复用 contract-lexer 与 file-size-guard 的判定逻辑）。
 *
 * 豁免（不计入）：
 *   1. 语句首行的上一行，或语句任一行的行内注释含 `swallow-ok:` / `忽略:`（亦接受全角冒号）；
 *   2. 语句任一行行尾带非空注释（`// 理由`，视为已写明理由）；
 *   3. 语句首尾各扩 3 行窗口内出现 `log_swallow` / `log_failure` / `log_event`（已留痕）。
 *
 * 门禁：按文件计数，任一文件 > 基线（scripts/swallow-baseline.json，缺省视为 0）即失败；
 * 计数下降时提示可下调基线。刷新：`node scripts/check-contracts.mjs --update-swallow-baseline`
 * （只允许下降/新增零；若有文件上升须显式加 `--allow-increase`，并在 PR 说明理由）。
 */
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { stripRustTestsAndComments, maskRustStrings } from "./contract-lexer.mjs";
import { collectProdSourceFiles } from "./file-size-guard.mjs";

export const SWALLOW_SCAN_ROOTS = Object.freeze([
  "src-tauri/src",
  "src-tauri/quota-bridge/src",
]);
export const SWALLOW_BASELINE_REL = "scripts/swallow-baseline.json";

const RESULT_FNS = new Set([
  "read_to_string", "read_to_end", "from_str", "from_slice", "from_value", "from_reader",
  "to_string", "to_string_pretty", "to_vec", "parse", "output",
]);
const RESULT_AWAIT_FNS = new Set(["text", "json", "bytes"]);

// 常见返回 Option / 非 Result 的方法：`let _ = it.next();` 等不是吞错
const NON_RESULT_LAST = new Set([
  "next", "next_back", "peek", "pop", "pop_front", "pop_back", "take", "remove", "insert", "push",
  "replace", "get", "get_mut", "first", "last", "nth", "find", "position", "len", "clear", "retain",
  "drain", "truncate", "extend", "swap", "set", "store", "fetch_add", "fetch_sub", "borrow", "borrow_mut",
  "clone", "drop", "forget", "entry", "or_insert", "take_hook", "set_hook",
]);

const MARK_RE = /swallow-ok[:：]|忽略[:：]/;
const LOG_RE = /\b(?:log_swallow|log_failure|log_event)\b/;

/** 向前定位语句起点（返回起点偏移，语句文本从该偏移开始）。 */
function stmtStart(m, p) {
  let depth = 0;
  for (let i = p - 1; i >= 0; i--) {
    const ch = m[i];
    if (ch === ")" || ch === "]") depth++;
    else if (ch === "(" || ch === "[") {
      if (depth === 0) return i + 1;
      depth--;
    } else if (depth === 0 && (ch === ";" || ch === "{" || ch === "}")) return i + 1;
  }
  return 0;
}

/** 向后定位语句结尾 `;`（深度 0），找不到返回 -1。 */
function stmtEnd(m, p) {
  let depth = 0;
  for (let i = p; i < m.length; i++) {
    const ch = m[i];
    if (ch === "(" || ch === "[" || ch === "{") depth++;
    else if (ch === ")" || ch === "]" || ch === "}") {
      depth--;
      if (depth < 0) return -1;
    } else if (ch === ";" && depth === 0) return i;
  }
  return -1;
}

/** end 指向 `)`：回退到配对 `(` 并返回其前的调用名（跳过 turbofish）。 */
function readCallName(m, end) {
  // end 指向 `)`；回退到配对 `(`，再取前面的标识符（跳过 turbofish）
  let depth = 0;
  let j = end;
  for (; j >= 0; j--) {
    if (m[j] === ")") depth++;
    else if (m[j] === "(") {
      depth--;
      if (depth === 0) break;
    }
  }
  if (j < 0) return null;
  let k = j - 1;
  while (k >= 0 && /\s/.test(m[k])) k--;
  if (m[k] === ">") {
    let ad = 0;
    for (; k >= 0; k--) {
      if (m[k] === ">") ad++;
      else if (m[k] === "<") {
        ad--;
        if (ad === 0) break;
      }
    }
    k -= 1;
    while (k >= 0 && m[k] === ":") k--;
  }
  let e = k;
  while (k >= 0 && /[A-Za-z0-9_]/.test(m[k])) k--;
  return { name: m.slice(k + 1, e + 1), nameStart: k + 1 };
}

/** 从 `.unwrap_or_default` 的 `.` 位置向前判断接收者是否为已知 Result 调用。 */
function receiverIsResult(m, dotIdx) {
  let i = dotIdx - 1;
  while (i >= 0 && /\s/.test(m[i])) i--;
  if (m.slice(Math.max(0, i - 4), i + 1) === ".await") {
    i -= 5;
    while (i >= 0 && /\s/.test(m[i])) i--;
    if (m[i] !== ")") return false;
    const c = readCallName(m, i);
    return !!c && RESULT_AWAIT_FNS.has(c.name);
  }
  if (m[i] !== ")") return false;
  const c = readCallName(m, i);
  return !!c && RESULT_FNS.has(c.name);
}

/**
 * 统计单个 Rust 源文件的未豁免吞错点。
 * @returns {{count:number, items:{line:number, kind:string}[], exempted:number}}
 */
export function scanSwallows(rawSrc) {
  const prod = stripRustTestsAndComments(rawSrc);
  const m = maskRustStrings(prod);
  const rawLines = rawSrc.replace(/\r\n/g, "\n").split("\n");
  const prodLines = prod.replace(/\r\n/g, "\n").split("\n");
  const lineStarts = [0];
  for (let i = 0; i < m.length; i++) if (m[i] === "\n") lineStarts.push(i + 1);
  const lineOf = (pos) => {
    let lo = 0;
    let hi = lineStarts.length - 1;
    while (lo < hi) {
      const mid = (lo + hi + 1) >> 1;
      if (lineStarts[mid] <= pos) lo = mid;
      else hi = mid - 1;
    }
    return lo; // 0-based
  };
  // 行内注释 = 原始行去掉剥离注释后的剩余部分
  const commentOf = (idx) => {
    const raw = rawLines[idx] ?? "";
    const code = (prodLines[idx] ?? "").replace(/\s+$/, "");
    if (code.length > raw.length) return "";
    const rest = raw.slice(code.length).trim();
    return rest.startsWith("//") || rest.startsWith("/*") ? rest : "";
  };

  const found = new Map(); // stmtStart -> {startIdx,endIdx,kind}
  const add = (s, e, kind) => {
    if (!found.has(s)) found.set(s, { s, e, kind });
  };

  // A. let _ = <rhs>;
  const letRe = /\blet\s+_\s*(?::[^=;]+)?=(?!=)/g;
  let mt;
  while ((mt = letRe.exec(m)) !== null) {
    const s = stmtStart(m, mt.index);
    if (m.slice(s, mt.index).trim() !== "") continue; // if let _ / while let _ 等
    const e = stmtEnd(m, mt.index + mt[0].length);
    if (e === -1) continue;
    const rhs = m.slice(mt.index + mt[0].length, e);
    const t = rhs.replace(/\s*\.\s*await\s*$/, "").trimEnd();
    const hasAwait = t.length !== rhs.trimEnd().length;
    if (!(/[A-Za-z0-9_>!]\s*\(/.test(rhs) || hasAwait)) continue;
    if (t.endsWith(")")) {
      const c = readCallName(m, mt.index + mt[0].length + t.length - 1);
      if (c && NON_RESULT_LAST.has(c.name)) continue;
    }
    add(s, e, "let_underscore");
  }

  // B. `.ok();` 作为语句结尾丢弃
  const okRe = /\.\s*ok\s*\(\s*\)\s*;/g;
  while ((mt = okRe.exec(m)) !== null) {
    const semi = mt.index + mt[0].length - 1;
    const s = stmtStart(m, mt.index);
    const head = m.slice(s, mt.index).trim();
    if (head === "") continue;
    if (/^(?:let|return|break|continue)\b/.test(head)) continue;
    if (/^[A-Za-z_][\w.\[\]*]*\s*=(?!=)/.test(head) || /^\*\s*[\w.]+\s*=(?!=)/.test(head)) continue;
    add(s, semi, "ok_discard");
  }

  // C. 已知 Result 调用后 .unwrap_or_default()
  const udRe = /\.\s*unwrap_or_default\s*\(\s*\)/g;
  while ((mt = udRe.exec(m)) !== null) {
    if (!receiverIsResult(m, mt.index)) continue;
    const s = stmtStart(m, mt.index);
    const e = stmtEnd(m, mt.index + mt[0].length);
    add(s, e === -1 ? mt.index + mt[0].length : e, "unwrap_or_default");
  }

  const items = [];
  let exempted = 0;
  for (const { s, e, kind } of [...found.values()].sort((a, b) => a.s - b.s)) {
    // 语句首个非空白字符所在行
    let first = s;
    while (first < e && /\s/.test(m[first])) first++;
    const l0 = lineOf(first);
    const l1 = lineOf(Math.max(e, first));
    let ok = false;
    // 1/2: 上一行标记；语句各行行内注释（标记或非空理由）
    if (l0 > 0 && MARK_RE.test(rawLines[l0 - 1] ?? "") && /\/\/|\/\*/.test(rawLines[l0 - 1])) ok = true;
    for (let l = l0; l <= l1 && !ok; l++) {
      const c = commentOf(l);
      if (c && (MARK_RE.test(c) || c.replace(/^(?:\/\/+[!\/]?|\/\*+)\s*|\s*\*\/$/g, "").length > 0)) ok = true;
    }
    // 3: 语句 ±3 行窗口内已有日志留痕
    for (let l = Math.max(0, l0 - 3); l <= Math.min(prodLines.length - 1, l1 + 3) && !ok; l++) {
      if (LOG_RE.test(prodLines[l])) ok = true;
    }
    if (ok) exempted++;
    else items.push({ line: l0 + 1, kind });
  }
  return { count: items.length, items, exempted };
}

/** 扫描整个工作区，返回 {files: {rel: count}, total, details}（仅记录 count>0 的文件）。 */
export function scanSwallowWorkspace(rootDir) {
  const files = {};
  const details = {};
  let total = 0;
  let scanned = 0;
  for (const rel of collectProdSourceFiles(rootDir, SWALLOW_SCAN_ROOTS)) {
    if (!rel.endsWith(".rs")) continue;
    scanned++;
    const r = scanSwallows(fs.readFileSync(path.join(rootDir, rel), "utf8"));
    if (r.count > 0) {
      files[rel] = r.count;
      details[rel] = r.items;
      total += r.count;
    }
  }
  return { files, details, total, scanned };
}

function loadBaseline(baselinePath) {
  if (!fs.existsSync(baselinePath)) return { missing: true, files: {} };
  const j = JSON.parse(fs.readFileSync(baselinePath, "utf8"));
  return { missing: false, files: j?.files || {} };
}

/** 第 17 维校验：任一文件吞错计数 > 基线即失败；下降给出提示。 */
export function checkSwallowBaseline({ rootDir, baselinePath = path.join(rootDir, SWALLOW_BASELINE_REL) }) {
  const errors = [];
  const hints = [];
  let base;
  try {
    base = loadBaseline(baselinePath);
  } catch (err) {
    return { errors: [`[SwallowTrace] 基线文件解析失败: ${err.message}`], hints, stats: { total: 0, scanned: 0 } };
  }
  if (base.missing) {
    return {
      errors: [`[SwallowTrace] 缺失基线文件 ${SWALLOW_BASELINE_REL}（先运行 node scripts/check-contracts.mjs --update-swallow-baseline 生成）`],
      hints,
      stats: { total: 0, scanned: 0 },
    };
  }
  const cur = scanSwallowWorkspace(rootDir);
  for (const [rel, n] of Object.entries(cur.files)) {
    const allowed = Number.isInteger(base.files[rel]) ? base.files[rel] : 0;
    if (n > allowed) {
      const lines = cur.details[rel].map((d) => `${d.line}(${d.kind})`).join(", ");
      errors.push(
        `[SwallowTrace] ${rel} 未留痕吞错 ${n} 处，超出基线 ${allowed}（禁静默吞错：改用 logger::log_swallow / log_failure，或加 \`// swallow-ok: 理由\`；行号 ${lines}）`
      );
    } else if (n < allowed) {
      hints.push(`[SwallowTrace] ${rel} 吞错 ${n} < 基线 ${allowed}，可运行 --update-swallow-baseline 下调`);
    }
  }
  for (const [rel, allowed] of Object.entries(base.files)) {
    if (!(rel in cur.files) && allowed > 0) {
      hints.push(`[SwallowTrace] ${rel} 已清零（基线 ${allowed}），可运行 --update-swallow-baseline 下调`);
    }
  }
  return { errors, hints, stats: { total: cur.total, scanned: cur.scanned } };
}

/**
 * 刷新基线：默认只允许下降（含新文件为 0）；任一文件上升则拒绝，除非 allowIncrease。
 * 基线文件缺失时视为首次生成，直接写入。
 */
export function updateSwallowBaseline({ rootDir, baselinePath = path.join(rootDir, SWALLOW_BASELINE_REL), allowIncrease = false }) {
  const cur = scanSwallowWorkspace(rootDir);
  const base = loadBaseline(baselinePath);
  const raised = [];
  if (!base.missing && !allowIncrease) {
    for (const [rel, n] of Object.entries(cur.files)) {
      const allowed = Number.isInteger(base.files[rel]) ? base.files[rel] : 0;
      if (n > allowed) raised.push(`${rel}: ${allowed} -> ${n}`);
    }
  }
  if (raised.length > 0) return { ok: false, raised, total: cur.total };
  const sorted = Object.fromEntries(Object.entries(cur.files).sort(([a], [b]) => a.localeCompare(b)));
  const out = {
    description: "AGENTS.md 第5节 吞错留痕基线（只降不升）；刷新：node scripts/check-contracts.mjs --update-swallow-baseline",
    files: sorted,
  };
  fs.mkdirSync(path.dirname(baselinePath), { recursive: true });
  fs.writeFileSync(baselinePath, JSON.stringify(out, null, 2) + "\n", "utf8");
  return { ok: true, raised: [], total: cur.total, fileCount: Object.keys(sorted).length };
}

const isMainModule =
  Boolean(process.argv[1]) &&
  path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url));
if (isMainModule) {
  const rootDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
  const result = checkSwallowBaseline({ rootDir });
  for (const hint of result.hints) {
    console.log("ℹ️ " + hint);
  }
  if (result.errors.length > 0) {
    console.error("❌ 吞错留痕守卫未通过:\n" + result.errors.map((e) => "  - " + e).join("\n"));
    process.exit(1);
  }
  console.log(
    `✅ 吞错留痕守卫通过 (扫描 ${result.stats.scanned} 个生产 Rust 文件，存量基线内共 ${result.stats.total} 处)`
  );
}

#!/usr/bin/env node
/**
 * FD Claude Guard 1 秒跨界静态契约防错检查脚本（替代低效高频全量单测，专杀跨端漂移与低级隐患）
 * 校验 19 大维度：
 * 1. Rust #[tauri::command] & 参数 <-> src/lib/ipc.ts invoke 1:1 对齐
 * 2. Rust app.emit(...) <-> 前端 listen(...) 双向对齐
 * 3. diag-worker/src/index.js SQL 列名 <-> diag-worker/schema.sql 表定义一致
 * 4. 全站 CSS var(--*) 变量均在 src/styles/theme.css 或组件内定义
 * 5. 版本真源多端一致 & 协议统一 GPL-3.0
 * 6. 活跃 UI/Rust 用户文案不含已废弃页面称谓，严禁死页面遗留或引用 archive/
 * 7. sk 云端核验防裸连红线（精确函数体内校验，非本机回环地址禁止无代理发送 sessionKey）
 * 8. Gate 0 防错红线（非测试代码严禁对 clash-verge 执行 taskkill 强杀）
 * 9. 关键配置原子写盘（禁止固定 .json.tmp 或裸写 settings_path）与 PowerShell UTF-8 编码头（精确函数体内校验）
 * 10. Rust 生产源码外连域名白名单（WHATWG URL 校验 + 禁 userinfo '@'）与 NSIS 卸载/安装钩子安全守卫（禁 LPE / RMDir /r / 单引号分裂）
 * 11. 全量 Tauri IPC 反白名单主窗口隔离守卫（词法感知 + Fail-Closed 花括号闭合断言）
 * 12. PowerShell 5.1 提权 Set-ItemProperty 禁单引号拼接（任意先后顺序）+ 全仓生产代码禁裸 fs::write
 * 13. 全仓前端兜底版本号强制同步（Sidebar / SettingsModal / ipc.ts）
 * 14. Tauri 生产 CSP 指令级校验（禁 unsafe-inline/unsafe-eval/frame-ancestors 'none'）与内联脚本守卫（防 data-src 绕过）
 * 15. Windows 外部字节解码词法守卫（禁止对 .stdout/.stderr/.bytes 直接使用 from_utf8_lossy / from_utf8）
 * 16. 生产源码文件与函数体积红线（.rs <= 1000 / .ts/.tsx/.js <= 600 / 函数 <= 150，存量基线只降不升）
 * 17. 吞错留痕（AGENTS.md 第5节：let _ = / .ok(); / Result.unwrap_or_default() 增量门禁，scripts/swallow-baseline.json 只降不升）
 * 18. 高权限文件安全原语守卫 UnsafeFsGuard（preflight/rollback/mihomo/account_audit 禁裸 fs::copy / fs::remove_dir_all / fs::remove_file）
 * 19. 探针有界读体守卫 UnboundedRespTextGuard（mihomo 生产源码禁裸 .text().await，强制走有界流式读体）
 * 20. 前端 IPC 收口守卫 FrontendIpcBoundaryGuard（src/ 除 src/lib/ipc.ts 外禁导 @tauri-apps/api/core 或裸调 invoke(）
 * 21. 前端 DOM/动态代码安全守卫 FrontendUnsafeDomEvalGuard（src/ 禁 dangerouslySetInnerHTML / .innerHTML= / eval( / new Function(）
 * 22. 裸 fs::read_to_string 增量守卫 BareReadToStringGuard（src-tauri/src/ 生产源码只降不升，严禁新增裸读文件）
 */
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import ts from "typescript";
import { checkFileAndFunctionSizes } from "./file-size-guard.mjs";
import { checkSwallowBaseline, updateSwallowBaseline } from "./swallow-guard.mjs";
import {
  maskRustStrings,
  stripRustTestsAndComments,
  extractRustFnBodyByName,
  findDisallowedOutboundUrls,
  findUnsafeInlineScriptsInHtml,
  validateCspDirectives,
  checkNsisHooksSafety,
  findDirectUtf8OnWinBytes,
} from "./contract-lexer.mjs";

/**
 * 第 18 维静态守卫：扫描生产 Rust 代码（剥除 #[cfg(test)]、注释与字符串字面量），
 * 拦截裸调 fs::copy( / fs::remove_dir_all( / fs::remove_file( 及 use std::fs::{copy|remove_*} 导入绕过。
 */
export function findUnsafeFsCalls(rawSrc) {
  const prod = stripRustTestsAndComments(rawSrc);
  const masked = maskRustStrings(prod);
  const hits = [];
  const callRe = /(?<![A-Za-z0-9_])(?:std::)?fs::(copy|remove_dir_all|remove_file)\s*\(/g;
  let m;
  while ((m = callRe.exec(masked)) !== null) {
    const line = prod.slice(0, m.index).split("\n").length;
    hits.push({ line, api: `fs::${m[1]}`, snippet: m[0].trim() });
  }
  const useRe = /\buse\s+(?:std::)?fs::[^;\n]*\b(copy|remove_dir_all|remove_file)\b/g;
  while ((m = useRe.exec(masked)) !== null) {
    const line = prod.slice(0, m.index).split("\n").length;
    hits.push({ line, api: `use fs::${m[1]}`, snippet: m[0].trim() });
  }
  return hits.sort((a, b) => a.line - b.line);
}

/**
 * 第 19 维静态守卫：扫描 mihomo 生产 Rust 代码（剥除 #[cfg(test)]、注释与字符串字面量），
 * 永久禁止裸调 `.text().await`（强制走有界流式读体 read_resp_text_capped）。
 */
export function findUnboundedRespTextCalls(rawSrc) {
  const prod = stripRustTestsAndComments(rawSrc);
  const masked = maskRustStrings(prod);
  const hits = [];
  const re = /\.\s*text\s*\(\s*\)\s*\.\s*await\b/g;
  let m;
  while ((m = re.exec(masked)) !== null) {
    const line = prod.slice(0, m.index).split("\n").length;
    hits.push({ line, snippet: m[0].replace(/\s+/g, "") });
  }
  return hits;
}

/** 按文件扩展名选择精确的 TypeScript ScriptKind 并解析 AST */
function parseTsSourceFile(rawSrc, relPath = "file.tsx") {
  const lower = String(relPath || "").toLowerCase();
  const scriptKind = lower.endsWith(".ts")
    ? ts.ScriptKind.TS
    : lower.endsWith(".js") || lower.endsWith(".mjs") || lower.endsWith(".cjs")
      ? ts.ScriptKind.JS
      : lower.endsWith(".jsx")
        ? ts.ScriptKind.JSX
        : ts.ScriptKind.TSX;
  return ts.createSourceFile(relPath || "file.tsx", rawSrc, ts.ScriptTarget.Latest, true, scriptKind);
}

/** 提取静态字符串字面量或无插值模板字面量的文本值 */
function getStaticStringText(node) {
  if (!node) return null;
  if (ts.isStringLiteral(node) || ts.isNoSubstitutionTemplateLiteral(node)) {
    return node.text;
  }
  return null;
}

/** 判断属性名节点是否为指定静态键名 */
function matchesPropertyName(nameNode, expected) {
  if (!nameNode) return false;
  if (ts.isIdentifier(nameNode) || ts.isStringLiteral(nameNode) || ts.isNoSubstitutionTemplateLiteral(nameNode)) {
    return nameNode.text === expected;
  }
  if (ts.isComputedPropertyName(nameNode)) {
    return getStaticStringText(nameNode.expression) === expected;
  }
  return false;
}

/** 解包括号表达式或逗号表达式（如 `(0, eval)(...)`）获取实际被调用表达式 */
function unwrapCallableExpression(expr) {
  let cur = expr;
  while (cur) {
    if (ts.isParenthesizedExpression(cur)) {
      cur = cur.expression;
      continue;
    }
    if (ts.isBinaryExpression(cur) && cur.operatorToken.kind === ts.SyntaxKind.CommaToken) {
      cur = cur.right;
      continue;
    }
    break;
  }
  return cur;
}

const GLOBAL_EVAL_OWNERS = new Set(["window", "globalThis", "self"]);
const ASSIGNMENT_OPERATORS = new Set([
  ts.SyntaxKind.EqualsToken,
  ts.SyntaxKind.PlusEqualsToken,
  ts.SyntaxKind.BarBarEqualsToken,
  ts.SyntaxKind.AmpersandAmpersandEqualsToken,
  ts.SyntaxKind.QuestionQuestionEqualsToken,
]);

/**
 * 第 20 维静态守卫（AST 判定）：前端生产目录 `src/` 除 `src/lib/ipc.ts` 外，
 * 禁止直接从 `@tauri-apps/api/core` 导入或裸调用 `invoke(`。
 */
export function findDirectTauriInvokeInFrontend(rawSrc, relPath = "") {
  const norm = String(relPath || "").replace(/\\/g, "/");
  if (norm === "src/lib/ipc.ts") return [];
  const sf = parseTsSourceFile(rawSrc, norm || "file.tsx");
  const hits = [];
  const lineOf = (node) => sf.getLineAndCharacterOfPosition(node.getStart(sf)).line + 1;

  const visit = (node) => {
    if ((ts.isImportDeclaration(node) || ts.isExportDeclaration(node)) && node.moduleSpecifier) {
      if (getStaticStringText(node.moduleSpecifier) === "@tauri-apps/api/core") {
        hits.push({
          line: lineOf(node),
          kind: "import_tauri_core",
          snippet: node.getText(sf).trim().slice(0, 80),
        });
      }
    } else if (ts.isExternalModuleReference(node)) {
      if (getStaticStringText(node.expression) === "@tauri-apps/api/core") {
        hits.push({
          line: lineOf(node),
          kind: "import_tauri_core",
          snippet: node.getText(sf).trim().slice(0, 80),
        });
      }
    } else if (ts.isCallExpression(node)) {
      const callee = unwrapCallableExpression(node.expression);
      const isDynImport = callee.kind === ts.SyntaxKind.ImportKeyword;
      const isRequire = ts.isIdentifier(callee) && callee.text === "require";
      if ((isDynImport || isRequire) && node.arguments.length > 0) {
        if (getStaticStringText(node.arguments[0]) === "@tauri-apps/api/core") {
          hits.push({
            line: lineOf(node),
            kind: "import_tauri_core",
            snippet: node.getText(sf).trim().slice(0, 80),
          });
        }
      } else if (ts.isIdentifier(callee) && callee.text === "invoke") {
        hits.push({
          line: lineOf(node),
          kind: "direct_invoke",
          snippet: node.getText(sf).trim().slice(0, 80),
        });
      }
    }
    ts.forEachChild(node, visit);
  };

  visit(sf);
  return hits.sort((a, b) => a.line - b.line);
}

/**
 * 第 21 维静态守卫（AST 判定）：前端生产目录 `src/` 永久禁止 `dangerouslySetInnerHTML`、`.innerHTML =`、`eval(`、`new Function(`。
 */
export function findUnsafeDomOrEvalInFrontend(rawSrc, relPath = "file.tsx") {
  const sf = parseTsSourceFile(rawSrc, relPath);
  const hits = [];
  const lineOf = (node) => sf.getLineAndCharacterOfPosition(node.getStart(sf)).line + 1;

  const visit = (node) => {
    if (ts.isJsxAttribute(node) && ts.isIdentifier(node.name) && node.name.text === "dangerouslySetInnerHTML") {
      hits.push({ line: lineOf(node), kind: "dangerouslySetInnerHTML", snippet: "dangerouslySetInnerHTML" });
    } else if (
      (ts.isPropertyAssignment(node) || ts.isShorthandPropertyAssignment(node)) &&
      matchesPropertyName(node.name, "dangerouslySetInnerHTML")
    ) {
      hits.push({ line: lineOf(node), kind: "dangerouslySetInnerHTML", snippet: "dangerouslySetInnerHTML" });
    } else if (ts.isBinaryExpression(node) && ASSIGNMENT_OPERATORS.has(node.operatorToken.kind)) {
      const left = node.left;
      const isDotInnerHtml = ts.isPropertyAccessExpression(left) && left.name.text === "innerHTML";
      const isBracketInnerHtml =
        ts.isElementAccessExpression(left) && getStaticStringText(left.argumentExpression) === "innerHTML";
      if (isDotInnerHtml || isBracketInnerHtml) {
        hits.push({
          line: lineOf(node),
          kind: "innerHTML_assign",
          snippet: `${left.getText(sf).trim()} ${node.operatorToken.getText(sf)}`,
        });
      }
    } else if (ts.isCallExpression(node)) {
      const callee = unwrapCallableExpression(node.expression);
      const isDirectEval = ts.isIdentifier(callee) && callee.text === "eval";
      const isGlobalEval =
        ts.isPropertyAccessExpression(callee) &&
        ts.isIdentifier(callee.expression) &&
        GLOBAL_EVAL_OWNERS.has(callee.expression.text) &&
        callee.name.text === "eval";
      if (isDirectEval || isGlobalEval) {
        hits.push({
          line: lineOf(node),
          kind: "eval_call",
          snippet: node.getText(sf).trim().slice(0, 80),
        });
      }
    } else if (ts.isNewExpression(node)) {
      const callee = unwrapCallableExpression(node.expression);
      const isDirectFn = ts.isIdentifier(callee) && callee.text === "Function";
      const isGlobalFn =
        ts.isPropertyAccessExpression(callee) &&
        ts.isIdentifier(callee.expression) &&
        GLOBAL_EVAL_OWNERS.has(callee.expression.text) &&
        callee.name.text === "Function";
      if (isDirectFn || isGlobalFn) {
        hits.push({
          line: lineOf(node),
          kind: "new_Function",
          snippet: node.getText(sf).trim().slice(0, 80),
        });
      }
    }
    ts.forEachChild(node, visit);
  };

  visit(sf);
  return hits.sort((a, b) => a.line - b.line);
}

/** 第 3 维扩展：校验 Worker SQL 中的 `DELETE FROM <table>` 表名必须存在于 schema.sql */
export function findInvalidWorkerDeleteSql(workerSrc, tableCols) {
  const issues = [];
  for (const dm of workerSrc.matchAll(/\bDELETE\s+FROM\s+([a-z_][a-z0-9_]*)\b/gi)) {
    const tbl = dm[1];
    if (!tableCols.has(tbl)) {
      issues.push(`[Worker SQL] DELETE 引用了 schema.sql 不存在的表: ${tbl}`);
    }
  }
  return issues;
}

/** 第 5 维扩展：从 Cargo.lock 提取指定包名对应的 version 字段 */
export function extractCargoLockPackageVersion(lockContent, pkgName = "fd-claude-guard") {
  const escaped = pkgName.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const m = String(lockContent || "").match(
    new RegExp(`\\[\\[package\\]\\]\\r?\\nname\\s*=\\s*"${escaped}"\\r?\\nversion\\s*=\\s*"([^"]+)"`)
  );
  return m ? m[1] : null;
}

/** 第 22 维存量只降不升基线：src-tauri/src/ 生产代码中裸 fs::read_to_string 上限（已清零的 logger/rollback/agy_* 已从基线移除进入永久 0 容忍硬门禁） */
export const BARE_READ_TO_STRING_BASELINE = Object.freeze({
  "src-tauri/src/account_audit/mod.rs": 1,
  "src-tauri/src/account_audit/obs.rs": 1,
  "src-tauri/src/maintenance/mod.rs": 3,
  "src-tauri/src/mihomo/mod.rs": 3,
  "src-tauri/src/preflight/clash_ctl.rs": 3,
  "src-tauri/src/preflight/fix_flows.rs": 3,
  "src-tauri/src/preflight/mod.rs": 15,
  "src-tauri/src/startup_audit/mod.rs": 1,
  "src-tauri/src/telemetry/incidents.rs": 1,
  "src-tauri/src/telemetry/mod.rs": 3,
  "src-tauri/src/updater/mod.rs": 1,
});

/** 第 22 维静态守卫：扫描 Rust 生产源码（剥离 #[cfg(test)]、注释与字符串）中的裸 fs::read_to_string 调用或导入 */
export function findBareReadToStringCalls(rawSrc) {
  const prod = stripRustTestsAndComments(rawSrc);
  const masked = maskRustStrings(prod);
  const hits = [];
  const callRe = /(?<![A-Za-z0-9_])(?:std::)?fs::read_to_string\s*\(/g;
  let m;
  while ((m = callRe.exec(masked)) !== null) {
    const line = prod.slice(0, m.index).split("\n").length;
    hits.push({ line, api: "fs::read_to_string", snippet: m[0].trim() });
  }
  const useRe = /\buse\s+(?:std::)?fs::[^;\n]*\bread_to_string\b/g;
  while ((m = useRe.exec(masked)) !== null) {
    const line = prod.slice(0, m.index).split("\n").length;
    hits.push({ line, api: "use fs::read_to_string", snippet: m[0].trim() });
  }
  return hits.sort((a, b) => a.line - b.line);
}

/** 校验各文件裸 fs::read_to_string 数量不高于只降不升基线 */
export function checkBareReadToStringBudget(fileCounts, baseline = BARE_READ_TO_STRING_BASELINE) {
  const errors = [];
  const hints = [];
  for (const [rel, count] of Object.entries(fileCounts)) {
    const allowed = baseline[rel];
    if (typeof allowed !== "number") {
      if (count > 0) {
        errors.push(
          `[BareReadToStringGuard] ${rel} 新增裸 fs::read_to_string (${count} 处)，请改用带体积上限的有界读文件原语`
        );
      }
    } else if (count > allowed) {
      errors.push(
        `[BareReadToStringGuard] ${rel} 裸 fs::read_to_string 升至 ${count} 处（基线 ${allowed} 处；只降不升，禁止新增）`
      );
    }
  }
  for (const [rel, allowed] of Object.entries(baseline)) {
    const cur = fileCounts[rel] || 0;
    if (cur < allowed) {
      hints.push(`[BareReadToStringGuard] ${rel} 已从 ${allowed} 处降至 ${cur} 处（可择机收紧基线）`);
    }
  }
  return { errors, hints };
}

function runAllContractChecks() {
const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const errors = [];

// --update-swallow-baseline：刷新第 17 维基线（默认只允许下降；上升需显式 --allow-increase）后退出
if (process.argv.includes("--update-swallow-baseline")) {
  const r = updateSwallowBaseline({ rootDir: ROOT, allowIncrease: process.argv.includes("--allow-increase") });
  if (!r.ok) {
    console.error("❌ 拒绝刷新吞错基线：以下文件计数上升（只降不升；请补 log_swallow 或 // swallow-ok: 理由，确需上调加 --allow-increase）:\n" + r.raised.map((x) => "  - " + x).join("\n"));
    process.exit(1);
  }
  console.log(`✅ 已刷新 scripts/swallow-baseline.json（${r.fileCount} 文件，共 ${r.total} 处）`);
  process.exit(0);
}

function walk(dir, exts, out = []) {
  for (const ent of fs.readdirSync(dir, { withFileTypes: true })) {
    const p = path.join(dir, ent.name);
    if (ent.isDirectory()) {
      if (["node_modules", "target", "dist", ".git"].includes(ent.name)) continue;
      walk(p, exts, out);
    } else if (exts.some((e) => ent.name.endsWith(e))) {
      out.push(p);
    }
  }
  return out;
}

const toCamel = (s) => s.replace(/_([a-z0-9])/g, (_, c) => c.toUpperCase());
const normPath = (p) => String(p).replace(/\\/g, "/");
const isTestTsFile = (p) => {
  const n = normPath(p);
  return n.includes("/__tests__/") || n.includes("/src/test/") || /\.(test|spec)\.[cm]?[jt]sx?$/i.test(n);
};
const rsFiles = [
  ...walk(path.join(ROOT, "src-tauri/src"), [".rs"]),
  ...(fs.existsSync(path.join(ROOT, "src-tauri/quota-bridge/src"))
    ? walk(path.join(ROOT, "src-tauri/quota-bridge/src"), [".rs"])
    : []),
];
const tsFiles = walk(path.join(ROOT, "src"), [".ts", ".tsx", ".js", ".jsx", ".css"]);

// 1. Command & 参数检查
const libRs = fs.readFileSync(path.join(ROOT, "src-tauri/src/lib.rs"), "utf8");
const ghMatch = libRs.match(/tauri::generate_handler!\s*\[([\s\S]*?)\]/);
const registeredCmds = ghMatch
  ? ghMatch[1]
      .split(",")
      .map((s) => s.replace(/\/\/.*$/gm, "").trim())
      .filter(Boolean)
  : [];

const cmdDefs = new Map();
const cmdRegex =
  /#\[tauri::command(?:\(([^)]*)\))?\]\s*(?:pub\s+)?(?:async\s+)?fn\s+([A-Za-z0-9_]+)\s*\(([\s\S]*?)\)\s*(?:->|\{)/g;
for (const f of rsFiles) {
  const txt = fs.readFileSync(f, "utf8");
  let m;
  while ((m = cmdRegex.exec(txt))) {
    const renameAllSnake = /rename_all\s*=\s*"snake_case"/.test(m[1] || "");
    const params = [];
    let cur = "";
    let depth = 0;
    for (const ch of m[3]) {
      if (ch === "<" || ch === "(" || ch === "[" || ch === "{") depth++;
      else if (ch === ">" || ch === ")" || ch === "]" || ch === "}") depth--;
      if (ch === "," && depth === 0) {
        if (cur.trim()) params.push(cur.trim());
        cur = "";
      } else {
        cur += ch;
      }
    }
    if (cur.trim()) params.push(cur.trim());

    const expectedKeys = [];
    const optionalKeys = new Set();
    for (const p of params) {
      const pm = p.match(/^(?:mut\s+)?([A-Za-z0-9_]+)\s*:\s*([\s\S]+)$/);
      if (!pm) continue;
      if (/^(State<|AppHandle|tauri::AppHandle|Window|WebviewWindow|tauri::)/.test(pm[2].trim())) {
        continue;
      }
      const wire = renameAllSnake ? pm[1] : toCamel(pm[1]);
      expectedKeys.push(wire);
      if (/^Option</.test(pm[2].trim())) optionalKeys.add(wire);
    }
    cmdDefs.set(m[2], { expectedKeys, optionalKeys });
  }
}

const ipcTs = fs.readFileSync(path.join(ROOT, "src/lib/ipc.ts"), "utf8");
const invRegex = /invoke(?:<[^>]*>)?\(\s*"([A-Za-z0-9_]+)"\s*(?:,\s*\{([\s\S]*?)\}\s*)?\)/g;
let im;
const invokedCmds = new Set();
while ((im = invRegex.exec(ipcTs))) {
  const cmd = im[1];
  invokedCmds.add(cmd);
  if (!registeredCmds.includes(cmd)) {
    errors.push(`[Command] ipc.ts 调用了未注册的后端命令: ${cmd}`);
    continue;
  }
  const def = cmdDefs.get(cmd);
  if (!def) continue;
  const passedKeys = (im[2] || "")
    .split(",")
    .map((x) => x.trim().match(/^([A-Za-z0-9_]+)\s*(?::|$)/)?.[1])
    .filter(Boolean);
  for (const pk of passedKeys) {
    if (!def.expectedKeys.includes(pk)) {
      errors.push(`[Command] ${cmd} 传入了后端不存在的参数键 "${pk}" (期望: ${def.expectedKeys.join(", ")})`);
    }
  }
  for (const ek of def.expectedKeys) {
    if (!def.optionalKeys.has(ek) && !passedKeys.includes(ek)) {
      errors.push(`[Command] ${cmd} 缺少必填参数键 "${ek}"`);
    }
  }
}
for (const rc of registeredCmds) {
  if (!invokedCmds.has(rc)) errors.push(`[Command] 后端注册了前端未调用的孤儿命令: ${rc}`);
}

// 2. Event 双向对齐
const emitted = new Set();
const listened = new Set();
for (const f of rsFiles) {
  const txt = fs.readFileSync(f, "utf8");
  for (const m of txt.matchAll(/\.emit(?:_to)?\(\s*(?:[^,]+,\s*)?"(guard:\/\/[^"]+)"/g)) {
    emitted.add(m[1]);
  }
}
for (const f of tsFiles) {
  if (isTestTsFile(f)) continue;
  const txt = fs.readFileSync(f, "utf8");
  for (const m of txt.matchAll(/listen(?:<[^>]*>)?\(\s*"(guard:\/\/[^"]+)"/g)) {
    listened.add(m[1]);
  }
}
for (const ev of emitted) {
  if (!listened.has(ev)) errors.push(`[Event] 后端发送了前端未监听的事件: ${ev}`);
}
for (const ev of listened) {
  if (!emitted.has(ev)) errors.push(`[Event] 前端监听了后端未发送的事件: ${ev}`);
}

// 3. diag-worker D1 SQL 列名 vs schema.sql
const schemaSql = fs.readFileSync(path.join(ROOT, "diag-worker/schema.sql"), "utf8");
const tableCols = new Map();
for (const tm of schemaSql.matchAll(/CREATE TABLE IF NOT EXISTS\s+([a-z_]+)\s*\(([\s\S]*?)\);/gi)) {
  const cols = tm[2]
    .split("\n")
    .map((l) => l.trim().replace(/--.*$/, ""))
    .filter((l) => l && !/^(PRIMARY|UNIQUE|CHECK|FOREIGN)/i.test(l))
    .map((l) => l.split(/\s+/)[0]);
  tableCols.set(tm[1], new Set(cols));
}
const SQL_FN_KEYWORDS = new Set([
  "COUNT",
  "DISTINCT",
  "SUM",
  "AVG",
  "ROUND",
  "MIN",
  "MAX",
  "COALESCE",
  "CASE",
  "WHEN",
  "THEN",
  "ELSE",
  "END",
  "AS",
]);

function splitTopLevelSqlItems(selectClause) {
  const items = [];
  let depth = 0;
  let cur = "";
  for (const ch of selectClause) {
    if (ch === "(") depth++;
    else if (ch === ")") depth = Math.max(0, depth - 1);
    if (ch === "," && depth === 0) {
      items.push(cur.trim());
      cur = "";
    } else {
      cur += ch;
    }
  }
  if (cur.trim()) items.push(cur.trim());
  return items;
}

function extractSqlColumnRefs(expr) {
  const withoutAlias = expr.replace(/\s+AS\s+[a-z_][a-z0-9_]*\s*$/i, "").trim();
  if (/^[a-z_][a-z0-9_]*$/i.test(withoutAlias)) {
    return [withoutAlias];
  }
  const refs = [];
  for (const m of withoutAlias.matchAll(/\b([a-z_][a-z0-9_]*)\b/gi)) {
    const token = m[1];
    if (!SQL_FN_KEYWORDS.has(token.toUpperCase())) {
      refs.push(token);
    }
  }
  return refs;
}

const workerSrcDir = path.join(ROOT, "diag-worker/src");
const workerJs = fs
  .readdirSync(workerSrcDir)
  .filter((name) => name.endsWith(".js"))
  .sort()
  .map((name) => fs.readFileSync(path.join(workerSrcDir, name), "utf8"))
  .join("\n");
for (const qm of workerJs.matchAll(/SELECT\s+([\s\S]+?)\s+FROM\s+([a-z_]+)/gi)) {
  const cols = tableCols.get(qm[2]);
  if (!cols) {
    errors.push(`[Worker SQL] 引用了 schema.sql 不存在的表: ${qm[2]}`);
    continue;
  }
  for (const item of splitTopLevelSqlItems(qm[1])) {
    for (const selCol of extractSqlColumnRefs(item)) {
      if (!cols.has(selCol)) {
        errors.push(`[Worker SQL] 表 ${qm[2]} 中不存在列 "${selCol}"`);
      }
    }
  }
}
// P2-7 + P1-13：补齐 Worker INSERT INTO / ON CONFLICT DO UPDATE / 独立 UPDATE 表名与列名全量校验（真正覆盖 UPSERT）
for (const im of workerJs.matchAll(
  /INSERT\s+(?:OR\s+\w+\s+)?INTO\s+([a-z_]+)\s*\(([^)]+)\)([\s\S]*?)(?:`|"|;)/gi
)) {
  const tbl = im[1];
  const cols = tableCols.get(tbl);
  if (!cols) {
    errors.push(`[Worker SQL] INSERT 引用了 schema.sql 不存在的表: ${tbl}`);
    continue;
  }
  for (const rawCol of im[2].split(",")) {
    const c = rawCol.trim();
    if (c && !cols.has(c)) {
      errors.push(`[Worker SQL] INSERT 表 ${tbl} 中不存在列 "${c}"`);
    }
  }
  // 校验同一条语句内的 ON CONFLICT(...) DO UPDATE SET 列名
  const upsertMatch = im[3].match(/ON\s+CONFLICT\s*\(([^)]+)\)\s*DO\s+UPDATE\s+SET\s+([\s\S]+?)(?:\s+WHERE\b|\s+RETURNING\b|$)/i);
  if (upsertMatch) {
    for (const conflictCol of upsertMatch[1].split(",")) {
      const cc = conflictCol.trim();
      if (cc && !cols.has(cc)) {
        errors.push(`[Worker SQL] ON CONFLICT 表 ${tbl} 中不存在列 "${cc}"`);
      }
    }
    for (const assign of splitTopLevelSqlItems(upsertMatch[2])) {
      const lhs = assign.split("=")[0]?.trim();
      if (lhs && /^[a-z_][a-z0-9_]*$/i.test(lhs) && !cols.has(lhs)) {
        errors.push(`[Worker SQL] UPSERT 表 ${tbl} 中不存在列 "${lhs}"`);
      }
    }
  }
}
for (const um of workerJs.matchAll(/\bUPDATE\s+([a-z_]+)\s+SET\s+([\s\S]+?)(?:\s+WHERE\b|\s+RETURNING\b|`|")/gi)) {
  const tbl = um[1];
  if (tbl.toUpperCase() === "SET") continue;
  const cols = tableCols.get(tbl);
  if (!cols) {
    errors.push(`[Worker SQL] UPDATE 引用了 schema.sql 不存在的表: ${tbl}`);
    continue;
  }
  for (const assign of splitTopLevelSqlItems(um[2])) {
    const lhs = assign.split("=")[0]?.trim();
    if (lhs && /^[a-z_][a-z0-9_]*$/i.test(lhs) && !cols.has(lhs)) {
      errors.push(`[Worker SQL] UPDATE 表 ${tbl} 中不存在列 "${lhs}"`);
    }
  }
}
for (const issue of findInvalidWorkerDeleteSql(workerJs, tableCols)) {
  errors.push(issue);
}

// 4. CSS 变量完整性
const definedVars = new Set();
const usedVars = [];
for (const f of tsFiles) {
  if (isTestTsFile(f)) continue;
  const txt = fs.readFileSync(f, "utf8");
  for (const m of txt.matchAll(/(--[A-Za-z0-9_-]+)\s*:/g)) definedVars.add(m[1]);
  for (const m of txt.matchAll(/var\(\s*(--[A-Za-z0-9_-]+)\s*(?:,|\))/g)) {
    usedVars.push({ v: m[1], file: path.relative(ROOT, f) });
  }
}
for (const u of usedVars) {
  if (!definedVars.has(u.v)) errors.push(`[CSS] ${u.file} 使用了未定义的变量 ${u.v}`);
}

// 5. 版本真源 & GPL-3.0 协议一致性
const pkg = JSON.parse(fs.readFileSync(path.join(ROOT, "package.json"), "utf8"));
const tauriConf = JSON.parse(fs.readFileSync(path.join(ROOT, "src-tauri/tauri.conf.json"), "utf8"));
const cargoToml = fs.readFileSync(path.join(ROOT, "src-tauri/Cargo.toml"), "utf8");
const cargoVer = cargoToml.match(/^version\s*=\s*"([^"]+)"/m)?.[1];
const cargoLic = cargoToml.match(/^license\s*=\s*"([^"]+)"/m)?.[1];
const bridgeToml = fs.readFileSync(path.join(ROOT, "src-tauri/quota-bridge/Cargo.toml"), "utf8");
const bridgeVer = bridgeToml.match(/^version\s*=\s*"([^"]+)"/m)?.[1];
if (pkg.version !== tauriConf.version || pkg.version !== cargoVer || pkg.version !== bridgeVer) {
  errors.push(
    `[Version] 版本不一致: package=${pkg.version}, tauri=${tauriConf.version}, Cargo=${cargoVer}, quota-bridge=${bridgeVer}`
  );
}
const cargoLockPath = path.join(ROOT, "src-tauri/Cargo.lock");
if (fs.existsSync(cargoLockPath)) {
  const cargoLockVer = extractCargoLockPackageVersion(fs.readFileSync(cargoLockPath, "utf8"), "fd-claude-guard");
  if (cargoLockVer !== pkg.version) {
    errors.push(
      `[Version] src-tauri/Cargo.lock 中 fd-claude-guard 版本不一致: Cargo.lock=${cargoLockVer ?? "missing"} (期望 ${pkg.version})`
    );
  }
}
const siteDataPath = path.join(ROOT, "website/src/generated/site-data.json");
if (fs.existsSync(siteDataPath)) {
  const siteData = JSON.parse(fs.readFileSync(siteDataPath, "utf8"));
  const expectedInstaller = `FD.Claude.Guard_${pkg.version}_x64-setup.exe`;
  if (siteData.fallbackVersion !== pkg.version || siteData.fallbackFilename !== expectedInstaller) {
    errors.push(
      `[Version] website/src/generated/site-data.json 未同步: fallbackVersion=${siteData.fallbackVersion} (期望 ${pkg.version}), fallbackFilename=${siteData.fallbackFilename} (期望 ${expectedInstaller})`
    );
  }
}
if (pkg.license !== "GPL-3.0" || cargoLic !== "GPL-3.0") {
  errors.push(`[License] 协议非 GPL-3.0: package=${pkg.license}, Cargo=${cargoLic}`);
}
const settingsTsx = fs.readFileSync(path.join(ROOT, "src/components/SettingsModal.tsx"), "utf8");
if (settingsTsx.includes("MIT 开源") || !settingsTsx.includes("GPL-3.0 开源")) {
  errors.push(`[License] SettingsModal.tsx 开源标签未统一为 "GPL-3.0 开源"`);
}

// 6. 活跃 UI/后端文案废弃页面称谓、archive 引用与死页面检查
const activeTsSrcs = tsFiles.filter((f) => {
  const rel = path.relative(ROOT, f).replace(/\\/g, "/");
  return !rel.includes("__tests__") && !rel.startsWith("src/test/");
});
for (const f of [...rsFiles, ...activeTsSrcs]) {
  const rel = path.relative(ROOT, f).replace(/\\/g, "/");
  const raw = fs.readFileSync(f, "utf8");
  if (raw.includes("archive/")) {
    errors.push(`[ArchiveLeak] ${rel} 不应引用已归档目录 archive/`);
  }
  const lines = raw.split("\n");
  for (let i = 0; i < lines.length; i++) {
    const ln = lines[i];
    if (/^\s*(\/\/|\/\*|\*|\/\/!|\/\/\/)/.test(ln)) continue;
    if (rel === "src/components/CleanConfirmModal.tsx" && ln.includes("清理恢复")) continue;
    if (/环境维护|日志分析|守卫配置/.test(ln)) {
      errors.push(`[StaleCopy] ${rel}:${i + 1} 仍包含已废弃页面称谓: ${ln.trim().slice(0, 80)}`);
    }
  }
}
const pageDir = path.join(ROOT, "src/pages");
for (const ent of fs.readdirSync(pageDir, { withFileTypes: true })) {
  if (!ent.isFile() || !ent.name.endsWith(".tsx")) continue;
  const pageName = ent.name.replace(/\.tsx$/, "");
  const pageRel = `src/pages/${ent.name}`;
  const usedElsewhere = activeTsSrcs.some((f) => {
    const rel = path.relative(ROOT, f).replace(/\\/g, "/");
    if (rel === pageRel) return false;
    return fs.readFileSync(f, "utf8").includes(pageName);
  });
  if (!usedElsewhere) {
    errors.push(`[DeadPage] ${pageRel} 未在任何活跃前端源码中被引用，请清理或归档`);
  }
}

// Helper: 词法感知剥离注释并精准移除所有 #[cfg(test)] mod 块（绝不因注释或中部 mod tests; 截断后续生产代码）
const stripRustTests = (txt) => stripRustTestsAndComments(txt);

// 7. sk 云端核验防裸连红线（词法剥离注释 + 精确函数体提取，杜绝注释绕过与跨函数匹配）
const cloudProbeRs = stripRustTests(
  fs.readFileSync(path.join(ROOT, "src-tauri/src/account_audit/cloud_probe.rs"), "utf8")
);
const accountAuditRs = stripRustTests(
  fs.readFileSync(path.join(ROOT, "src-tauri/src/account_audit/mod.rs"), "utf8")
);
const cloudProbeFnBody = extractRustFnBodyByName(cloudProbeRs, "probe_session_key_readonly");
const cloudProbeFnMasked = cloudProbeFnBody ? maskRustStrings(cloudProbeFnBody) : null;
if (!cloudProbeFnMasked) {
  errors.push(`[AntiNakedSk] 未能在 cloud_probe.rs 中提取 probe_session_key_readonly 函数体`);
} else if (
  !cloudProbeFnMasked.includes("is_loopback_base_url") ||
  !cloudProbeFnMasked.includes("validated_proxy.is_none()")
) {
  errors.push(
    `[AntiNakedSk] cloud_probe.rs 的 probe_session_key_readonly 缺失 is_loopback_base_url 或 validated_proxy.is_none() 裸连拦截`
  );
}
const desktopVerifyBody = extractRustFnBodyByName(accountAuditRs, "run_desktop_cloud_verify");
const desktopVerifyMasked = desktopVerifyBody ? maskRustStrings(desktopVerifyBody) : null;
if (!desktopVerifyMasked) {
  errors.push(`[AntiNakedSk] 未能在 account_audit/mod.rs 中提取 run_desktop_cloud_verify 函数体`);
} else if (!/if\s+proxy_url\.is_none\(\)/.test(desktopVerifyMasked)) {
  errors.push(
    `[AntiNakedSk] account_audit/mod.rs 的 run_desktop_cloud_verify 函数体缺失 proxy_url.is_none() 拦截`
  );
}

// 8. Gate 0 红线：非测试源码严禁强杀 clash-verge
for (const f of rsFiles) {
  const rel = path.relative(ROOT, f).replace(/\\/g, "/");
  const lines = stripRustTests(fs.readFileSync(f, "utf8")).split("\n");
  for (let i = 0; i < lines.length; i++) {
    if (!/taskkill/i.test(lines[i])) continue;
    const win = lines.slice(Math.max(0, i - 3), Math.min(lines.length, i + 4)).join("\n");
    if (/clash-verge/i.test(win)) {
      errors.push(`[NoTaskkillClash] ${rel}:${i + 1} 违规出现强杀 clash-verge 的 taskkill 调用`);
    }
  }
}

// 9. 关键配置原子写与 PowerShell UTF-8 编码防回潮
const atomicCheckedFiles = [
  "src-tauri/src/account_audit/mod.rs",
  "src-tauri/src/maintenance/mod.rs",
  "src-tauri/src/updater/mod.rs",
  "src-tauri/src/mihomo/mod.rs",
  "src-tauri/src/config/mod.rs",
  "src-tauri/src/telemetry/mod.rs",
];
for (const rel of atomicCheckedFiles) {
  const prod = stripRustTests(fs.readFileSync(path.join(ROOT, rel), "utf8"));
  if (/\.with_extension\(\s*"json\.tmp"\s*\)/.test(prod)) {
    errors.push(`[AtomicWrite] ${rel} 仍使用固定 .with_extension("json.tmp")，请改为带 pid/seq 唯一临时文件`);
  }
  if (/fs::write\(\s*&settings_path\s*,/.test(prod)) {
    errors.push(`[AtomicWrite] ${rel} 对 settings_path 使用了裸 fs::write，请改用原子替换`);
  }
}
const rollbackRs = stripRustTests(
  fs.readFileSync(path.join(ROOT, "src-tauri/src/rollback/mod.rs"), "utf8")
);
for (const fnName of [
  "run_ps_elevated_checked",
  "detect_loopback_dns_physical_adapters",
  "capture_ipv6_baseline_if_needed",
]) {
  const fnBody = extractRustFnBodyByName(rollbackRs, fnName);
  if (!fnBody) {
    errors.push(`[WinUtf8] 未能在 rollback/mod.rs 中提取函数 ${fnName}`);
  } else if (!/OutputEncoding\s*=\s*\[System\.Text\.Encoding\]::UTF8/.test(fnBody)) {
    errors.push(`[WinUtf8] rollback/mod.rs 中的 ${fnName} 函数体缺失 PowerShell UTF-8 输出编码头`);
  }
}

// 10. 开源安全透明契约：Rust 生产源码外连 URL/域名白名单静态扫描断言
const ALLOWED_RUST_OUTBOUND_HOSTS = new Set([
  // 本机回环（Clash 代理 / 控制端口 / 本地单测回环）
  "127.0.0.1",
  "localhost",
  // Anthropic / Claude 官方接口与状态页
  "claude.ai",
  "api.anthropic.com",
  "status.anthropic.com",
  // 出口 IP 与纯净度探针（经本机代理只读）
  "api.ipapi.is",
  "ipinfo.io",
  "ip-api.com",
  "api.country.is",
  // Cloudflare 连通性探测、单节点多 IP/IPv6 轻验伤与 DoH 上游配置
  "cloudflare.com",
  "cp.cloudflare.com",
  "1.1.1.1",
  "[2606:4700:4700::1111]",
  "8.8.8.8",
  // 节点多平台（Gemini / Google / OpenAI / ChatGPT）只读连通性探测
  "www.google.com",
  "www.youtube.com",
  "aistudio.google.com",
  "generativelanguage.googleapis.com",
  "daily-cloudcode-pa.sandbox.googleapis.com",
  "api.openai.com",
  "chatgpt.com",
  // 网络急救宿主连通性复核
  "www.baidu.com",
  "connect.rom.miui.com",
  // 官方开源仓库、签名更新、微软商店 Claude 下载页与作者公开主页
  "github.com",
  "api.github.com",
  "x.com",
  "apps.microsoft.com",
  // 官方开源脱敏诊断排障服务（受开关与环境变量 FD_TELEMETRY_API_URL=off 约束）
  "diag.rookiebird.org",
]);

// 10b. NSIS 卸载钩子与 killswitch 防火墙阻断规则全量同步断言 + 单引号词法分裂守卫（防卸载后永久断网自锁）
const killswitchRs = stripRustTests(
  fs.readFileSync(path.join(ROOT, "src-tauri/src/killswitch/mod.rs"), "utf8")
);
const nsisHooks = fs.readFileSync(path.join(ROOT, "src-tauri/nsis/hooks.nsh"), "utf8");
for (const m of killswitchRs.matchAll(/(?:pub\s+)?const\s+(?:LEGACY_)?(?:FIREWALL_)?(?:WAKE_|PROBE_)?(?:HELPER_)?RULE(?:_[A-Z0-9]+)*_NAME\s*:\s*&str\s*=\s*"([^"]+)"/g)) {
  const ruleName = m[1];
  if (!nsisHooks.includes(`name="${ruleName}"`)) {
    errors.push(`[NsisUninstallFirewall] src-tauri/nsis/hooks.nsh 卸载钩子缺失防火墙规则清理: ${ruleName}`);
  }
}
for (const issue of checkNsisHooksSafety(nsisHooks)) {
  errors.push(issue);
}

// 11. 全量 Tauri IPC 反白名单主窗口隔离守卫（Deny-by-default）：
//     凡注册在 generate_handler! 中的命令，除显式登记的只读查询与 HUD 自身窗控命令外，100% 强制校验 ensure_main_window_caller，永久杜绝新增写/外连命令漏防！
const NON_MAIN_ALLOWED_CMDS = new Set([
  // HUD 自身只读/窗控所需命令
  "get_config",
  "get_snapshot",
  "resize_hud_height",
  "set_hud_edge_docked",
  "set_hud_dock_hover",
  "set_hud_pinned",
  "set_hud_folded",
  "show_main_window",
  "hide_main_window",
  "toggle_hud_window",
  // 纯只读检测/列表/状态查询与前端日志落盘命令（无宿主系统改写与破坏性外连）
  "run_preflight_checks",
  "get_nodes_and_quality",
  "get_deep_audit_status",
  "get_live_connections",
  "get_log_analysis",
  "inspect_telemetry_data",
  "preview_anonymous_feedback_payload",
  "list_backups",
  "inspect_claude_data_roots",
  "inspect_claude_desktop_install_cmd",
  "preview_claude_cleanup_plan_cmd",
  "audit_startup_items",
  "log_frontend_event",
  "get_recent_guard_logs",
  "inspect_rollback_status_cmd",
  "audit_account_local",
  "get_account_audit_history_report",
  "get_cached_app_update",
]);
const libRsNoComments = stripRustTests(fs.readFileSync(path.join(ROOT, "src-tauri/src/lib.rs"), "utf8"));
let guardedCmdCount = 0;
for (const cmd of registeredCmds) {
  if (NON_MAIN_ALLOWED_CMDS.has(cmd)) continue;
  guardedCmdCount++;
  const fnBody = extractRustFnBodyByName(libRsNoComments, cmd, true);
  if (fnBody === null) {
    errors.push(`[IpcWindowGuard] 未能在 src-tauri/src/lib.rs 精确提取受控命令 ${cmd} 函数体（或花括号失衡）`);
  } else {
    const fnMasked = maskRustStrings(fnBody);
    const hasMainGuard =
      /ensure_main_window_caller\s*\(/.test(fnMasked) ||
      (/window\.label\(\)\s*!=/.test(fnMasked) && /window\.label\(\)\s*!=\s*"main"/.test(fnBody));
    if (!hasMainGuard) {
      errors.push(`[IpcWindowGuard] 受控命令 ${cmd} 缺失主窗口权限隔离守卫 (ensure_main_window_caller)`);
    }
  }
}

// 12. PowerShell 5.1 提权无引号注入守卫（全仓扫描任意先后顺序）+ 全仓生产代码禁裸 fs::write 守卫（除两处原子写原语内部写临时文件外 0 豁免）
for (const f of rsFiles) {
  const rel = path.relative(ROOT, f).replace(/\\/g, "/");
  const prod = stripRustTests(fs.readFileSync(f, "utf8"));
  // 检测 Set-ItemProperty 前后 320 字符内任一方向出现单引号双写转义（防先转义再拼接与内联拼接两种绕过，大小写不敏感）
  for (const m of prod.matchAll(/Set-ItemProperty/gi)) {
    const start = Math.max(0, m.index - 320);
    const end = Math.min(prod.length, m.index + 320);
    const win = prod.slice(start, end);
    if (/\.replace\(\s*(?:'\\''|"'")\s*,\s*"''"\s*\)/.test(win)) {
      errors.push(
        `[Ps51QuoteInjection] ${rel} 禁止用单引号替换向 Set-ItemProperty 拼接用户可控值（PS 5.1 弯引号可闭合注入），请改用原生 winreg 或 Base64 解码表达式`
      );
      break;
    }
  }
  const lines = prod.split("\n");
  for (let i = 0; i < lines.length; i++) {
    const ln = lines[i];
    if (!/\bfs::write\s*\(/.test(ln)) continue;
    // 唯一合法豁免：主程序原子写原语内部写唯一临时文件
    if (rel === "src-tauri/src/config/mod.rs" && ln.includes("&tmp_path")) continue;
    errors.push(`[AtomicWrite] ${rel}:${i + 1} 生产代码禁止裸用 fs::write，请统一收口至 crate::config::atomic_write_text_safe`);
  }
}

// 13. 全仓前端兜底版本号强制同步守卫（杜绝 Sidebar.tsx / SettingsModal.tsx / ipc.ts 漏同步）
for (const rel of [
  "src/components/Sidebar.tsx",
  "src/components/SettingsModal.tsx",
  "src/lib/ipc.ts",
]) {
  const content = fs.readFileSync(path.join(ROOT, rel), "utf8");
  const expectedTag = `v${pkg.version}`;
  if (rel.endsWith("ipc.ts")) {
    const stageMatch = content.match(/stage:\s*"(v\d+\.\d+\.\d+)"/);
    if (!stageMatch || stageMatch[1] !== expectedTag) {
      errors.push(`[VersionFallbackSync] ${rel} 的 FALLBACK_PREFLIGHT.stage (${stageMatch?.[1] ?? "missing"}) 与 package.json (${expectedTag}) 不一致`);
    }
  } else {
    const verMatch = content.match(/__APP_VERSION__[\s\S]{0,120}?:\s*"(v\d+\.\d+\.\d+)"/);
    if (!verMatch || verMatch[1] !== expectedTag) {
      errors.push(`[VersionFallbackSync] ${rel} 的兜底版本号 (${verMatch?.[1] ?? "missing"}) 与 package.json (${expectedTag}) 不一致`);
    }
  }
}

// 14. Tauri 生产 CSP 指令级校验与同源嵌入式 AI 工具箱 iframe 合规守卫（防 unsafe-inline / data-src 绕过 / frame-ancestors 'none'）
const cspStr = String(tauriConf?.app?.security?.csp || "");
for (const issue of validateCspDirectives(cspStr)) {
  errors.push(`[ProdCsp] src-tauri/tauri.conf.json ${issue}`);
}
for (const relHtml of ["index.html", "hud.html", "public/aitools-game/index.html"]) {
  const htmlPath = path.join(ROOT, relHtml);
  if (fs.existsSync(htmlPath)) {
    const htmlContent = fs.readFileSync(htmlPath, "utf8");
    for (const issue of findUnsafeInlineScriptsInHtml(htmlContent)) {
      errors.push(`[ProdCsp] ${relHtml} ${issue}`);
    }
  }
}

// 15. Windows 外部字节解码词法守卫：禁止在 src-tauri 生产源码中对 `.stdout` / `.stderr` / `.bytes`
//     直接使用 `from_utf8_lossy` / `from_utf8`（必须收口至 `startup_audit::decode_windows_cmd_output`
//     或 `winreg::RegKey::get_value::<String>` / `killswitch::decode_reg_sz_utf16le`）。
//     白名单每项必须携带明确技术理由。
const RAW_WIN_BYTES_UTF8_ALLOWLIST = [
  {
    file: "src-tauri/src/account_audit/cloud_probe.rs",
    fnName: "curl_readonly_get",
    argPattern: /^&out\.stdout$/,
    // curl.exe 经由代理拉取远程 HTTPS 原始 HTTP 响应报文（RFC ASCII 响应头 + UTF-8 JSON/HTML 体），
    // 非 Windows OEM 控制台输出，绝不可按系统代码页（CP936/ACP）误转码。
    reason: "curl.exe stdout 为远程 HTTPS HTTP 响应报文（RFC ASCII 头 + UTF-8 正文），非 Windows OEM 控制台文本",
  },
];

for (const f of rsFiles) {
  const rel = path.relative(ROOT, f).replace(/\\/g, "/");
  const prod = stripRustTests(fs.readFileSync(f, "utf8"));
  for (const v of findDirectUtf8OnWinBytes(prod, rel, RAW_WIN_BYTES_UTF8_ALLOWLIST)) {
    errors.push(
      `[WinBytesUtf8Guard] ${rel}:${v.line} 禁止对 ${v.field} 直接使用 ${v.fnName} (${v.snippet})；命令输出请改用 startup_audit::decode_windows_cmd_output，注册表值请优先用 get_value::<String> 或 killswitch::decode_reg_sz_utf16le`
    );
  }
  for (const v of findDisallowedOutboundUrls(prod, ALLOWED_RUST_OUTBOUND_HOSTS)) {
    errors.push(
      `[OutboundDomainAllowlist] ${rel}:${v.line} ${v.reason}（如需新增，请同步更新 SECURITY-AUDIT.md 与 ALLOWED_RUST_OUTBOUND_HOSTS）`
    );
  }
  // P0-3 静态门禁：禁止生产代码裸名调用 Windows 系统命令（防 High IL / 仓库 CWD 劫持 RCE/LPE）
  if (rel !== "src-tauri/src/config/mod.rs") {
    const bareCmdRe =
      /\bCommand::new\(\s*"(cmd|cmd\.exe|powershell|powershell\.exe|netsh|netsh\.exe|sc|sc\.exe|schtasks|schtasks\.exe|taskkill|taskkill\.exe|ipconfig|ipconfig\.exe|explorer|explorer\.exe|rundll32|rundll32\.exe|reg|reg\.exe|icacls|icacls\.exe|wmic|wmic\.exe|where|where\.exe)"\s*\)/gi;
    for (const m of prod.matchAll(bareCmdRe)) {
      const ln = prod.slice(0, m.index).split("\n").length;
      errors.push(
        `[SystemExeAbsolutePath] ${rel}:${ln} 禁止裸名调用系统命令 ${m[0]}，请统一改用 crate::config::system_command(...) 或 System32 绝对路径原语`
      );
    }
  }
  // P0-1 静态门禁：全量 matchAll 扫描所有 CLAUDE_CONFIG_DIR 读取点（含 var 与 var_os），严禁绕过安全路径校验
  if (rel !== "src-tauri/src/config/mod.rs") {
    const cfgEnvRe = /\benv::var(?:_os)?\s*\(\s*"CLAUDE_CONFIG_DIR"\s*\)/g;
    for (const m of prod.matchAll(cfgEnvRe)) {
      const ctxSlice = prod.slice(Math.max(0, m.index - 200), m.index + 420);
      const hasGuard =
        ctxSlice.includes("is_safe_claude_config_dir") || ctxSlice.includes("is_safe_local_dir");
      if (!hasGuard) {
        const ln = prod.slice(0, m.index).split("\n").length;
        errors.push(
          `[ClaudeConfigDirGuard] ${rel}:${ln} 禁止绕过 is_safe_claude_config_dir / is_safe_local_dir 直接读取 CLAUDE_CONFIG_DIR`
        );
      }
    }
  }
}

// P1-1 静态门禁：NSIS hooks.nsh 读取 config.json 自启开关必须兼容 AppConfig camelCase 键名 bootStart
const nsisHooksPath = path.join(ROOT, "src-tauri/nsis/hooks.nsh");
if (fs.existsSync(nsisHooksPath)) {
  const nsisHooksRaw = fs.readFileSync(nsisHooksPath, "utf8");
  if (nsisHooksRaw.includes("config.json") && !nsisHooksRaw.includes("bootStart")) {
    errors.push(
      `[NsisConfigKeySync] src-tauri/nsis/hooks.nsh 读取 config.json 时缺失 camelCase 键名 bootStart（与 AppConfig 序列化真源不一致）`
    );
  }
}

// 16. 生产源码文件与函数体积红线（scripts/file-size-baseline.json 存量只降不升）
const fileSizeResult = checkFileAndFunctionSizes({ rootDir: ROOT });
for (const issue of fileSizeResult.errors) {
  errors.push(issue);
}

// 17. 吞错留痕（scripts/swallow-baseline.json 按文件只降不升）
const swallowResult = checkSwallowBaseline({ rootDir: ROOT });
for (const issue of swallowResult.errors) {
  errors.push(issue);
}
for (const hint of swallowResult.hints) {
  console.log("ℹ️ " + hint);
}

// 18. 高权限文件安全原语守卫 UnsafeFsGuard：preflight / rollback / mihomo / account_audit 生产代码永久禁裸 fs::copy / fs::remove_dir_all / fs::remove_file
// 19. 探针有界读体守卫 UnboundedRespTextGuard：mihomo 生产代码永久禁裸 .text().await
// 22. 裸 fs::read_to_string 增量守卫 BareReadToStringGuard：src-tauri/src/ 生产代码只降不升，严禁新增
const isRustTestFile = (rel) => /\/(?:tests|.*_tests?)\.rs$/i.test(rel) || /^tests\.rs$/i.test(rel);
const bareReadToStringCounts = {};
for (const f of rsFiles) {
  const rel = path.relative(ROOT, f).replace(/\\/g, "/");
  if (isRustTestFile(rel)) continue;
  const inUnsafeFsScope = /^src-tauri\/src\/(preflight|rollback|mihomo|account_audit)\//.test(rel);
  const inMihomoScope = /^src-tauri\/src\/mihomo\//.test(rel);
  const inMainCrateSrc = rel.startsWith("src-tauri/src/");
  if (!inUnsafeFsScope && !inMihomoScope && !inMainCrateSrc) continue;
  const raw = fs.readFileSync(f, "utf8");
  if (inUnsafeFsScope) {
    for (const hit of findUnsafeFsCalls(raw)) {
      errors.push(
        `[UnsafeFsGuard] ${rel}:${hit.line} 禁止裸调 ${hit.api} (${hit.snippet})，请改用 crate::config::{backup_file_safe, remove_file_safe, remove_dir_safe}`
      );
    }
  }
  if (inMihomoScope) {
    for (const hit of findUnboundedRespTextCalls(raw)) {
      errors.push(
        `[UnboundedRespTextGuard] ${rel}:${hit.line} 禁止裸调 ${hit.snippet}，请改用有界流式读体 read_resp_text_capped`
      );
    }
  }
  if (inMainCrateSrc) {
    const rtsHits = findBareReadToStringCalls(raw);
    if (rtsHits.length > 0) {
      bareReadToStringCounts[rel] = rtsHits.length;
    }
  }
}
const bareReadResult = checkBareReadToStringBudget(bareReadToStringCounts);
for (const issue of bareReadResult.errors) {
  errors.push(issue);
}
for (const hint of bareReadResult.hints) {
  console.log("ℹ️ " + hint);
}

// 20. 前端 IPC 收口守卫 FrontendIpcBoundaryGuard & 21. 前端 DOM/动态代码安全守卫 FrontendUnsafeDomEvalGuard
for (const f of tsFiles) {
  if (isTestTsFile(f) || f.endsWith(".css")) continue;
  const rel = path.relative(ROOT, f).replace(/\\/g, "/");
  const raw = fs.readFileSync(f, "utf8");
  for (const hit of findDirectTauriInvokeInFrontend(raw, rel)) {
    errors.push(
      `[FrontendIpcBoundaryGuard] ${rel}:${hit.line} 禁止在 src/lib/ipc.ts 之外直接导入 @tauri-apps/api/core 或调用 invoke (${hit.snippet})`
    );
  }
  for (const hit of findUnsafeDomOrEvalInFrontend(raw, rel)) {
    errors.push(
      `[FrontendUnsafeDomEvalGuard] ${rel}:${hit.line} 禁止使用不安全 DOM/动态执行原语 ${hit.kind} (${hit.snippet})`
    );
  }
}

if (errors.length > 0) {
  console.error("❌ 跨界静态契约检查未通过:\n" + errors.map((e) => `  - ${e}`).join("\n"));
  process.exit(1);
}

console.log(
  `✅ 静态契约检查通过 (22 维门禁全绿 | 吞错基线 ${swallowResult.stats.total} 处 | ${registeredCmds.length} commands (${guardedCmdCount} 主窗强隔离), ${emitted.size} events, ${definedVars.size} CSS vars, ${fileSizeResult.stats.scannedFileCount} 生产文件/${fileSizeResult.stats.scannedFnCount} 函数, v${pkg.version}, ${pkg.license})`
);
}

const isMainModule =
  Boolean(process.argv[1]) &&
  path.resolve(process.argv[1]).toLowerCase() === path.resolve(fileURLToPath(import.meta.url)).toLowerCase();
if (isMainModule) {
  runAllContractChecks();
}

/**
 * FD Claude Guard 第 16 维静态守卫：生产源码文件与函数体积红线
 *
 * 规则：
 * - 生产源码范围：src/、src-tauri/src/、src-tauri/quota-bridge/src/、diag-worker/src/、clash-scripts/
 *   （自动排除 tests/、__tests__/、src/test/、*.test.*、*.spec.*、Rust tests.rs 等单测文件）
 * - .rs 单文件 <= 1000 行；.ts/.tsx/.js 单文件 <= 600 行；单个生产函数 <= 150 非空代码行
 * - 基线（scripts/file-size-baseline.json）中已超标的文件与函数严格「只降不升」
 */
import fs from "node:fs";
import path from "node:path";
import ts from "typescript";
import {
  skipRustLiteralAt,
  stripRustTestsAndComments,
  maskRustStrings,
  extractRustBraceBlock,
} from "./contract-lexer.mjs";

export const FILE_SIZE_LIMITS = Object.freeze({
  rs: 1000,
  tsJs: 600,
  fnLines: 150,
});

export const PROD_SOURCE_ROOTS = Object.freeze([
  "src",
  "src-tauri/src",
  "src-tauri/quota-bridge/src",
  "diag-worker/src",
  "clash-scripts",
]);

const SKIP_DIRS = new Set(["node_modules", "target", "dist", ".git", ".tmp", ".runtime"]);

/** 统计文件物理行数（兼容 LF/CRLF，末尾单个换行不额外计为空行） */
export function countPhysicalLines(raw) {
  if (!raw) return 0;
  const normalized = raw.replace(/\r\n/g, "\n");
  const trimmedTail = normalized.endsWith("\n") ? normalized.slice(0, -1) : normalized;
  if (trimmedTail.length === 0) return 0;
  return trimmedTail.split("\n").length;
}

/** 统计已剥离注释的函数体内部非空代码行数（与 clippy::too_many_lines 口径一致） */
function countNonEmptyCodeLines(bodyNoComments) {
  let count = 0;
  for (const line of bodyNoComments.split("\n")) {
    if (line.trim().length > 0) count++;
  }
  return count;
}

/** 判断相对路径是否属于测试文件（排除出生产体积红线，鼓励 Rust 单测独立拆至 tests.rs） */
export function isExcludedTestSource(relPath) {
  const n = relPath.replace(/\\/g, "/");
  if (
    n.includes("/__tests__/") ||
    n.startsWith("src/test/") ||
    n.includes("/tests/") ||
    /\.(test|spec)\.[cm]?[jt]sx?$/i.test(n)
  ) {
    return true;
  }
  if (/\/(?:tests|.*_tests?)\.rs$/i.test(n) || /^tests\.rs$/i.test(n)) {
    return true;
  }
  return false;
}

/** 收集生产源码文件（相对路径，已按字典序排序以确保输出确定性） */
export function collectProdSourceFiles(rootDir, roots = PROD_SOURCE_ROOTS) {
  const files = [];
  const walk = (dir) => {
    for (const ent of fs.readdirSync(dir, { withFileTypes: true })) {
      const full = path.join(dir, ent.name);
      if (ent.isDirectory()) {
        if (SKIP_DIRS.has(ent.name)) continue;
        walk(full);
      } else if (/\.(rs|ts|tsx|js)$/.test(ent.name)) {
        const rel = path.relative(rootDir, full).replace(/\\/g, "/");
        if (!isExcludedTestSource(rel)) {
          files.push(rel);
        }
      }
    }
  };
  for (const sub of roots) {
    const abs = path.join(rootDir, sub);
    if (fs.existsSync(abs)) walk(abs);
  }
  return files.sort();
}

/** 为同文件内重名函数生成确定性唯一键（name, name#2, name#3...） */
function assignUniqueFnKeys(items) {
  const seen = new Map();
  return items.map((item) => {
    const prev = seen.get(item.name) || 0;
    const next = prev + 1;
    seen.set(item.name, next);
    const key = next === 1 ? item.name : `${item.name}#${next}`;
    return { ...item, key };
  });
}

/**
 * 扫描 Rust 生产源码中的所有函数体（自动跳过注释与 #[cfg(test)] mod 块）。
 * 识别紧邻函数签名前的 #[allow(...too_many_lines...)] 显式豁免属性。
 */
export function scanRustFunctions(rawSrc) {
  const prod = stripRustTestsAndComments(rawSrc);
  const masked = maskRustStrings(prod);
  const fnRe = /(?<![A-Za-z0-9_])fn\s+([A-Za-z_][A-Za-z0-9_]*)\b/g;
  const n = prod.length;
  const results = [];
  let m;

  while ((m = fnRe.exec(masked)) !== null) {
    const fnName = m[1];
    const fnStart = m.index;
    let i = fnStart + m[0].length;

    // 1. 跳过可选泛型 <...> 并定位参数列表 '('
    let angleDepth = 0;
    let aborted = false;
    while (i < n) {
      const litEnd = skipRustLiteralAt(prod, i);
      if (litEnd !== -1) {
        i = litEnd;
        continue;
      }
      const ch = prod[i];
      if (ch === "<") angleDepth++;
      else if (ch === ">" && angleDepth > 0 && prod[i - 1] !== "-") angleDepth--;
      else if (ch === "(" && angleDepth === 0) break;
      else if ((ch === ";" || ch === "{") && angleDepth === 0) {
        aborted = true;
        break;
      }
      i++;
    }
    if (aborted || i >= n || prod[i] !== "(") continue;

    // 2. 配对参数列表 (...)
    let parenDepth = 0;
    while (i < n) {
      const litEnd = skipRustLiteralAt(prod, i);
      if (litEnd !== -1) {
        i = litEnd;
        continue;
      }
      const ch = prod[i];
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
    if (parenDepth !== 0) continue;

    // 3. 越过返回类型与 where 子句，定位函数体开括号 '{'（跳过数组 const 泛型中的 []）
    let bracketDepth = 0;
    let openBrace = -1;
    while (i < n) {
      const litEnd = skipRustLiteralAt(prod, i);
      if (litEnd !== -1) {
        i = litEnd;
        continue;
      }
      const ch = prod[i];
      if (ch === "[") bracketDepth++;
      else if (ch === "]" && bracketDepth > 0) bracketDepth--;
      else if (ch === "{" && bracketDepth === 0) {
        openBrace = i;
        break;
      } else if (ch === ";" && bracketDepth === 0) {
        break;
      }
      i++;
    }
    if (openBrace === -1) continue;

    const blk = extractRustBraceBlock(prod, openBrace);
    if (!blk) continue;

    // 检查函数签名前 300 字符内是否存在 #[allow(...too_many_lines...)]（不可跨过前一个语句结尾 ';' 或 '}'）
    const lookback = masked.slice(Math.max(0, fnStart - 300), fnStart);
    const lastSep = Math.max(lookback.lastIndexOf(";"), lookback.lastIndexOf("}"));
    const attrZone = lastSep === -1 ? lookback : lookback.slice(lastSep + 1);
    const allowed = /#\[\s*allow\s*\([^)]*too_many_lines[^)]*\)\s*\]/.test(attrZone);

    const startLine = prod.slice(0, fnStart).split("\n").length;
    const lines = countNonEmptyCodeLines(blk.body);
    results.push({ name: fnName, lines, startLine, allowed });
    fnRe.lastIndex = blk.endIdx + 1;
  }

  return assignUniqueFnKeys(results);
}

/** 剥离 TS/TSX/JS 源码中的注释（保留换行以维持行号），基于完整 AST 节点提取注释区间，彻底免疫模板字符串插值/JSX/正则导致的状态漂移 */
function stripTsCommentsPreservingLines(rawSrc, sf) {
  const ranges = new Map();
  const collect = (list) => {
    if (!list) return;
    for (const r of list) {
      const prev = ranges.get(r.pos);
      if (prev === undefined || r.end > prev) ranges.set(r.pos, r.end);
    }
  };
  const visit = (node) => {
    collect(ts.getLeadingCommentRanges(rawSrc, node.pos));
    collect(ts.getTrailingCommentRanges(rawSrc, node.end));
    for (const child of node.getChildren(sf)) {
      visit(child);
    }
  };
  visit(sf);
  if (ranges.size === 0) return rawSrc;
  const sorted = [...ranges.entries()].sort((a, b) => a[0] - b[0]);
  let out = "";
  let pos = 0;
  for (const [start, end] of sorted) {
    if (start < pos) continue;
    out += rawSrc.slice(pos, start);
    out += rawSrc.slice(start, end).replace(/[^\n]/g, " ");
    pos = end;
  }
  out += rawSrc.slice(pos);
  return out;
}

/**
 * 扫描 TS/TSX/JS 生产源码中的具名函数、方法与变量赋值函数（仅按外层具名函数统计，不重复嵌套计入内联回调）。
 * 支持函数上方注释 `// @allow-too-many-lines` 显式豁免。
 */
export function scanTsJsFunctions(rawSrc, filePath = "file.tsx") {
  const scriptKind = filePath.endsWith(".tsx")
    ? ts.ScriptKind.TSX
    : filePath.endsWith(".ts")
      ? ts.ScriptKind.TS
      : filePath.endsWith(".jsx")
        ? ts.ScriptKind.JSX
        : ts.ScriptKind.JS;
  const sf = ts.createSourceFile(filePath, rawSrc, ts.ScriptTarget.Latest, true, scriptKind);
  const noComments = stripTsCommentsPreservingLines(rawSrc, sf);
  const rawLines = rawSrc.replace(/\r\n/g, "\n").split("\n");
  const results = [];

  const recordFn = (name, anchorNode, bodyNode) => {
    if (!bodyNode) return;
    const bodyStart = bodyNode.getStart(sf);
    const bodyEnd = bodyNode.getEnd();
    let inner = noComments.slice(bodyStart, bodyEnd);
    if (inner.startsWith("{") && inner.endsWith("}")) {
      inner = inner.slice(1, -1);
    }
    const startLine = sf.getLineAndCharacterOfPosition(anchorNode.getStart(sf)).line + 1;
    const prevLines = rawLines.slice(Math.max(0, startLine - 3), startLine - 1).join("\n");
    const allowed = /@allow-too-many-lines\b/.test(prevLines);
    results.push({
      name,
      lines: countNonEmptyCodeLines(inner),
      startLine,
      allowed,
    });
  };

  const visit = (node) => {
    if (ts.isFunctionDeclaration(node) && node.body) {
      recordFn(node.name ? node.name.text : "default", node, node.body);
      return;
    }
    if (ts.isExportAssignment(node) && (ts.isArrowFunction(node.expression) || ts.isFunctionExpression(node.expression))) {
      recordFn("default", node, node.expression.body);
      return;
    }
    if (ts.isMethodDeclaration(node) && node.body) {
      const name = node.name.getText(sf);
      recordFn(name, node, node.body);
      return;
    }
    if (
      ts.isPropertyAssignment(node) &&
      (ts.isArrowFunction(node.initializer) || ts.isFunctionExpression(node.initializer))
    ) {
      recordFn(node.name.getText(sf), node, node.initializer.body);
      return;
    }
    if (ts.isVariableDeclaration(node) && ts.isIdentifier(node.name) && node.initializer) {
      if (ts.isArrowFunction(node.initializer) || ts.isFunctionExpression(node.initializer)) {
        recordFn(node.name.text, node, node.initializer.body);
        return;
      }
      if (ts.isCallExpression(node.initializer)) {
        const fnArg = node.initializer.arguments.find(
          (a) => ts.isArrowFunction(a) || ts.isFunctionExpression(a)
        );
        if (fnArg) {
          const isStoreObjectFactory =
            ts.isObjectLiteralExpression(fnArg.body) ||
            (ts.isParenthesizedExpression(fnArg.body) &&
              ts.isObjectLiteralExpression(fnArg.body.expression));
          if (!isStoreObjectFactory) {
            recordFn(node.name.text, node, fnArg.body);
            return;
          }
        }
      }
    }
    ts.forEachChild(node, visit);
  };

  visit(sf);
  return assignUniqueFnKeys(results);
}

/** 扫描当前工作区生产源码并生成基线快照对象（仅记录超过红线的条目与存量豁免计数） */
export function buildFileSizeSnapshot(rootDir, limits = FILE_SIZE_LIMITS) {
  const prodFiles = collectProdSourceFiles(rootDir);
  const files = {};
  const functions = {};
  const exemptions = {};
  let scannedFnCount = 0;
  let exemptedFnCount = 0;

  for (const rel of prodFiles) {
    const raw = fs.readFileSync(path.join(rootDir, rel), "utf8");
    const isRs = rel.endsWith(".rs");
    const fileLimit = isRs ? limits.rs : limits.tsJs;
    const lineCount = countPhysicalLines(raw);
    if (lineCount > fileLimit) {
      files[rel] = lineCount;
    }

    const fns = isRs ? scanRustFunctions(raw) : scanTsJsFunctions(raw, rel);
    scannedFnCount += fns.length;
    let fileExemptions = 0;
    for (const fn of fns) {
      if (fn.allowed) {
        fileExemptions++;
        exemptedFnCount++;
      } else if (fn.lines > limits.fnLines) {
        functions[`${rel}::${fn.key}`] = fn.lines;
      }
    }
    if (fileExemptions > 0) {
      exemptions[rel] = fileExemptions;
    }
  }

  return {
    snapshot: {
      limits: { ...limits },
      files,
      functions,
      exemptions,
    },
    stats: {
      scannedFileCount: prodFiles.length,
      scannedFnCount,
      oversizedFileCount: Object.keys(files).length,
      oversizedFnCount: Object.keys(functions).length,
      exemptedFnCount,
    },
  };
}

/**
 * 执行第 16 维文件与函数体积红线校验：
 * - 未登记基线的新文件/新函数不得超过红线；
 * - 已登记基线的存量超标文件/函数与 too_many_lines 豁免数均严格「只降不升」；
 * - 校验基线自身 limits 字段未被人为调高绕过守卫。
 */
export function checkFileAndFunctionSizes({
  rootDir,
  baselinePath = path.join(rootDir, "scripts/file-size-baseline.json"),
  limits = FILE_SIZE_LIMITS,
}) {
  const errors = [];
  if (!fs.existsSync(baselinePath)) {
    return {
      errors: [`[FileSize] 缺失基线文件: ${path.relative(rootDir, baselinePath).replace(/\\/g, "/")}`],
      stats: { scannedFileCount: 0, scannedFnCount: 0, oversizedFileCount: 0, oversizedFnCount: 0, exemptedFnCount: 0 },
    };
  }

  let baseline;
  try {
    baseline = JSON.parse(fs.readFileSync(baselinePath, "utf8"));
  } catch (err) {
    return {
      errors: [`[FileSize] 基线文件解析失败: ${err.message}`],
      stats: { scannedFileCount: 0, scannedFnCount: 0, oversizedFileCount: 0, oversizedFnCount: 0, exemptedFnCount: 0 },
    };
  }

  const baseLimits = baseline?.limits;
  const isValidLimit = (val, max) => Number.isInteger(val) && val > 0 && val <= max;
  if (
    !baseLimits ||
    typeof baseLimits !== "object" ||
    !isValidLimit(baseLimits.rs, limits.rs) ||
    !isValidLimit(baseLimits.tsJs, limits.tsJs) ||
    !isValidLimit(baseLimits.fnLines, limits.fnLines)
  ) {
    errors.push(
      `[FileSize] 基线文件中的 limits 必须为合法正整数且禁止高于红线标准 (rs<=${limits.rs}, tsJs<=${limits.tsJs}, fnLines<=${limits.fnLines})`
    );
  }

  const rawExemptions = baseline?.exemptions;
  let baseExemptions = {};
  if (rawExemptions !== undefined) {
    const validObj =
      rawExemptions !== null &&
      typeof rawExemptions === "object" &&
      !Array.isArray(rawExemptions) &&
      Object.values(rawExemptions).every((v) => Number.isInteger(v) && v >= 0);
    if (!validObj) {
      errors.push("[FileSizeExemption] 基线文件中的 exemptions 必须为合法非负整数映射");
    } else {
      baseExemptions = rawExemptions;
    }
  }

  const baseFiles = baseline?.files || {};
  const baseFns = baseline?.functions || {};
  const prodFiles = collectProdSourceFiles(rootDir);
  let scannedFnCount = 0;
  let oversizedFileCount = 0;
  let oversizedFnCount = 0;
  let exemptedFnCount = 0;

  for (const rel of prodFiles) {
    const raw = fs.readFileSync(path.join(rootDir, rel), "utf8");
    const isRs = rel.endsWith(".rs");
    const fileLimit = isRs ? limits.rs : limits.tsJs;
    const lineCount = countPhysicalLines(raw);

    if (lineCount > fileLimit) {
      oversizedFileCount++;
      const allowedBase = baseFiles[rel];
      if (typeof allowedBase !== "number") {
        errors.push(
          `[FileSize] ${rel} 共 ${lineCount} 行，超出红线 ${fileLimit} 行（禁止新增超标文件，请按职责拆分子模块）`
        );
      } else if (lineCount > allowedBase) {
        errors.push(
          `[FileSize] ${rel} 膨胀至 ${lineCount} 行（基线 ${allowedBase} 行，红线 ${fileLimit} 行；超标文件只降不升，请先迁出等量代码到新子模块）`
        );
      }
    }

    const fns = isRs ? scanRustFunctions(raw) : scanTsJsFunctions(raw, rel);
    scannedFnCount += fns.length;
    let fileExemptions = 0;
    for (const fn of fns) {
      if (fn.allowed) {
        fileExemptions++;
        exemptedFnCount++;
        continue;
      }
      if (fn.lines <= limits.fnLines) continue;
      oversizedFnCount++;
      const fnId = `${rel}::${fn.key}`;
      const allowedBase = baseFns[fnId];
      if (typeof allowedBase !== "number") {
        errors.push(
          `[FnSize] ${rel}:${fn.startLine} 函数 ${fn.key} 共 ${fn.lines} 非空行，超出红线 ${limits.fnLines} 行（请拆分子函数或独立子模块）`
        );
      } else if (fn.lines > allowedBase) {
        errors.push(
          `[FnSize] ${rel}:${fn.startLine} 函数 ${fn.key} 膨胀至 ${fn.lines} 非空行（基线 ${allowedBase} 行，红线 ${limits.fnLines} 行；超标函数只降不升）`
        );
      }
    }
    if (fileExemptions > 0) {
      const allowedExBase = Number.isInteger(baseExemptions[rel]) ? baseExemptions[rel] : 0;
      if (fileExemptions > allowedExBase) {
        errors.push(
          `[FileSizeExemption] ${rel} 存在 ${fileExemptions} 处 too_many_lines 豁免（基线 ${allowedExBase} 处；只降不升，禁止新增豁免绕过体积红线）`
        );
      }
    }
  }

  return {
    errors,
    stats: {
      scannedFileCount: prodFiles.length,
      scannedFnCount,
      oversizedFileCount,
      oversizedFnCount,
      exemptedFnCount,
    },
  };
}

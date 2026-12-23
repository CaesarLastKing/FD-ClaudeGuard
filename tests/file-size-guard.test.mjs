import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import {
  countPhysicalLines,
  isExcludedTestSource,
  scanRustFunctions,
  scanTsJsFunctions,
  checkFileAndFunctionSizes,
} from "../scripts/file-size-guard.mjs";

function makeTempWorkspace(filesMap, baseline) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "fd-file-size-guard-"));
  for (const [rel, content] of Object.entries(filesMap)) {
    const abs = path.join(dir, rel);
    fs.mkdirSync(path.dirname(abs), { recursive: true });
    fs.writeFileSync(abs, content, "utf8");
  }
  const baselinePath = path.join(dir, "scripts/file-size-baseline.json");
  fs.mkdirSync(path.dirname(baselinePath), { recursive: true });
  fs.writeFileSync(baselinePath, JSON.stringify(baseline, null, 2), "utf8");
  return { dir, baselinePath };
}

test("countPhysicalLines：LF/CRLF 与末尾换行统计一致", () => {
  assert.equal(countPhysicalLines(""), 0);
  assert.equal(countPhysicalLines("a\nb\nc\n"), 3);
  assert.equal(countPhysicalLines("a\r\nb\r\nc\r\n"), 3);
  assert.equal(countPhysicalLines("a\nb\nc"), 3);
});

test("isExcludedTestSource：准确排除单测与 Rust 独立 tests.rs，不误排除生产代码", () => {
  assert.equal(isExcludedTestSource("src/pages/__tests__/App.test.tsx"), true);
  assert.equal(isExcludedTestSource("src/test/setup.ts"), true);
  assert.equal(isExcludedTestSource("src-tauri/src/preflight/tests.rs"), true);
  assert.equal(isExcludedTestSource("src-tauri/src/preflight/geo_tests.rs"), true);
  assert.equal(isExcludedTestSource("src-tauri/src/preflight/mod.rs"), false);
  assert.equal(isExcludedTestSource("src/pages/ConsolePage.tsx"), false);
});

test("scanRustFunctions：剔除 #[cfg(test)] 与注释，精准统计非空行并识别 #[allow(clippy::too_many_lines)]", () => {
  const bodyLines = Array.from({ length: 160 }, (_, i) => `    let x_${i} = ${i};`).join("\n");
  const src = `
// 注释里的 fn fake() {}
pub fn small_fn() -> i32 {
    // 注释行不计入
    1 + 1
}

#[allow(clippy::too_many_lines)]
pub async fn allowed_big_fn() {
${bodyLines}
}

pub fn oversized_fn() {
${bodyLines}
}

#[cfg(test)]
mod tests {
    fn huge_test_only() {
${bodyLines}
    }
}
`;
  const fns = scanRustFunctions(src);
  const byName = Object.fromEntries(fns.map((f) => [f.key, f]));
  assert.equal(byName.small_fn.lines, 1);
  assert.equal(byName.allowed_big_fn.lines, 160);
  assert.equal(byName.allowed_big_fn.allowed, true);
  assert.equal(byName.oversized_fn.lines, 160);
  assert.equal(byName.oversized_fn.allowed, false);
  assert.equal(byName.huge_test_only, undefined, "#[cfg(test)] 块内函数不应计入生产体积红线");
});

test("scanTsJsFunctions：精准识别函数声明与箭头函数并支持 @allow-too-many-lines 豁免", () => {
  const stmts = Array.from({ length: 155 }, (_, i) => `  const v${i} = ${i};`).join("\n");
  const src = `
export function bigComponent() {
${stmts}
  return null;
}

// @allow-too-many-lines
export const allowedArrow = () => {
${stmts}
  return 1;
};
`;
  const fns = scanTsJsFunctions(src, "src/pages/Demo.tsx");
  const byName = Object.fromEntries(fns.map((f) => [f.key, f]));
  assert.equal(byName.bigComponent.lines, 156);
  assert.equal(byName.bigComponent.allowed, false);
  assert.equal(byName.allowedArrow.lines, 156);
  assert.equal(byName.allowedArrow.allowed, true);
});

test("checkFileAndFunctionSizes：拦截新增超标文件、基线膨胀、新增超标函数与上调 limits，放行基线持平或下降", () => {
  const mkLines = (n, prefix = "let _ = 1;") => Array.from({ length: n }, () => prefix).join("\n") + "\n";
  const bigFnBody = Array.from({ length: 155 }, (_, i) => `    let v_${i} = ${i};`).join("\n");

  const { dir, baselinePath } = makeTempWorkspace(
    {
      // 1. 新增超标 .ts 文件（601 行，未在基线中 -> 必拦截）
      "src/new-giant.ts": mkLines(601, "export const x = 1;"),
      // 2. 基线存量 .rs 文件膨胀 1 行（基线 1050 -> 现状 1051 -> 必拦截）
      "src-tauri/src/legacy_grown.rs": mkLines(1051, "const A: i32 = 1;"),
      // 3. 基线存量 .rs 文件下降（基线 1050 -> 现状 1020 -> 应放行）
      "src-tauri/src/legacy_shrunk.rs": mkLines(1020, "const B: i32 = 1;"),
      // 4. 小文件但包含新增 155 行函数（未在基线中 -> 必拦截）
      "src-tauri/src/new_big_fn.rs": `pub fn boom() {\n${bigFnBody}\n}\n`,
      // 5. 同目录独立 Rust 单测超过 1000 行（应排除放行）
      "src-tauri/src/tests.rs": mkLines(1200, "const T: i32 = 1;"),
    },
    {
      limits: { rs: 1000, tsJs: 600, fnLines: 150 },
      files: {
        "src-tauri/src/legacy_grown.rs": 1050,
        "src-tauri/src/legacy_shrunk.rs": 1050,
      },
      functions: {},
    }
  );

  try {
    const res = checkFileAndFunctionSizes({ rootDir: dir, baselinePath });
    assert.ok(
      res.errors.some((e) => e.includes("[FileSize]") && e.includes("src/new-giant.ts")),
      "必须拦截新增超标 .ts 文件"
    );
    assert.ok(
      res.errors.some((e) => e.includes("[FileSize]") && e.includes("legacy_grown.rs")),
      "必须拦截基线文件膨胀"
    );
    assert.ok(
      !res.errors.some((e) => e.includes("legacy_shrunk.rs")),
      "基线文件行数下降时必须放行"
    );
    assert.ok(
      res.errors.some((e) => e.includes("[FnSize]") && e.includes("new_big_fn.rs") && e.includes("boom")),
      "必须拦截新增超 150 行生产函数"
    );
    assert.ok(
      !res.errors.some((e) => e.includes("tests.rs")),
      "Rust 独立 tests.rs 单测文件不应被生产体积红线误伤"
    );
    assert.equal(res.errors.length, 3, `应恰好命中 3 条违规，实际: ${res.errors.join(" | ")}`);

    // 额外负例：篡改基线 limits 上调红线或置为缺失/null 必须被拦截
    fs.writeFileSync(
      baselinePath,
      JSON.stringify({ limits: { rs: 9999, tsJs: 600, fnLines: 150 }, files: {}, functions: {} }),
      "utf8"
    );
    const tampered = checkFileAndFunctionSizes({ rootDir: dir, baselinePath });
    assert.ok(
      tampered.errors.some((e) => e.includes("limits 必须为合法正整数且禁止高于红线标准")),
      "必须拦截篡改基线 limits 绕过守卫"
    );
    fs.writeFileSync(
      baselinePath,
      JSON.stringify({ limits: { rs: null, tsJs: 600, fnLines: 150 }, files: {}, functions: {} }),
      "utf8"
    );
    const nullLimit = checkFileAndFunctionSizes({ rootDir: dir, baselinePath });
    assert.ok(
      nullLimit.errors.some((e) => e.includes("limits 必须为合法正整数且禁止高于红线标准")),
      "必须拦截 null/非法 limits 绕过守卫"
    );

    // 额外负例：TS/JS 匿名默认导出、属性函数、HOC 包装函数均须纳入扫描
    const bigBody = Array.from({ length: 160 }, (_, idx) => `  const v${idx} = ${idx};`).join("\n");
    const hocSrc = [
      `export default function () {\n${bigBody}\n}`,
      `const obj = { handler: () => {\n${bigBody}\n} };`,
      `const Wrapped = memo(() => {\n${bigBody}\n});`,
    ].join("\n");
    const scanned = scanTsJsFunctions(hocSrc, "src/sample.tsx");
    assert.equal(scanned.length, 3, `应扫出 default/handler/Wrapped 3 个函数，实际=${JSON.stringify(scanned)}`);
    assert.ok(scanned.every((f) => f.lines >= 160));
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("E7：scanTsJsFunctions 基于 AST 剥离注释，免疫模板字符串插值/嵌套模板/JSX/正则字面量干扰", () => {
  const src = `
export function complexSyntax(a: string, b: string) {
  const tpl = \`hello \${a} // 模板静态文本内斜杠不应被当注释\`;
  const nested = \`outer \${\`inner \${b} /* 非注释 */\`} // 仍为模板文本\`;
  const re = /https:\\/\\/example\\.com\\/\\/foo/; // 行尾真实注释
  // 纯注释行不计入
  /* 多行
     注释不计入 */
  const el = <div title={\`\${tpl}\`}>{/* JSX 注释不计入 */}<span>{nested}{re.source}</span></div>;
  return el;
}
`;
  const fns = scanTsJsFunctions(src, "src/components/Complex.tsx");
  assert.equal(fns.length, 1);
  // 有效代码行：tpl, nested, re, el, return el 共 5 行（注释行与 JSX 注释均被精准剥离，且模板/正则内容未被破坏）
  assert.equal(fns[0].name, "complexSyntax");
  assert.equal(fns[0].lines, 5, `期望精确 5 非空代码行，实际=${fns[0].lines}`);
});

test("E8：file-size-guard 对 too_many_lines 豁免实施只降不升基线约束，拦截新增 #[allow] 与 @allow-too-many-lines", () => {
  const bigRustBody = Array.from({ length: 155 }, (_, i) => `    let v_${i} = ${i};`).join("\n");
  const bigTsBody = Array.from({ length: 155 }, (_, i) => `  const v${i} = ${i};`).join("\n");

  const { dir, baselinePath } = makeTempWorkspace(
    {
      "src-tauri/src/new_ex.rs": `#[allow(clippy::too_many_lines)]\npub fn f1() {\n${bigRustBody}\n}\n`,
      "src-tauri/src/legacy_ex.rs": `#[allow(clippy::too_many_lines)]\npub fn f2() {\n${bigRustBody}\n}\n`,
      "src/new_ex.ts": `// @allow-too-many-lines\nexport function g1() {\n${bigTsBody}\n}\n`,
    },
    {
      limits: { rs: 1000, tsJs: 600, fnLines: 150 },
      files: {},
      functions: {},
      exemptions: {
        "src-tauri/src/legacy_ex.rs": 1,
      },
    }
  );

  try {
    const res = checkFileAndFunctionSizes({ rootDir: dir, baselinePath });
    assert.ok(
      res.errors.some((e) => e.includes("[FileSizeExemption]") && e.includes("src-tauri/src/new_ex.rs")),
      `必须拦截未登记基线的新增 Rust too_many_lines 豁免，实际=${JSON.stringify(res.errors)}`
    );
    assert.ok(
      res.errors.some((e) => e.includes("[FileSizeExemption]") && e.includes("src/new_ex.ts")),
      `必须拦截未登记基线的新增 TS @allow-too-many-lines 豁免，实际=${JSON.stringify(res.errors)}`
    );
    assert.ok(
      !res.errors.some((e) => e.includes("legacy_ex.rs")),
      "已登记基线且未超出豁免数量的存量文件应放行"
    );
    assert.equal(res.stats.exemptedFnCount, 3);

    // 负例：篡改 exemptions 为非法值必须拦截
    fs.writeFileSync(
      baselinePath,
      JSON.stringify({ limits: { rs: 1000, tsJs: 600, fnLines: 150 }, files: {}, functions: {}, exemptions: { "a.rs": -1 } }),
      "utf8"
    );
    const badEx = checkFileAndFunctionSizes({ rootDir: dir, baselinePath });
    assert.ok(badEx.errors.some((e) => e.includes("[FileSizeExemption]") && e.includes("合法非负整数映射")));
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

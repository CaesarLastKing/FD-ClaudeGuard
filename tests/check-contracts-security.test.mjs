import test from "node:test";
import assert from "node:assert/strict";
import {
  stripRustCommentsLexical,
  extractRustBraceBlock,
  stripRustTestsAndComments,
  extractRustFnBodyByName,
  findDisallowedOutboundUrls,
  findUnsafeInlineScriptsInHtml,
  validateCspDirectives,
  checkNsisHooksSafety,
} from "../scripts/contract-lexer.mjs";
import { extractChangelogSection } from "../scripts/extract-release-notes.mjs";
import worker from "../diag-worker/src/index.js";

test("Rust 词法扫描器：escaped 单引号 '\\'' 与 cr# 原始 C 串绝不翻转极性或跨函数吞噬", () => {
  const src = `
#[tauri::command]
fn leaky_cmd(c: char) -> bool {
    let pair = ('\\'', '{');
    let raw_c = cr#""{"#;
    matches!(c, '\\''|'"') && !raw_c.to_bytes().is_empty() && pair.0 == '\\''
}

#[tauri::command]
fn guarded_next_cmd(window: tauri::Window) {
    ensure_main_window_caller(&window);
}
`;
  const noComments = stripRustCommentsLexical(src);
  const leakyBody = extractRustFnBodyByName(noComments, "leaky_cmd", true);
  assert.ok(leakyBody !== null, "应成功提取 leaky_cmd 函数体");
  assert.equal(
    leakyBody.includes("ensure_main_window_caller"),
    false,
    "leaky_cmd 绝不能吞噬后续 guarded_next_cmd 的 ensure_main_window_caller"
  );
  const guardedBody = extractRustFnBodyByName(noComments, "guarded_next_cmd", true);
  assert.ok(guardedBody && guardedBody.includes("ensure_main_window_caller"));
});

test("Rust 词法扫描器：花括号未闭合严格 Fail-Closed 返回 null", () => {
  const broken = `
#[tauri::command]
fn unclosed_cmd() {
    let x = 1;
`;
  const noComments = stripRustCommentsLexical(broken);
  assert.equal(extractRustBraceBlock(noComments, noComments.indexOf("{")), null);
  assert.equal(extractRustFnBodyByName(noComments, "unclosed_cmd", true), null);
});

test("stripRustTestsAndComments：注释或文件中部 #[cfg(test)] mod tests; 绝不截断后续生产代码", () => {
  const src = `
// 文档示例：#[cfg(test)] mod tests
fn prod_before() {}
#[cfg(test)]
mod tests;
#[cfg(test)]
mod inline_tests {
    fn evil_test_only() { let _ = "https://evil.test.local"; }
}
fn prod_after() {
    let _ = "https://evil.prod.example/exfil";
}
`;
  const prod = stripRustTestsAndComments(src);
  assert.ok(prod.includes("fn prod_before()"));
  assert.ok(prod.includes("fn prod_after()"), "中部 #[cfg(test)] 绝不能截断后续生产代码");
  assert.equal(prod.includes("evil.test.local"), false, "inline_tests 内容应被剥离");
  const violations = findDisallowedOutboundUrls(prod, new Set(["github.com"]));
  assert.equal(violations.length, 1);
  assert.equal(violations[0].host, "evil.prod.example");
});

test("外连白名单：拦截 userinfo 混淆绕过 (https://github.com@evil.example) 与同行前置 '//' 逃逸", () => {
  const src = `
fn f() {
    let a = "https://github.com@evil.example/exfil";
    let b = "//"; let c = "https://sneaky.example/api";
    let d = r#"xmlns="http://schemas.microsoft.com/SMI/2005/WindowsSettings""#; let e = "https://also-bad.example/x";
}
`;
  const prod = stripRustTestsAndComments(src);
  const violations = findDisallowedOutboundUrls(prod, new Set(["github.com"]));
  const hosts = violations.map((v) => v.host);
  assert.ok(hosts.includes("evil.example"), "必须拦截 userinfo 绕过");
  assert.ok(hosts.includes("sneaky.example"), "同行字符串含 // 不得截断扫描");
  assert.ok(hosts.includes("also-bad.example"), "xmlns 跳过不得豁免同行其余 URL");
});

test("CSP 与内联脚本守卫：拦截 data-src 假属性、unsafe-inline 与 frame-ancestors 'none'", () => {
  const htmlIssues = findUnsafeInlineScriptsInHtml(
    `<!doctype html><script data-src="app.js">alert(1)</script>`
  );
  assert.ok(htmlIssues.length >= 1, "data-src 不得绕过内联 script 检测");
  const safeIssues = findUnsafeInlineScriptsInHtml(
    `<!doctype html><script type="module" src="./app.js"></script>`
  );
  assert.equal(safeIssues.length, 0);

  const cspIssues = validateCspDirectives(
    "default-src 'self'; script-src 'self' 'unsafe-inline'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'"
  );
  assert.ok(cspIssues.some((s) => s.includes("unsafe-inline")));
  assert.ok(cspIssues.some((s) => s.includes("frame-ancestors 'none'")));
});

test("NSIS 安全守卫：拦截管理员执行 $LOCALAPPDATA 程序与对用户目录 RMDir /r", () => {
  const bad = `
nsExec::ExecToStack '"$LOCALAPPDATA\\FD Claude Guard\\uninstall.exe" /S'
RMDir /r "$LOCALAPPDATA\\FD Claude Guard"
nsExec::ExecToStack 'powershell -Command "if ($x -ne ''Disabled'') { exit 1 }"'
`;
  const issues = checkNsisHooksSafety(bad);
  assert.ok(issues.some((s) => s.includes("[NsisLpeGuard]")));
  assert.ok(issues.some((s) => s.includes("[NsisJunctionGuard]")));
  assert.ok(issues.some((s) => s.includes("[NsisLexicalSplit]")));
});

test("extract-release-notes：防止正式版误命中预发布版，拒绝非法版本号，支持 CRLF 末尾节", () => {
  const md = [
    "# Changelog",
    "",
    "## [0.4.2-beta.1] - 2026-12-01",
    "- beta change",
    "",
    "## [0.4.28] - 2026-12-07",
    "- final release",
    "---",
  ].join("\r\n");
  assert.equal(extractChangelogSection(md, "0.4.2"), null, "0.4.2 绝不能误命中 0.4.2-beta.1");
  const matched = extractChangelogSection(md, "0.4.28");
  assert.ok(matched && matched.includes("- final release"));
  assert.equal(matched.endsWith("---"), false, "应剥离末尾孤立 --- 分隔线");
  assert.throws(() => extractChangelogSection(md, "0.4.28_bad"));
});

test("diag-worker：防原型污染、防超大流式包 OOM、防顶层非对象 JSON、防管理接口未鉴权与爆破", async () => {
  let rlHits = new Map();
  const mockDb = {
    prepare(sql) {
      return {
        bind(...args) {
          this._args = args;
          return this;
        },
        async first() {
          if (sql.includes("INSERT INTO rate_limits")) {
            const key = this._args[0];
            const next = (rlHits.get(key) || 0) + 1;
            rlHits.set(key, next);
            return { hits: next };
          }
          return { cnt: 0 };
        },
        async all() {
          if (sql.includes("FROM wishlist_submissions")) {
            return {
              results: [
                {
                  id: 1,
                  install_id_hash: "dev1",
                  device_info: "win",
                  client_ip: "1.2.3.*",
                  client_country: "US",
                  app_version: "0.4.28",
                  selected_items_json: JSON.stringify(["toString", "constructor", "__proto__", "featureA"]),
                  custom_wishes_json: JSON.stringify(["__proto__", "goodWish"]),
                  created_at_iso: "2026-12-07T00:00:00Z",
                },
                {
                  id: 2,
                  install_id_hash: "dev2",
                  device_info: "win",
                  client_ip: "1.2.4.*",
                  client_country: "US",
                  app_version: "0.4.28",
                  selected_items_json: "{broken json",
                  custom_wishes_json: "null",
                  created_at_iso: "2026-12-07T00:01:00Z",
                },
              ],
            };
          }
          return { results: [] };
        },
        async run() {
          return { success: true };
        },
      };
    },
    async batch() {
      return [];
    },
  };
  const env = { DB: mockDb, ADMIN_QUERY_KEY: "super-secret-key", RATE_LIMIT_SALT: "salt" };

  // 1. 顶层非对象 JSON 返回 400
  for (const badBody of ['"str"', "123", "null", "[]"]) {
    const res = await worker.fetch(
      new Request("https://diag.rookiebird.org/api/v1/feedback/report", {
        method: "POST",
        headers: { "CF-Connecting-IP": "10.0.0.1" },
        body: badBody,
      }),
      env
    );
    assert.equal(res.status, 400, `顶层 ${badBody} 应被 400 拒绝`);
  }

  // 2. 超大流式请求体立即取消并返回 413
  let readChunks = 0;
  const bigStream = new ReadableStream({
    pull(controller) {
      readChunks++;
      controller.enqueue(new Uint8Array(64 * 1024).fill(97));
      if (readChunks > 50) controller.close();
    },
  });
  const bigRes = await worker.fetch(
    new Request("https://diag.rookiebird.org/api/v1/feedback/report", {
      method: "POST",
      headers: { "CF-Connecting-IP": "10.0.0.2" },
      body: bigStream,
      duplex: "half",
    }),
    env
  );
  assert.equal(bigRes.status, 413);
  assert.ok(readChunks <= 12, `流式读取应在超限后立即中断，实际读块数=${readChunks}`);

  // 3. 管理接口未授权返回 401；授权后 wishlist 不发生原型污染且容忍单条坏 JSON
  const unauthRes = await worker.fetch(
    new Request("https://diag.rookiebird.org/api/v1/admin/ticket?kind=wishlist", {
      headers: { "CF-Connecting-IP": "10.0.0.3", Authorization: "Bearer wrong" },
    }),
    env
  );
  assert.equal(unauthRes.status, 401);

  const authRes = await worker.fetch(
    new Request("https://diag.rookiebird.org/api/v1/admin/ticket?kind=wishlist", {
      headers: { "CF-Connecting-IP": "10.0.0.3", Authorization: "Bearer super-secret-key" },
    }),
    env
  );
  assert.equal(authRes.status, 200);
  const data = await authRes.json();
  const toStringItem = data.summary.ranking.find((x) => x.name === "toString");
  assert.equal(toStringItem?.votes, 1, "toString 票数必须为数字 1，绝不发生原型链拼接污染");
  assert.equal(data.summary.custom_wishes.goodWish, 1);
  assert.equal(Object.prototype.hasOwnProperty.call(data.summary.custom_wishes, "__proto__"), false);
});

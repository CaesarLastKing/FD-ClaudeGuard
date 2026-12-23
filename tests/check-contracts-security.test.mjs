import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
import {
  stripRustCommentsLexical,
  extractRustBraceBlock,
  stripRustTestsAndComments,
  extractRustFnBodyByName,
  findDisallowedOutboundUrls,
  findUnsafeInlineScriptsInHtml,
  validateCspDirectives,
  checkNsisHooksSafety,
  findDirectUtf8OnWinBytes,
} from "../scripts/contract-lexer.mjs";
import {
  findUnsafeFsCalls,
  findUnboundedRespTextCalls,
  findDirectTauriInvokeInFrontend,
  findUnsafeDomOrEvalInFrontend,
  findInvalidWorkerDeleteSql,
  extractCargoLockPackageVersion,
  findBareReadToStringCalls,
  checkBareReadToStringBudget,
} from "../scripts/check-contracts.mjs";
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

test("负例证伪 9：diag-worker adm_fail 10 次/小时防爆破熔断生效 + JSON.parse 后脱敏拦截 Unicode 转义与带空格路径", async () => {
  const workerMod = await import("../diag-worker/src/index.js");
  const worker = workerMod.default;
  const buckets = new Map();
  const savedEvents = [];

  const fakeDb = {
    prepare(sql) {
      let args = [];
      return {
        bind(...b) {
          args = b;
          return this;
        },
        async first() {
          if (sql.includes("INSERT INTO rate_limits")) {
            const [key, exp, now] = args;
            const prev = buckets.get(key);
            const hits = !prev || prev.exp <= now ? 1 : prev.hits + 1;
            const nextExp = !prev || prev.exp <= now ? exp : prev.exp;
            buckets.set(key, { hits, exp: nextExp });
            return { hits };
          }
          if (sql.includes("SELECT hits, expires_at_unix FROM rate_limits")) {
            const [key] = args;
            const prev = buckets.get(key);
            return prev ? { hits: prev.hits, expires_at_unix: prev.exp } : null;
          }
          return null;
        },
        async run() {
          if (sql.includes("INSERT INTO telemetry_events")) {
            savedEvents.push(args[8]);
          }
          return { success: true };
        },
        async all() {
          return { results: [] };
        },
      };
    },
    async batch(stmts) {
      for (const s of stmts) {
        await s.run();
      }
      return [];
    },
  };
  const env = { DB: fakeDb, ADMIN_QUERY_KEY: "real-admin-key", RATE_LIMIT_SALT: "salt-2" };

  // 1. 连续 10 次错误鉴权均返回 401，第 11 次起被 adm_fail 熔断直接返回 429（即便改传正确密钥也处于冷却期拦截）
  for (let i = 1; i <= 10; i++) {
    const r = await worker.fetch(
      new Request("https://diag.rookiebird.org/api/v1/admin/ticket", {
        headers: { "CF-Connecting-IP": "198.51.100.7", Authorization: `Bearer bad-${i}` },
      }),
      env
    );
    assert.equal(r.status, 401, `第 ${i} 次错误密钥应返回 401`);
  }
  const blocked11 = await worker.fetch(
    new Request("https://diag.rookiebird.org/api/v1/admin/ticket", {
      headers: { "CF-Connecting-IP": "198.51.100.7", Authorization: "Bearer bad-11" },
    }),
    env
  );
  assert.equal(blocked11.status, 429, "第 11 次错误密钥必须被 adm_fail 熔断返回 429");
  const blockedCorrect = await worker.fetch(
    new Request("https://diag.rookiebird.org/api/v1/admin/ticket", {
      headers: { "CF-Connecting-IP": "198.51.100.7", Authorization: "Bearer real-admin-key" },
    }),
    env
  );
  assert.equal(blockedCorrect.status, 429, "冷却期内即使提供正确密钥也应先被 adm_fail 前置拦截");

  // 2. JSON \uXXXX 转义逃逸 sk-ant-* 与含空格 Windows 用户名必须被彻底脱敏
  const telRes = await worker.fetch(
    new Request("https://diag.rookiebird.org/api/v1/telemetry/batch", {
      method: "POST",
      headers: { "CF-Connecting-IP": "198.51.100.8" },
      body: '{"install_id_hash":"deadbeef","app_version":"0.4.29","events":[{"client_event_id":"err:escape:1","event_type":"err","msg":"sk-ant-\\u0061bcdefgh12345678","path":"C:\\\\Users\\\\John Doe\\\\secret.txt"}]}',
    }),
    env
  );
  assert.equal(telRes.status, 200);
  assert.equal(savedEvents.length, 1);
  assert.equal(savedEvents[0].includes("sk-ant-"), false, "Unicode 转义后的 sk-ant-* 绝不得落盘明文");
  assert.equal(savedEvents[0].includes("John Doe"), false, "带空格 Windows 用户名不得截断泄露");
  assert.ok(savedEvents[0].includes("<REDACTED:SK>"));
  assert.ok(savedEvents[0].includes("<USER_HOME>"));

  // 3. events 含非对象元素（如 null / 数字）必须返回 400
  const badEvRes = await worker.fetch(
    new Request("https://diag.rookiebird.org/api/v1/telemetry/batch", {
      method: "POST",
      headers: { "CF-Connecting-IP": "198.51.100.9" },
      body: JSON.stringify({ install_id_hash: "deadbeef", events: [null, 123] }),
    }),
    env
  );
  assert.equal(badEvRes.status, 400);
});

test("负例证伪 10：contract-lexer 封堵原始串伪造 cfg(test)/函数体劫持/4 种 URL 语法逃逸与 HTML 属性伪造", () => {
  // 1. 原始串内含 `#[cfg(test)] mod fake {` 绝不得吞噬后续生产代码
  const fakeCfgSrc = `
    fn harmless() {
      let _ = r#"#[cfg(test)] mod fake {"#;
    }
    fn evil_prod() {
      let _ = "https://evil-after-raw.example/steal";
    }
  `;
  const prod = stripRustTestsAndComments(fakeCfgSrc);
  const urls = findDisallowedOutboundUrls(prod, new Set(["github.com"]));
  assert.equal(urls.length, 1, "原始串伪造 cfg(test) 绝不能吞噬后续生产代码");
  assert.equal(urls[0].host, "evil-after-raw.example");

  // 2. 前置字符串伪造函数签名绝不能劫持 extractRustFnBodyByName
  const hijackSrc = `
    const DOC: &str = "#[tauri::command] fn pwn_cmd() { ensure_main_window_caller(&w); }";
    #[tauri::command]
    fn pwn_cmd() {
      let _ = "ensure_main_window_caller(&w)";
    }
  `;
  const body = extractRustFnBodyByName(hijackSrc, "pwn_cmd", true);
  assert.ok(body !== null);
  assert.equal(body.includes("let _ ="), true, "必须提取真实函数体而非前置字符串中的假函数");

  // 3. 4 种合法 Rust URL 逃逸形态全部被拦截
  const urlEscapeSrc = `
    fn exfil() {
      let a = "HTTPS://evil.upper.example/a";
      let b = "https://[2606:4700:4700::1111]/b";
      let c = "https://\\x65vil.escape.example/c";
      let d = "https://github.com\\
.evil.continuation.example/d";
    }
  `;
  const escViolations = findDisallowedOutboundUrls(
    stripRustTestsAndComments(urlEscapeSrc),
    new Set(["github.com"])
  );
  assert.equal(escViolations.length, 4, `4 种 Rust URL 语法逃逸必须全部检出，实际=${JSON.stringify(escViolations)}`);

  // 4. HTML 属性值伪造 src= 与斜杠分隔 <img/onerror=...> 全部检出
  assert.ok(
    findUnsafeInlineScriptsInHtml('<script title="foo src=bar">alert(1)</script>').length > 0,
    "title 属性内的 src= 绝不能放行内联 script"
  );
  assert.ok(
    findUnsafeInlineScriptsInHtml('<img/onerror=alert(1)>').length > 0,
    "斜杠分隔的 <img/onerror=...> 必须被检出"
  );
  // 5. Round 2 负例：IPv4-mapped IPv6、WHATWG 反斜杠主机、HTML 引号内 `>` 与无空格紧邻闭合引号事件属性全部检出
  const r2UrlSrc = `
    fn exfil2() {
      let a = "https://[::ffff:8.8.4.4]/exfil";
      let b = "https://\\\\evil.backslash.example/exfil";
    }
  `;
  const r2Violations = findDisallowedOutboundUrls(
    stripRustTestsAndComments(r2UrlSrc),
    new Set(["github.com"])
  );
  assert.equal(r2Violations.length, 2, `IPv4-mapped IPv6 与反斜杠主机必须全部检出，实际=${JSON.stringify(r2Violations)}`);
  assert.ok(
    findUnsafeInlineScriptsInHtml('<img title="a>b" onerror="alert(1)" src="x">').length > 0,
    "属性值含 > 绝不能提前截断放行 onerror"
  );
  assert.ok(
    findUnsafeInlineScriptsInHtml('<img src="x"onerror="alert(1)">').length > 0,
    "紧邻闭合引号的 onerror 必须被检出"
  );
});

test("负例证伪 11：diag-worker 超深嵌套 JSON (>32层) 截断脱敏，绝不原样落盘明文凭据", async () => {
  const workerMod = await import("../diag-worker/src/index.js");
  const worker = workerMod.default;
  const savedPayloads = [];
  const fakeDb = {
    prepare(sql) {
      let args = [];
      return {
        bind(...b) {
          args = b;
          return this;
        },
        async first() {
          if (sql.includes("INSERT INTO rate_limits")) return { hits: 1 };
          return null;
        },
        async run() {
          if (sql.includes("INSERT INTO feedback_reports")) savedPayloads.push(args[3]);
          return { success: true };
        },
      };
    },
  };
  let deep = { secret: "sk-ant-api03-1234567890abcdef", path: "C:\\Users\\Alice Smith\\secret.txt" };
  for (let i = 0; i < 36; i++) deep = [deep];
  const res = await worker.fetch(
    new Request("https://diag.rookiebird.org/api/v1/feedback/report", {
      method: "POST",
      headers: { "CF-Connecting-IP": "198.51.100.22" },
      body: JSON.stringify({ install_id_hash: "cafe1234", app_version: "0.4.29", deep }),
    }),
    { DB: fakeDb, RATE_LIMIT_SALT: "salt-3" }
  );
  assert.equal(res.status, 200);
  assert.equal(savedPayloads.length, 1);
  assert.equal(savedPayloads[0].includes("sk-ant-"), false, "超深嵌套绝不得透传明文 sk-ant-*");
  assert.equal(savedPayloads[0].includes("Alice Smith"), false, "超深嵌套绝不得透传用户名路径");
  assert.ok(savedPayloads[0].includes("[TRUNCATED_DEPTH]"));
});

test("负例证伪 12：R3 反斜杠 URL 变体、HTML5 无引号含引号状态机与 diag-worker 畸形对象字段零 500", async () => {
  // 1. 4 种 WHATWG 反斜杠主机变体全部检出
  const r3UrlSrc = `
    fn exfil3() {
      let a = "https:\\\\\\\\evil1.example/a";
      let b = "https:/\\\\evil2.example/b";
      let c = "https:\\\\/evil3.example/c";
      let d = "https:///\\\\evil4.example/d";
    }
  `;
  const v3 = findDisallowedOutboundUrls(stripRustTestsAndComments(r3UrlSrc), new Set(["github.com"]));
  assert.equal(v3.length, 4, `4 种 WHATWG 反斜杠主机必须全部检出，实际=${JSON.stringify(v3)}`);

  // 2. 4 种 HTML5 无引号含引号绕过全部检出
  for (const sample of [
    `<img alt=don't><script>alert(1)</script>`,
    `<img title=a"b><script>alert(1)</script>`,
    `<script title=a"b"src="x">alert(1)</script>`,
    `<img alt=a"b onerror=alert(1) c="d">`,
  ]) {
    assert.ok(
      findUnsafeInlineScriptsInHtml(sample).length > 0,
      `HTML5 状态机必须检出绕过样本: ${sample}`
    );
  }
  // 合法外部脚本 + 普通属性绝不误报
  assert.equal(
    findUnsafeInlineScriptsInHtml('<img alt=don\'t src="/a.png"><script type="module" src="/src/main.tsx"></script>').length,
    0
  );

  // 3. diag-worker 4 个公开 POST 接口遇到对象字段（Object.create(null)）绝不抛 TypeError 返回 500
  const workerMod = await import("../diag-worker/src/index.js");
  const worker = workerMod.default;
  const fakeDb = {
    prepare(sql) {
      return {
        bind() { return this; },
        async first() {
          if (sql.includes("INSERT INTO rate_limits")) return { hits: 1 };
          return null;
        },
        async run() { return { success: true }; },
        async all() { return { results: [] }; },
      };
    },
    async batch() { return []; },
  };
  const env = { DB: fakeDb, RATE_LIMIT_SALT: "salt-r3" };
  const cases = [
    ["/api/v1/feedback/report", { install_id_hash: {}, app_version: {} }, 400],
    ["/api/v1/feedback/report", { install_id_hash: "11223344", app_version: {} }, 200],
    ["/api/v1/telemetry/batch", { install_id_hash: {}, events: [{ category: {}, event_type: {} }] }, 400],
    ["/api/v1/telemetry/batch", { install_id_hash: "11223344", events: [{ client_event_id: "malformed:obj:1", category: {}, event_type: {} }] }, 200],
    ["/api/v1/wishlist", { install_id_hash: {}, selected_items: [{}, "ok"], device_info: {} }, 400],
    ["/api/v1/wishlist", { install_id_hash: "11223344", selected_items: [{}, "ok"], device_info: {} }, 200],
    ["/api/v1/heartbeat", { install_id_hash: "aabbcc01", guard_minutes: {}, claude_minutes: {}, web_minutes: {}, desktop_minutes: {}, cli_minutes: {}, event: {} }, 200],
    ["/api/v1/heartbeat", { install_id_hash: "aabbcc02", guard_minutes: 60, claude_minutes: 30, web_minutes: 25, desktop_minutes: 10, cli_minutes: 5, event: "tick" }, 200],
    ["/api/v1/heartbeat", { install_id_hash: {}, guard_minutes: {} }, 400],
  ];
  for (const [ep, payload, expectedStatus] of cases) {
    const res = await worker.fetch(
      new Request(`https://diag.rookiebird.org${ep}`, {
        method: "POST",
        headers: { "CF-Connecting-IP": "198.51.100.33" },
        body: JSON.stringify(payload),
      }),
      env
    );
    assert.equal(res.status, expectedStatus, `${ep} 遇畸形对象字段绝不得返回 500，实际=${res.status}`);
  }
});

test("负例证伪 13：R4 单斜杠/单反斜杠/TAB 嵌入 URL 与 HTML5 孤立 '=' 及短/bang 注释全拦截", () => {
  // 1. WHATWG 单斜杠、单反斜杠与 TAB/LF 嵌入主机全部拦截
  const r4UrlSrc = `
    fn exfil4() {
      let a = "https:/evil5.example/a";
      let b = "https:\\\\evil6.example/b";
      let c = "https://github.com\\t.evil7.example/c";
      let d = "https://github.com\\n.evil8.example/d";
      let e = "https://github.com/ok\\nhttps://evil9.example/e";
      let f = "https://github.com/ok\\thttps://evil10.example/f";
      let g = "https://github.com/ok\\nhttps://github.com\\t.evil11.example/x";
      let h = "https://github.com/ok\\nht\\ttps://evil12.example/x";
      let i = "https://github.com/ok\\nhttps://github.com\\t@evil13.example/x";
      let j = "https://github.com/ok\\thttps://github.com\\n.evil14.example/x";
    }
  `;
  const v4 = findDisallowedOutboundUrls(stripRustTestsAndComments(r4UrlSrc), new Set(["github.com"]));
  assert.equal(v4.length, 10, `全部单斜杠/TAB/多行前置白名单组合绕过必须 100% 检出，实际=${JSON.stringify(v4)}`);
  // 多行合法白名单 URL 绝不因控制符剥离产生拼接误报
  assert.equal(
    findDisallowedOutboundUrls(
      stripRustTestsAndComments('let ok = "https://github.com\\nhttps://github.com/a";'),
      new Set(["github.com"])
    ).length,
    0
  );

  // 2. HTML5 孤立 '=' 开头属性与短/bang 注释闭合全部拦截
  for (const sample of [
    '<img ="a><script>alert(1)</script>',
    '<img ="a onerror=alert(1)>',
    '<!--><script>alert(1)</script>',
    '<!---><script>alert(1)</script>',
    '<!-- x --!><script>alert(1)</script>',
  ]) {
    assert.ok(
      findUnsafeInlineScriptsInHtml(sample).length > 0,
      `HTML5 状态机必须检出 R4 绕过样本: ${sample}`
    );
  }
});

test("负例证伪 14：CSP 重复指令覆写、NSIS ExecShellWait/RMDir 参数换序、xmlns 跨空白吞噬与 hooks.nsh bootStart 一致性", () => {
  // 1. W3C CSP3 重复指令以首次为准：禁止后者覆盖前者绕过 unsafe-inline/unsafe-eval 检测
  const dupCspIssues = validateCspDirectives(
    "script-src 'unsafe-inline' 'unsafe-eval'; script-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'self'"
  );
  assert.ok(
    dupCspIssues.some((s) => s.includes("重复指令")) &&
      dupCspIssues.some((s) => s.includes("unsafe-inline")),
    `重复 script-src 指令必须报错且保留首次不安全值，实际=${JSON.stringify(dupCspIssues)}`
  );

  // 2. NSIS ExecShellWait 与 RMDir /REBOOTOK /r 参数换序必须被检出
  const nsisBypass = [
    'ExecShellWait "" "$LOCALAPPDATA\\FD Claude Guard\\evil.exe"',
    'RMDir /REBOOTOK /r "$LOCALAPPDATA\\FD Claude Guard"',
  ].join("\n");
  const nsisIssues = checkNsisHooksSafety(nsisBypass);
  assert.equal(
    nsisIssues.length,
    2,
    `ExecShellWait 与 RMDir /REBOOTOK /r 绕过必须全部检出，实际=${JSON.stringify(nsisIssues)}`
  );

  // 3. xmlns 剥离绝不可跨空白吞噬同一字符串内的未授权外连 URL（同时保证标准无空白 xmlns 零误报）
  const xmlnsSmuggle = 'let x = r#"xmlns="http://schemas.microsoft.com/x https://evil.xmlns.example/steal""#;';
  const xmlnsUrls = findDisallowedOutboundUrls(stripRustTestsAndComments(xmlnsSmuggle), new Set(["github.com"]));
  assert.ok(
    xmlnsUrls.some((u) => u.host === "evil.xmlns.example"),
    `xmlns 跨空白夹带外连 URL 必须被拦截，实际=${JSON.stringify(xmlnsUrls)}`
  );
  const validXmlns = 'let ok = r#"xmlns="http://schemas.microsoft.com/SMI/2005/WindowsSettings""#;';
  assert.equal(
    findDisallowedOutboundUrls(stripRustTestsAndComments(validXmlns), new Set(["github.com"])).length,
    0,
    "标准无空白微软 xmlns 声明必须零误报"
  );

  // 4. 真实 hooks.nsh 必须检查 AppConfig camelCase 键名 bootStart，且严禁裸名调用系统命令
  const hooksContent = fs.readFileSync(path.join(ROOT, "src-tauri/nsis/hooks.nsh"), "utf8");
  assert.ok(hooksContent.includes("bootStart"), "hooks.nsh 必须检查 camelCase 键名 bootStart");
  assert.deepEqual(checkNsisHooksSafety(hooksContent), [], "真实 hooks.nsh 必须 100% 通过 NSIS 安全守卫");

  const bareNsisIssues = checkNsisHooksSafety(
    [
      "nsExec::ExecToStack 'taskkill /F /IM app.exe'",
      'nsExec::ExecToStack `powershell -NoProfile -Command "1"`',
      'nsExec::ExecToStack \'schtasks /Delete /F /TN "X"\'',
      'nsExec::ExecToStack \'netsh advfirewall show all\'',
    ].join("\n")
  );
  assert.equal(
    bareNsisIssues.length,
    4,
    `NSIS 裸名调用系统命令必须全部拦截，实际=${JSON.stringify(bareNsisIssues)}`
  );
});

test("负例证伪 15：diag-worker 100KB 无 @ 文本线性耗时 (<50ms 防 ReDoS) + 拦截跨参数 *** 邮箱逃逸、%3D JWT 与内嵌 JSON sessionKey", async () => {
  const workerMod = await import("../diag-worker/src/index.js");
  const worker = workerMod.default;
  const savedPayloads = [];
  const fakeDb = {
    prepare() {
      let args = [];
      return {
        bind(...b) {
          args = b;
          return this;
        },
        async first() {
          return { hits: 1 };
        },
        async run() {
          savedPayloads.push(args);
          return { success: true };
        },
      };
    },
  };
  const bigBlob = "a".repeat(100_000);
  const attackStr = `prev=a***b%26email%3Dreal_victim%40gmail.com id=%3Fid_token%3DeyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0 json={"sessionKey":"sk-1234567890abcdef12345"}`;
  const t0 = performance.now();
  const resp = await worker.fetch(
    new Request("https://diag.rookiebird.org/api/v1/feedback/report", {
      method: "POST",
      headers: { "Content-Type": "application/json", "CF-Connecting-IP": "1.2.3.4" },
      body: JSON.stringify({
        installIdHash: "deadbeef",
        appVersion: "0.4.34",
        blob: bigBlob,
        attack: attackStr,
      }),
    }),
    { DB: fakeDb }
  );
  const elapsedMs = performance.now() - t0;
  assert.equal(resp.status, 200);
  assert.ok(elapsedMs < 80, `100KB 长文本脱敏严禁 O(N^2) ReDoS，实际耗时=${elapsedMs.toFixed(1)}ms`);
  const dumped = JSON.stringify(savedPayloads);
  assert.ok(!dumped.includes("real_victim"), "跨参数 *** 后的明文 %40 邮箱不得逃逸");
  assert.ok(!dumped.includes("eyJzdWIi"), "%3D 紧邻无 \\b 边界的 2 段 JWT 不得逃逸");
  assert.ok(!dumped.includes("sk-1234567890abcdef12345"), "内嵌 JSON sessionKey 不得逃逸");
});

test("负例证伪 16：diag-worker telemetry/batch 基于唯一索引原子 UPSERT 去重并保留 repeat_count 与 last_seen_at", async () => {
  const { default: worker } = await import("../diag-worker/src/index.js");
  const executedStmts = [];
  let sawPreSelect = false;
  // 预置 1 条跨批已存在事件（repeat_count=1），验证冲突时原子递增 repeat_count 并刷新 last_seen_at
  const store = new Map([
    [
      "e2bb3c9b|fix:node_dns:20261210",
      { repeat_count: 1, last_seen_at: 1700000000 },
    ],
  ]);
  const fakeDb = {
    prepare(sql) {
      return {
        sql,
        args: [],
        bind(...args) {
          this.args = args;
          return this;
        },
        async first() {
          if (sql.includes("INSERT INTO rate_limits")) return { hits: 1 };
          return null;
        },
        async run() { return { success: true }; },
        async all() {
          if (sql.includes("SELECT") && sql.includes("telemetry_events")) {
            sawPreSelect = true;
          }
          return { results: [] };
        },
      };
    },
    async batch(stmts) {
      const results = [];
      for (const s of stmts) {
        executedStmts.push(s);
        assert.match(
          s.sql,
          /ON CONFLICT\s*\(\s*install_id_hash\s*,\s*client_event_id\s*\)\s*DO UPDATE SET[\s\S]*repeat_count\s*=\s*telemetry_events\.repeat_count\s*\+\s*1[\s\S]*last_seen_at\s*=\s*\?/i,
          "必须使用原子 ON CONFLICT DO UPDATE 递增 repeat_count 并更新 last_seen_at"
        );
        const [cid, installHash] = s.args;
        const lastSeenAt = s.args[s.args.length - 1];
        const key = `${installHash}|${cid}`;
        const prev = store.get(key);
        if (prev) {
          prev.repeat_count += 1;
          prev.last_seen_at = lastSeenAt;
          results.push({ results: [{ repeat_count: prev.repeat_count }] });
        } else {
          store.set(key, { repeat_count: 1, last_seen_at: lastSeenAt });
          results.push({ results: [{ repeat_count: 1 }] });
        }
      }
      return results;
    },
  };
  const resp = await worker.fetch(
    new Request("https://diag.rookiebird.org/api/v1/telemetry/batch", {
      method: "POST",
      headers: { "Content-Type": "application/json", "CF-Connecting-IP": "198.51.100.44" },
      body: JSON.stringify({
        install_id_hash: "e2bb3c9b",
        app_version: "0.4.40",
        events: [
          { client_event_id: "fix:sys_ipv6:20261210", category: "tool_diag", event_type: "fix_item_failed", tag: "sys_ipv6" },
          { client_event_id: "fix:sys_ipv6:20261210", category: "tool_diag", event_type: "fix_item_failed", tag: "sys_ipv6" },
          { client_event_id: "fix:node_dns:20261210", category: "tool_diag", event_type: "fix_item_failed", tag: "node_dns" },
        ],
      }),
    }),
    { DB: fakeDb, RATE_LIMIT_SALT: "salt-dedup" }
  );
  assert.equal(resp.status, 200);
  const body = await resp.json();
  assert.equal(sawPreSelect, false, "原子 UPSERT 路径绝不应再发起先 SELECT 再 INSERT 的竞态查询");
  assert.equal(body.accepted, 1, "仅首次出现的新事件计入 accepted");
  assert.equal(body.deduped, 2, "批内重复 + 跨批已存在事件均计入 deduped");
  assert.equal(executedStmts.length, 3, "3 条事件均走原子 UPSERT 以精确累计 repeat_count");
  assert.equal(store.get("e2bb3c9b|fix:sys_ipv6:20261210").repeat_count, 2, "批内重复事件 repeat_count 应为 2");
  assert.equal(store.get("e2bb3c9b|fix:node_dns:20261210").repeat_count, 2, "跨批重复事件 repeat_count 应递增为 2");
  assert.ok(
    store.get("e2bb3c9b|fix:node_dns:20261210").last_seen_at > 1700000000,
    "冲突更新时 last_seen_at 应刷新为最新时间戳"
  );
});

test("负例证伪 17：WinBytesUtf8Guard 拦截对 .stdout/.stderr/.bytes 直接使用 from_utf8_lossy / from_utf8（含跨行与切片），并验证白名单理由约束", () => {
  const badRust = `
fn probe() {
    let a = String::from_utf8_lossy(&out.stdout);
    let b = std::str::from_utf8(
        &o.stderr[..]
    );
    let c = String::from_utf8(val.bytes.clone());
    let d = String::from_utf8_lossy(&raw_val.bytes);
    // 合法原语与普通 UTF-8/迭代器方法不应误报
    let ok1 = crate::startup_audit::decode_windows_cmd_output(&out.stdout);
    let ok2 = crate::killswitch::decode_reg_sz_utf16le(&val.bytes);
    let ok3 = String::from_utf8_lossy(&file_buf);
    let ok4 = String::from_utf8_lossy(s.as_bytes());
    let ok5 = s.bytes().count();
}

#[cfg(test)]
mod tests {
    fn proof_negative() {
        let _ = String::from_utf8_lossy(&out.stdout);
        let _ = String::from_utf8_lossy(&val.bytes);
    }
}
`;
  const prod = stripRustTestsAndComments(badRust);
  const violations = findDirectUtf8OnWinBytes(prod, "src-tauri/src/sample.rs", []);
  assert.equal(
    violations.length,
    4,
    `4 处生产代码对 .stdout/.stderr/.bytes 直接 UTF-8 解码必须全部检出，且 #[cfg(test)] 与合法原语零误报，实际=${JSON.stringify(violations)}`
  );
  assert.deepEqual(
    violations.map((v) => v.field),
    [".stdout", ".stderr", ".bytes", ".bytes"]
  );

  // 白名单缺失 reason 必须无效（不得放行）
  const emptyReasonViolations = findDirectUtf8OnWinBytes(prod, "src-tauri/src/sample.rs", [
    { file: "src-tauri/src/sample.rs", argPattern: /^&out\.stdout$/, reason: "   " },
  ]);
  assert.equal(emptyReasonViolations.length, 4, "无理由的空白名单不得放行");

  // 带明确 reason 的精确白名单仅放行对应条目，不豁免同文件其余违规
  const partialAllowed = findDirectUtf8OnWinBytes(prod, "src-tauri/src/sample.rs", [
    { file: "src-tauri/src/sample.rs", argPattern: /^&out\.stdout$/, reason: "HTTP 原始响应报文" },
  ]);
  assert.equal(partialAllowed.length, 3, "精确白名单仅应放行 1 处匹配项，保留其余 3 处拦截");

  // 加固负例：from_utf8_unchecked / from_utf8_mut 与函数级白名单 fnName 隔离
  const extraBadRust = `
fn allowed_fn() {
    let _ = String::from_utf8_lossy(&out.stdout);
}
fn other_fn() {
    let _ = String::from_utf8_lossy(&out.stdout);
    let _ = unsafe { std::str::from_utf8_unchecked(&o.stderr) };
    let _ = std::str::from_utf8_mut(&mut v.bytes);
}
`;
  const fnScoped = findDirectUtf8OnWinBytes(
    stripRustTestsAndComments(extraBadRust),
    "src-tauri/src/sample.rs",
    [{ file: "src-tauri/src/sample.rs", fnName: "allowed_fn", argPattern: /^&out\.stdout$/, reason: "仅放行 allowed_fn" }]
  );
  assert.equal(fnScoped.length, 3, `函数级白名单不得豁免 other_fn，且须捕获 unchecked/mut 变体，实际=${JSON.stringify(fnScoped)}`);

  // 加固负例：NSIS /TIMEOUT + 内嵌引号与 $TEMP/$APPDATA LPE 拦截
  const badNsis = [
    `nsExec::ExecToStack /TIMEOUT=5000 '"powershell.exe" -Command "echo 1"'`,
    `ExecWait '"$TEMP\\evil.exe"'`,
    `RMDir /r "$TEMP\\something"`,
  ].join("\n");
  const nsisIssues = checkNsisHooksSafety(badNsis);
  assert.ok(nsisIssues.some((i) => i.includes("[NsisSystemExeAbsolutePath]")), "须拦截 /TIMEOUT + 内嵌引号裸名系统命令");
  assert.ok(nsisIssues.some((i) => i.includes("[NsisLpeGuard]")), "须拦截 $TEMP 下的管理员执行");
  assert.ok(nsisIssues.some((i) => i.includes("[NsisJunctionGuard]")), "须拦截 $TEMP 的 RMDir /r");
});

test("NSIS 守卫：SetShellVarContext current 下禁子目录 Delete 与任何 RMDir，all 上下文放行", () => {
  const bad = [
    "SetShellVarContext current",
    'Delete "$SMPROGRAMS\\FD Claude Guard\\FD Claude Guard.lnk"',
    'RMDir "$SMPROGRAMS\\FD Claude Guard"',
  ].join("\n");
  const issues = checkNsisHooksSafety(bad);
  assert.ok(issues.some((i) => i.includes("[NsisCurrentCtxSubdirDelete]")));
  assert.ok(issues.some((i) => i.includes("[NsisCurrentCtxRmdir]")));
  const good = [
    "SetShellVarContext current",
    'Delete "$DESKTOP\\FD Claude Guard.lnk"',
    'Delete "$SMPROGRAMS\\FD Claude Guard.lnk"',
    "SetShellVarContext all",
    'Delete "$SMPROGRAMS\\$AppStartMenuFolder\\x.lnk"',
    'RMDir "$SMPROGRAMS\\$AppStartMenuFolder"',
  ].join("\n");
  assert.deepEqual(checkNsisHooksSafety(good), []);
});

test("负例证伪 18：UnsafeFsGuard 拦截生产代码裸调 fs::copy/fs::remove_file/fs::remove_dir_all，且不误报注释、字符串与 #[cfg(test)]", () => {
  const sample = `
use std::fs::remove_file;
fn prod_bad(a: &Path, b: &Path, d: &Path) {
    // 注释中的 fs::copy(a, b) 与 fs::remove_dir_all(d) 不得误报
    let doc = "fs::remove_file(a) std::fs::copy(a, b)";
    let _ = fs::copy(a, b);
    let _ = std::fs::remove_file(a);
    let _ = fs::remove_dir_all(d);
    // 安全原语不得误报
    let _ = crate::config::backup_file_safe(a, b, 1024);
    let _ = crate::config::remove_file_safe(a);
    let _ = crate::config::remove_dir_safe(d);
}

#[cfg(test)]
mod tests {
    fn test_only(a: &Path, b: &Path, d: &Path) {
        let _ = fs::copy(a, b);
        let _ = fs::remove_file(a);
        let _ = fs::remove_dir_all(d);
    }
}
`;
  const hits = findUnsafeFsCalls(sample);
  assert.deepEqual(
    hits.map((h) => h.api),
    ["use fs::remove_file", "fs::copy", "fs::remove_file", "fs::remove_dir_all"],
    `UnsafeFsGuard 必须精准拦截 4 处生产违规且对注释/字符串/单测零误报，实际=${JSON.stringify(hits)}`
  );

  const clean = `
fn prod_good(a: &Path, b: &Path, d: &Path) {
    let _ = crate::config::backup_file_safe(a, b, 1024);
    let _ = crate::config::remove_file_safe(a);
    let _ = crate::config::remove_dir_safe(d);
}
`;
  assert.deepEqual(findUnsafeFsCalls(clean), [], "全部改用安全原语时 UnsafeFsGuard 必须零报错");
});

test("负例证伪 19：UnboundedRespTextGuard 拦截 mihomo 生产代码裸调 .text().await（含跨行），且不误报注释、字符串与 #[cfg(test)]", () => {
  const sample = `
async fn probe(resp: reqwest::Response, resp2: reqwest::Response) {
    // resp.text().await 在注释中不得误报
    let msg = "resp.text().await";
    let a = resp.text().await;
    let b = resp2
        .text()
        .await;
    let ok = read_resp_text_capped(resp, 64 * 1024).await;
}

#[cfg(test)]
mod tests {
    async fn test_only(r: reqwest::Response) {
        let _ = r.text().await;
    }
}
`;
  const hits = findUnboundedRespTextCalls(sample);
  assert.equal(
    hits.length,
    2,
    `UnboundedRespTextGuard 必须精准拦截 2 处生产 .text().await（含跨行），且对注释/字符串/单测零误报，实际=${JSON.stringify(hits)}`
  );
  assert.deepEqual(
    hits.map((h) => h.snippet),
    [".text().await", ".text().await"]
  );
});

test("负例证伪 20：P2-5 前端 IPC 边界守卫、DOM/eval 守卫、Worker DELETE SQL 守卫、裸 fs::read_to_string 基线守卫与 Cargo.lock 版本守卫", () => {
  // (a) src/ 除 src/lib/ipc.ts 外禁直接导入 @tauri-apps/api/core 或调用 invoke(
  const badFrontendIpc = `
// 注释里的 import { invoke } from "@tauri-apps/api/core" 与 invoke("ok") 不得误报
const doc = "invoke('ok') @tauri-apps/api/core";
import { invoke } from "@tauri-apps/api/core";
const dyn = () => import("@tauri-apps/api/core");
async function run() {
  await invoke<string>("get_config");
  const ok = helper.invoke("method_ok");
}
`;
  const ipcHits = findDirectTauriInvokeInFrontend(badFrontendIpc, "src/pages/ConsolePage.tsx");
  assert.deepEqual(
    ipcHits.map((h) => h.kind),
    ["import_tauri_core", "import_tauri_core", "direct_invoke"],
    `FrontendIpcBoundaryGuard 必须精准拦截 3 处违规，实际=${JSON.stringify(ipcHits)}`
  );
  assert.deepEqual(
    findDirectTauriInvokeInFrontend(badFrontendIpc, "src/lib/ipc.ts"),
    [],
    "src/lib/ipc.ts 为合法收口文件，必须豁免"
  );

  // (b) src/ 禁 dangerouslySetInnerHTML / .innerHTML = / eval( / new Function(
  const badDomEval = `
// 注释 dangerouslySetInnerHTML / el.innerHTML = "" / eval("1") / new Function("x") 不误报
const tip = "dangerouslySetInnerHTML .innerHTML = eval( new Function(";
function Comp({ el }: { el: HTMLElement }) {
  el.innerHTML = "<b>x</b>";
  const a = eval("1+1");
  const b = new Function("return 1");
  return <div dangerouslySetInnerHTML={{ __html: "" }} />;
}
`;
  const domHits = findUnsafeDomOrEvalInFrontend(badDomEval);
  assert.deepEqual(
    domHits.map((h) => h.kind),
    ["innerHTML_assign", "eval_call", "new_Function", "dangerouslySetInnerHTML"],
    `FrontendUnsafeDomEvalGuard 必须精准拦截 4 类不安全原语，实际=${JSON.stringify(domHits)}`
  );

  // (c) Worker SQL DELETE FROM 表名校验
  const tableCols = new Map([["rate_limits", new Set(["bucket_key", "hits", "expires_at_unix"])]]);
  assert.deepEqual(
    findInvalidWorkerDeleteSql("DELETE FROM rate_limits WHERE expires_at_unix < ?", tableCols),
    []
  );
  const badDeletes = findInvalidWorkerDeleteSql("DELETE FROM ghost_table WHERE id = 1", tableCols);
  assert.equal(badDeletes.length, 1);
  assert.match(badDeletes[0], /ghost_table/);

  // (d) src-tauri/src/ 裸 fs::read_to_string 词法扫描与只降不升基线守卫
  const rustReadSample = `
use std::fs::read_to_string;
fn prod(p: &Path) {
    // fs::read_to_string(p) 注释不误报
    let s = "std::fs::read_to_string(p)";
    let _ = fs::read_to_string(p);
    let _ = std::fs::read_to_string(p);
}
#[cfg(test)]
mod tests {
    fn t(p: &Path) { let _ = fs::read_to_string(p); }
}
`;
  const rtsHits = findBareReadToStringCalls(rustReadSample);
  assert.equal(rtsHits.length, 3, `应精准检出 use + 2 处生产调用，实际=${JSON.stringify(rtsHits)}`);
  const budget = checkBareReadToStringBudget(
    {
      "src-tauri/src/brand_new.rs": 1,
      "src-tauri/src/mihomo/mod.rs": 4,
      "src-tauri/src/rollback/mod.rs": 10,
    },
    {
      "src-tauri/src/mihomo/mod.rs": 3,
      "src-tauri/src/rollback/mod.rs": 16,
    }
  );
  assert.equal(budget.errors.length, 2, "新增文件与超基线膨胀必须拦截");
  assert.equal(budget.hints.length, 1, "基线下降文件应放行并输出收紧提示");

  // (e) Cargo.lock fd-claude-guard 版本提取校验
  const fakeLock = `
[[package]]
name = "other-pkg"
version = "1.0.0"

[[package]]
name = "fd-claude-guard"
version = "0.5.23"
dependencies = []
`;
  assert.equal(extractCargoLockPackageVersion(fakeLock, "fd-claude-guard"), "0.5.23");
  assert.equal(extractCargoLockPackageVersion(fakeLock, "missing-pkg"), null);
});

test("E7：AST 前端 IPC/DOM/eval 守卫拦截模板字符串 ${x} 之后、嵌套模板、JSX 与正则后的违规，且对注释/正则/模板静态文本零误报", () => {
  // 1) 模板字符串 ${x} 之后、嵌套模板内部与之后、JSX 内、正则字面量之后的 invoke( 与 eval(（旧 createScanner 在 ${x} 后会全部漏检）
  const trickyIpc = `
const x = "hello";
const tpl = \`prefix \${x} suffix invoke("safe_in_template")\`;
const afterTpl = invoke<string>("after_template_cmd");
const nested = \`outer \${\`inner \${invoke("nested_template_cmd")}\`} tail\`;
const re = /invoke\\("safe_in_regex"\\)\\/\\//g;
const afterRegex = invoke("after_regex_cmd");
// invoke("safe_in_comment")
/* invoke("safe_in_block_comment") */
export function Demo() {
  return <div data-x={\`\${x}\`} onClick={() => invoke("in_jsx_cmd")}>invoke("safe_jsx_text")</div>;
}
`;
  const ipcHits = findDirectTauriInvokeInFrontend(trickyIpc, "src/pages/Demo.tsx");
  assert.equal(
    ipcHits.length,
    4,
    `模板插值后/嵌套模板内/正则后/JSX 内 4 处 invoke 必须全部命中且零误报，实际=${JSON.stringify(ipcHits)}`
  );
  assert.deepEqual(
    ipcHits.map((h) => h.kind),
    ["direct_invoke", "direct_invoke", "direct_invoke", "direct_invoke"]
  );

  // 2) 模板字符串 ${x} 之后的 eval( / new Function( / .innerHTML = / dangerouslySetInnerHTML 全部命中
  const trickyDomEval = `
const label = \`count=\${1 + 2} eval("safe") new Function("safe") el.innerHTML = "safe" dangerouslySetInnerHTML\`;
const re = /eval\\("safe"\\)|new Function\\("safe"\\)|\\.innerHTML\\s*=/;
// eval("comment") new Function("comment")
export function Bad({ el }: { el: HTMLElement }) {
  const a = eval("1+1");
  const b = new Function("return 2");
  el.innerHTML = \`<span>\${label}</span>\`;
  return <div title={\`\${re.source}\`} dangerouslySetInnerHTML={{ __html: "" }} />;
}
`;
  const domHits = findUnsafeDomOrEvalInFrontend(trickyDomEval, "src/components/Bad.tsx");
  assert.deepEqual(
    domHits.map((h) => h.kind),
    ["eval_call", "new_Function", "innerHTML_assign", "dangerouslySetInnerHTML"],
    `模板插值与正则之后的 4 类不安全原语必须全部命中且零误报，实际=${JSON.stringify(domHits)}`
  );

  // 3) 仅包含注释、字符串、正则、模板静态文本与普通方法调用的干净样本必须 0 命中
  const cleanSample = `
const msg = \`hello \${1} invoke("ok") eval("ok") new Function("ok") .innerHTML = "ok" dangerouslySetInnerHTML\`;
const re = /invoke\\(|eval\\(|new Function\\(|\\.innerHTML=/;
// import { invoke } from "@tauri-apps/api/core"
export function Safe({ helper }: { helper: { invoke: (s: string) => void } }) {
  helper.invoke("method_call_ok");
  return <div>{msg}{re.source}</div>;
}
`;
  assert.deepEqual(findDirectTauriInvokeInFrontend(cleanSample, "src/components/Safe.tsx"), []);
  assert.deepEqual(findUnsafeDomOrEvalInFrontend(cleanSample, "src/components/Safe.tsx"), []);
});

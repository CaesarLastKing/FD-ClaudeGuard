import test from "node:test";
import assert from "node:assert/strict";
import worker from "../diag-worker/src/index.js";

/** 构造最小可控 D1 mock，支持模拟未执行 003 迁移时的缺列异常或通用数据库异常 */
function createHeartbeatMockDb({ missingLatencyCols = false, failAlways = null } = {}) {
  const executed = [];
  const rateHits = new Map();

  function makeStmt(sql, args = []) {
    return {
      sql,
      args,
      bind(...bound) {
        return makeStmt(sql, bound);
      },
      async first() {
        if (/INSERT INTO rate_limits/i.test(sql)) {
          const key = args[0];
          const next = (rateHits.get(key) || 0) + 1;
          rateHits.set(key, next);
          return { hits: next };
        }
        if (/SELECT hits, expires_at_unix FROM rate_limits/i.test(sql)) {
          return null;
        }
        if (/SELECT COUNT/i.test(sql)) {
          return { cnt: 1 };
        }
        return null;
      },
      async all() {
        if (failAlways) throw new Error(failAlways);
        if (missingLatencyCols && /preflight_p(?:50|95)_ms/i.test(sql)) {
          throw new Error("D1_ERROR: no such column: preflight_p50_ms");
        }
        executed.push({ op: "all", sql, args });
        return { results: [{ day: "2026-12-10", dau: 1 }] };
      },
      async run() {
        if (failAlways) throw new Error(failAlways);
        executed.push({ op: "run", sql, args });
        return { success: true };
      },
    };
  }

  return {
    executed,
    prepare(sql) {
      return makeStmt(sql);
    },
    async batch(stmts) {
      if (failAlways) throw new Error(failAlways);
      for (const s of stmts) {
        if (missingLatencyCols && /preflight_p(?:50|95)_ms/i.test(s.sql)) {
          throw new Error(
            "D1_ERROR: table device_daily_activity has no column named preflight_p50_ms"
          );
        }
      }
      executed.push({
        op: "batch",
        sqls: stmts.map((s) => s.sql),
        args: stmts.map((s) => s.args),
      });
      return stmts.map(() => ({ success: true, results: [] }));
    },
  };
}

function makeHeartbeatRequest(payload) {
  return new Request("https://diag.example.test/api/v1/heartbeat", {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      "CF-Connecting-IP": "198.51.100.23",
      "CF-IPCountry": "US",
    },
    body: JSON.stringify(payload),
  });
}

test("F6: 已执行 003 迁移时心跳直接写入 preflight_p50_ms / preflight_p95_ms", async () => {
  const db = createHeartbeatMockDb({ missingLatencyCols: false });
  const resp = await worker.fetch(
    makeHeartbeatRequest({
      install_id_hash: "inst_normal_001",
      app_version: "0.5.4",
      guard_minutes: 12,
      preflight_p50_ms: 420,
      preflight_p95_ms: 1180,
      event: "tick",
    }),
    { DB: db }
  );
  assert.equal(resp.status, 200);
  const data = await resp.json();
  assert.equal(data.ok, true);
  assert.equal(data.degraded, undefined);
  assert.equal(db.executed.length, 1);
  assert.match(db.executed[0].sqls[0], /preflight_p50_ms/);
  assert.match(db.executed[0].sqls[0], /preflight_p95_ms/);
});

test("F6: 线上 D1 未执行 003 迁移时心跳自动回退不含新列的 INSERT 并记录告警日志", async () => {
  const db = createHeartbeatMockDb({ missingLatencyCols: true });
  const warns = [];
  const origWarn = console.warn;
  console.warn = (...args) => warns.push(args.join(" "));
  try {
    const resp = await worker.fetch(
      makeHeartbeatRequest({
        install_id_hash: "inst_legacy_002",
        app_version: "0.5.4",
        guard_minutes: 30,
        web_minutes: 10,
        preflight_p50_ms: 500,
        preflight_p95_ms: 1500,
        event: "tick",
      }),
      { DB: db }
    );
    assert.equal(resp.status, 200);
    const data = await resp.json();
    assert.equal(data.ok, true);
    assert.equal(data.degraded, true);
    assert.equal(db.executed.length, 1);
    assert.doesNotMatch(db.executed[0].sqls[0], /preflight_p50_ms/);
    assert.doesNotMatch(db.executed[0].sqls[0], /preflight_p95_ms/);
    assert.match(db.executed[0].sqls[0], /INSERT INTO device_daily_activity/);
    assert.ok(
      warns.some((w) => w.includes("003_add_preflight_latency.sql")),
      "缺列降级必须输出告警日志便于排查未执行迁移"
    );
  } finally {
    console.warn = origWarn;
  }
});

test("F6: 非缺列 SQL 故障时记录错误日志并返回 500，不静默吞错", async () => {
  const db = createHeartbeatMockDb({ failAlways: "D1_ERROR: database is locked" });
  const errs = [];
  const origErr = console.error;
  console.error = (...args) => errs.push(args.join(" "));
  try {
    const resp = await worker.fetch(
      makeHeartbeatRequest({
        install_id_hash: "inst_err_003",
        app_version: "0.5.4",
        event: "tick",
      }),
      { DB: db }
    );
    assert.equal(resp.status, 500);
    const data = await resp.json();
    assert.equal(data.ok, false);
    assert.ok(
      errs.some((e) => e.includes("database is locked")),
      "非缺列 SQL 故障必须输出错误日志"
    );
  } finally {
    console.error = origErr;
  }
});

test("F6: growth 查询在未执行 003 迁移时同样降级返回 200", async () => {
  const db = createHeartbeatMockDb({ missingLatencyCols: true });
  const warns = [];
  const origWarn = console.warn;
  console.warn = (...args) => warns.push(args.join(" "));
  try {
    const req = new Request("https://diag.example.test/api/v1/admin/ticket?kind=growth", {
      method: "GET",
      headers: {
        Authorization: "Bearer test-admin-key",
        "CF-Connecting-IP": "198.51.100.24",
      },
    });
    const resp = await worker.fetch(req, { DB: db, ADMIN_QUERY_KEY: "test-admin-key" });
    assert.equal(resp.status, 200);
    const data = await resp.json();
    assert.equal(data.ok, true);
    assert.equal(data.daily.length, 1);
    assert.ok(warns.some((w) => w.includes("growth query fallback")));
  } finally {
    console.warn = origWarn;
  }
});

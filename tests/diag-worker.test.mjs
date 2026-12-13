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

/** 构造真实内存 wishlist_submissions 表的 D1 mock，精确执行 WHERE 过滤、COUNT(DISTINCT) 与游标分页 */
function createWishlistMockDb(rows) {
  const rateHits = new Map();
  const sortedDesc = [...rows].sort((a, b) => b.id - a.id);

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
        if (/SELECT COUNT\(\*\) AS total_submissions FROM wishlist_submissions/i.test(sql)) {
          return { total_submissions: sortedDesc.length };
        }
        if (/SELECT COUNT\(DISTINCT install_id_hash\) AS unique_devices/i.test(sql)) {
          const [ex1, ex2] = args;
          const set = new Set(
            sortedDesc
              .map((r) => r.install_id_hash)
              .filter((h) => h !== ex1 && h !== ex2)
          );
          return { unique_devices: set.size };
        }
        if (/SELECT COUNT\(\*\) AS anonymous_submissions/i.test(sql)) {
          const [m1, m2] = args;
          const cnt = sortedDesc.filter(
            (r) => r.install_id_hash === m1 || r.install_id_hash === m2
          ).length;
          return { anonymous_submissions: cnt };
        }
        if (/SELECT COUNT\(DISTINCT client_ip\) AS unique_ips/i.test(sql)) {
          const [ex1, ex2] = args;
          const set = new Set(
            sortedDesc.map((r) => r.client_ip).filter((ip) => ip !== ex1 && ip !== ex2)
          );
          return { unique_ips: set.size };
        }
        return null;
      },
      async all() {
        if (/FROM wishlist_submissions WHERE id < \? ORDER BY id DESC LIMIT \?/i.test(sql)) {
          const [cursorId, limit] = args;
          const page = sortedDesc.filter((r) => r.id < cursorId).slice(0, limit);
          return { results: page };
        }
        return { results: [] };
      },
    };
  }

  return {
    prepare(sql) {
      return makeStmt(sql);
    },
  };
}

test("P3-01: wishlist 匿名混合统计口径精确分离 unique_devices 与 anonymous_submissions", async () => {
  const rows = [
    // 已识别设备 dev_A 重复提交 2 次：同项 "feature_a" 仅计 1 票，新项 "feature_b" 计 1 票
    {
      id: 1,
      install_id_hash: "dev_A",
      device_info: "Win11",
      client_ip: "203.0.113.*",
      client_country: "US",
      app_version: "0.5.5",
      selected_items_json: JSON.stringify(["feature_a"]),
      custom_wishes_json: JSON.stringify(["自定义1"]),
      created_at_iso: "2026-12-13T01:00:00Z",
    },
    {
      id: 2,
      install_id_hash: "dev_A",
      device_info: "Win11",
      client_ip: "203.0.113.*",
      client_country: "US",
      app_version: "0.5.5",
      selected_items_json: JSON.stringify(["feature_a", "feature_b"]),
      custom_wishes_json: JSON.stringify(["自定义1"]),
      created_at_iso: "2026-12-13T01:05:00Z",
    },
    // 已识别设备 dev_B 提交 1 次
    {
      id: 3,
      install_id_hash: "dev_B",
      device_info: "Win10",
      client_ip: "198.51.100.*",
      client_country: "JP",
      app_version: "0.5.5",
      selected_items_json: JSON.stringify(["feature_a"]),
      custom_wishes_json: JSON.stringify([]),
      created_at_iso: "2026-12-13T02:00:00Z",
    },
    // 3 条匿名提交（2 条 "anonymous" + 1 条空串 ""）：不得合并算作已识别设备，但每条按 row:id 独立计票
    {
      id: 4,
      install_id_hash: "anonymous",
      device_info: "Win11",
      client_ip: "unknown",
      client_country: "SG",
      app_version: "0.5.5",
      selected_items_json: JSON.stringify(["feature_a"]),
      custom_wishes_json: JSON.stringify(["匿名心愿"]),
      created_at_iso: "2026-12-13T03:00:00Z",
    },
    {
      id: 5,
      install_id_hash: "anonymous",
      device_info: "Win11",
      client_ip: "",
      client_country: "SG",
      app_version: "0.5.5",
      selected_items_json: JSON.stringify(["feature_a"]),
      custom_wishes_json: JSON.stringify(["匿名心愿"]),
      created_at_iso: "2026-12-13T03:10:00Z",
    },
    {
      id: 6,
      install_id_hash: "",
      device_info: "Win11",
      client_ip: "192.0.2.*",
      client_country: "HK",
      app_version: "0.5.5",
      selected_items_json: JSON.stringify(["feature_b"]),
      custom_wishes_json: JSON.stringify([]),
      created_at_iso: "2026-12-13T03:20:00Z",
    },
  ];

  const db = createWishlistMockDb(rows);
  const req = new Request("https://diag.example.test/api/v1/admin/ticket?kind=wishlist", {
    method: "GET",
    headers: {
      Authorization: "Bearer test-admin-key",
      "CF-Connecting-IP": "198.51.100.25",
    },
  });
  const resp = await worker.fetch(req, { DB: db, ADMIN_QUERY_KEY: "test-admin-key" });
  assert.equal(resp.status, 200);
  const data = await resp.json();
  assert.equal(data.ok, true);
  assert.equal(data.summary.total_submissions, 6);
  assert.equal(data.summary.unique_devices, 2, "unique_devices 仅统计已识别独立设备 dev_A/dev_B");
  assert.equal(data.summary.anonymous_submissions, 3, "anonymous 与空串均计入匿名提交条数");
  assert.equal(data.summary.unique_ips, 3, "unique_ips 排除 unknown 与空串");
  assert.equal(data.summary.ranking_sample_limit, 5000);
  assert.equal(data.summary.sampled_rows, 6);
  assert.equal(data.summary.truncated, false);
  // feature_a: dev_A(1) + dev_B(1) + row:4(1) + row:5(1) = 4 票；feature_b: dev_A(1) + row:6(1) = 2 票
  assert.deepEqual(data.summary.ranking, [
    { name: "feature_a", votes: 4 },
    { name: "feature_b", votes: 2 },
  ]);
  assert.equal(data.summary.custom_wishes["自定义1"], 1);
  assert.equal(data.summary.custom_wishes["匿名心愿"], 2);
});

test("P3-01: wishlist 超过 5000 行采样上限时跨页游标在 5000 行精准截断并标注 truncated=true", async () => {
  const rows = [];
  for (let id = 1; id <= 5005; id++) {
    rows.push({
      id,
      install_id_hash: id % 5 === 0 ? "anonymous" : `dev_${id}`,
      device_info: "Win11",
      client_ip: "203.0.113.*",
      client_country: "US",
      app_version: "0.5.5",
      selected_items_json: JSON.stringify(["multi_account"]),
      custom_wishes_json: JSON.stringify([]),
      created_at_iso: "2026-12-13T04:00:00Z",
    });
  }
  const db = createWishlistMockDb(rows);
  const req = new Request("https://diag.example.test/api/v1/admin/ticket?kind=wishlist", {
    method: "GET",
    headers: {
      Authorization: "Bearer test-admin-key",
      "CF-Connecting-IP": "198.51.100.26",
    },
  });
  const resp = await worker.fetch(req, { DB: db, ADMIN_QUERY_KEY: "test-admin-key" });
  assert.equal(resp.status, 200);
  const data = await resp.json();
  assert.equal(data.ok, true);
  assert.equal(data.summary.total_submissions, 5005);
  assert.equal(data.summary.anonymous_submissions, 1001);
  assert.equal(data.summary.unique_devices, 4004);
  assert.equal(data.summary.ranking_sample_limit, 5000);
  assert.equal(data.summary.sampled_rows, 5000);
  assert.equal(data.summary.truncated, true);
  assert.equal(data.recent.length, 50);
  assert.equal(data.recent[0].id, 5005);
  assert.deepEqual(data.summary.ranking, [{ name: "multi_account", votes: 5000 }]);
});

test("P3-B: wishlist 查询期间并发插入新行时 total_submissions 自动对齐 sampled_rows 防止倒挂", async () => {
  const baseDb = createWishlistMockDb([
    {
      id: 1,
      install_id_hash: "dev_1",
      device_info: "Win11",
      client_ip: "203.0.113.*",
      client_country: "US",
      app_version: "0.5.5",
      selected_items_json: JSON.stringify(["feature_x"]),
      custom_wishes_json: JSON.stringify([]),
      created_at_iso: "2026-12-13T05:00:00Z",
    },
    {
      id: 2,
      install_id_hash: "dev_2",
      device_info: "Win11",
      client_ip: "198.51.100.*",
      client_country: "US",
      app_version: "0.5.5",
      selected_items_json: JSON.stringify(["feature_x"]),
      custom_wishes_json: JSON.stringify([]),
      created_at_iso: "2026-12-13T05:01:00Z",
    },
  ]);
  // 模拟 COUNT(*) 先读到旧快照 1 条，随后游标分页扫到了并发刚插入的共 2 条
  const racyDb = {
    prepare(sql) {
      const stmt = baseDb.prepare(sql);
      if (/SELECT COUNT\(\*\) AS total_submissions/i.test(sql)) {
        return {
          ...stmt,
          async first() {
            return { total_submissions: 1 };
          },
        };
      }
      return stmt;
    },
  };
  const req = new Request("https://diag.example.test/api/v1/admin/ticket?kind=wishlist", {
    method: "GET",
    headers: {
      Authorization: "Bearer test-admin-key",
      "CF-Connecting-IP": "198.51.100.27",
    },
  });
  const resp = await worker.fetch(req, { DB: racyDb, ADMIN_QUERY_KEY: "test-admin-key" });
  assert.equal(resp.status, 200);
  const data = await resp.json();
  assert.equal(data.summary.sampled_rows, 2);
  assert.equal(data.summary.total_submissions, 2, "total_submissions 不得小于 sampled_rows");
  assert.equal(data.summary.truncated, false);
});

/** 构造真实内存 telemetry_events / device_installs / feedback_reports / rate_limits 联合 D1 mock */
function createAdminDiagMockDb({
  telemetryRows = [],
  deviceRows = [],
  ticketRows = [],
} = {}) {
  const rateHits = new Map();
  let nextEventId = telemetryRows.length + 1;
  const eventsStore = [...telemetryRows];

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
        if (/FROM telemetry_events WHERE id = \?/i.test(sql)) {
          return eventsStore.find((r) => r.id === Number(args[0])) || null;
        }
        if (/FROM telemetry_events WHERE install_id_hash = \? AND client_event_id = \?/i.test(sql)) {
          return (
            eventsStore.find(
              (r) => r.install_id_hash === args[0] && r.client_event_id === args[1]
            ) || null
          );
        }
        if (/FROM device_installs WHERE install_id_hash = \?/i.test(sql)) {
          return deviceRows.find((d) => d.install_id_hash === args[0]) || null;
        }
        if (/FROM feedback_reports WHERE ticket_id = \?/i.test(sql)) {
          return ticketRows.find((t) => t.ticket_id === args[0]) || null;
        }
        return null;
      },
      async all() {
        if (
          /FROM telemetry_events\s+WHERE event_type = \? AND install_id_hash = \?\s+AND created_at_unix >= \? AND created_at_unix <= \?/i.test(
            sql
          )
        ) {
          const hasInstr = /instr\(event_json,\s*\?\)\s*>\s*0/i.test(sql);
          const evType = args[0];
          const devHash = args[1];
          const minTs = Number(args[2] || 0);
          const maxTs = Number(args[3] || 0);
          const needle = hasInstr ? String(args[4] || "") : null;
          const limit = hasInstr ? 5 : Number(args[4] || 501);

          const rows = eventsStore
            .filter((r) => {
              if (r.event_type !== evType) return false;
              if (r.install_id_hash !== devHash) return false;
              const ts = Number(r.created_at_unix || 0);
              if (ts < minTs || ts > maxTs) return false;
              if (needle && !String(r.event_json || "").includes(needle)) return false;
              return true;
            })
            .sort(
              (a, b) =>
                Number(a.created_at_unix || 0) - Number(b.created_at_unix || 0) ||
                Number(a.id || 0) - Number(b.id || 0)
            )
            .slice(0, limit);
          return { results: rows };
        }
        if (/FROM telemetry_events WHERE install_id_hash = \? ORDER BY created_at_unix DESC/i.test(sql)) {
          return {
            results: eventsStore
              .filter((r) => r.install_id_hash === args[0])
              .sort((a, b) => b.created_at_unix - a.created_at_unix || b.id - a.id),
          };
        }
        if (/FROM telemetry_events/i.test(sql)) {
          let filtered = [...eventsStore];
          let idx = 0;
          if (sql.includes("event_type = ?")) {
            const v = args[idx++];
            filtered = filtered.filter((r) => r.event_type === v);
          }
          if (sql.includes("tag = ?")) {
            const v = args[idx++];
            filtered = filtered.filter((r) => r.tag === v);
          }
          if (sql.includes("app_version = ?")) {
            const v = args[idx++];
            filtered = filtered.filter((r) => r.app_version === v);
          }
          const limit = Number(args[idx] || 30);
          return {
            results: filtered
              .sort((a, b) => b.last_seen_at - a.last_seen_at)
              .slice(0, limit),
          };
        }
        if (/FROM feedback_reports WHERE install_id_hash = \?/i.test(sql)) {
          return {
            results: ticketRows.filter((t) => t.install_id_hash === args[0]),
          };
        }
        return { results: [] };
      },
      async run() {
        return { success: true };
      },
    };
  }

  return {
    eventsStore,
    prepare(sql) {
      return makeStmt(sql);
    },
    async batch(stmts) {
      return stmts.map((s) => {
        if (/INSERT INTO telemetry_events/i.test(s.sql)) {
          const [
            cid,
            inst,
            ver,
            cat,
            etype,
            lvl,
            tag,
            sig,
            evJson,
            createdUnix,
            lastSeen,
          ] = s.args;
          const existing = eventsStore.find(
            (e) => e.install_id_hash === inst && e.client_event_id === cid
          );
          if (existing) {
            existing.repeat_count += 1;
            existing.last_seen_at = lastSeen;
            return { success: true, results: [{ repeat_count: existing.repeat_count }] };
          }
          eventsStore.push({
            id: nextEventId++,
            client_event_id: cid,
            install_id_hash: inst,
            app_version: ver,
            category: cat,
            event_type: etype,
            level: lvl,
            tag,
            signature: sig,
            event_json: evJson,
            created_at_unix: createdUnix,
            repeat_count: 1,
            last_seen_at: lastSeen,
          });
          return { success: true, results: [{ repeat_count: 1 }] };
        }
        return { success: true, results: [] };
      });
    },
  };
}

test("DIAG-01: 二级限流允许同机场出口 IP 多独立设备正常上报，单设备超阈值精准 429", async () => {
  const db = createAdminDiagMockDb();
  const sharedIp = "203.0.113.88";

  // 1. 同一出口 IP 下 18 台不同设备各自提交 1 次 feedback（原纯 IP 10/h 会误杀后 8 台；二级限流 200/h 全部 200 放行）
  for (let i = 1; i <= 18; i++) {
    const req = new Request("https://diag.example.test/api/v1/feedback/report", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "CF-Connecting-IP": sharedIp,
      },
      body: JSON.stringify({
        install_id_hash: `airport_user_${i}`,
        app_version: "0.5.8",
        note: "normal diagnostic",
      }),
    });
    const resp = await worker.fetch(req, { DB: db });
    assert.equal(resp.status, 200, `同出口 IP 第 ${i} 台独立设备不应被误限流`);
  }

  // 2. 单台设备刷满 15 次后第 16 次精准触发 429
  for (let n = 1; n <= 15; n++) {
    const req = new Request("https://diag.example.test/api/v1/feedback/report", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "CF-Connecting-IP": sharedIp,
      },
      body: JSON.stringify({
        install_id_hash: "spammer_dev_01",
        app_version: "0.5.8",
      }),
    });
    const r = await worker.fetch(req, { DB: db });
    assert.equal(r.status, 200);
  }
  const blockedResp = await worker.fetch(
    new Request("https://diag.example.test/api/v1/feedback/report", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "CF-Connecting-IP": sharedIp,
      },
      body: JSON.stringify({
        install_id_hash: "spammer_dev_01",
        app_version: "0.5.8",
      }),
    }),
    { DB: db }
  );
  assert.equal(blockedResp.status, 429, "单设备超 15/h 必须触发 429");
});

test("DIAG-01 & DIAG-02: 管理端 ?kind=event / ?kind=events / ?kind=device 完整解析 diagTrail 并自动配对 version_upgrade 恢复回执", async () => {
  const failurePayload = {
    category: "tool_diag",
    event_type: "fix_item_failed",
    level: "error",
    tag: "node_dns",
    signature: "复测未通过: claude.ai 非 Fake-IP",
    client_event_id: "fix:node_dns:202612131000",
    env: {
      failedStatus: "Fail",
      failedSummary: "核心域未落入 Fake-IP",
      dnsProbe: [{ host: "claude.ai", outcome: "non_fake_ip", reasonCode: "public_v4" }],
      runtimeSnap: { osArch: "windows/x86_64", elevated: true, clashOnline: true, clashPort: 7897 },
      diagTrail: [
        {
          ts: "10:00:05.120Z",
          level: "WARN",
          module: "dns_probe",
          event: "probe_mismatch",
          reason: "public_v4",
          durationMs: 45,
          msg: "claude.ai resolved to non-fake-ip via [NODE:US#1a2b]",
        },
      ],
    },
  };
  const resolvedPayload = {
    category: "tool_diag",
    event_type: "fix_incident_resolved",
    level: "info",
    tag: "node_dns",
    signature: "resolved_by=version_upgrade from=0.5.7 to=0.5.8 attempts=2 elapsed=600s",
    client_event_id: "resolved:inc:node_dns:1797150000",
    env: {
      incidentId: "inc:node_dns:1797150000",
      failedClientEventId: "fix:node_dns:202612131000",
      failedEventType: "fix_item_failed",
      resolvedBy: "version_upgrade",
      firstFailedVersion: "0.5.7",
      lastFailedVersion: "0.5.7",
      resolvedVersion: "0.5.8",
      attempts: 2,
      elapsedSecs: 600,
    },
  };

  const db = createAdminDiagMockDb({
    deviceRows: [
      {
        install_id_hash: "dev_upgrade_01",
        first_seen_unix: 1797000000,
        first_seen_iso: "2026-12-11T00:00:00Z",
        last_seen_unix: 1797150600,
        last_seen_iso: "2026-12-13T10:10:00Z",
        first_version: "0.5.7",
        last_version: "0.5.8",
        os_arch: "windows/x86_64",
        ip_masked: "198.51.100.*",
        client_country: "US",
        last_event: "start",
        total_heartbeats: 14,
      },
    ],
    telemetryRows: [
      {
        id: 101,
        client_event_id: failurePayload.client_event_id,
        install_id_hash: "dev_upgrade_01",
        app_version: "0.5.7",
        category: "tool_diag",
        event_type: "fix_item_failed",
        level: "error",
        tag: "node_dns",
        signature: failurePayload.signature,
        event_json: JSON.stringify(failurePayload),
        repeat_count: 2,
        created_at_unix: 1797150000,
        last_seen_at: 1797150100,
      },
      {
        id: 102,
        client_event_id: resolvedPayload.client_event_id,
        install_id_hash: "dev_upgrade_01",
        app_version: "0.5.8",
        category: "tool_diag",
        event_type: "fix_incident_resolved",
        level: "info",
        tag: "node_dns",
        signature: resolvedPayload.signature,
        event_json: JSON.stringify(resolvedPayload),
        repeat_count: 1,
        created_at_unix: 1797150600,
        last_seen_at: 1797150600,
      },
    ],
    ticketRows: [
      {
        ticket_id: "FD-20261213-ABCD1234",
        install_id_hash: "dev_upgrade_01",
        app_version: "0.5.7",
        bytes_size: 4096,
        client_country: "US",
        created_at_iso: "2026-12-13T10:02:00Z",
        created_at_unix: 1797150120,
      },
    ],
  });

  const headers = {
    Authorization: "Bearer test-admin-key",
    "CF-Connecting-IP": "198.51.100.30",
  };

  // 1. ?kind=event&id=101 直接查看 diagTrail / dnsProbe / runtimeSnap 及配对 resolution
  const evResp = await worker.fetch(
    new Request("https://diag.example.test/api/v1/admin/ticket?kind=event&id=101", {
      method: "GET",
      headers,
    }),
    { DB: db, ADMIN_QUERY_KEY: "test-admin-key" }
  );
  assert.equal(evResp.status, 200);
  const evData = await evResp.json();
  assert.equal(evData.ok, true);
  assert.equal(evData.event.event_payload.env.diagTrail.length, 1);
  assert.equal(evData.event.event_payload.env.dnsProbe[0].host, "claude.ai");
  assert.equal(evData.event.event_payload.env.runtimeSnap.elevated, true);
  assert.equal(evData.event.resolution.resolved, true);
  assert.equal(evData.event.resolution.resolved_by, "version_upgrade");
  assert.equal(evData.event.resolution.resolved_version, "0.5.8");
  assert.equal(evData.event.resolution.elapsed_secs, 600);

  // 2. ?kind=events&event_type=fix_item_failed&tag=node_dns 过滤并自动标注已恢复
  const listResp = await worker.fetch(
    new Request(
      "https://diag.example.test/api/v1/admin/ticket?kind=events&event_type=fix_item_failed&tag=node_dns&limit=20",
      { method: "GET", headers }
    ),
    { DB: db, ADMIN_QUERY_KEY: "test-admin-key" }
  );
  assert.equal(listResp.status, 200);
  const listData = await listResp.json();
  assert.equal(listData.items.length, 1);
  assert.equal(listData.items[0].id, 101);
  assert.equal(listData.items[0].resolution.resolved, true);
  assert.equal(listData.items[0].resolution.resolved_by, "version_upgrade");

  // 3. ?kind=device&install_id=dev_upgrade_01 返回设备档案 + 故障-升级-恢复时间线 + 工单列表
  const devResp = await worker.fetch(
    new Request(
      "https://diag.example.test/api/v1/admin/ticket?kind=device&install_id=dev_upgrade_01",
      { method: "GET", headers }
    ),
    { DB: db, ADMIN_QUERY_KEY: "test-admin-key" }
  );
  assert.equal(devResp.status, 200);
  const devData = await devResp.json();
  assert.equal(devData.ok, true);
  assert.equal(devData.device.first_version, "0.5.7");
  assert.equal(devData.device.last_version, "0.5.8");
  assert.equal(devData.events.length, 2);
  assert.equal(devData.tickets.length, 1);
  assert.equal(devData.tickets[0].ticket_id, "FD-20261213-ABCD1234");
  const timelineFail = devData.events.find((e) => e.id === 101);
  assert.equal(timelineFail.has_diag_trail, true);
  assert.equal(timelineFail.diag_trail_count, 1);
  assert.equal(timelineFail.resolution.resolved_by, "version_upgrade");
});

test("P1-3: 同设备先后两次 node_dns 事故各自精确配对不串未来恢复，且超 7 天未修旧故障不被第 10 天新恢复误洗绿", async () => {
  const t0 = 1797000000;
  const db = createAdminDiagMockDb({
    telemetryRows: [
      // ① 超 7 天未修好的过期旧故障（无对应恢复回执）
      {
        id: 201,
        client_event_id: "fix:node_dns:day0_unfixed",
        install_id_hash: "dev_multi_inc",
        app_version: "0.5.6",
        category: "tool_diag",
        event_type: "fix_item_failed",
        level: "error",
        tag: "node_dns",
        signature: "day0 old failure",
        event_json: JSON.stringify({ client_event_id: "fix:node_dns:day0_unfixed", env: {} }),
        repeat_count: 1,
        created_at_unix: t0,
        last_seen_at: t0,
      },
      // ② 第 9 天第一次 node_dns 故障（回退匹配场景：无 failedClientEventId 时也必须命中紧随其后的最早恢复 R1 而非未来的 R2）
      {
        id: 202,
        client_event_id: "fix:node_dns:day9_inc1",
        install_id_hash: "dev_multi_inc",
        app_version: "0.5.7",
        category: "tool_diag",
        event_type: "fix_item_failed",
        level: "error",
        tag: "node_dns",
        signature: "day9 first incident",
        event_json: JSON.stringify({ client_event_id: "fix:node_dns:day9_inc1", env: {} }),
        repeat_count: 1,
        created_at_unix: t0 + 9 * 86400,
        last_seen_at: t0 + 9 * 86400,
      },
      {
        id: 203,
        client_event_id: "resolved:day9_inc1",
        install_id_hash: "dev_multi_inc",
        app_version: "0.5.7",
        category: "tool_diag",
        event_type: "fix_incident_resolved",
        level: "info",
        tag: "node_dns",
        signature: "resolved inc1",
        event_json: JSON.stringify({
          client_event_id: "resolved:day9_inc1",
          env: {
            incidentId: "inc_day9_1",
            resolvedBy: "one_click_fix",
            resolvedVersion: "0.5.7",
            elapsedSecs: 120,
          },
        }),
        repeat_count: 1,
        created_at_unix: t0 + 9 * 86400 + 120,
        last_seen_at: t0 + 9 * 86400 + 120,
      },
      // ③ 第 10 天第二次 node_dns 故障及绑定到 inc2 的恢复回执 R2
      {
        id: 204,
        client_event_id: "fix:node_dns:day10_inc2",
        install_id_hash: "dev_multi_inc",
        app_version: "0.5.7",
        category: "tool_diag",
        event_type: "fix_item_failed",
        level: "error",
        tag: "node_dns",
        signature: "day10 second incident",
        event_json: JSON.stringify({ client_event_id: "fix:node_dns:day10_inc2", env: {} }),
        repeat_count: 1,
        created_at_unix: t0 + 10 * 86400,
        last_seen_at: t0 + 10 * 86400,
      },
      {
        id: 205,
        client_event_id: "resolved:day10_inc2",
        install_id_hash: "dev_multi_inc",
        app_version: "0.5.8",
        category: "tool_diag",
        event_type: "fix_incident_resolved",
        level: "info",
        tag: "node_dns",
        signature: "resolved inc2",
        event_json: JSON.stringify({
          client_event_id: "resolved:day10_inc2",
          env: {
            incidentId: "inc_day10_2",
            failedClientEventId: "fix:node_dns:day10_inc2",
            resolvedBy: "version_upgrade",
            resolvedVersion: "0.5.8",
            elapsedSecs: 300,
          },
        }),
        repeat_count: 1,
        created_at_unix: t0 + 10 * 86400 + 300,
        last_seen_at: t0 + 10 * 86400 + 300,
      },
    ],
  });

  const headers = {
    Authorization: "Bearer test-admin-key",
    "CF-Connecting-IP": "198.51.100.31",
  };
  const resp = await worker.fetch(
    new Request(
      "https://diag.example.test/api/v1/admin/ticket?kind=device&install_id=dev_multi_inc",
      { method: "GET", headers }
    ),
    { DB: db, ADMIN_QUERY_KEY: "test-admin-key" }
  );
  assert.equal(resp.status, 200);
  const data = await resp.json();
  const byId = new Map(data.events.map((e) => [e.id, e]));

  // 旧故障 201 超出 7 天生命周期且晚于其的新恢复均不归属它，必须保持 resolved: false
  assert.equal(byId.get(201).resolution.resolved, false);
  // 第 9 天事故 202 必须配对最早的 R1 (resolved:day9_inc1, one_click_fix)，绝不倒序串到第 10 天的 R2
  assert.equal(byId.get(202).resolution.resolved, true);
  assert.equal(byId.get(202).resolution.resolution_event_id, "resolved:day9_inc1");
  assert.equal(byId.get(202).resolution.resolved_by, "one_click_fix");
  // 第 10 天事故 204 精确配对 R2 (resolved:day10_inc2, version_upgrade)
  assert.equal(byId.get(204).resolution.resolved, true);
  assert.equal(byId.get(204).resolution.resolution_event_id, "resolved:day10_inc2");
  assert.equal(byId.get(204).resolution.resolved_by, "version_upgrade");
});

test("P1-3: ?kind=events 超过 50 台独立设备时分块查询恢复记录，不丢弃第 51~75 台设备的恢复状态", async () => {
  const telemetryRows = [];
  const baseTs = 1797200000;
  for (let i = 1; i <= 75; i++) {
    const dev = `dev_batch_${String(i).padStart(3, "0")}`;
    const failCid = `fix:dns:${i}`;
    telemetryRows.push({
      id: i * 2 - 1,
      client_event_id: failCid,
      install_id_hash: dev,
      app_version: "0.5.7",
      category: "tool_diag",
      event_type: "fix_item_failed",
      level: "error",
      tag: "node_dns",
      signature: "fail",
      event_json: JSON.stringify({ client_event_id: failCid }),
      repeat_count: 1,
      created_at_unix: baseTs - i * 10,
      last_seen_at: baseTs - i * 10,
    });
    telemetryRows.push({
      id: i * 2,
      client_event_id: `resolved:${i}`,
      install_id_hash: dev,
      app_version: "0.5.8",
      category: "tool_diag",
      event_type: "fix_incident_resolved",
      level: "info",
      tag: "node_dns",
      signature: "resolved",
      event_json: JSON.stringify({
        client_event_id: `resolved:${i}`,
        env: { failedClientEventId: failCid, resolvedBy: "auto_fix", elapsedSecs: 5 },
      }),
      repeat_count: 1,
      created_at_unix: baseTs - i * 10 + 5,
      last_seen_at: baseTs - i * 10 + 5,
    });
  }

  const db = createAdminDiagMockDb({ telemetryRows });
  const resp = await worker.fetch(
    new Request(
      "https://diag.example.test/api/v1/admin/ticket?kind=events&event_type=fix_item_failed&limit=75",
      {
        method: "GET",
        headers: {
          Authorization: "Bearer test-admin-key",
          "CF-Connecting-IP": "198.51.100.32",
        },
      }
    ),
    { DB: db, ADMIN_QUERY_KEY: "test-admin-key" }
  );
  assert.equal(resp.status, 200);
  const data = await resp.json();
  assert.equal(data.items.length, 75);
  const unresolvedCount = data.items.filter((item) => !item.resolution?.resolved).length;
  assert.equal(unresolvedCount, 0, "全部 75 台独立设备的故障均应配对到恢复状态，第 51~75 台不得丢失");
});

test("P2-4: 3 个写入接口均在读取 JSON 请求体前执行单出口 IP 200/h 粗限流，且同请求不重复扣两次 *_ip 桶", async () => {
  const endpoints = [
    {
      path: "/api/v1/feedback/report",
      ip: "203.0.113.201",
      makeValidBody: (i) => ({ install_id_hash: `fb_dev_${i}`, app_version: "0.5.8" }),
    },
    {
      path: "/api/v1/telemetry/batch",
      ip: "203.0.113.202",
      makeValidBody: (i) => ({
        install_id_hash: `tel_dev_${i}`,
        app_version: "0.5.8",
        events: [{ client_event_id: `ev_${i}`, category: "tool_diag", event_type: "test" }],
      }),
    },
    {
      path: "/api/v1/wishlist",
      ip: "203.0.113.203",
      makeValidBody: (i) => ({
        install_id_hash: `wish_dev_${i}`,
        selected_items: ["multi_account"],
      }),
    },
  ];

  for (const ep of endpoints) {
    const db = createAdminDiagMockDb();
    // 前 200 次独立设备合法请求必须全部 200（证明单次请求只扣 1 次 *_ip 桶而非 2 次）
    for (let i = 1; i <= 200; i++) {
      const r = await worker.fetch(
        new Request(`https://diag.example.test${ep.path}`, {
          method: "POST",
          headers: { "Content-Type": "application/json", "CF-Connecting-IP": ep.ip },
          body: JSON.stringify(ep.makeValidBody(i)),
        }),
        { DB: db }
      );
      assert.equal(r.status, 200, `${ep.path} 第 ${i}/200 次合法请求不应提前触发 IP 限流`);
    }

    // 第 201 次传入一旦读取 body 即抛错的毒化请求：前置 IP 粗限流必须在 readJsonWithLimit 之前直接拦截返回 429
    let bodyReadAttempted = false;
    const poisonedRequest = {
      url: `https://diag.example.test${ep.path}`,
      method: "POST",
      headers: new Headers({
        "Content-Type": "application/json",
        "CF-Connecting-IP": ep.ip,
      }),
      body: {
        getReader() {
          bodyReadAttempted = true;
          throw new Error("should not read body after IP rate limit exceeded");
        },
      },
      async text() {
        bodyReadAttempted = true;
        throw new Error("should not read text after IP rate limit exceeded");
      },
    };
    const blocked = await worker.fetch(poisonedRequest, { DB: db });
    assert.equal(blocked.status, 429, `${ep.path} 第 201 次请求必须被前置 IP 粗限流 429 拦截`);
    assert.equal(bodyReadAttempted, false, `${ep.path} 超出 IP 粗限流后严禁读取或解析请求体`);
  }
});

test("F3 & P2-B: 50 台设备累计 250+ 条多模块回执时 ?kind=events 列表与 ?kind=event 详情 100% 一致，且区分观测恢复时间与收件时间", async () => {
  const telemetryRows = [];
  let seqId = 1;
  const baseTs = 1797300000;
  const noiseTags = ["node_tun", "node_group", "node_geo", "sys_ipv6"];

  // 1. 先插入 50 台设备的较早目标故障 (node_dns) 及其精确恢复回执（含断网 600s 延迟补传）
  for (let d = 1; d <= 50; d++) {
    const dev = `dev_f3_${String(d).padStart(3, "0")}`;
    const failCid = `fix:node_dns:target:${d}`;
    const failTs = baseTs + d;
    const observedResolveTs = failTs + 40;
    const delayedUploadTs = failTs + 640; // 模拟断网 10 分钟后才补传落库
    telemetryRows.push({
      id: seqId++,
      client_event_id: failCid,
      install_id_hash: dev,
      app_version: "0.5.7",
      category: "tool_diag",
      event_type: "fix_item_failed",
      level: "error",
      tag: "node_dns",
      signature: "target dns fail",
      event_json: JSON.stringify({ client_event_id: failCid }),
      repeat_count: 1,
      created_at_unix: failTs,
      last_seen_at: failTs,
    });
    telemetryRows.push({
      id: seqId++,
      client_event_id: `resolved:target:${d}`,
      install_id_hash: dev,
      app_version: "0.5.8",
      category: "tool_diag",
      event_type: "fix_incident_resolved",
      level: "info",
      tag: "node_dns",
      signature: "resolved target dns",
      event_json: JSON.stringify({
        client_event_id: `resolved:target:${d}`,
        env: {
          incidentId: `inc:node_dns:${failTs}:abcd1234`,
          failedClientEventId: failCid,
          resolvedBy: "version_upgrade",
          resolvedVersion: "0.5.8",
          resolvedAtUnix: observedResolveTs,
          elapsedSecs: 40,
        },
      }),
      repeat_count: 1,
      created_at_unix: delayedUploadTs,
      last_seen_at: delayedUploadTs,
    });
  }

  // 2. 再为这 50 台设备追加 4 轮较新的其他模块故障与回执（使总恢复回执数达到 50 * 5 = 250 条 > 旧 LIMIT 200）
  for (let round = 0; round < 4; round++) {
    const nTag = noiseTags[round];
    for (let d = 1; d <= 50; d++) {
      const dev = `dev_f3_${String(d).padStart(3, "0")}`;
      const fCid = `fix:${nTag}:r${round}:${d}`;
      const ts = baseTs + 5000 + round * 1000 + d;
      telemetryRows.push({
        id: seqId++,
        client_event_id: fCid,
        install_id_hash: dev,
        app_version: "0.5.8",
        category: "tool_diag",
        event_type: "fix_item_failed",
        level: "error",
        tag: nTag,
        signature: "other fail",
        event_json: JSON.stringify({ client_event_id: fCid }),
        repeat_count: 1,
        created_at_unix: ts,
        last_seen_at: ts,
      });
      telemetryRows.push({
        id: seqId++,
        client_event_id: `resolved:${nTag}:r${round}:${d}`,
        install_id_hash: dev,
        app_version: "0.5.8",
        category: "tool_diag",
        event_type: "fix_incident_resolved",
        level: "info",
        tag: nTag,
        signature: "other resolved",
        event_json: JSON.stringify({
          client_event_id: `resolved:${nTag}:r${round}:${d}`,
          env: { failedClientEventId: fCid, resolvedBy: "auto_fix", elapsedSecs: 10 },
        }),
        repeat_count: 1,
        created_at_unix: ts + 10,
        last_seen_at: ts + 10,
      });
    }
  }

  const db = createAdminDiagMockDb({ telemetryRows });
  const headers = {
    Authorization: "Bearer test-admin-key",
    "CF-Connecting-IP": "198.51.100.39",
  };

  // 查询目标故障列表 (?kind=events&tag=node_dns&event_type=fix_item_failed&limit=100)
  const listResp = await worker.fetch(
    new Request(
      "https://diag.example.test/api/v1/admin/ticket?kind=events&tag=node_dns&event_type=fix_item_failed&limit=100",
      { method: "GET", headers }
    ),
    { DB: db, ADMIN_QUERY_KEY: "test-admin-key" }
  );
  assert.equal(listResp.status, 200);
  const listData = await listResp.json();
  assert.equal(listData.items.length, 50);
  const matchedInList = listData.items.filter((it) => it.resolution?.resolved).length;
  assert.equal(matchedInList, 50, "250 条总回执下列表必须 50/50 全部匹配成功，绝不可因截断漏成 0/50");

  // 逐条对照首条与末条单事件详情 (?kind=event&id=...)：必须与列表结果 100% 一致，且精确区分真实恢复时刻与补传收件时刻
  for (const sample of [listData.items[0], listData.items[listData.items.length - 1]]) {
    const detailResp = await worker.fetch(
      new Request(
        `https://diag.example.test/api/v1/admin/ticket?kind=event&id=${sample.id}`,
        { method: "GET", headers }
      ),
      { DB: db, ADMIN_QUERY_KEY: "test-admin-key" }
    );
    assert.equal(detailResp.status, 200);
    const detailData = await detailResp.json();
    assert.deepEqual(detailData.event.resolution, sample.resolution);
    assert.equal(
      sample.resolution.resolved_at_unix,
      sample.created_at_unix + 40,
      "resolved_at_unix 必须采用客户端真实观测恢复时刻而非断网补传收件时刻"
    );
    assert.equal(
      sample.resolution.received_at_unix,
      sample.created_at_unix + 640,
      "received_at_unix 必须保留服务端实际落库收件时刻"
    );
  }
});

test("P1-2: 20 台设备累计 >3,000 条同标签回执以及单设备窗口 >500 条溢出时，列表与详情逐条 100% 一致（精确补查或诚实未知）", async () => {
  // 场景 A：复现 19 台历史设备产生 3,005 条同标签回执 + 第 20 台最新设备产生第 3,006 条回执
  const rows3k = [];
  let seq = 1;
  for (let j = 0; j < 3006; j++) {
    const newest = j === 3005;
    const dev = newest ? "dev_newest_20" : `dev_hist_${j % 19}`;
    const t = 1780000000 + j * 1600;
    const evType = j < 19 || newest ? "fix_item_failed" : "preflight_must_persistent_fail";
    const cid = `failure-${j}`;
    rows3k.push({
      id: seq++,
      client_event_id: cid,
      install_id_hash: dev,
      app_version: "0.5.8",
      category: "tool_diag",
      event_type: evType,
      level: "error",
      tag: "node_dns",
      signature: "fail",
      event_json: "{}",
      repeat_count: 1,
      created_at_unix: t,
      last_seen_at: t,
    });
    rows3k.push({
      id: seq++,
      client_event_id: `res-${j}`,
      install_id_hash: dev,
      app_version: "0.5.8",
      category: "tool_diag",
      event_type: "fix_incident_resolved",
      level: "info",
      tag: "node_dns",
      signature: "resolved",
      event_json: JSON.stringify({
        env: { failedClientEventId: cid, resolvedAtUnix: t + 5, elapsedSecs: 5 },
      }),
      repeat_count: 1,
      created_at_unix: t + 12,
      last_seen_at: t + 12,
    });
  }

  const db3k = createAdminDiagMockDb({ telemetryRows: rows3k });
  const headers = {
    Authorization: "Bearer test-admin-key",
    "CF-Connecting-IP": "198.51.100.41",
  };
  const list3kResp = await worker.fetch(
    new Request(
      "https://diag.example.test/api/v1/admin/ticket?kind=events&event_type=fix_item_failed&limit=100",
      { method: "GET", headers }
    ),
    { DB: db3k, ADMIN_QUERY_KEY: "test-admin-key" }
  );
  const list3k = await list3kResp.json();
  assert.equal(list3k.items.length, 20);
  const newestItem = list3k.items[0];
  assert.equal(newestItem.install_id_hash, "dev_newest_20");
  assert.equal(newestItem.resolution.resolved, true, "3,006 条回执规模下最新故障在列表中必须显示已恢复");
  const detail3kResp = await worker.fetch(
    new Request(
      `https://diag.example.test/api/v1/admin/ticket?kind=event&id=${newestItem.id}`,
      { method: "GET", headers }
    ),
    { DB: db3k, ADMIN_QUERY_KEY: "test-admin-key" }
  );
  const detail3k = await detail3kResp.json();
  assert.deepEqual(detail3k.event.resolution, newestItem.resolution);

  // 场景 B：单台设备在同一 7 天窗口内灌入 520 条回执 -> 有精确回执的第 520 条仍通过 instr 补查命中 true；真正无回执的返回 resolved: null (resolution_unknown: true) 而非假未恢复
  const overflowRows = [];
  let oSeq = 1;
  const tBase = 1798000000;
  // 故障 1（无恢复回执）与故障 2（回执排在第 510 条之后）
  overflowRows.push({
    id: oSeq++,
    client_event_id: "fail-unmatched",
    install_id_hash: "dev_flood",
    app_version: "0.5.8",
    category: "tool_diag",
    event_type: "fix_item_failed",
    level: "error",
    tag: "node_dns",
    signature: "unmatched",
    event_json: "{}",
    repeat_count: 1,
    created_at_unix: tBase,
    last_seen_at: tBase,
  });
  overflowRows.push({
    id: oSeq++,
    client_event_id: "fail-520",
    install_id_hash: "dev_flood",
    app_version: "0.5.8",
    category: "tool_diag",
    event_type: "fix_item_failed",
    level: "error",
    tag: "node_dns",
    signature: "matched-beyond-500",
    event_json: "{}",
    repeat_count: 1,
    created_at_unix: tBase + 1,
    last_seen_at: tBase + 1,
  });
  for (let k = 1; k <= 515; k++) {
    overflowRows.push({
      id: oSeq++,
      client_event_id: `res-noise-${k}`,
      install_id_hash: "dev_flood",
      app_version: "0.5.8",
      category: "tool_diag",
      event_type: "fix_incident_resolved",
      level: "info",
      tag: "node_dns",
      signature: "noise",
      event_json: JSON.stringify({ env: { failedClientEventId: `other-${k}`, elapsedSecs: 1 } }),
      repeat_count: 1,
      created_at_unix: tBase + 10 + k,
      last_seen_at: tBase + 10 + k,
    });
  }
  overflowRows.push({
    id: oSeq++,
    client_event_id: "res-for-520",
    install_id_hash: "dev_flood",
    app_version: "0.5.8",
    category: "tool_diag",
    event_type: "fix_incident_resolved",
    level: "info",
    tag: "node_dns",
    signature: "exact-tail",
    event_json: JSON.stringify({
      env: { failedClientEventId: "fail-520", resolvedBy: "auto_fix", elapsedSecs: 600 },
    }),
    repeat_count: 1,
    created_at_unix: tBase + 601,
    last_seen_at: tBase + 601,
  });

  const dbOverflow = createAdminDiagMockDb({ telemetryRows: overflowRows });
  const ovListResp = await worker.fetch(
    new Request(
      "https://diag.example.test/api/v1/admin/ticket?kind=events&event_type=fix_item_failed&limit=10",
      { method: "GET", headers }
    ),
    { DB: dbOverflow, ADMIN_QUERY_KEY: "test-admin-key" }
  );
  const ovList = await ovListResp.json();
  const item520 = ovList.items.find((x) => x.client_event_id === "fail-520");
  const itemUnmatched = ovList.items.find((x) => x.client_event_id === "fail-unmatched");
  assert.equal(item520.resolution.resolved, true, "超出 500 条后的精确回执必须通过靶向补查命中");
  assert.equal(itemUnmatched.resolution.resolved, null, "窗口截断且无精确回执时应诚实标记未知 null");
  assert.equal(itemUnmatched.resolution.resolution_unknown, true);

  // 逐条验证列表与详情完全一致
  for (const it of [item520, itemUnmatched]) {
    const dResp = await worker.fetch(
      new Request(
        `https://diag.example.test/api/v1/admin/ticket?kind=event&id=${it.id}`,
        { method: "GET", headers }
      ),
      { DB: dbOverflow, ADMIN_QUERY_KEY: "test-admin-key" }
    );
    const dJson = await dResp.json();
    assert.deepEqual(dJson.event.resolution, it.resolution);
  }
});

test("B2: 第 6 天观测恢复、第 8 天断网补传落库（超出 7d+5m 但处于 14d+5m 收件窗内）在列表/详情/设备时间线三端一致", async () => {
  const DAY = 86400;
  const t0 = 1798500000;
  const observedResolvedAt = t0 + 6 * DAY;
  const delayedReceivedAt = t0 + 8 * DAY; // 691,200s > 605,100s (7d+5m)
  const headers = {
    Authorization: "Bearer test-admin-key",
    "CF-Connecting-IP": "198.51.100.51",
  };

  const buildScenarioRows = (dev, includeDay3Unrelated) => {
    const failCid = `fix:node_dns:b2:${dev}`;
    const rows = [
      {
        id: 1,
        client_event_id: failCid,
        install_id_hash: dev,
        app_version: "0.5.7",
        category: "tool_diag",
        event_type: "fix_item_failed",
        level: "error",
        tag: "node_dns",
        signature: "b2 day0 dns fail",
        event_json: JSON.stringify({ client_event_id: failCid }),
        repeat_count: 1,
        created_at_unix: t0,
        last_seen_at: t0,
      },
      {
        id: 2,
        client_event_id: `resolved:b2:${dev}`,
        install_id_hash: dev,
        app_version: "0.5.8",
        category: "tool_diag",
        event_type: "fix_incident_resolved",
        level: "info",
        tag: "node_dns",
        signature: "b2 day6 observed day8 uploaded",
        event_json: JSON.stringify({
          client_event_id: `resolved:b2:${dev}`,
          env: {
            incidentId: `inc:node_dns:${t0}:b2`,
            failedClientEventId: failCid,
            failedClientEventIds: [failCid],
            firstFailedAtUnix: t0,
            resolvedBy: "version_upgrade",
            resolvedVersion: "0.5.8",
            resolvedAtUnix: observedResolvedAt,
            elapsedSecs: 6 * DAY,
          },
        }),
        repeat_count: 1,
        created_at_unix: delayedReceivedAt,
        last_seen_at: delayedReceivedAt,
      },
    ];
    if (includeDay3Unrelated) {
      rows.push({
        id: 3,
        client_event_id: `fix:node_tun:day3:${dev}`,
        install_id_hash: dev,
        app_version: "0.5.7",
        category: "tool_diag",
        event_type: "fix_item_failed",
        level: "error",
        tag: "node_tun",
        signature: "day3 unrelated tun failure",
        event_json: JSON.stringify({ client_event_id: `fix:node_tun:day3:${dev}` }),
        repeat_count: 1,
        created_at_unix: t0 + 3 * DAY,
        last_seen_at: t0 + 3 * DAY,
      });
    }
    return rows;
  };

  for (const [dev, hasUnrelated] of [
    ["dev_b2_isolated", false],
    ["dev_b2_with_day3", true],
  ]) {
    const db = createAdminDiagMockDb({ telemetryRows: buildScenarioRows(dev, hasUnrelated) });

    // 1) ?kind=events 列表
    const listResp = await worker.fetch(
      new Request(
        "https://diag.example.test/api/v1/admin/ticket?kind=events&event_type=fix_item_failed&limit=20",
        { method: "GET", headers }
      ),
      { DB: db, ADMIN_QUERY_KEY: "test-admin-key" }
    );
    assert.equal(listResp.status, 200);
    const listJson = await listResp.json();
    const listTarget = listJson.items.find((x) => x.id === 1);
    assert.equal(listTarget.resolution.resolved, true, `${dev} 列表必须命中第 8 天补传回执`);
    assert.equal(listTarget.resolution.resolved_at_unix, observedResolvedAt);
    assert.equal(listTarget.resolution.received_at_unix, delayedReceivedAt);
    assert.equal(listTarget.resolution.elapsed_secs, 6 * DAY);

    // 2) ?kind=event 单条详情
    const detailResp = await worker.fetch(
      new Request("https://diag.example.test/api/v1/admin/ticket?kind=event&id=1", {
        method: "GET",
        headers,
      }),
      { DB: db, ADMIN_QUERY_KEY: "test-admin-key" }
    );
    assert.equal(detailResp.status, 200);
    const detailJson = await detailResp.json();
    assert.equal(detailJson.event.resolution.resolved, true);
    assert.equal(detailJson.event.resolution.resolved_at_unix, observedResolvedAt);
    assert.deepEqual(detailJson.event.resolution, listTarget.resolution);

    // 3) ?kind=device 设备时间线
    const devResp = await worker.fetch(
      new Request(`https://diag.example.test/api/v1/admin/ticket?kind=device&install_id=${dev}`, {
        method: "GET",
        headers,
      }),
      { DB: db, ADMIN_QUERY_KEY: "test-admin-key" }
    );
    assert.equal(devResp.status, 200);
    const devJson = await devResp.json();
    const timelineTarget = devJson.events.find((x) => x.id === 1);
    assert.equal(timelineTarget.resolution.resolved, true);
    assert.equal(timelineTarget.resolution.resolved_at_unix, observedResolvedAt);
    assert.deepEqual(timelineTarget.resolution, listTarget.resolution);

    if (hasUnrelated) {
      const listOther = listJson.items.find((x) => x.id === 3);
      const timelineOther = devJson.events.find((x) => x.id === 3);
      assert.equal(listOther.resolution.resolved, false, "第 3 天无关故障不得被误标为已恢复");
      assert.deepEqual(timelineOther.resolution, listOther.resolution);
    }
  }
});

test("B3: 同事故周期多次尝试 failedClientEventIds 全部精确配对并区分单次耗时与总耗时，后续独立复发故障严格隔离", async () => {
  const t0 = 1799000000;
  const dev = "dev_b3_multi_attempt";
  const cid1 = "fix:node_dns:b3_m0";
  const cid2 = "oneclick:node_dns:b3_m5";
  const cid3 = "fix:node_dns:b3_m30_recurrence";
  const headers = {
    Authorization: "Bearer test-admin-key",
    "CF-Connecting-IP": "198.51.100.52",
  };

  const db = createAdminDiagMockDb({
    telemetryRows: [
      {
        id: 501,
        client_event_id: cid1,
        install_id_hash: dev,
        app_version: "0.5.7",
        category: "tool_diag",
        event_type: "fix_item_failed",
        level: "error",
        tag: "node_dns",
        signature: "attempt 1 single fix failed",
        event_json: JSON.stringify({ client_event_id: cid1 }),
        repeat_count: 1,
        created_at_unix: t0,
        last_seen_at: t0,
      },
      {
        id: 502,
        client_event_id: cid2,
        install_id_hash: dev,
        app_version: "0.5.7",
        category: "tool_diag",
        event_type: "one_click_fix_auto_failed",
        level: "error",
        tag: "node_dns",
        signature: "attempt 2 one-click fix failed",
        event_json: JSON.stringify({ client_event_id: cid2 }),
        repeat_count: 1,
        created_at_unix: t0 + 300,
        last_seen_at: t0 + 300,
      },
      {
        id: 503,
        client_event_id: "resolved:inc:node_dns:b3_cycle1",
        install_id_hash: dev,
        app_version: "0.5.8",
        category: "tool_diag",
        event_type: "fix_incident_resolved",
        level: "info",
        tag: "node_dns",
        signature: "resolved_by=version_upgrade from=0.5.7 to=0.5.8 attempts=2 elapsed=600s",
        event_json: JSON.stringify({
          client_event_id: "resolved:inc:node_dns:b3_cycle1",
          env: {
            incidentId: "inc:node_dns:b3_cycle1",
            failedClientEventId: cid2,
            failedClientEventIds: [cid1, cid2],
            firstFailedAtUnix: t0,
            resolvedBy: "version_upgrade",
            resolvedVersion: "0.5.8",
            resolvedAtUnix: t0 + 600,
            attempts: 2,
            elapsedSecs: 600,
          },
        }),
        repeat_count: 1,
        created_at_unix: t0 + 600,
        last_seen_at: t0 + 600,
      },
      {
        id: 504,
        client_event_id: cid3,
        install_id_hash: dev,
        app_version: "0.5.8",
        category: "tool_diag",
        event_type: "fix_item_failed",
        level: "error",
        tag: "node_dns",
        signature: "minute 30 new recurrence",
        event_json: JSON.stringify({ client_event_id: cid3 }),
        repeat_count: 1,
        created_at_unix: t0 + 1800,
        last_seen_at: t0 + 1800,
      },
    ],
  });

  const [listResp, devResp] = await Promise.all([
    worker.fetch(
      new Request("https://diag.example.test/api/v1/admin/ticket?kind=events&tag=node_dns&limit=20", {
        method: "GET",
        headers,
      }),
      { DB: db, ADMIN_QUERY_KEY: "test-admin-key" }
    ),
    worker.fetch(
      new Request(`https://diag.example.test/api/v1/admin/ticket?kind=device&install_id=${dev}`, {
        method: "GET",
        headers,
      }),
      { DB: db, ADMIN_QUERY_KEY: "test-admin-key" }
    ),
  ]);
  assert.equal(listResp.status, 200);
  assert.equal(devResp.status, 200);
  const listById = new Map((await listResp.json()).items.map((x) => [x.id, x]));
  const devById = new Map((await devResp.json()).events.map((x) => [x.id, x]));

  // 验证第 0 分钟尝试 cid_1 与第 5 分钟尝试 cid_2 均命中恢复，且各自单次耗时分别为 600s 与 300s，总耗时均为 600s
  const r1 = listById.get(501).resolution;
  const r2 = listById.get(502).resolution;
  const r3 = listById.get(504).resolution;

  assert.equal(r1.resolved, true);
  assert.equal(r1.resolved_at_unix, t0 + 600);
  assert.equal(r1.elapsed_secs, 600);
  assert.equal(r1.incident_elapsed_secs, 600);

  assert.equal(r2.resolved, true);
  assert.equal(r2.resolved_at_unix, t0 + 600);
  assert.equal(r2.elapsed_secs, 300);
  assert.equal(r2.incident_elapsed_secs, 600);

  // 验证第 30 分钟独立复发新故障 cid_3 严格保持未恢复
  assert.equal(r3.resolved, false);
  assert.equal(r3.resolved_at_unix, null);
  assert.equal(r3.elapsed_secs, null);

  // 逐条对照 ?kind=event 详情与 ?kind=device 时间线，确保三端 100% 一致
  for (const id of [501, 502, 504]) {
    const dResp = await worker.fetch(
      new Request(`https://diag.example.test/api/v1/admin/ticket?kind=event&id=${id}`, {
        method: "GET",
        headers,
      }),
      { DB: db, ADMIN_QUERY_KEY: "test-admin-key" }
    );
    assert.equal(dResp.status, 200);
    const dJson = await dResp.json();
    assert.deepEqual(dJson.event.resolution, listById.get(id).resolution);
    assert.deepEqual(devById.get(id).resolution, listById.get(id).resolution);
  }
});

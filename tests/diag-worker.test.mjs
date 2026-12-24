import test from "node:test";
import assert from "node:assert/strict";
import worker, {
  checkRateLimit,
  checkWeightedRateLimit,
  scrubSensitiveHeaders,
  scrubSensitiveText,
  scrubSensitiveValue,
} from "../diag-worker/src/index.js";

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
          const cur = rateHits.get(args[0]);
          return cur ? { hits: cur, expires_at_unix: null } : null;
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
      install_id_hash: "a1b2c3d4",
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
        install_id_hash: "b2c3d4e5",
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
        install_id_hash: "c3d4e5f6",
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
          const cur = rateHits.get(args[0]);
          return cur ? { hits: cur, expires_at_unix: null } : null;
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
          const cur = rateHits.get(args[0]);
          return cur ? { hits: cur, expires_at_unix: null } : null;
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

  // 1. 同一出口 IP 下 18 台不同设备各自提交 1 次 feedback（原纯 IP 10/h 会误杀后 8 台；二级限流 40/h 全部 200 放行）
  for (let i = 1; i <= 18; i++) {
    const devHex = i.toString(16).padStart(8, "0");
    const req = new Request("https://diag.example.test/api/v1/feedback/report", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "CF-Connecting-IP": sharedIp,
      },
      body: JSON.stringify({
        install_id_hash: devHex,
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
        install_id_hash: "deadbeef",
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
        install_id_hash: "deadbeef",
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

test("P2-4: 3 个写入接口均在读取 JSON 请求体前执行单出口 IP 粗限流（feedback 40/h，其余 200/h），且同请求不重复扣两次 *_ip 桶", async () => {
  const endpoints = [
    {
      path: "/api/v1/feedback/report",
      ip: "203.0.113.201",
      ipLimit: 40,
      makeValidBody: (i) => ({ install_id_hash: `aa${i.toString(16).padStart(6, "0")}`, app_version: "0.5.8" }),
    },
    {
      path: "/api/v1/telemetry/batch",
      ip: "203.0.113.202",
      ipLimit: 200,
      makeValidBody: (i) => ({
        install_id_hash: `bb${i.toString(16).padStart(6, "0")}`,
        app_version: "0.5.8",
        events: [{ client_event_id: `ev_${i}`, category: "tool_diag", event_type: "test" }],
      }),
    },
    {
      path: "/api/v1/wishlist",
      ip: "203.0.113.203",
      ipLimit: 200,
      makeValidBody: (i) => ({
        install_id_hash: `cc${i.toString(16).padStart(6, "0")}`,
        selected_items: ["multi_account"],
      }),
    },
  ];

  for (const ep of endpoints) {
    const db = createAdminDiagMockDb();
    // 前 ipLimit 次独立设备合法请求必须全部 200（证明单次请求只扣 1 次 *_ip 桶而非 2 次）
    for (let i = 1; i <= ep.ipLimit; i++) {
      const r = await worker.fetch(
        new Request(`https://diag.example.test${ep.path}`, {
          method: "POST",
          headers: { "Content-Type": "application/json", "CF-Connecting-IP": ep.ip },
          body: JSON.stringify(ep.makeValidBody(i)),
        }),
        { DB: db }
      );
      assert.equal(r.status, 200, `${ep.path} 第 ${i}/${ep.ipLimit} 次合法请求不应提前触发 IP 限流`);
    }

    // 第 ${ep.ipLimit + 1} 次传入一旦读取 body 即抛错的毒化请求：前置 IP 粗限流必须在 readJsonWithLimit 之前直接拦截返回 429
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
    assert.equal(blocked.status, 429, `${ep.path} 第 ${ep.ipLimit + 1} 次请求必须被前置 IP 粗限流 429 拦截`);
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

/** 构造支持真实加权限流、rate_limits 桶明细追踪与 device_daily_activity 当日查重的红队验证 D1 mock */
function createSecurityAuditMockDb() {
  const rateBuckets = new Map();
  const rateLimitWrites = [];
  const feedbackPayloads = [];
  const telemetryEvents = [];
  const dailyActivityKeys = new Set();
  const deviceInstalls = new Set();

  function makeStmt(sql, args = []) {
    return {
      sql,
      args,
      bind(...bound) {
        return makeStmt(sql, bound);
      },
      async first() {
        if (/INSERT INTO rate_limits/i.test(sql)) {
          const isWeighted = /VALUES\s*\(\s*\?\s*,\s*\?\s*,\s*\?\s*\)/i.test(sql);
          const hasWhereLimit = /WHERE\s+expires_at_unix\s*<=\s*\?\s+OR\s+hits\s*\+/i.test(sql);
          const key = args[0];
          const inc = isWeighted ? Number(args[1]) : 1;
          const exp = isWeighted ? Number(args[2]) : Number(args[1]);
          const now = isWeighted ? Number(args[3]) : Number(args[2]);
          const limit = hasWhereLimit ? Number(args[args.length - 1]) : Number.POSITIVE_INFINITY;
          const prev = rateBuckets.get(key);
          const expired = !prev || prev.exp <= now;
          if (!expired && prev.hits + inc > limit) {
            return null;
          }
          const next = expired ? inc : prev.hits + inc;
          const nextExp = expired ? exp : prev.exp;
          rateBuckets.set(key, { hits: next, exp: nextExp });
          rateLimitWrites.push({ key, inc, hits: next });
          return { hits: next };
        }
        if (/SELECT hits, expires_at_unix FROM rate_limits/i.test(sql)) {
          const prev = rateBuckets.get(args[0]);
          return prev ? { hits: prev.hits, expires_at_unix: prev.exp } : null;
        }
        if (/SELECT 1 AS seen FROM device_daily_activity/i.test(sql)) {
          return dailyActivityKeys.has(`${args[0]}|${args[1]}`) ? { seen: 1 } : null;
        }
        return null;
      },
      async run() {
        if (/INSERT INTO feedback_reports/i.test(sql)) {
          feedbackPayloads.push(args[3]);
        }
        return { success: true };
      },
      async all() {
        return { results: [] };
      },
    };
  }

  return {
    rateBuckets,
    rateLimitWrites,
    feedbackPayloads,
    telemetryEvents,
    dailyActivityKeys,
    deviceInstalls,
    prepare(sql) {
      return makeStmt(sql);
    },
    async batch(stmts) {
      return stmts.map((s) => {
        if (/INSERT INTO telemetry_events/i.test(s.sql)) {
          telemetryEvents.push({ cid: s.args[0], installHash: s.args[1], eventJson: s.args[8] });
          return { success: true, results: [{ repeat_count: 1 }] };
        }
        if (/INSERT INTO device_daily_activity/i.test(s.sql)) {
          dailyActivityKeys.add(`${s.args[0]}|${s.args[1]}`);
          return { success: true, results: [] };
        }
        if (/INSERT INTO device_installs/i.test(s.sql)) {
          deviceInstalls.add(s.args[0]);
          return { success: true, results: [] };
        }
        return { success: true, results: [] };
      });
    },
  };
}

test("RT-P1-9: 结构化 JSON 敏感键明文值（含对象/数组/驼峰/Unicode转义键）强制脱敏为 [REDACTED]，且保留合法统计元数据", async () => {
  const db = createSecurityAuditMockDb();
  const rawBody =
    '{"install_id_hash":"9f2a8c1d","app_version":"0.5.21","token_count":42,"tokenCount":7,"has_secret":true,"secret_configured":false,"uniqueOrgHashCount":3,"repeat_count":2,' +
    '"password":"plainPassword123","passwd":"plainPasswd","pwd":"plainPwd","client_secret":"myPlainClientSecret","clashSecret":"plainClashSecret",' +
    '"token":"rawOpaqueToken","refresh_token":"rawRefreshVal","access_key":"rawAccessKey","private_key":"rawPrivateKey","credential":"rawCred",' +
    '"session_id":"rawSessId","api_key":"rawApiKey","apikey":"rawApikey","Authorization":"CustomRawAuth","\\u0070assword":"unicodeEscapedPass",' +
    '"cookie":{"session":"nestedCookieVal"},"Set-Cookie":["sid=cookieA; Path=/","tok=cookieB"],' +
    '"nested":{"proxy_authorization":"Basic rawNested","userPassword":"nestedUserPass","safe_note":"keep_me_ok"}}';

  const resp = await worker.fetch(
    new Request("https://diag.example.test/api/v1/feedback/report", {
      method: "POST",
      headers: { "Content-Type": "application/json", "CF-Connecting-IP": "198.51.100.70" },
      body: rawBody,
    }),
    { DB: db }
  );
  assert.equal(resp.status, 200);
  assert.equal(db.feedbackPayloads.length, 1);

  const dumped = db.feedbackPayloads[0];
  const saved = JSON.parse(dumped);
  for (const leak of [
    "plainPassword123",
    "plainPasswd",
    "plainPwd",
    "myPlainClientSecret",
    "plainClashSecret",
    "rawOpaqueToken",
    "rawRefreshVal",
    "rawAccessKey",
    "rawPrivateKey",
    "rawCred",
    "rawSessId",
    "rawApiKey",
    "rawApikey",
    "CustomRawAuth",
    "unicodeEscapedPass",
    "nestedCookieVal",
    "cookieA",
    "cookieB",
    "rawNested",
    "nestedUserPass",
  ]) {
    assert.equal(dumped.includes(leak), false, `敏感键明文值不得落盘泄露: ${leak}`);
  }

  // 验证字符串/对象/数组形态的敏感键值统一替换为 "[REDACTED]"
  assert.equal(saved.password, "[REDACTED]");
  assert.equal(saved.client_secret, "[REDACTED]");
  assert.equal(saved.clashSecret, "[REDACTED]");
  assert.equal(saved.cookie, "[REDACTED]");
  assert.equal(saved["Set-Cookie"], "[REDACTED]");
  assert.equal(saved.nested.proxy_authorization, "[REDACTED]");
  assert.equal(saved.nested.userPassword, "[REDACTED]");

  // 验证合法非敏感统计元数据与普通字段不被误杀
  assert.equal(saved.install_id_hash, "9f2a8c1d");
  assert.equal(saved.token_count, 42);
  assert.equal(saved.tokenCount, 7);
  assert.equal(saved.has_secret, true);
  assert.equal(saved.secret_configured, false);
  assert.equal(saved.uniqueOrgHashCount, 3);
  assert.equal(saved.repeat_count, 2);
  assert.equal(saved.nested.safe_note, "keep_me_ok");
});

test("RT-P1-9 & P2 #14: 字符串脱敏覆盖前缀拼接 KV、下划线拼接 sk- 密钥、Cookie/Set-Cookie 整值至行尾与 URL 编码 Bearer", async () => {
  const db = createSecurityAuditMockDb();
  const payload = {
    install_id_hash: "750339fc",
    app_version: "0.5.21",
    kvLog: "client_secret=super_secret_val_999 my_api_key=raw_api_key_888 user_password=plainpass777",
    skLog: "prefix my_sk-1234567890abcdef1234 and _sk-ant-api03-abcdef123456 and _ghp_1234567890abcdefghij12345 keep disk-safe0000000000000000",
    headerLog1: "Cookie: theme=dark; sessionKey=real_cookie_secret_1; cf_clearance=real_cf_secret_2",
    headerLog2: "Set-Cookie: sid=first_val; Path=/; HttpOnly; token=second_val\r\nX-Trace-Id: trace-ok-123",
    rawJsonLog: '{"Cookie":"a=1; secret_ck=hidden_val","keep":"visible_ok"}',
    urlAuthLog: "h1=Bearer%20secretUrlEncodedTok123 h2=bearer+plusEncodedTok456 h3=Basic%20dXNlcjpwYXNz",
    bigClean: "x".repeat(100_000),
  };

  const t0 = performance.now();
  const resp = await worker.fetch(
    new Request("https://diag.example.test/api/v1/feedback/report", {
      method: "POST",
      headers: { "Content-Type": "application/json", "CF-Connecting-IP": "198.51.100.71" },
      body: JSON.stringify(payload),
    }),
    { DB: db }
  );
  const elapsedMs = performance.now() - t0;
  assert.equal(resp.status, 200);
  assert.ok(elapsedMs < 80, `100KB 文本脱敏必须保持线性耗时，实际=${elapsedMs.toFixed(1)}ms`);

  const dumped = db.feedbackPayloads[0];
  const saved = JSON.parse(dumped);
  for (const leak of [
    "super_secret_val_999",
    "raw_api_key_888",
    "plainpass777",
    "sk-1234567890abcdef1234",
    "sk-ant-api03-abcdef123456",
    "ghp_1234567890abcdefghij12345",
    "real_cookie_secret_1",
    "real_cf_secret_2",
    "first_val",
    "second_val",
    "hidden_val",
    "secretUrlEncodedTok123",
    "plusEncodedTok456",
    "dXNlcjpwYXNz",
  ]) {
    assert.equal(dumped.includes(leak), false, `字符串攻击向量不得逃逸落盘: ${leak}`);
  }
  assert.ok(saved.skLog.includes("my_<REDACTED:SK>"), "下划线拼接 sk- 密钥必须被脱敏");
  assert.ok(saved.skLog.includes("disk-safe0000000000000000"), "普通单词 disk- 不得被误杀");
  assert.equal(saved.headerLog1, "Cookie: <REDACTED:HEADER>", "Cookie 头必须整值脱敏，绝不在第一个分号处截断");
  assert.ok(saved.headerLog2.includes("Set-Cookie: <REDACTED:HEADER>"), "Set-Cookie 头必须整值至换行符脱敏");
  assert.ok(saved.headerLog2.includes("X-Trace-Id: trace-ok-123"), "Set-Cookie 应在换行符处结束，保留下一行头");
  assert.ok(saved.rawJsonLog.includes('"keep":"visible_ok"'), "JSON 内嵌 Cookie 脱敏不得吞噬后续字段");
  assert.ok(saved.urlAuthLog.includes("Bearer <REDACTED:TOKEN>"), "Bearer%20 必须被脱敏");
  assert.ok(saved.urlAuthLog.includes("bearer <REDACTED:TOKEN>"), "bearer+ 必须被脱敏");
  assert.ok(saved.urlAuthLog.includes("Basic <REDACTED:TOKEN>"), "Basic%20 必须被脱敏");
});

test("RT-P1-10: 全写接口严格校验 install_id_hash（兼容真实 8~64 位 hex），非法标识在写设备 rate_limits 前 400 拦截", async () => {
  const endpoints = [
    {
      path: "/api/v1/feedback/report",
      makeBody: (id) => ({ install_id_hash: id, app_version: "0.5.21" }),
    },
    {
      path: "/api/v1/telemetry/batch",
      makeBody: (id) => ({
        install_id_hash: id,
        app_version: "0.5.21",
        events: [{ client_event_id: "fix:node_dns:202612211000", category: "tool_diag", event_type: "fix_item_failed" }],
      }),
    },
    {
      path: "/api/v1/wishlist",
      makeBody: (id) => ({ install_id_hash: id, selected_items: ["multi_account"] }),
    },
    {
      path: "/api/v1/heartbeat",
      makeBody: (id) => ({ install_id_hash: id, app_version: "0.5.21", event: "tick" }),
    },
  ];

  // 1. 合法真实客户端 8 位、16 位、64 位十六进制（含大写归一化）全部 200 放行
  for (const ep of endpoints) {
    const db = createSecurityAuditMockDb();
    for (const validId of ["9f2a8c1d", "ABCDEF0123456789", "a".repeat(64)]) {
      const resp = await worker.fetch(
        new Request(`https://diag.example.test${ep.path}`, {
          method: "POST",
          headers: { "Content-Type": "application/json", "CF-Connecting-IP": "198.51.100.72" },
          body: JSON.stringify(ep.makeBody(validId)),
        }),
        { DB: db }
      );
      assert.equal(resp.status, 200, `${ep.path} 应放行合法 hex install_id_hash=${validId}`);
    }
  }

  // 2. 非法 install_id_hash 全部 400 拒绝，且绝不写入任何设备级 rate_limits 桶（fb_dev/tel_dev/wish_dev/hb/hb_dau_ip）
  const badIds = ["", "anonymous", "dev1", "inst_bad_001", "zzzzzzzz", "../etc/passwd", "a".repeat(65), {}, 12345678];
  for (const ep of endpoints) {
    const db = createSecurityAuditMockDb();
    for (const badId of badIds) {
      const resp = await worker.fetch(
        new Request(`https://diag.example.test${ep.path}`, {
          method: "POST",
          headers: { "Content-Type": "application/json", "CF-Connecting-IP": "198.51.100.73" },
          body: JSON.stringify(ep.makeBody(badId)),
        }),
        { DB: db }
      );
      assert.equal(resp.status, 400, `${ep.path} 必须 400 拒绝非法 install_id_hash=${JSON.stringify(badId)}`);
    }
    const devBucketWrites = db.rateLimitWrites.filter((w) => /^(?:fb_dev|tel_dev|wish_dev|hb|hb_dau_ip):/.test(w.key));
    assert.equal(
      devBucketWrites.length,
      0,
      `${ep.path} 非法 install_id_hash 不得写入设备级 rate_limits 桶，实际=${JSON.stringify(devBucketWrites)}`
    );
    // 同一 IP 下即使轮换 9 个非法 ID，rate_limits 表中最多只有 1 个按 IP 聚合的粗限流桶
    assert.ok(db.rateBuckets.size <= 1, `${ep.path} 同 IP 非法轮换不得灌爆 rate_limits 行数`);
  }
});

test("RT-P1-10: telemetry/batch 拒绝缺失或非法 client_event_id（禁随机 UUID 灌库），并按单 IP 事件配额防轮换刷库", async () => {
  const db = createSecurityAuditMockDb();

  // 1. 缺失、空串、过短、含非法字符、非字符串的 client_event_id 全部 400 拦截，不写库且不写 tel_dev 桶
  for (const badCid of [undefined, "", "  ", "ab", "bad cid!", "a".repeat(97), {}, 12345]) {
    const ev = { category: "tool_diag", event_type: "fix_item_failed" };
    if (badCid !== undefined) ev.client_event_id = badCid;
    const resp = await worker.fetch(
      new Request("https://diag.example.test/api/v1/telemetry/batch", {
        method: "POST",
        headers: { "Content-Type": "application/json", "CF-Connecting-IP": "198.51.100.74" },
        body: JSON.stringify({
          install_id_hash: "ae34313f",
          app_version: "0.5.21",
          events: [ev],
        }),
      }),
      { DB: db }
    );
    assert.equal(resp.status, 400, `非法 client_event_id=${JSON.stringify(badCid)} 必须 400 拒绝`);
  }
  assert.equal(db.telemetryEvents.length, 0, "非法 client_event_id 绝不得生成 srv:UUID 写入 telemetry_events");
  assert.equal(
    db.rateLimitWrites.filter((w) => w.key.startsWith("tel_dev:")).length,
    0,
    "非法 client_event_id 不得消耗或写入 tel_dev 桶"
  );

  // 2. 真实客户端各前缀 client_event_id 全部 200 放行
  const validCids = [
    "claude:ev-1001",
    "fix:node_dns:202612211030",
    "oneclick:node_tun:202612211031",
    "pf_persist:node_dns:2026122110",
    "wake_exit:net_shift:probe_204_timeout:warn:2026122110",
    "resolved:inc:node_dns:1797150000:abcd1234",
  ];
  const okResp = await worker.fetch(
    new Request("https://diag.example.test/api/v1/telemetry/batch", {
      method: "POST",
      headers: { "Content-Type": "application/json", "CF-Connecting-IP": "198.51.100.75" },
      body: JSON.stringify({
        install_id_hash: "e2bb3c9b",
        app_version: "0.5.21",
        events: validCids.map((cid) => ({ client_event_id: cid, category: "tool_diag", event_type: "test" })),
      }),
    }),
    { DB: db }
  );
  assert.equal(okResp.status, 200);
  assert.equal(db.telemetryEvents.length, validCids.length);

  // 3. 单 IP 轮换不同合法 hex install_id_hash 满载 15 条/批刷库：前 20 批（300 条）通过，第 21 批触发单 IP 事件配额 429
  const floodDb = createSecurityAuditMockDb();
  const attackerIp = "198.51.100.76";
  for (let b = 1; b <= 20; b++) {
    const devHex = b.toString(16).padStart(8, "0");
    const events = Array.from({ length: 15 }, (_, idx) => ({
      client_event_id: `fix:node_dns:${b}_${idx}`,
      category: "tool_diag",
      event_type: "fix_item_failed",
    }));
    const r = await worker.fetch(
      new Request("https://diag.example.test/api/v1/telemetry/batch", {
        method: "POST",
        headers: { "Content-Type": "application/json", "CF-Connecting-IP": attackerIp },
        body: JSON.stringify({ install_id_hash: devHex, app_version: "0.5.21", events }),
      }),
      { DB: floodDb }
    );
    assert.equal(r.status, 200, `第 ${b}/20 批满载事件应在 300 条/小时配额内`);
  }
  const blockedBatch = await worker.fetch(
    new Request("https://diag.example.test/api/v1/telemetry/batch", {
      method: "POST",
      headers: { "Content-Type": "application/json", "CF-Connecting-IP": attackerIp },
      body: JSON.stringify({
        install_id_hash: "000000ff",
        app_version: "0.5.21",
        events: [{ client_event_id: "fix:node_dns:overflow", category: "tool_diag", event_type: "fix_item_failed" }],
      }),
    }),
    { DB: floodDb }
  );
  assert.equal(blockedBatch.status, 429, "单 IP 轮换 install_id_hash 超过每小时 300 条事件配额必须 429 拦截");
});

test("RT-P1-10: heartbeat 单 IP 每日新增设备配额拦截轮换 hex 污染 DAU，且不误杀当日已有设备的后续心跳", async () => {
  const db = createSecurityAuditMockDb();
  const sharedIp = "198.51.100.77";

  // 1. 单 IP 轮换 30 个不同合法 hex 设备首次心跳全部 200
  for (let i = 1; i <= 30; i++) {
    const devHex = `aa${i.toString(16).padStart(6, "0")}`;
    const r = await worker.fetch(
      new Request("https://diag.example.test/api/v1/heartbeat", {
        method: "POST",
        headers: { "Content-Type": "application/json", "CF-Connecting-IP": sharedIp },
        body: JSON.stringify({ install_id_hash: devHex, app_version: "0.5.21", event: "start" }),
      }),
      { DB: db }
    );
    assert.equal(r.status, 200, `同 IP 第 ${i}/30 台当日新设备应放行`);
  }
  assert.equal(db.deviceInstalls.size, 30);

  // 2. 第 31 个新 hex 设备被 hb_dau_ip 拦截返回 429，不污染 device_installs
  const blockedNew = await worker.fetch(
    new Request("https://diag.example.test/api/v1/heartbeat", {
      method: "POST",
      headers: { "Content-Type": "application/json", "CF-Connecting-IP": sharedIp },
      body: JSON.stringify({ install_id_hash: "aa0000ff", app_version: "0.5.21", event: "start" }),
    }),
    { DB: db }
  );
  assert.equal(blockedNew.status, 429, "单 IP 当日新增设备超过 30 台必须 429 拦截防污染 DAU");
  assert.equal(db.deviceInstalls.size, 30, "被拦截的伪造设备绝不得写入 device_installs");

  // 3. 当日已上报过的老设备继续发后续 tick 心跳不受新设备配额拦截
  const existingTick = await worker.fetch(
    new Request("https://diag.example.test/api/v1/heartbeat", {
      method: "POST",
      headers: { "Content-Type": "application/json", "CF-Connecting-IP": sharedIp },
      body: JSON.stringify({ install_id_hash: "aa000001", app_version: "0.5.21", event: "tick", guard_minutes: 30 }),
    }),
    { DB: db }
  );
  assert.equal(existingTick.status, 200, "当日已活跃老设备的后续心跳不应受新设备 DAU 配额误杀");
});

test("红队复审 P1-1: SAFE_META_KEY_RE 仅放行布尔/数字值，且封堵分号/内嵌引号后的 Cookie Header 逃逸", async () => {
  const saved = [];
  const db = {
    prepare(sql) {
      let args = [];
      return {
        bind(...b) { args = b; return this; },
        async first() { return sql.includes("INSERT INTO rate_limits") ? { hits: 1 } : null; },
        async run() { if (sql.includes("INSERT INTO feedback_reports")) saved.push(args[3]); return { success: true }; },
      };
    },
  };
  const res = await worker.fetch(
    new Request("https://diag.example.test/api/v1/feedback/report", {
      method: "POST",
      headers: { "Content-Type": "application/json", "CF-Connecting-IP": "198.51.100.219" },
      body: JSON.stringify({
        install_id_hash: "cafe4321",
        app_version: "0.5.21",
        has_password: true,
        token_count: 5,
        is_password: "RealPlainPassword999",
        password_present: "AnotherPlainSecret888",
        trace1: "url=https://x/?a=1;Cookie: sid=9f8e7d6c5b4a; connect.sid=xyz123",
        trace2: 'wrapped "x":"Cookie: sid=7a6b5c4d3e2f"',
      }),
    }),
    { DB: db }
  );
  assert.equal(res.status, 200);
  const stored = JSON.parse(saved[0]);
  assert.equal(stored.has_password, true, "合法布尔状态键应保留");
  assert.equal(stored.token_count, 5, "合法数值统计键应保留");
  assert.equal(stored.is_password, "[REDACTED]", "字符串值严禁借 SAFE_META_KEY_RE 逃逸");
  assert.equal(stored.password_present, "[REDACTED]", "字符串值严禁借 _present 后缀逃逸");
  assert.equal(saved[0].includes("RealPlainPassword999"), false);
  assert.equal(saved[0].includes("AnotherPlainSecret888"), false);
  assert.equal(saved[0].includes("9f8e7d6c5b4a"), false, "分号后紧邻的 Cookie Header 必须整值脱敏");
  assert.equal(saved[0].includes("xyz123"), false, "Cookie 多段值不得残留");
  assert.equal(saved[0].includes("7a6b5c4d3e2f"), false, "内嵌引号中的 Cookie Header 必须脱敏");
});

test("R2-P1-1 & P2 #12: 词法级 Header 脱敏封堵引号/单引号/转义引号/Digest 多引号，并覆盖扩展敏感词根、数字后缀与 500KB 零 ReDoS", async () => {
  const db = createSecurityAuditMockDb();
  const payload = {
    install_id_hash: "dead1234",
    app_version: "0.5.22",
    hDouble: 'Set-Cookie: "session=abc123; Path=/"',
    hLogDouble: 'cookie: "a=1; b=2"',
    hLogSingle: "cookie: 'a=1; b=2'",
    hDigest: 'Authorization: Digest username="alice", response="deadbeef12345678"',
    hEscapedJson: '{"cookie": "a=1; \\"b\\"=LEAKED", "keep": "ok_field"}',
    kvExtended:
      "db_pass=secretDbPass1 apiKey2=secretApiKey2 token1=secretTok1 secret1=secretSec1 cookie1=secretCk1 " +
      "anthropic_key=secretAnth1 openai_key=secretOai1 claude_key=secretClaude1 jwt=secretJwt1 sid=secretSid1 pat=secretPat1 " +
      "X-Claude-Session: secretXClaudeSess auth=secretAuth1",
    db_pass: "jsonDbPassVal",
    apiKey2: "jsonApiKey2Val",
    token1: "jsonToken1Val",
    secret1: "jsonSecret1Val",
    cookie1: "jsonCookie1Val",
    anthropic_key: "jsonAnthropicKeyVal",
    openai_key: "jsonOpenaiKeyVal",
    claude_key: "jsonClaudeKeyVal",
    jwt: "jsonJwtVal",
    sid: "jsonSidVal",
    pat: "jsonPatVal",
    "X-Claude-Session": "jsonXClaudeSessionVal",
    // 安全字段绝不误杀
    mustPassed: 12,
    zipPath: "C:/safe/diag.zip",
    has_secret: true,
    token_count: 9,
    // 约 460KB 紧贴 512KB 上限的恶意转义引号 + 长行头值，验证 O(N) 线性无 ReDoS
    redosPayload: 'Set-Cookie: "' + '\\"'.repeat(55_000) + 'TAIL_LEAK"\nCookie: ' + "x".repeat(220_000),
  };

  const t0 = performance.now();
  const resp = await worker.fetch(
    new Request("https://diag.example.test/api/v1/feedback/report", {
      method: "POST",
      headers: { "Content-Type": "application/json", "CF-Connecting-IP": "198.51.100.220" },
      body: JSON.stringify(payload),
    }),
    { DB: db }
  );
  const elapsedMs = performance.now() - t0;
  assert.equal(resp.status, 200);
  assert.ok(elapsedMs < 150, `接近 500KB 恶意转义引号载荷脱敏必须保持 O(N) 线性耗时，实际=${elapsedMs.toFixed(1)}ms`);

  const dumped = db.feedbackPayloads[0];
  const saved = JSON.parse(dumped);
  for (const leak of [
    "session=abc123",
    "a=1; b=2",
    "deadbeef12345678",
    'username="alice"',
    "LEAKED",
    "TAIL_LEAK",
    "secretDbPass1",
    "secretApiKey2",
    "secretTok1",
    "secretSec1",
    "secretCk1",
    "secretAnth1",
    "secretOai1",
    "secretClaude1",
    "secretJwt1",
    "secretSid1",
    "secretPat1",
    "secretXClaudeSess",
    "secretAuth1",
    "jsonDbPassVal",
    "jsonApiKey2Val",
    "jsonToken1Val",
    "jsonSecret1Val",
    "jsonCookie1Val",
    "jsonAnthropicKeyVal",
    "jsonOpenaiKeyVal",
    "jsonClaudeKeyVal",
    "jsonJwtVal",
    "jsonSidVal",
    "jsonPatVal",
    "jsonXClaudeSessionVal",
  ]) {
    assert.equal(dumped.includes(leak), false, `红队敏感凭据不得泄露落盘: ${leak}`);
  }

  assert.equal(saved.hDouble, 'Set-Cookie: "<REDACTED:HEADER>"');
  assert.equal(saved.hLogDouble, 'cookie: "<REDACTED:HEADER>"');
  assert.equal(saved.hLogSingle, "cookie: '<REDACTED:HEADER>'");
  assert.equal(saved.hDigest, "Authorization: <REDACTED:HEADER>");
  assert.equal(saved.hEscapedJson, '{"cookie": "<REDACTED:HEADER>", "keep": "ok_field"}');
  assert.equal(saved.db_pass, "[REDACTED]");
  assert.equal(saved.apiKey2, "[REDACTED]");
  assert.equal(saved.anthropic_key, "[REDACTED]");
  assert.equal(saved.jwt, "[REDACTED]");
  assert.equal(saved.sid, "[REDACTED]");
  assert.equal(saved["X-Claude-Session"], "[REDACTED]");
  assert.equal(saved.mustPassed, 12);
  assert.equal(saved.zipPath, "C:/safe/diag.zip");
  assert.equal(saved.has_secret, true);
  assert.equal(saved.token_count, 9);
});

test("P1-D1: 词法 Header 脱敏覆盖键名与冒号间空白、双反斜杠闭合后 Cookie 续段与三层转义防错位", () => {
  // 1. 键名与冒号之间存在空格/Tab
  assert.equal(
    scrubSensitiveHeaders("cookie : a=1; custom_sid=secret"),
    "cookie : <REDACTED:HEADER>"
  );
  assert.equal(
    scrubSensitiveHeaders("Authorization\t :\t Bearer topsecret123"),
    "Authorization\t :\t <REDACTED:HEADER>"
  );

  // 2. 裸 Header 中引号内以 \\ 结尾再闭合后紧跟 `; sid=leak`（bs=2 偶数真实闭合，但裸 Header 续段一并脱敏防泄露）
  const dblBsCookie = scrubSensitiveHeaders('Set-Cookie: "foo=bar\\\\"; sid=leak');
  assert.equal(dblBsCookie.includes("foo=bar"), false);
  assert.equal(dblBsCookie.includes("sid=leak"), false);
  assert.equal(dblBsCookie, "Set-Cookie: <REDACTED:HEADER>");

  // 3. JSON 串中偶数反斜杠 (bs=2, bs=4) 为真实闭合引号，绝不吞噬后续安全字段
  assert.equal(
    scrubSensitiveHeaders('{"cookie": "a=1\\\\", "keep": "ok_2bs"}'),
    '{"cookie": "<REDACTED:HEADER>", "keep": "ok_2bs"}'
  );
  assert.equal(
    scrubSensitiveHeaders('{"cookie": "a=1\\\\\\\\", "keep": "ok_4bs"}'),
    '{"cookie": "<REDACTED:HEADER>", "keep": "ok_4bs"}'
  );

  // 4. 三层转义 \\\" (bs=3 奇数) 仍属被转义引号，不提前闭合，彻底消除错位漏脱敏
  const tripleEsc = scrubSensitiveHeaders('{"cookie": "a=1\\\\\\"b=LEAK_TRIPLE", "keep": "ok_3bs"}');
  assert.equal(tripleEsc.includes("LEAK_TRIPLE"), false, "三层转义后的内容绝不得错位漏脱敏");
  assert.equal(tripleEsc, '{"cookie": "<REDACTED:HEADER>", "keep": "ok_3bs"}');

  // 5. 外层已转义一层 (开启符为 \") 时：\\\" (bs=3) 为内部转义引号不闭合，\" (bs=1) / \\\\\" (bs=5) 为真实闭合
  const outerEsc1 = scrubSensitiveHeaders('{\\"cookie\\": \\"a=1; \\\\\\"b\\\\\\"=LEAK_OUTER\\", \\"keep\\": \\"ok_outer\\"}');
  assert.equal(outerEsc1.includes("LEAK_OUTER"), false);
  assert.equal(outerEsc1, '{\\"cookie\\": \\"<REDACTED:HEADER>\\", \\"keep\\": \\"ok_outer\\"}');
  const outerEsc5 = scrubSensitiveHeaders('{\\"cookie\\": \\"a=1\\\\\\\\\\", \\"keep\\": \\"ok_outer5\\"}');
  assert.equal(outerEsc5, '{\\"cookie\\": \\"<REDACTED:HEADER>\\", \\"keep\\": \\"ok_outer5\\"}');
});

test("P1-D2: SENSITIVE_KEY_RE 补齐 email/sub_url/subscription/proxy_url/webhook/dsn 且拦截带前导 '-' 的 sk-proj/sk-svcacct/sk-ant", () => {
  const scrubbed = scrubSensitiveValue({
    email: "alice@example.com",
    userEmail: "bob@example.com",
    sub_url: "https://sub.airport.example/v1/abc",
    subUrl: "https://sub2.airport.example/v1/def",
    clashSubscription: "https://sub3.airport.example/profile",
    proxy_url: "http://user:pass@127.0.0.1:7897",
    proxyUrl: "socks5://127.0.0.1:7897",
    discordWebhook: "https://discord.com/api/webhooks/123456/secret",
    sentryDsn: "https://key@o123.ingest.sentry.io/456",
    // 安全布尔/计数元数据键保持放行
    email_count: 2,
    has_webhook: false,
    proxy_url_configured: true,
    note:
      "prefix key-sk-proj-1234567890abcdef12 and foo-sk-svcacct-abcdef1234567890 and bar-sk-ant-1234567890abcdef keep disk-safe0000000000000000",
  });

  for (const k of [
    "email",
    "userEmail",
    "sub_url",
    "subUrl",
    "clashSubscription",
    "proxy_url",
    "proxyUrl",
    "discordWebhook",
    "sentryDsn",
  ]) {
    assert.equal(scrubbed[k], "[REDACTED]", `敏感键 ${k} 必须脱敏为 [REDACTED]`);
  }
  assert.equal(scrubbed.email_count, 2);
  assert.equal(scrubbed.has_webhook, false);
  assert.equal(scrubbed.proxy_url_configured, true);

  const note = scrubbed.note;
  assert.equal(note.includes("sk-proj-"), false, "带前导 '-' 的 sk-proj- 必须脱敏");
  assert.equal(note.includes("sk-svcacct-"), false, "带前导 '-' 的 sk-svcacct- 必须脱敏");
  assert.equal(note.includes("sk-ant-"), false, "带前导 '-' 的 sk-ant- 必须脱敏");
  assert.ok(note.includes("key-<REDACTED:SK>"));
  assert.ok(note.includes("foo-<REDACTED:SK>"));
  assert.ok(note.includes("bar-<REDACTED:SK>"));
  assert.ok(note.includes("disk-safe0000000000000000"), "普通连字符词 disk- 不得被误杀");
  assert.equal(scrubSensitiveText("x-sk-proj-0123456789abcdef"), "x-<REDACTED:SK>");
});

test("P1-D3: 滑动窗限流拦截跨整点双倍突发，且 fb_bytes_ip 单步原子预扣拒绝超限并不污染已用配额", async () => {
  const db = createSecurityAuditMockDb();
  const origNow = Date.now;
  try {
    // 1. 在窗口 0 末尾 (t = 3590s, 距整点 10s) 打满 10 次上限
    Date.now = () => 3590 * 1000;
    for (let i = 1; i <= 10; i++) {
      const ok = await checkRateLimit(db, "slide_test", "198.51.100.90", 10, 3600, "salt-s");
      assert.equal(ok, true, `窗口末尾第 ${i}/10 次应放行`);
    }
    assert.equal(
      await checkRateLimit(db, "slide_test", "198.51.100.90", 10, 3600, "salt-s"),
      false,
      "同窗第 11 次必须拒绝"
    );

    // 2. 跨过整点到 t = 3610s (新窗仅过 10s，前一窗加权 10 * (3590/3600) ≈ 9.972)：原固定窗会放行 10 次形成双倍突发，滑动窗必须直接拦截！
    Date.now = () => 3610 * 1000;
    assert.equal(
      await checkRateLimit(db, "slide_test", "198.51.100.90", 10, 3600, "salt-s"),
      false,
      "跨窗整点后 10s 内不得放行双倍突发"
    );

    // 3. 推进到 t = 3960s (新窗已过 10%，前一窗衰减至 9.0)：允许恰好释放 1 次，第 2 次拦截
    Date.now = () => 3960 * 1000;
    assert.equal(
      await checkRateLimit(db, "slide_test", "198.51.100.90", 10, 3600, "salt-s"),
      true,
      "新窗推进 10% 后应释放 1 次配额"
    );
    assert.equal(
      await checkRateLimit(db, "slide_test", "198.51.100.90", 10, 3600, "salt-s"),
      false,
      "超出滑动窗加权配额的第 2 次必须拦截"
    );

    // 4. 原子字节预扣（8 MB/h）：已扣 7.8 MB 后，500 KB 超限请求被原子拒绝且不污染桶计数，随后 150 KB 合法小包仍可精准通过
    Date.now = () => 10_000 * 1000;
    const MB = 1024 * 1024;
    const ok78 = await checkWeightedRateLimit(db, "fb_bytes_ip", "198.51.100.91", Math.floor(7.8 * MB), 8 * MB, 3600, "salt-b");
    assert.equal(ok78, true);
    const rej500k = await checkWeightedRateLimit(db, "fb_bytes_ip", "198.51.100.91", 500 * 1024, 8 * MB, 3600, "salt-b");
    assert.equal(rej500k, false, "7.8MB + 500KB > 8MB 必须单步原子拒绝");
    const ok150k = await checkWeightedRateLimit(db, "fb_bytes_ip", "198.51.100.91", 150 * 1024, 8 * MB, 3600, "salt-b");
    assert.equal(ok150k, true, "超限预扣被拒后不得污染已用配额，剩余 ~204KB 空间内的 150KB 请求必须仍可通过");
  } finally {
    Date.now = origNow;
  }
});

test("P1-D4: 共享 NAT 下畸形 JSON 与非法 install_id_hash 走独立 bad_req_ip 桶，绝不耗尽 telemetry/wishlist/heartbeat 正常业务桶", async () => {
  const endpoints = [
    {
      path: "/api/v1/telemetry/batch",
      scopePrefix: "tel",
      validBody: {
        install_id_hash: "a1b2c3d4",
        app_version: "0.5.23",
        events: [{ client_event_id: "fix:node_dns:nat_ok_1", category: "tool_diag", event_type: "fix_item_failed" }],
      },
    },
    {
      path: "/api/v1/wishlist",
      scopePrefix: "wish",
      validBody: {
        install_id_hash: "a1b2c3d4",
        selected_items: ["multi_account"],
      },
    },
    {
      path: "/api/v1/heartbeat",
      scopePrefix: "hb",
      validBody: {
        install_id_hash: "a1b2c3d4",
        app_version: "0.5.23",
        event: "tick",
      },
    },
  ];

  for (const ep of endpoints) {
    const db = createSecurityAuditMockDb();
    const sharedNatIp = "203.0.113.240";

    // 同一共享 NAT IP 发送 70 次畸形 JSON 与非法 install_id_hash（超过 bad_req_ip=60 上限）
    let saw400 = 0;
    let saw429 = 0;
    for (let i = 0; i < 70; i++) {
      const badBody = i % 2 === 0 ? "{not-valid-json" : JSON.stringify({ install_id_hash: "bad_id" });
      const r = await worker.fetch(
        new Request(`https://diag.example.test${ep.path}`, {
          method: "POST",
          headers: { "Content-Type": "application/json", "CF-Connecting-IP": sharedNatIp },
          body: badBody,
        }),
        { DB: db }
      );
      if (r.status === 400) saw400++;
      else if (r.status === 429) saw429++;
      else assert.fail(`${ep.path} 畸形请求应返回 400 或 429，实际=${r.status}`);
    }
    assert.equal(saw400, 60, `${ep.path} 前 60 次畸形包应进 bad_req_ip 并返回 400`);
    assert.equal(saw429, 10, `${ep.path} 第 61~70 次畸形包应触发 bad_req_ip 429 防洪`);

    // 断言正常业务 IP 桶 (*_ip) 写入次数为 0
    const bizIpWrites = db.rateLimitWrites.filter((w) => w.key.startsWith(`${ep.scopePrefix}_ip:`));
    assert.equal(bizIpWrites.length, 0, `${ep.path} 畸形包绝不得消耗正常业务桶 ${ep.scopePrefix}_ip`);

    // 同共享 NAT 出口 IP 下的正常合法设备发请求必须依然 200 放行！
    const goodResp = await worker.fetch(
      new Request(`https://diag.example.test${ep.path}`, {
        method: "POST",
        headers: { "Content-Type": "application/json", "CF-Connecting-IP": sharedNatIp },
        body: JSON.stringify(ep.validBody),
      }),
      { DB: db }
    );
    assert.equal(goodResp.status, 200, `${ep.path} 畸形包防洪触发后，同 NAT 正常用户的合法业务请求必须仍可 200 放行`);
  }
});

test("P2-B: 服务端兜底 IPv4/IPv6 脱敏覆盖反馈与遥测入库，且不误杀版本号、回环与时间戳", async () => {
  const sample =
    "v0.5.24 at 2026-12-21T18:30:00Z local=127.0.0.1 bind=0.0.0.0 lo=::1 masked=64.178.xx.xx time=12:34:56 leak4=203.0.113.71 leak6=2001:db8:1::14 cf=2606:4700:4700::1111 ll=fe80::1";
  const scrubbed = scrubSensitiveText(sample);
  assert.ok(!scrubbed.includes("203.0.113.71"), "明文 IPv4 必须被遮盖");
  assert.ok(!scrubbed.includes("2001:db8:1::14"), "压缩 IPv6 必须被遮盖");
  assert.ok(!scrubbed.includes("2606:4700:4700::1111"), "公网 IPv6 必须被遮盖");
  assert.ok(!scrubbed.includes("fe80::1"), "链路本地 IPv6 必须被遮盖");
  assert.equal((scrubbed.match(/<REDACTED:IP>/g) || []).length, 4);
  assert.ok(scrubbed.includes("v0.5.24"), "三段版本号不得误杀");
  assert.ok(scrubbed.includes("127.0.0.1"), "回环 IPv4 不得误杀");
  assert.ok(scrubbed.includes("0.0.0.0"), "0.0.0.0 不得误杀");
  assert.ok(scrubbed.includes("::1"), "回环 IPv6 ::1 不得误杀");
  assert.ok(scrubbed.includes("64.178.xx.xx"), "已脱敏 IP 不得误杀");
  assert.ok(scrubbed.includes("2026-12-21T18:30:00Z"), "ISO 时间戳不得误杀");
  assert.ok(scrubbed.includes("12:34:56"), "普通时间不得误杀");

  // 端到端验证：反馈上报与遥测批量入库的 payload 均自动触发服务端 IP 兜底脱敏
  const insertedFeedbackPayloads = [];
  const baseDb = createAdminDiagMockDb();
  const captureDb = {
    ...baseDb,
    prepare(sql) {
      const stmt = baseDb.prepare(sql);
      if (/INSERT INTO feedback_reports/i.test(sql)) {
        return {
          ...stmt,
          bind(...args) {
            insertedFeedbackPayloads.push(args);
            return stmt.bind(...args);
          },
        };
      }
      return stmt;
    },
  };

  const fbResp = await worker.fetch(
    new Request("https://diag.example.test/api/v1/feedback/report", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "CF-Connecting-IP": "198.51.100.77",
      },
      body: JSON.stringify({
        install_id_hash: "a1b2c3d4",
        app_version: "0.5.24",
        msg: "ver 0.5.24 ts 2026-12-21T18:30:00Z loopback 127.0.0.1 exit 203.0.113.71 v6 2001:db8:1::14",
      }),
    }),
    { DB: captureDb }
  );
  assert.equal(fbResp.status, 200);
  const fbSerialized = JSON.stringify(insertedFeedbackPayloads);
  assert.ok(!fbSerialized.includes("203.0.113.71"), "反馈入库不得保留明文 IPv4");
  assert.ok(!fbSerialized.includes("2001:db8:1::14"), "反馈入库不得保留明文 IPv6");
  assert.ok(fbSerialized.includes("<REDACTED:IP>"), "反馈入库必须写入 <REDACTED:IP>");
  assert.ok(fbSerialized.includes("0.5.24") && fbSerialized.includes("127.0.0.1") && fbSerialized.includes("2026-12-21T18:30:00Z"));

  const telResp = await worker.fetch(
    new Request("https://diag.example.test/api/v1/telemetry/batch", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "CF-Connecting-IP": "198.51.100.78",
      },
      body: JSON.stringify({
        install_id_hash: "a1b2c3d4",
        app_version: "0.5.24",
        events: [
          {
            client_event_id: "p2b:ip:20261221",
            category: "tool_diag",
            event_type: "node_probe_failed",
            env: {
              msg: "v0.5.24 127.0.0.1 2026-12-21T18:30:00Z egress 203.0.113.71 ipv6 2001:db8:1::14",
            },
          },
        ],
      }),
    }),
    { DB: captureDb }
  );
  assert.equal(telResp.status, 200);
  assert.equal(baseDb.eventsStore.length, 1);
  const storedEventJson = baseDb.eventsStore[0].event_json;
  assert.ok(!storedEventJson.includes("203.0.113.71"), "遥测入库不得保留明文 IPv4");
  assert.ok(!storedEventJson.includes("2001:db8:1::14"), "遥测入库不得保留明文 IPv6");
  assert.ok(storedEventJson.includes("<REDACTED:IP>"), "遥测入库必须写入 <REDACTED:IP>");
  assert.ok(storedEventJson.includes("0.5.24") && storedEventJson.includes("127.0.0.1") && storedEventJson.includes("2026-12-21T18:30:00Z"));
});

test("DIAG-0529: 脱敏保留一键失败事件的 attempted / actionOk / itemStatuses", async () => {
  const { scrubSensitiveValue } = await import("../diag-worker/src/sanitize.js");
  const env = {
    attempted: ["node_tun", "claude_tel"],
    actionOk: ["claude_tel"],
    itemStatuses: { node_tun: "fail", claude_acct: "ok", claude_endpoint: "warn", sys_env: "ok" },
  };
  assert.deepEqual(JSON.parse(JSON.stringify(scrubSensitiveValue(env))), env);
});

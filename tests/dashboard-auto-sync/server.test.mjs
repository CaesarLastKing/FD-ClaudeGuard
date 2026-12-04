import { describe, it } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { pathToFileURL } from "node:url";

const REPO_ROOT = path.resolve(import.meta.dirname, "..", "..");
const SERVER_FILE = path.join(REPO_ROOT, ".local-private", "diag-server.mjs");
const HAS_LOCAL_PRIVATE =
  process.env.FD_TEST_FORCE_NO_LOCAL_PRIVATE !== "1" && fs.existsSync(SERVER_FILE);

const serverMod = HAS_LOCAL_PRIVATE ? await import(pathToFileURL(SERVER_FILE).href) : null;

function makeTempDir() {
  return fs.mkdtempSync(path.join(os.tmpdir(), "fd-srv-test-"));
}

function seedSnapshotFiles(dataDir, overrides = {}) {
  const snapshot = {
    status: "ok",
    generatedAtIso: "2026-12-03T06:00:00.000Z",
    generatedAtBj: "2026-12-03 14:00:00",
    proxyUsed: false,
    counts: { feedback_reports: 1, telemetry_events: 1, wishlist_submissions: 1, device_installs: 1 },
    feedbackReports: [],
    telemetryEvents: [],
    wishlist: { tableReady: true, error: "", summary: { totalSubmissions: 1, uniqueDevices: 1, uniqueIps: 1, totalEffectiveVotes: 1, qaCount: 0, ranking: [], customRanking: [] }, submissions: [] },
    growth: { tableReady: true, error: "", summary: { totalInstalls: 1, online35m: 1, dauToday: 1, wau7d: 1, mau30d: 1, avgGuardMinutesToday: 5, avgClaudeMinutesToday: 10 }, versions: [], countries: [], daily: [], devices: [], github: { available: true, error: "", totalInstallerDownloads: 10, releases: [] } },
    clusters: [],
    dailyTrends: [],
    ...overrides.snapshot,
  };
  const syncMeta = {
    lastAttemptIso: "2026-12-03T06:00:00.000Z",
    lastSuccessIso: "2026-12-03T06:00:00.000Z",
    nextSyncAtIso: "2026-12-03T10:00:00.000Z",
    sources: {
      ops: { ok: true, fetchedAtIso: "2026-12-03T06:00:00.000Z", durationMs: 10, error: "", fallbackUsed: false, proxyUsed: false },
      wish: { ok: true, fetchedAtIso: "2026-12-03T06:00:00.000Z", durationMs: 10, error: "", fallbackUsed: false, proxyUsed: false },
      growth: { ok: true, fetchedAtIso: "2026-12-03T06:00:00.000Z", durationMs: 10, error: "", fallbackUsed: false, proxyUsed: false },
      github: { ok: true, fetchedAtIso: "2026-12-03T06:00:00.000Z", durationMs: 10, error: "", fallbackUsed: false, proxyUsed: false },
    },
    history: [],
    ...overrides.syncMeta,
  };
  fs.writeFileSync(path.join(dataDir, "snapshot-latest.json"), JSON.stringify(snapshot), "utf8");
  fs.writeFileSync(path.join(dataDir, "sync-meta.json"), JSON.stringify(syncMeta), "utf8");
}

describe("diag-server 本地轻服务集成测试", { skip: !HAS_LOCAL_PRIVATE }, () => {
  it("IT-01 & IT-02: 仅绑定 127.0.0.1，GET / 与 GET /api/snapshot 返回完整结构", async () => {
    const tmpDir = makeTempDir();
    seedSnapshotFiles(tmpDir);
    const boardStateFile = path.join(tmpDir, "board-state.json");
    const app = serverMod.createDashboardServer({
      port: 0,
      dataDir: tmpDir,
      boardStateFile,
      outputHtml: path.join(tmpDir, "diag-report.html"),
    });
    await app.listen();
    try {
      const addr = app.server.address();
      assert.equal(addr.address, "127.0.0.1");
      const base = `http://127.0.0.1:${addr.port}`;

      const htmlRes = await fetch(`${base}/`);
      assert.equal(htmlRes.status, 200);
      assert.match(htmlRes.headers.get("content-type") || "", /text\/html/);
      const htmlText = await htmlRes.text();
      assert.match(htmlText, /FD_SERVER_MODE/);

      const snapRes = await fetch(`${base}/api/snapshot`);
      assert.equal(snapRes.status, 200);
      const body = await snapRes.json();
      assert.ok(body.snapshot);
      assert.ok(body.syncMeta);
      assert.ok("deltas" in body);
      assert.ok(body.boardState);
    } finally {
      await app.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("IT-03: POST /api/refresh 支持全量与单源补刷，且降级源补刷后自动恢复 ok", async () => {
    const tmpDir = makeTempDir();
    seedSnapshotFiles(tmpDir, {
      snapshot: { status: "degraded" },
      syncMeta: {
        sources: {
          ops: { ok: true, fetchedAtIso: "2026-12-03T06:00:00.000Z", durationMs: 10, error: "", fallbackUsed: false, proxyUsed: false },
          wish: { ok: true, fetchedAtIso: "2026-12-03T06:00:00.000Z", durationMs: 10, error: "", fallbackUsed: false, proxyUsed: false },
          growth: { ok: true, fetchedAtIso: "2026-12-03T06:00:00.000Z", durationMs: 10, error: "", fallbackUsed: false, proxyUsed: false },
          github: { ok: false, fetchedAtIso: "2026-12-03T05:00:00.000Z", durationMs: 100, error: "timeout", fallbackUsed: true, proxyUsed: false },
        },
      },
    });
    const calledScopes = [];
    const app = serverMod.createDashboardServer({
      port: 0,
      dataDir: tmpDir,
      boardStateFile: path.join(tmpDir, "board-state.json"),
      outputHtml: path.join(tmpDir, "diag-report.html"),
      runSyncFn: async (opts) => {
        calledScopes.push(opts.scope || "all");
        seedSnapshotFiles(tmpDir);
        return {
          snapshot: JSON.parse(fs.readFileSync(path.join(tmpDir, "snapshot-latest.json"), "utf8")),
          syncMeta: JSON.parse(fs.readFileSync(path.join(tmpDir, "sync-meta.json"), "utf8")),
          deltas: null,
        };
      },
    });
    await app.listen();
    try {
      const base = `http://127.0.0.1:${app.server.address().port}`;
      const res = await fetch(`${base}/api/refresh?scope=github`, { method: "POST" });
      assert.equal(res.status, 200);
      const data = await res.json();
      assert.deepEqual(calledScopes, ["github"]);
      assert.equal(data.snapshot.status, "ok");
      assert.equal(data.syncMeta.sources.github.fallbackUsed, false);
      assert.equal(data.syncMeta.sources.github.error, "");
    } finally {
      await app.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("IT-04: 并发刷新互斥锁（all 复用返回 200+deduped，single 进行中来 all 串行等待）", async () => {
    const tmpDir = makeTempDir();
    seedSnapshotFiles(tmpDir);
    const events = [];
    const app = serverMod.createDashboardServer({
      port: 0,
      dataDir: tmpDir,
      boardStateFile: path.join(tmpDir, "board-state.json"),
      outputHtml: path.join(tmpDir, "diag-report.html"),
      runSyncFn: async (opts) => {
        const sc = opts.scope || "all";
        events.push(`start:${sc}`);
        await new Promise((r) => setTimeout(r, 120));
        events.push(`end:${sc}`);
        return {
          snapshot: JSON.parse(fs.readFileSync(path.join(tmpDir, "snapshot-latest.json"), "utf8")),
          syncMeta: JSON.parse(fs.readFileSync(path.join(tmpDir, "sync-meta.json"), "utf8")),
          deltas: null,
        };
      },
    });
    await app.listen();
    try {
      const base = `http://127.0.0.1:${app.server.address().port}`;
      // 场景 1: scope=all 进行中时，并发 all 和 github 均复用同一 Promise 并返回 200 + deduped: true
      const [r1, r2, r3] = await Promise.all([
        fetch(`${base}/api/refresh?scope=all`, { method: "POST" }).then((r) => r.json()),
        fetch(`${base}/api/refresh?scope=all`, { method: "POST" }).then((r) => r.json()),
        fetch(`${base}/api/refresh?scope=github`, { method: "POST" }).then((r) => r.json()),
      ]);
      assert.equal(r1.deduped, false);
      assert.equal(r2.deduped, true);
      assert.equal(r3.deduped, true);
      assert.deepEqual(events, ["start:all", "end:all"]);

      // 场景 2: 单源 github 进行中时来了 scope=all，必须串行等待 github 结束后再执行剩余源
      events.length = 0;
      const pSingle = fetch(`${base}/api/refresh?scope=github`, { method: "POST" });
      await new Promise((r) => setTimeout(r, 20));
      const pAll = fetch(`${base}/api/refresh?scope=all`, { method: "POST" });
      const [sRes, aRes] = await Promise.all([pSingle.then((r) => r.json()), pAll.then((r) => r.json())]);
      assert.equal(sRes.ok, true);
      assert.equal(aRes.ok, true);
      assert.equal(events[0], "start:github");
      assert.equal(events[1], "end:github");
      assert.ok(events[2].startsWith("start:"));
    } finally {
      await app.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("IT-05 & IT-06: /api/state 按 updatedAt 合并落盘，且健康检查可识别已有服务", async () => {
    const tmpDir = makeTempDir();
    seedSnapshotFiles(tmpDir);
    const boardStateFile = path.join(tmpDir, "board-state.json");
    const app = serverMod.createDashboardServer({
      port: 0,
      dataDir: tmpDir,
      boardStateFile,
      outputHtml: path.join(tmpDir, "diag-report.html"),
    });
    await app.listen();
    try {
      const port = app.server.address().port;
      const base = `http://127.0.0.1:${port}`;
      assert.equal(await serverMod.isServerRunning("127.0.0.1", port), true);

      await fetch(`${base}/api/state`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          ops: { "fb:T-1": { status: "resolved", note: "最新", updatedAt: "2026-12-03T12:00:00.000Z" } },
          theme: "dark",
        }),
      });
      await fetch(`${base}/api/state`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          ops: { "fb:T-1": { status: "open", note: "旧覆盖", updatedAt: "2026-12-03T10:00:00.000Z" } },
        }),
      });

      const stateRes = await fetch(`${base}/api/state`).then((r) => r.json());
      assert.equal(stateRes.ops["fb:T-1"].status, "resolved");
      assert.equal(stateRes.ops["fb:T-1"].note, "最新");
      assert.equal(stateRes.theme, "dark");
    } finally {
      await app.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("L-06: POST /api/shutdown 仅允许本机请求并返回 shutting_down 后优雅退出", async () => {
    const tmpDir = makeTempDir();
    seedSnapshotFiles(tmpDir);
    let shutdownTriggered = false;
    const app = serverMod.createDashboardServer({
      port: 0,
      dataDir: tmpDir,
      boardStateFile: path.join(tmpDir, "board-state.json"),
      outputHtml: path.join(tmpDir, "diag-report.html"),
      onShutdown: () => {
        shutdownTriggered = true;
      },
    });
    await app.listen();
    try {
      const port = app.server.address().port;
      const res = await fetch(`http://127.0.0.1:${port}/api/shutdown`, { method: "POST" });
      assert.equal(res.status, 200);
      const body = await res.json();
      assert.equal(body.ok, true);
      assert.equal(body.message, "shutting_down");
      await new Promise((r) => setTimeout(r, 20));
      assert.equal(shutdownTriggered, true);
    } finally {
      await app.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("L-01: 无黑窗静默启动器 .vbs 须为 UTF-16LE BOM 编码并满足静默启动与兜底契约", () => {
    const vbsPath = path.join(REPO_ROOT, ".local-private", "查看线上工单与日志.vbs");
    assert.equal(fs.existsSync(vbsPath), true, "缺少 .local-private/查看线上工单与日志.vbs");

    const buf = fs.readFileSync(vbsPath);
    assert.ok(buf.length >= 2, "VBS 文件不能为空");
    assert.equal(buf[0], 0xff, "VBS 文件头首字节须为 UTF-16LE BOM (0xFF)");
    assert.equal(buf[1], 0xfe, "VBS 文件头次字节须为 UTF-16LE BOM (0xFE)");

    const text = buf.subarray(2).toString("utf16le");
    assert.match(text, /127\.0\.0\.1:47890/);
    assert.match(text, /diag-server\.mjs/);
    assert.match(text, /,\s*0\s*,\s*False/);
    assert.doesNotMatch(text, /,\s*0\s*,\s*True\b/i, "禁止以阻塞模式 (0, True) 拉起 node 进程");
    assert.match(text, /\.SetProxy\s+1\b/, "须显式设置 SetProxy 1 直连 127.0.0.1 绕过系统代理");
    assert.match(text, /\.SetTimeouts\s+\d+/, "须设置 HTTP 探测短超时");
    assert.match(text, /\/no-open|FD_LAUNCHER_NO_OPEN/, "须支持 /no-open 或 FD_LAUNCHER_NO_OPEN 静默模式");
    assert.match(text, /For\s+i\s*=\s*1\s+To\s+20[\s\S]*WScript\.Sleep\s+250/);
    assert.match(text, /launcher\.log/);
    assert.match(text, /MsgBox\s+/);
    assert.doesNotMatch(text, /cmd\s*\/c|cmd\.exe|powershell/i);
  });
});

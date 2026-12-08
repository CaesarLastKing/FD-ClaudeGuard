import { describe, it } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { pathToFileURL } from "node:url";

const REPO_ROOT = path.resolve(import.meta.dirname, "..", "..");
const DASHBOARD_FILE = path.join(REPO_ROOT, ".local-private", "diag-dashboard.mjs");
const HAS_LOCAL_PRIVATE =
  process.env.FD_TEST_FORCE_NO_LOCAL_PRIVATE !== "1" && fs.existsSync(DASHBOARD_FILE);

const mod = HAS_LOCAL_PRIVATE ? await import(pathToFileURL(DASHBOARD_FILE).href) : null;

function makeTempDir() {
  return fs.mkdtempSync(path.join(os.tmpdir(), "fd-sync-test-"));
}

function makeMockFetchers(overrides = {}) {
  return {
    detectProxy: async () => null,
    fetchOps: async () => ({
      counts: { feedback_reports: 5, telemetry_events: 12, rate_limits: 1 },
      feedbackReports: [
        { ticketId: "T-1", installIdHash: "dev-1", appVersion: "0.4.16", summary: {} },
      ],
      telemetryEvents: [
        { id: 101, installIdHash: "dev-1", appVersion: "0.4.16", level: "info" },
      ],
      clusters: [],
      dailyTrends: [],
    }),
    fetchWish: async () => ({
      tableReady: true,
      error: "",
      count: 3,
      summary: {
        totalSubmissions: 3,
        uniqueDevices: 2,
        uniqueIps: 2,
        totalEffectiveVotes: 4,
        qaCount: 0,
        ranking: [],
        customRanking: [],
      },
      submissions: [],
    }),
    fetchGrowth: async () => ({
      tableReady: true,
      error: "",
      summary: {
        totalInstalls: 20,
        online35m: 5,
        dauToday: 8,
        wau7d: 14,
        mau30d: 19,
        avgGuardMinutesToday: 12,
        avgClaudeMinutesToday: 25,
      },
      versions: [],
      countries: [],
      daily: [],
      devices: [],
    }),
    fetchGithub: async () => ({
      available: true,
      error: "",
      repo: "CaesarLastKing/FD-ClaudeGuard",
      stars: 10,
      forks: 2,
      watchers: 1,
      openIssues: 0,
      totalInstallerDownloads: 100,
      totalLatestJsonHits: 50,
      releaseCount: 3,
      releases: [],
    }),
    ...overrides,
  };
}

describe("diag-dashboard 分源同步、4h 增量与调度单测", { skip: !HAS_LOCAL_PRIVATE }, () => {
  it("UT-01: 4 路数据源全部采集成功时 status 为 ok 且记录各源耗时", async () => {
    const tmpDir = makeTempDir();
    try {
      const result = await mod.runSync({
        dataDir: tmpDir,
        outputHtml: path.join(tmpDir, "diag-report.html"),
        boardStateFile: path.join(tmpDir, "board-state.json"),
        noOpen: true,
        trigger: "manual",
        now: () => new Date("2026-12-03T06:00:00.000Z"),
        deps: makeMockFetchers(),
      });

      assert.equal(result.snapshot.status, "ok");
      for (const k of ["ops", "wish", "growth", "github"]) {
        assert.equal(result.syncMeta.sources[k].ok, true);
        assert.equal(result.syncMeta.sources[k].fallbackUsed, false);
        assert.equal(typeof result.syncMeta.sources[k].durationMs, "number");
        assert.ok(result.syncMeta.sources[k].fetchedAtIso);
      }
      assert.equal(fs.existsSync(path.join(tmpDir, "snapshot-latest.json")), true);
      assert.equal(fs.existsSync(path.join(tmpDir, "sync-meta.json")), true);
      assert.equal(fs.existsSync(path.join(tmpDir, "diag-report.html")), true);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("UT-02: 单源失败降级沿用旧快照，且单源补刷成功后自动恢复为 ok", async () => {
    const tmpDir = makeTempDir();
    try {
      // 首次成功建立基线
      await mod.runSync({
        dataDir: tmpDir,
        outputHtml: path.join(tmpDir, "diag-report.html"),
        boardStateFile: path.join(tmpDir, "board-state.json"),
        noOpen: true,
        now: () => new Date("2026-12-03T06:00:00.000Z"),
        deps: makeMockFetchers(),
      });

      // 第二次 github 失败，ops/wish/growth 正常
      const degraded = await mod.runSync({
        dataDir: tmpDir,
        outputHtml: path.join(tmpDir, "diag-report.html"),
        boardStateFile: path.join(tmpDir, "board-state.json"),
        noOpen: true,
        now: () => new Date("2026-12-03T06:10:00.000Z"),
        deps: makeMockFetchers({
          fetchGithub: async () => {
            throw new Error("GitHub API timeout");
          },
        }),
      });

      assert.equal(degraded.snapshot.status, "degraded");
      assert.equal(degraded.syncMeta.sources.github.ok, false);
      assert.equal(degraded.syncMeta.sources.github.fallbackUsed, true);
      assert.match(degraded.syncMeta.sources.github.error, /timeout/i);
      assert.equal(degraded.snapshot.growth.github.totalInstallerDownloads, 100);
      assert.equal(degraded.syncMeta.sources.ops.ok, true);

      // 补充断言：对 github 执行单源补刷成功后，fallbackUsed 复位 false、error 清空、整体恢复 ok
      const recovered = await mod.runSync({
        dataDir: tmpDir,
        outputHtml: path.join(tmpDir, "diag-report.html"),
        boardStateFile: path.join(tmpDir, "board-state.json"),
        noOpen: true,
        scope: "github",
        now: () => new Date("2026-12-03T06:12:00.000Z"),
        deps: makeMockFetchers({
          fetchGithub: async () => ({
            available: true,
            error: "",
            repo: "CaesarLastKing/FD-ClaudeGuard",
            stars: 11,
            forks: 2,
            watchers: 1,
            openIssues: 0,
            totalInstallerDownloads: 108,
            totalLatestJsonHits: 52,
            releaseCount: 3,
            releases: [],
          }),
        }),
      });

      assert.equal(recovered.snapshot.status, "ok");
      assert.equal(recovered.syncMeta.sources.github.ok, true);
      assert.equal(recovered.syncMeta.sources.github.fallbackUsed, false);
      assert.equal(recovered.syncMeta.sources.github.error, "");
      assert.equal(recovered.snapshot.growth.github.totalInstallerDownloads, 108);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("UT-03: 全部数据源失败且无历史快照时返回 error 且不写脏快照", async () => {
    const tmpDir = makeTempDir();
    try {
      const failAll = makeMockFetchers({
        fetchOps: async () => {
          throw new Error("ops down");
        },
        fetchWish: async () => {
          throw new Error("wish down");
        },
        fetchGrowth: async () => {
          throw new Error("growth down");
        },
        fetchGithub: async () => {
          throw new Error("github down");
        },
      });
      const res = await mod.runSync({
        dataDir: tmpDir,
        outputHtml: path.join(tmpDir, "diag-report.html"),
        boardStateFile: path.join(tmpDir, "board-state.json"),
        noOpen: true,
        now: () => new Date("2026-12-03T06:00:00.000Z"),
        deps: failAll,
      });

      assert.equal(res.snapshot.status, "error");
      assert.equal(fs.existsSync(path.join(tmpDir, "snapshot-latest.json")), false);
      for (const k of ["ops", "wish", "growth", "github"]) {
        assert.equal(res.syncMeta.sources[k].ok, false);
        assert.ok(res.syncMeta.sources[k].error.length > 0);
      }
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("UT-04: 首次运行无 snapshot-prev 且 30 分钟内手刷不提前建立基准，deltas 保持 null", async () => {
    const tmpDir = makeTempDir();
    try {
      const first = await mod.runSync({
        dataDir: tmpDir,
        outputHtml: path.join(tmpDir, "diag-report.html"),
        boardStateFile: path.join(tmpDir, "board-state.json"),
        noOpen: true,
        trigger: "manual",
        now: () => new Date("2026-12-03T06:00:00.000Z"),
        deps: makeMockFetchers(),
      });
      assert.equal(first.deltas, null);
      assert.equal(fs.existsSync(path.join(tmpDir, "snapshot-prev.json")), false);

      const second = await mod.runSync({
        dataDir: tmpDir,
        outputHtml: path.join(tmpDir, "diag-report.html"),
        boardStateFile: path.join(tmpDir, "board-state.json"),
        noOpen: true,
        trigger: "manual",
        now: () => new Date("2026-12-03T06:10:00.000Z"),
        deps: makeMockFetchers(),
      });
      assert.equal(second.deltas, null);
      assert.equal(fs.existsSync(path.join(tmpDir, "snapshot-prev.json")), false);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("UT-05 & UT-06: 5 分钟内连刷不归零，满 30 分钟手刷或 scheduled 触发才轮换 snapshot-prev", async () => {
    const tmpDir = makeTempDir();
    try {
      // T0 首次同步
      await mod.runSync({
        dataDir: tmpDir,
        outputHtml: path.join(tmpDir, "diag-report.html"),
        boardStateFile: path.join(tmpDir, "board-state.json"),
        noOpen: true,
        trigger: "scheduled",
        now: () => new Date("2026-12-03T02:00:00.000Z"),
        deps: makeMockFetchers(),
      });
      // T0+35m 第 2 次手动刷新：首次 latest 距今已满 30 分钟，轮换为 prev
      const r2 = await mod.runSync({
        dataDir: tmpDir,
        outputHtml: path.join(tmpDir, "diag-report.html"),
        boardStateFile: path.join(tmpDir, "board-state.json"),
        noOpen: true,
        trigger: "manual",
        now: () => new Date("2026-12-03T02:35:00.000Z"),
        deps: makeMockFetchers({
          fetchOps: async () => ({
            counts: { feedback_reports: 8, telemetry_events: 15, rate_limits: 1 },
            feedbackReports: [
              { ticketId: "T-1", installIdHash: "dev-1", appVersion: "0.4.16", summary: {} },
              { ticketId: "T-2", installIdHash: "dev-2", appVersion: "0.4.16", summary: {} },
            ],
            telemetryEvents: [
              { id: 101, installIdHash: "dev-1", appVersion: "0.4.16", level: "info" },
            ],
            clusters: [],
            dailyTrends: [],
          }),
        }),
      });
      assert.equal(r2.deltas.ops.feedbackDelta, 3);
      const prevAfterR2 = JSON.parse(fs.readFileSync(path.join(tmpDir, "snapshot-prev.json"), "utf8"));
      assert.equal(prevAfterR2.generatedAtIso, "2026-12-03T02:00:00.000Z");

      // T0+40m（仅隔 5 分钟）再次手动刷新：prev 不应被覆盖，增量不归零
      const r3 = await mod.runSync({
        dataDir: tmpDir,
        outputHtml: path.join(tmpDir, "diag-report.html"),
        boardStateFile: path.join(tmpDir, "board-state.json"),
        noOpen: true,
        trigger: "manual",
        now: () => new Date("2026-12-03T02:40:00.000Z"),
        deps: makeMockFetchers({
          fetchOps: async () => ({
            counts: { feedback_reports: 9, telemetry_events: 15, rate_limits: 1 },
            feedbackReports: [
              { ticketId: "T-1", installIdHash: "dev-1", appVersion: "0.4.16", summary: {} },
              { ticketId: "T-2", installIdHash: "dev-2", appVersion: "0.4.16", summary: {} },
            ],
            telemetryEvents: [
              { id: 101, installIdHash: "dev-1", appVersion: "0.4.16", level: "info" },
            ],
            clusters: [],
            dailyTrends: [],
          }),
        }),
      });
      assert.equal(r3.deltas.ops.feedbackDelta, 4);
      const prevAfterR3 = JSON.parse(fs.readFileSync(path.join(tmpDir, "snapshot-prev.json"), "utf8"));
      assert.equal(prevAfterR3.generatedAtIso, "2026-12-03T02:00:00.000Z");

      // T0+42m 由 scheduled 定时任务触发：即使未满 30 分钟也强制轮换 prev
      const r4 = await mod.runSync({
        dataDir: tmpDir,
        outputHtml: path.join(tmpDir, "diag-report.html"),
        boardStateFile: path.join(tmpDir, "board-state.json"),
        noOpen: true,
        trigger: "scheduled",
        now: () => new Date("2026-12-03T02:42:00.000Z"),
        deps: makeMockFetchers({
          fetchOps: async () => ({
            counts: { feedback_reports: 9, telemetry_events: 15, rate_limits: 1 },
            feedbackReports: [],
            telemetryEvents: [],
            clusters: [],
            dailyTrends: [],
          }),
        }),
      });
      const prevAfterR4 = JSON.parse(fs.readFileSync(path.join(tmpDir, "snapshot-prev.json"), "utf8"));
      assert.equal(prevAfterR4.generatedAtIso, "2026-12-03T02:40:00.000Z");
      assert.equal(r4.deltas.ops.feedbackDelta, 0);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("UT-07: computeDeltas 支持正增量、持平 0 与在线负增量", () => {
    const prev = {
      counts: { feedback_reports: 10, telemetry_events: 20 },
      feedbackReports: [{ ticketId: "A" }],
      telemetryEvents: [{ id: 1 }],
      wishlist: { summary: { totalEffectiveVotes: 5, uniqueDevices: 3 } },
      growth: { summary: { online35m: 10, totalInstalls: 50 }, github: { totalInstallerDownloads: 100 } },
    };
    const latest = {
      counts: { feedback_reports: 13, telemetry_events: 20 },
      feedbackReports: [{ ticketId: "A" }, { ticketId: "B" }],
      telemetryEvents: [{ id: 1 }],
      wishlist: { summary: { totalEffectiveVotes: 5, uniqueDevices: 4 } },
      growth: { summary: { online35m: 8, totalInstalls: 55 }, github: { totalInstallerDownloads: 107 } },
    };
    const deltas = mod.computeDeltas(latest, prev, { ops: {} });
    assert.equal(deltas.ops.feedbackDelta, 3);
    assert.equal(deltas.ops.telemetryDelta, 0);
    assert.equal(deltas.ops.todoDelta, 1);
    assert.equal(deltas.wish.effectiveVotesDelta, 0);
    assert.equal(deltas.wish.uniqueDevicesDelta, 1);
    assert.equal(deltas.growth.onlineDelta, -2);
    assert.equal(deltas.growth.installsDelta, 5);
    assert.equal(deltas.growth.ghDownloadsDelta, 7);
  });

  it("UT-08: 北京时间 4h 整点 nextSyncAtIso 跨日边界计算准确", () => {
    // 北京时间 01:59 -> UTC 前一日 17:59，下一次应为当日北京 02:00 (UTC 18:00)
    assert.equal(
      mod.calcNextSyncAtIso(new Date("2026-12-02T17:59:00.000Z")),
      "2026-12-02T18:00:00.000Z"
    );
    // 北京时间 02:00 -> 下一次应为北京 06:00 (UTC 22:00)
    assert.equal(
      mod.calcNextSyncAtIso(new Date("2026-12-02T18:00:00.000Z")),
      "2026-12-02T22:00:00.000Z"
    );
    // 北京时间 23:30 (UTC 15:30) -> 下一次应为次日北京 02:00 (UTC 18:00)
    assert.equal(
      mod.calcNextSyncAtIso(new Date("2026-12-03T15:30:00.000Z")),
      "2026-12-03T18:00:00.000Z"
    );
  });

  it("UT-09 & UT-10: Windows 计划任务安装/卸载/查询命令构造及零开机自启策略", () => {
    const installCmd = mod.buildTaskSchedulerCommand("install", {
      scriptPath: "C:\\test\\diag-dashboard.mjs",
      nodePath: "node.exe",
    });
    assert.match(installCmd, /FDtools_DiagDashboard_AutoSync/);
    assert.equal(installCmd.includes("FDtools_DiagDashboard_Server"), false);
    assert.match(installCmd, /StartWhenAvailable/);
    assert.match(installCmd, /--sync-only/);
    assert.match(installCmd, /--no-open/);
    assert.match(installCmd, /OutputEncoding\s*=\s*\[System\.Text\.Encoding\]::UTF8/);

    const uninstallCmd = mod.buildTaskSchedulerCommand("uninstall");
    assert.match(uninstallCmd, /FDtools_DiagDashboard_AutoSync/);
    assert.match(uninstallCmd, /Unregister-ScheduledTask/);

    const statusCmd = mod.buildTaskSchedulerCommand("status");
    assert.match(statusCmd, /OutputEncoding\s*=\s*\[System\.Text\.Encoding\]::UTF8/);
    assert.match(statusCmd, /Get-ScheduledTask/);
  });

  it("UT-14: 输出快照、syncMeta 与日志中绝不泄露任何密钥文件内容", async () => {
    const tmpDir = makeTempDir();
    const sentinel = "SECRET_DO_NOT_LEAK_998877";
    fs.writeFileSync(path.join(tmpDir, "diag-admin-key.txt"), sentinel, "utf8");
    fs.writeFileSync(path.join(tmpDir, "worker-secrets.txt"), sentinel, "utf8");

    try {
      const res = await mod.runSync({
        dataDir: tmpDir,
        outputHtml: path.join(tmpDir, "diag-report.html"),
        boardStateFile: path.join(tmpDir, "board-state.json"),
        noOpen: true,
        deps: makeMockFetchers(),
      });
      const serialized = JSON.stringify(res);
      assert.equal(serialized.includes(sentinel), false);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("ER-04: --sync-only --no-open 静默执行不触发浏览器拉起命令", async () => {
    const tmpDir = makeTempDir();
    let browserOpened = false;
    try {
      await mod.runSync({
        dataDir: tmpDir,
        outputHtml: path.join(tmpDir, "diag-report.html"),
        boardStateFile: path.join(tmpDir, "board-state.json"),
        noOpen: true,
        deps: {
          ...makeMockFetchers(),
          openBrowser: () => {
            browserOpened = true;
          },
        },
      });
      assert.equal(browserOpened, false);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("UT-15: buildWranglerInvocation 兼容本地/PATH/环境变量查找，缺省时强制 npx --no-install 防交互阻塞", () => {
    const invNoBin = mod.buildWranglerInvocation("SELECT 1;", {
      platform: "win32",
      env: {},
      existsSync: () => false,
    });
    assert.equal(invNoBin.cmd, "cmd.exe");
    assert.ok(invNoBin.args.includes("--no-install"));
    assert.ok(invNoBin.args.includes("wrangler"));

    const invWithBin = mod.buildWranglerInvocation("SELECT 1;", {
      platform: "win32",
      env: { APPDATA: "C:\\Users\\test\\AppData\\Roaming" },
      existsSync: (p) => p.includes("AppData\\Roaming\\npm\\wrangler.cmd"),
    });
    assert.equal(invWithBin.args.includes("npx"), false);
  });

  it("UT-16: 0/4 全部失败（即使 scheduled 触发）不轮换 snapshot-prev，原有近 4h 增量不被归零", async () => {
    const tmpDir = makeTempDir();
    try {
      // T0 基线
      await mod.runSync({
        dataDir: tmpDir,
        outputHtml: path.join(tmpDir, "diag-report.html"),
        boardStateFile: path.join(tmpDir, "board-state.json"),
        noOpen: true,
        trigger: "scheduled",
        now: () => new Date("2026-12-03T02:00:00.000Z"),
        deps: makeMockFetchers(),
      });

      // T0+4h 成功拉取新增长数据，建立 prev(T0) -> latest(T0+4h) 增量差值
      const rOk = await mod.runSync({
        dataDir: tmpDir,
        outputHtml: path.join(tmpDir, "diag-report.html"),
        boardStateFile: path.join(tmpDir, "board-state.json"),
        noOpen: true,
        trigger: "scheduled",
        now: () => new Date("2026-12-03T06:00:00.000Z"),
        deps: makeMockFetchers({
          fetchOps: async () => ({
            counts: { feedback_reports: 9, telemetry_events: 15, rate_limits: 1 },
            feedbackReports: [],
            telemetryEvents: [],
            clusters: [],
            dailyTrends: [],
          }),
        }),
      });
      assert.equal(rOk.deltas.ops.feedbackDelta, 4);

      // T0+8h scheduled 全源失败（例如唤醒后代理断流）
      const rAllFail = await mod.runSync({
        dataDir: tmpDir,
        outputHtml: path.join(tmpDir, "diag-report.html"),
        boardStateFile: path.join(tmpDir, "board-state.json"),
        noOpen: true,
        trigger: "scheduled",
        retryDelayMs: 0,
        now: () => new Date("2026-12-03T10:00:00.000Z"),
        deps: makeMockFetchers({
          sleep: async () => {},
          fetchOps: async () => {
            throw new Error("Your auth token has expired and could not be refreshed");
          },
          fetchWish: async () => {
            throw new Error("Your auth token has expired and could not be refreshed");
          },
          fetchGrowth: async () => {
            throw new Error("Your auth token has expired and could not be refreshed");
          },
          fetchGithub: async () => {
            throw new Error("curl: (35) schannel: failed to receive handshake, SSL/TLS connection failed");
          },
        }),
      });

      assert.equal(rAllFail.snapshot.status, "degraded");
      assert.equal(rAllFail.snapshot.generatedAtIso, "2026-12-03T06:00:00.000Z");
      assert.equal(rAllFail.deltas.ops.feedbackDelta, 4, "0/4 全败沿用缓存时不应归零近 4h 增量");
      const prevAfterFail = JSON.parse(fs.readFileSync(path.join(tmpDir, "snapshot-prev.json"), "utf8"));
      assert.equal(prevAfterFail.generatedAtIso, "2026-12-03T02:00:00.000Z");
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("UT-17: 遇到瞬时代理/TLS 握手错误时自动退避重试并恢复 ok", async () => {
    const tmpDir = makeTempDir();
    let opsAttempts = 0;
    let ghAttempts = 0;
    const sleepCalls = [];
    try {
      const res = await mod.runSync({
        dataDir: tmpDir,
        outputHtml: path.join(tmpDir, "diag-report.html"),
        boardStateFile: path.join(tmpDir, "board-state.json"),
        noOpen: true,
        trigger: "scheduled",
        retryDelayMs: 100,
        now: () => new Date("2026-12-03T06:00:00.000Z"),
        deps: makeMockFetchers({
          sleep: async (ms) => {
            sleepCalls.push(ms);
          },
          fetchOps: async () => {
            opsAttempts += 1;
            if (opsAttempts === 1) {
              throw new Error("Your auth token has expired and could not be refreshed");
            }
            return makeMockFetchers().fetchOps();
          },
          fetchGithub: async () => {
            ghAttempts += 1;
            if (ghAttempts <= 2) {
              throw new Error("curl: (35) schannel: failed to receive handshake, SSL/TLS connection failed");
            }
            return makeMockFetchers().fetchGithub();
          },
        }),
      });

      assert.equal(res.snapshot.status, "ok");
      assert.equal(opsAttempts, 2);
      assert.equal(ghAttempts, 3);
      assert.deepEqual(sleepCalls, [100, 100, 200]);
      assert.equal(res.syncMeta.sources.ops.ok, true);
      assert.equal(res.syncMeta.sources.github.ok, true);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("UT-18: parsePublicJsonWithStatus 拦截 GitHub HTTP 403 限流响应，避免清零下载量缓存", () => {
    const rateLimited =
      '{"message":"API rate limit exceeded for 1.2.3.4"}\n__FD_HTTP_STATUS__:403';
    assert.throws(
      () => mod.parsePublicJsonWithStatus(rateLimited),
      (err) => err?.httpStatus === 403 && /403/.test(err.message) && /rate limit/i.test(err.message)
    );

    const okRaw = '{"full_name":"CaesarLastKing/FD-ClaudeGuard","stargazers_count":5}\n__FD_HTTP_STATUS__:200';
    const parsed = mod.parsePublicJsonWithStatus(okRaw);
    assert.equal(parsed.stargazers_count, 5);
  });

  it("UT-19: buildGrowthFromD1Rows 排除 stop 在线误判、严格匹配今日 UTC 时长，且 computeDeltas 对齐 hideQa", () => {
    const nowUnix = 1796600000;
    const onlineCutoff = nowUnix - 35 * 60;
    const res = mod.buildGrowthFromD1Rows({
      kpiRow: { total_installs: 2, dau_today: 0, wau_7d: 2, mau_30d: 2 },
      dailyRows: [
        { day: "2026-12-05", dau: 1, avg_guard_min: 451, avg_claude_min: 179, total_guard_min: 451, total_claude_min: 179 },
      ],
      devRows: [
        {
          install_id_hash: "dev-stopped",
          first_version: "0.4.24",
          last_version: "0.4.26",
          os_arch: "windows/x86_64",
          install_event: "stop",
          install_last_unix: nowUnix - 60,
          latest_act_event: "stop",
          latest_act_unix: nowUnix - 60,
          today_guard_min: 10,
          today_claude_min: 5,
        },
        {
          install_id_hash: "dev-online",
          first_version: "0.4.24",
          last_version: "0.4.26",
          os_arch: "windows/x86_64",
          install_event: "tick",
          install_last_unix: nowUnix - 120,
          latest_act_event: "tick",
          latest_act_unix: nowUnix - 120,
          today_guard_min: 30,
          today_claude_min: 15,
        },
      ],
      onlineCutoff,
      todayUtc: "2026-12-06",
    });

    // 今天无记录时绝不拿昨天 451m 冒充今日时长
    assert.equal(res.summary.avgGuardMinutesToday, 0);
    assert.equal(res.summary.avgClaudeMinutesToday, 0);
    // stop 事件虽在 35 分钟内，仍必须判为离线
    assert.equal(res.summary.online35m, 1);
    assert.equal(res.devices.find((d) => d.installIdHash === "dev-stopped").onlineNow, false);
    assert.equal(res.devices.find((d) => d.installIdHash === "dev-online").onlineNow, true);

    // hideQa=true 时，QA 测试票不应污染近 4h 增量
    const prevSnap = {
      counts: {},
      feedbackReports: [],
      telemetryEvents: [],
      wishlist: {
        summary: { totalEffectiveVotes: 1, uniqueDevices: 1 },
        submissions: [
          { id: 1, installIdHash: "u1", selectedItems: ["A"], customWishes: [], isQaTest: false },
        ],
      },
      growth: { summary: { online35m: 1, totalInstalls: 1 }, github: { totalInstallerDownloads: 1 } },
    };
    const latestSnap = {
      counts: {},
      feedbackReports: [],
      telemetryEvents: [],
      wishlist: {
        summary: { totalEffectiveVotes: 2, uniqueDevices: 2 },
        submissions: [
          { id: 1, installIdHash: "u1", selectedItems: ["A"], customWishes: [], isQaTest: false },
          { id: 2, installIdHash: "qa-1", selectedItems: ["B"], customWishes: [], isQaTest: true },
        ],
      },
      growth: { summary: { online35m: 1, totalInstalls: 1 }, github: { totalInstallerDownloads: 1 } },
    };
    const deltaHideQa = mod.computeDeltas(latestSnap, prevSnap, { ops: {}, hideQa: true });
    assert.equal(deltaHideQa.wish.effectiveVotesDelta, 0);
    assert.equal(deltaHideQa.wish.uniqueDevicesDelta, 0);
    const deltaShowQa = mod.computeDeltas(latestSnap, prevSnap, { ops: {}, hideQa: false });
    assert.equal(deltaShowQa.wish.effectiveVotesDelta, 1);
    assert.equal(deltaShowQa.wish.uniqueDevicesDelta, 1);
  });

  it("UT-20: buildGrowthFromD1Rows 聚合总在线/守护时长并将当前在线与今日在线设备排在最上方", () => {
    const nowUnix = 1796600000;
    const onlineCutoff = nowUnix - 35 * 60;
    const res = mod.buildGrowthFromD1Rows({
      kpiRow: {
        total_installs: 3,
        online_35m: 1,
        dau_today: 2,
        wau_7d: 2,
        mau_30d: 3,
        total_guard_min: 760,
        total_claude_min: 390,
        today_guard_min: 195,
        today_claude_min: 105,
        total_active_days: 9,
      },
      dailyRows: [
        { day: "2026-12-06", dau: 2, avg_guard_min: 97.5, avg_claude_min: 52.5, total_guard_min: 195, total_claude_min: 105 },
      ],
      devRows: [
        {
          // 历史离线设备（虽然累计时长最高，但今日未上线，必须排在今日在线设备之后）
          install_id_hash: "dev-offline-heavy",
          first_version: "0.4.13",
          last_version: "0.4.32",
          os_arch: "windows/x86_64",
          install_country: "SG",
          install_event: "stop",
          install_last_unix: nowUnix - 3 * 86400,
          latest_act_event: "stop",
          latest_act_unix: nowUnix - 3 * 86400,
          today_guard_min: 0,
          today_claude_min: 0,
          has_today_row: 0,
          total_guard_min: 500,
          total_claude_min: 260,
          active_days: 5,
          active_7d: 1,
          active_30d: 1,
        },
        {
          // 今日在线过但目前已退出（stop），应排在第二顺位（高于历史离线）
          install_id_hash: "dev-today-exited",
          first_version: "0.4.30",
          last_version: "0.4.34",
          os_arch: "windows/x86_64",
          install_country: "US",
          install_event: "stop",
          install_last_unix: nowUnix - 600,
          latest_act_event: "stop",
          latest_act_unix: nowUnix - 600,
          today_guard_min: 35,
          today_claude_min: 15,
          has_today_row: 1,
          total_guard_min: 100,
          total_claude_min: 40,
          active_days: 2,
          active_7d: 1,
          active_30d: 1,
        },
        {
          // 当前实时在线，应排在第一顺位
          install_id_hash: "dev-online-now",
          first_version: "0.4.32",
          last_version: "0.4.34",
          os_arch: "windows/x86_64",
          install_country: "US",
          install_event: "tick",
          install_last_unix: nowUnix - 120,
          latest_act_event: "tick",
          latest_act_unix: nowUnix - 120,
          today_guard_min: 160,
          today_claude_min: 90,
          has_today_row: 1,
          total_guard_min: 160,
          total_claude_min: 90,
          active_days: 2,
          active_7d: 1,
          active_30d: 1,
        },
      ],
      onlineCutoff,
      todayUtc: "2026-12-06",
    });

    assert.equal(res.summary.totalGuardMinutes, 760);
    assert.equal(res.summary.totalClaudeMinutes, 390);
    assert.equal(res.summary.todayGuardMinutesTotal, 195);
    assert.equal(res.summary.todayClaudeMinutesTotal, 105);
    assert.equal(res.summary.totalActiveDays, 9);

    assert.deepEqual(
      res.devices.map((d) => d.installIdHash),
      ["dev-online-now", "dev-today-exited", "dev-offline-heavy"],
      "排序顺序必须为：当前在线 -> 今日在线(已离线) -> 今日未上线"
    );
    assert.equal(res.devices[0].onlineNow, true);
    assert.equal(res.devices[0].activeToday, true);
    assert.equal(res.devices[1].onlineNow, false);
    assert.equal(res.devices[1].activeToday, true);
    assert.equal(res.devices[2].activeToday, false);
    assert.equal(res.devices[2].totalGuardMin, 500);
    assert.equal(res.devices[2].totalClaudeMin, 260);
  });

  it("L-01: 查看线上工单与日志.cmd 使用 Start-Process -WindowStyle Hidden 脱离启动并轮询就绪", () => {
    const cmdPath = path.join(REPO_ROOT, ".local-private", "查看线上工单与日志.cmd");
    const cmdText = fs.readFileSync(cmdPath, "utf8");
    assert.match(cmdText, /Start-Process/);
    assert.match(cmdText, /-WindowStyle Hidden/);
    assert.match(cmdText, /api\/snapshot/);
    assert.equal(cmdText.includes("start /b"), false, "严禁使用 start /b 导致关黑窗带停服务");
  });
});

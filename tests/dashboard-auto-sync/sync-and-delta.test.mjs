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

  it("UT-09 & UT-10: Windows 计划任务安装/卸载/查询命令构造及零黑窗常驻服务策略", () => {
    const vbs = mod.buildHiddenServerVbs({
      nodePath: "C:\\Program Files\\nodejs\\node.exe",
      serverScriptPath: "C:\\repo\\.local-private\\diag-server.mjs",
      workingDir: "C:\\repo",
    });
    assert.match(vbs, /CreateObject\("WScript\.Shell"\)/);
    assert.match(vbs, /shell\.CurrentDirectory = "C:\\repo"/);
    assert.match(vbs, /diag-server\.mjs""", 0, True/);

    const installCmd = mod.buildTaskSchedulerCommand("install", {
      scriptPath: "C:\\repo\\.local-private\\diag-dashboard.mjs",
      serverScriptPath: "C:\\repo\\.local-private\\diag-server.mjs",
      vbsPath: "C:\\repo\\.local-private\\run-diag-server-hidden.vbs",
      repoDir: "C:\\repo",
      nodePath: "node.exe",
      port: 47890,
    });
    assert.match(installCmd, /FDtools_DiagDashboard_AutoSync/);
    assert.match(installCmd, /FDtools_DiagDashboard_Server/);
    assert.match(installCmd, /StartWhenAvailable/);
    assert.match(installCmd, /--sync-only/);
    assert.match(installCmd, /--no-open/);
    assert.match(installCmd, /-AtLogOn/);
    assert.match(installCmd, /-ExecutionTimeLimit \(New-TimeSpan -Seconds 0\)/);
    assert.match(installCmd, /-MultipleInstances IgnoreNew/);
    assert.match(installCmd, /-RestartCount 3/);
    assert.match(installCmd, /wscript\.exe/);
    assert.match(installCmd, /\/\/B \/\/Nologo/);
    assert.match(installCmd, /Start-ScheduledTask -TaskName 'FDtools_DiagDashboard_Server'/);
    assert.match(installCmd, /OutputEncoding\s*=\s*\[System\.Text\.Encoding\]::UTF8/);

    const uninstallCmd = mod.buildTaskSchedulerCommand("uninstall", {
      repoDir: "C:\\repo",
    });
    assert.match(uninstallCmd, /Stop-ScheduledTask -TaskName 'FDtools_DiagDashboard_Server'/);
    assert.match(uninstallCmd, /FDtools_DiagDashboard_Server/);
    assert.match(uninstallCmd, /FDtools_DiagDashboard_AutoSync/);
    assert.match(uninstallCmd, /Unregister-ScheduledTask/);

    const statusCmd = mod.buildTaskSchedulerCommand("status", { port: 47890 });
    assert.match(statusCmd, /OutputEncoding\s*=\s*\[System\.Text\.Encoding\]::UTF8/);
    assert.match(statusCmd, /Get-ScheduledTask/);
    assert.match(statusCmd, /FDtools_DiagDashboard_AutoSync/);
    assert.match(statusCmd, /FDtools_DiagDashboard_Server/);
    assert.match(statusCmd, /47890/);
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

  it("UT-15: buildWranglerInvocation 缺省本地 bin 时强制使用 npx --no-install 防交互阻塞", () => {
    const invNoBin = mod.buildWranglerInvocation("SELECT 1;", {
      platform: "win32",
      existsSync: () => false,
    });
    assert.equal(invNoBin.cmd, "cmd.exe");
    assert.ok(invNoBin.args.includes("--no-install"));
    assert.ok(invNoBin.args.includes("wrangler"));

    const invWithBin = mod.buildWranglerInvocation("SELECT 1;", {
      platform: "win32",
      existsSync: (p) => p.endsWith("wrangler.cmd"),
    });
    assert.equal(invWithBin.args.includes("npx"), false);
  });
});

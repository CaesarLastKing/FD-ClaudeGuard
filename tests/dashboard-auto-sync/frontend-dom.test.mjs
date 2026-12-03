import { describe, it } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { JSDOM } from "jsdom";

const REPO_ROOT = path.resolve(import.meta.dirname, "..", "..");
const TEMPLATE_FILE = path.join(REPO_ROOT, ".local-private", "diag-template.html");
const HAS_LOCAL_PRIVATE =
  process.env.FD_TEST_FORCE_NO_LOCAL_PRIVATE !== "1" && fs.existsSync(TEMPLATE_FILE);

function createSamplePayload(overrides = {}) {
  return {
    serverMode: true,
    status: "ok",
    generatedAtIso: "2026-12-03T06:00:00.000Z",
    generatedAtBj: "2026-12-03 14:00:00",
    proxyUsed: true,
    counts: { feedback_reports: 2, telemetry_events: 1, wishlist_submissions: 2, device_installs: 12 },
    syncMeta: {
      lastAttemptIso: "2026-12-03T06:00:00.000Z",
      lastSuccessIso: "2026-12-03T06:00:00.000Z",
      nextSyncAtIso: "2026-12-03T10:00:00.000Z",
      sources: {
        ops: { ok: true, fetchedAtIso: "2026-12-03T06:00:00.000Z", durationMs: 320, error: "", fallbackUsed: false, proxyUsed: true },
        wish: { ok: true, fetchedAtIso: "2026-12-03T06:00:00.000Z", durationMs: 180, error: "", fallbackUsed: false, proxyUsed: true },
        growth: { ok: true, fetchedAtIso: "2026-12-03T06:00:00.000Z", durationMs: 240, error: "", fallbackUsed: false, proxyUsed: true },
        github: { ok: true, fetchedAtIso: "2026-12-03T06:00:00.000Z", durationMs: 410, error: "", fallbackUsed: false, proxyUsed: true },
      },
    },
    deltas: {
      ops: { todoDelta: 1, feedbackDelta: 2, telemetryDelta: 0 },
      wish: { effectiveVotesDelta: 3, uniqueDevicesDelta: 1 },
      growth: { onlineDelta: -1, installsDelta: 4, ghDownloadsDelta: 9 },
    },
    feedbackReports: [
      {
        ticketId: "TK-1001",
        installIdHash: "dev-abc123",
        appVersion: "0.4.16",
        bytesSize: 1200,
        clientCountry: "HK",
        createdAtUnix: 1764741600,
        createdAtIso: "2026-12-03T06:00:00.000Z",
        createdAtBj: "2026-12-03 14:00:00",
        summary: {
          mustPassed: 7,
          mustTotal: 8,
          clashOnline: true,
          clashVersion: "1.18.0",
          clashPort: 7890,
          regionCode: "HK",
          killSwitchActive: false,
          failedCheckCount: 1,
          failedChecks: [{ id: "node_check", title: "节点连通性", detail: "超时" }],
          claudeErrorCount: 0,
          claudeErrors: [],
          recentToolErrorCount: 0,
          recentToolErrors: [],
          accountChangeCount: 1,
          uniqueOrgHashCount: 1,
          cookie403Count: 0,
          cf403ShieldCount: 0,
          disconnectToQuit403Count: 0,
          rateLimit429Count: 0,
          topRiskFactors: [],
          note: "导出日志时偶发超时",
          category: "network",
        },
        payload: {},
      },
    ],
    telemetryEvents: [
      {
        id: 501,
        clientEventId: "evt-501",
        installIdHash: "dev-abc123",
        appVersion: "0.4.16",
        category: "proxy",
        eventType: "probe",
        level: "warn",
        tag: "timeout",
        signature: "probe_timeout",
        createdAtUnix: 1764741600,
        createdAtBj: "2026-12-03 14:00:00",
        eventObj: {},
      },
    ],
    wishlist: {
      tableReady: true,
      error: "",
      summary: {
        totalSubmissions: 2,
        uniqueDevices: 2,
        uniqueIps: 2,
        totalEffectiveVotes: 5,
        qaCount: 0,
        ranking: [{ name: "导出配置备份", votes: 3, totalSubmits: 3 }],
        customRanking: [{ text: "支持多语言", count: 2, totalSubmits: 2 }],
      },
      submissions: [
        {
          id: 1,
          installIdHash: "dev-abc123",
          deviceInfo: "Win11",
          clientIp: "1.2.3.*",
          clientCountry: "CN",
          appVersion: "0.4.16",
          selectedItems: ["导出配置备份"],
          customWishes: ["支持多语言"],
          isQaTest: false,
          createdAtUnix: 1764741600,
          createdAtBj: "2026-12-03 14:00:00",
        },
      ],
    },
    growth: {
      tableReady: true,
      error: "",
      summary: { totalInstalls: 12, online35m: 3, dauToday: 6, wau7d: 10, mau30d: 12, avgGuardMinutesToday: 15, avgClaudeMinutesToday: 30 },
      versions: [{ version: "0.4.16", count: 12 }],
      countries: [{ country: "CN", count: 10 }],
      daily: [{ day: "2026-12-03", dau: 6, avgGuardMin: 15, avgClaudeMin: 30, totalGuardMin: 90, totalClaudeMin: 180 }],
      devices: [
        {
          installIdHash: "dev-abc123",
          firstVersion: "0.4.15",
          lastVersion: "0.4.16",
          osArch: "win32-x64",
          ipMasked: "1.2.3.*",
          clientCountry: "CN",
          lastEvent: "tick",
          totalHeartbeats: 10,
          todayGuardMin: 15,
          todayClaudeMin: 30,
          onlineNow: true,
          activeToday: true,
          firstSeenBj: "2026-12-01 10:00:00",
          lastSeenUnix: 1764741600,
          lastSeenBj: "2026-12-03 14:00:00",
        },
      ],
      github: { available: true, error: "", repo: "CaesarLastKing/FD-ClaudeGuard", stars: 25, forks: 4, watchers: 2, openIssues: 1, totalInstallerDownloads: 120, totalLatestJsonHits: 60, releaseCount: 2, releases: [] },
    },
    clusters: [],
    dailyTrends: [],
    initialState: { ops: {}, wish: {}, hideQa: true, activeWs: "ops", theme: "light" },
    ...overrides,
  };
}

function mountTemplate(payload, options = {}) {
  const rawHtml = fs.readFileSync(TEMPLATE_FILE, "utf8");
  const injected = rawHtml.replace("__DIAG_DATA_JSON__", () => JSON.stringify(payload).replace(/</g, "\\u003c"));
  const dom = new JSDOM(injected, {
    url: options.url || "http://127.0.0.1:47890/",
    runScripts: "dangerously",
    beforeParse(window) {
      window.fetch = options.fetch || (async () => ({ ok: true, status: 200, json: async () => ({}) }));
      window.navigator.clipboard = {
        writeText: options.writeText || (async () => {}),
      };
    },
  });
  return dom;
}

describe("diag-template.html 前端 DOM、交互与 UI 规范测试", { skip: !HAS_LOCAL_PRIVATE }, () => {
  it("FE-01 & FE-06: 54px 顶栏、3 工作区切换、双主题 Token 与异常降噪样式合规", () => {
    const dom = mountTemplate(createSamplePayload());
    const { document } = dom.window;

    // 3 工作区分段存在
    const wsBtns = document.querySelectorAll(".fd-seg-btn[data-ws]");
    assert.equal(wsBtns.length, 3);
    assert.ok(document.getElementById("ws-ops"));
    assert.ok(document.getElementById("ws-wish"));
    assert.ok(document.getElementById("ws-growth"));

    // 切换工作区
    document.querySelector('.fd-seg-btn[data-ws="wish"]').click();
    assert.equal(document.getElementById("ws-wish").classList.contains("active"), true);
    assert.equal(document.getElementById("ws-ops").classList.contains("active"), false);

    // UI Token 与规范核查
    const styleText = document.querySelector("style").textContent;
    assert.match(styleText, /min-height:\s*54px/);
    assert.match(styleText, /--fd-ok-dot:\s*#4C9E6E/);
    assert.match(styleText, /\[data-theme="dark"\]/);
    assert.equal(/font-weight:\s*(600|700)/.test(styleText), false);
    dom.window.close();
  });

  it("FE-02: 一体化 4 段统计条与 4h 增量微标（+N / 持平 / 首次基线）", () => {
    const dom = mountTemplate(createSamplePayload());
    const { document } = dom.window;
    const opsStrip = document.getElementById("ops-stat-strip");
    assert.ok(opsStrip);
    assert.match(opsStrip.textContent, /\+2/);
    assert.match(opsStrip.textContent, /持平/);

    const domFirst = mountTemplate(createSamplePayload({ deltas: null }));
    assert.match(domFirst.window.document.getElementById("ops-stat-strip").textContent, /首次基线/);
    dom.window.close();
    domFirst.window.close();
  });

  it("FE-03 & ER-01: 同步状态胶囊、健康浮层单源刷新及降级横幅", async () => {
    const fetchCalls = [];
    const payload = createSamplePayload({
      status: "degraded",
      syncMeta: {
        lastAttemptIso: "2026-12-03T06:00:00.000Z",
        lastSuccessIso: "2026-12-03T06:00:00.000Z",
        nextSyncAtIso: "2026-12-03T10:00:00.000Z",
        sources: {
          ops: { ok: true, fetchedAtIso: "2026-12-03T06:00:00.000Z", durationMs: 300, error: "", fallbackUsed: false, proxyUsed: true },
          wish: { ok: true, fetchedAtIso: "2026-12-03T06:00:00.000Z", durationMs: 180, error: "", fallbackUsed: false, proxyUsed: true },
          growth: { ok: true, fetchedAtIso: "2026-12-03T06:00:00.000Z", durationMs: 240, error: "", fallbackUsed: false, proxyUsed: true },
          github: { ok: false, fetchedAtIso: "2026-12-03T02:00:00.000Z", durationMs: 5000, error: "timeout", fallbackUsed: true, proxyUsed: true },
        },
      },
    });
    const dom = mountTemplate(payload, {
      fetch: async (url, init) => {
        fetchCalls.push({ url: String(url), method: init?.method || "GET" });
        return { ok: true, status: 200, json: async () => ({ snapshot: payload, syncMeta: payload.syncMeta, deltas: payload.deltas, boardState: payload.initialState }) };
      },
    });
    const { document } = dom.window;

    const pill = document.getElementById("sync-pill");
    assert.equal(pill.classList.contains("is-warn"), true);
    assert.match(pill.textContent, /部分降级（3\/4 正常）/);
    assert.equal(document.getElementById("degrade-banner").classList.contains("show"), true);

    pill.click();
    assert.equal(document.getElementById("sync-popover").classList.contains("open"), true);

    const singleBtn = document.querySelector('[data-refresh-scope="github"]');
    assert.ok(singleBtn);
    singleBtn.click();
    await new Promise((r) => setTimeout(r, 20));
    assert.ok(fetchCalls.some((c) => c.url.includes("/api/refresh?scope=github") && c.method === "POST"));
    dom.window.close();
  });

  it("FE-04: 无刷新热更新保留工作区/子Tab/搜索词/展开行，且工单 AI 摘要复制可用", async () => {
    let copied = "";
    const initial = createSamplePayload();
    const updated = createSamplePayload({ generatedAtIso: "2026-12-03T06:05:00.000Z", generatedAtBj: "2026-12-03 14:05:00" });

    const dom = mountTemplate(initial, {
      writeText: async (txt) => {
        copied = txt;
      },
      fetch: async (url) => {
        if (String(url).includes("/api/snapshot")) {
          return { ok: true, status: 200, json: async () => ({ snapshot: updated, syncMeta: updated.syncMeta, deltas: updated.deltas, boardState: updated.initialState }) };
        }
        return { ok: true, status: 200, json: async () => ({ ok: true }) };
      },
    });
    const { document } = dom.window;

    // 验证 ops 工单展开与「复制 AI 精简摘要」
    const row = document.querySelector("#fb-tbody tr[data-row-id]");
    assert.ok(row);
    row.click();
    const copyBtn = document.querySelector("[data-copy-brief]");
    assert.ok(copyBtn);
    copyBtn.click();
    await new Promise((r) => setTimeout(r, 20));
    assert.match(copied, /TK-1001/);

    // 切换到 wish -> wish-raw 并输入搜索词，执行热更新后状态不丢失
    document.querySelector('.fd-seg-btn[data-ws="wish"]').click();
    document.querySelector('.sub-tab[data-tab="wish-raw"]').click();
    const wishSearch = document.getElementById("wish-search");
    wishSearch.value = "导出";
    wishSearch.dispatchEvent(new dom.window.Event("input", { bubbles: true }));

    await dom.window.__FD_DASHBOARD_API.applyHotUpdate();
    assert.equal(document.getElementById("ws-wish").classList.contains("active"), true);
    assert.equal(document.querySelector('.sub-tab[data-tab="wish-raw"]').classList.contains("active"), true);
    assert.equal(document.getElementById("wish-search").value, "导出");
    assert.match(document.getElementById("fd-toast").textContent, /14:05/);
    dom.window.close();
  });

  it("FE-05: 备注编辑 300ms 防抖落盘与双主题切换持久化", async () => {
    const statePosts = [];
    const dom = mountTemplate(createSamplePayload(), {
      fetch: async (url, init) => {
        if (String(url).includes("/api/state") && init?.method === "POST") {
          statePosts.push(JSON.parse(init.body));
        }
        return { ok: true, status: 200, json: async () => ({ ok: true }) };
      },
    });
    const { document } = dom.window;

    document.getElementById("theme-toggle").click();
    assert.equal(document.querySelector(".fd-app").getAttribute("data-theme"), "dark");

    const noteInput = document.querySelector("#fb-tbody input[data-note-key]");
    assert.ok(noteInput);
    noteInput.value = "测试1";
    noteInput.dispatchEvent(new dom.window.Event("input", { bubbles: true }));
    noteInput.value = "测试12";
    noteInput.dispatchEvent(new dom.window.Event("input", { bubbles: true }));

    await new Promise((r) => setTimeout(r, 380));
    assert.ok(statePosts.length >= 1);
    assert.equal(statePosts[statePosts.length - 1].ops["fb:TK-1001"].note, "测试12");
    dom.window.close();
  });

  it("ER-02 & ER-03: 全源失败 error 态不崩，离线 file:// 点击立即刷新诚实提示", () => {
    const errDom = mountTemplate(
      createSamplePayload({
        status: "error",
        feedbackReports: [],
        telemetryEvents: [],
        wishlist: { tableReady: false, error: "D1 down", summary: { totalSubmissions: 0, uniqueDevices: 0, uniqueIps: 0, totalEffectiveVotes: 0, qaCount: 0, ranking: [], customRanking: [] }, submissions: [] },
      })
    );
    assert.ok(errDom.window.document.getElementById("ws-ops"));
    errDom.window.close();

    const offlineDom = mountTemplate(createSamplePayload({ serverMode: false }), {
      url: "file:///C:/test/diag-report.html",
    });
    offlineDom.window.document.getElementById("btn-refresh-all").click();
    assert.match(offlineDom.window.document.getElementById("fd-toast").textContent, /离线快照/);
    offlineDom.window.close();
  });
});

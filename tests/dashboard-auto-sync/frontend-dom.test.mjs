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
      if (options.seedStorage) {
        for (const [k, v] of Object.entries(options.seedStorage)) {
          window.localStorage.setItem(k, typeof v === "string" ? v : JSON.stringify(v));
        }
      }
      window.fetch = options.fetch || (async () => ({ ok: true, status: 200, json: async () => ({}) }));
      if (options.clipboardUnavailable) {
        window.navigator.clipboard = undefined;
      } else {
        window.navigator.clipboard = {
          writeText: options.writeText || (async () => {}),
        };
      }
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
    const barTrackMatch = styleText.match(/\.bar-track\s*\{([^}]*)\}/);
    assert.ok(barTrackMatch);
    assert.equal(/flex:\s*1/.test(barTrackMatch[1]), false);
    assert.match(barTrackMatch[1], /height:\s*6px/);
    assert.match(barTrackMatch[1], /flex-shrink:\s*0/);
    assert.match(barTrackMatch[1], /width:\s*100%/);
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

  it("BATCH-01: ops 故障聚类、设备追查跳转、状态/时间筛选与体检管道 chips", () => {
    const payload = createSamplePayload({
      clusters: [{ app_version: "0.4.16", level: "error", event_type: "proxy_fail", signature: "ECONNREFUSED", affected_users: 3, hits: 7, last_bj: "2026-12-03 14:00:00" }],
      initialState: { ops: { "fb:TK-1001": { status: "in_progress", note: "排查中", updatedAt: "2026-12-03T06:00:00.000Z" } }, wish: {}, hideQa: true, activeWs: "ops", theme: "light" },
    });
    const dom = mountTemplate(payload);
    const { document } = dom.window;

    // 体检与 Clash 管道 chips 渲染
    const fbHtml = document.getElementById("fb-tbody").innerHTML;
    assert.match(fbHtml, /体检 7\/8/);
    assert.match(fbHtml, /Clash 在线/);

    // 状态与时间筛选
    const stFilter = document.getElementById("ops-status-filter");
    stFilter.value = "resolved";
    stFilter.dispatchEvent(new dom.window.Event("change", { bubbles: true }));
    assert.match(document.getElementById("fb-tbody").textContent, /暂无工单/);
    stFilter.value = "all";
    stFilter.dispatchEvent(new dom.window.Event("change", { bubbles: true }));

    // 故障聚类渲染
    assert.match(document.getElementById("clusters-box").textContent, /ECONNREFUSED/);

    // 展开工单并点击「追查该设备」跳转
    document.querySelector('#fb-tbody tr[data-row-id="fb:TK-1001"]').click();
    const jumpBtn = document.querySelector('[data-jump-device="dev-abc123"]');
    assert.ok(jumpBtn);
    jumpBtn.click();
    assert.equal(document.getElementById("ops-panel-device").style.display, "");
    assert.equal(document.getElementById("dev-hash-input").value, "dev-abc123");
    assert.match(document.getElementById("device-timeline-box").textContent, /TK-1001/);
    dom.window.close();
  });

  it("BATCH-02: wish 可交互排期下拉、备注落盘、QA过滤、复制排期JSON与自定义愿望排行", async () => {
    let copiedJson = "";
    const statePosts = [];
    const payload = createSamplePayload();
    payload.wishlist.submissions.push({
      id: 2,
      installIdHash: "qa-test-01",
      deviceInfo: "qa-bot",
      clientIp: "127.0.0.1",
      clientCountry: "CN",
      appVersion: "0.4.16",
      selectedItems: ["QA专用项"],
      customWishes: [],
      isQaTest: true,
      createdAtUnix: 1764741600,
      createdAtBj: "2026-12-03 14:00:00",
    });

    const dom = mountTemplate(payload, {
      writeText: async (txt) => {
        copiedJson = txt;
      },
      fetch: async (url, init) => {
        if (String(url).includes("/api/state") && init?.method === "POST") {
          statePosts.push(JSON.parse(init.body));
        }
        return { ok: true, status: 200, json: async () => ({ ok: true }) };
      },
    });
    const { document } = dom.window;

    // 自定义愿望在排行榜中可见
    assert.match(document.getElementById("wish-rank-tbody").textContent, /支持多语言/);
    assert.equal(document.getElementById("wish-rank-tbody").textContent.includes("QA专用项"), false);

    // 取消过滤 QA 测试后显示 QA 项
    const hideQa = document.getElementById("wish-hide-qa");
    hideQa.checked = false;
    hideQa.dispatchEvent(new dom.window.Event("change", { bubbles: true }));
    assert.match(document.getElementById("wish-rank-tbody").textContent, /QA专用项/);

    // 排期下拉交互与落盘
    const wishSel = document.querySelector('select[data-wish-status="item:导出配置备份"]');
    assert.ok(wishSel);
    wishSel.value = "planned";
    wishSel.dispatchEvent(new dom.window.Event("change", { bubbles: true }));
    assert.ok(statePosts.some((p) => p.wish["item:导出配置备份"]?.status === "planned"));

    // 备注自动落盘
    const wishNote = document.querySelector('input[data-wish-note="item:导出配置备份"]');
    wishNote.value = "v0.4.18";
    wishNote.dispatchEvent(new dom.window.Event("input", { bubbles: true }));
    await new Promise((r) => setTimeout(r, 360));
    assert.ok(statePosts.some((p) => p.wish["item:导出配置备份"]?.note === "v0.4.18"));

    // 复制排期 JSON
    document.getElementById("btn-copy-wish-json").click();
    await new Promise((r) => setTimeout(r, 20));
    assert.match(copiedJson, /导出配置备份/);
    dom.window.close();
  });

  it("BATCH-03: growth SVG图/地区分布/Releases表、renderAll同步activeWs、updatedAt合并、刷新防连点与导出导入备份", async () => {
    const payload = createSamplePayload({
      initialState: {
        ops: { "fb:TK-1001": { status: "resolved", note: "服务端较新", updatedAt: "2026-12-03T12:00:00.000Z" } },
        wish: {},
        hideQa: true,
        activeWs: "growth",
        theme: "light",
      },
    });
    payload.growth.github.releases = [
      { tag: "v0.4.16", prerelease: false, publishedAtBj: "2026-12-02 10:00:00", installerDownloads: 80, latestJsonDownloads: 40, totalAssetDownloads: 120 },
    ];

    let resolveRefresh;
    const dom = mountTemplate(payload, {
      fetch: (url) => {
        if (String(url).includes("/api/refresh")) {
          return new Promise((r) => {
            resolveRefresh = () => r({ ok: true, status: 200, json: async () => ({ snapshot: payload, syncMeta: payload.syncMeta, deltas: payload.deltas }) });
          });
        }
        return Promise.resolve({ ok: true, status: 200, json: async () => ({ ok: true }) });
      },
    });
    const { document } = dom.window;

    // renderAll 同步 activeWs = growth
    assert.equal(document.getElementById("ws-growth").classList.contains("active"), true);
    assert.equal(document.querySelector('.fd-seg-btn[data-ws="growth"]').classList.contains("active"), true);

    // growth SVG、地区分布卡、Releases 明细表
    assert.ok(document.querySelector("#growth-chart-card svg"));
    assert.match(document.getElementById("growth-country-card").textContent, /CN/);
    assert.match(document.getElementById("growth-panel-github").textContent, /v0\.4\.16/);

    // 刷新按钮防连点与旋转态
    const refreshBtn = document.getElementById("btn-refresh-all");
    const p = dom.window.__FD_DASHBOARD_API.triggerRefresh("all");
    assert.equal(refreshBtn.disabled, true);
    assert.equal(refreshBtn.classList.contains("is-spinning"), true);
    resolveRefresh();
    await p;
    assert.equal(refreshBtn.disabled, false);
    assert.equal(refreshBtn.classList.contains("is-spinning"), false);

    // 导入状态备份按 updatedAt 合并（旧不覆盖新，新可覆盖旧）
    dom.window.__FD_DASHBOARD_API.importBoardStateJson(
      JSON.stringify({
        ops: {
          "fb:TK-1001": { status: "open", note: "旧备份不应覆盖", updatedAt: "2026-12-03T08:00:00.000Z" },
          "fb:TK-NEW": { status: "in_progress", note: "新导入", updatedAt: "2026-12-03T13:00:00.000Z" },
        },
        wish: {},
      })
    );
    const merged = dom.window.__FD_DASHBOARD_API.getBoardState();
    assert.equal(merged.ops["fb:TK-1001"].status, "resolved");
    assert.equal(merged.ops["fb:TK-NEW"].note, "新导入");
    dom.window.close();
  });

  it("P0-1~P0-4: Toast继承主题/body随主题变色、Asia/Shanghai时区与相对时间、v2存储键迁移、待办反向语义色与口径一致", () => {
    const legacySeed = {
      ops: { "fb:TK-1001": { status: "in_progress", note: "历史v1备注", updatedAt: "2026-12-03T11:00:00.000Z" } },
      wish: {},
    };
    const payload = createSamplePayload({
      deltas: {
        ops: { todoDelta: 2, feedbackDelta: 1, telemetryDelta: 1 },
        wish: { effectiveVotesDelta: 0, uniqueDevicesDelta: 0 },
        growth: { onlineDelta: 0, installsDelta: 0, ghDownloadsDelta: 0 },
      },
    });
    const dom = mountTemplate(payload, {
      seedStorage: { fd_diag_board_state_v1: legacySeed },
    });
    const { document } = dom.window;

    // P0-1: #fd-toast 位于 #fd-app 内部，暗色主题同步更新 body 背景
    const app = document.getElementById("fd-app");
    const toast = document.getElementById("fd-toast");
    assert.equal(app.contains(toast), true);
    document.getElementById("theme-toggle").click();
    assert.equal(app.getAttribute("data-theme"), "dark");
    assert.match(document.body.style.background, /#0C0C0F|rgb\(12,\s*12,\s*15\)/i);

    // P0-2: 同步状态胶囊按 Asia/Shanghai 显示 14:00 与下次 18:00，含相对时间
    const pillText = document.getElementById("sync-pill-text").textContent;
    assert.match(pillText, /14:00 已同步（.+） · 下次 18:00/);

    // P0-3: 存储键为 fd_diag_board_state_v2 且保留迁移的 v1 历史备注
    const v2Raw = dom.window.localStorage.getItem("fd_diag_board_state_v2");
    assert.ok(v2Raw);
    assert.equal(JSON.parse(v2Raw).ops["fb:TK-1001"].note, "历史v1备注");

    // P0-4: 待办增加标红 .is-bad，且待办口径 = 工单(1) + 遥测(1) = 2 待办
    const opsStrip = document.getElementById("ops-stat-strip");
    assert.ok(opsStrip.querySelector(".stat-delta.is-bad"));
    assert.equal(document.getElementById("ws-ops-badge").textContent, "2 待办");

    // 待办减少标绿 .is-good
    const decDom = mountTemplate(createSamplePayload({
      deltas: { ops: { todoDelta: -3, feedbackDelta: 0, telemetryDelta: 0 }, wish: {}, growth: {} },
    }));
    assert.ok(decDom.window.document.getElementById("ops-stat-strip").querySelector(".stat-delta.is-good"));
    decDom.window.close();
    dom.window.close();
  });

  it("P1-5~P1-6: 浮层外部点击关闭、离线诚实底栏、execCommand复制兜底、工单诊断明细、wish进度条、growth分布进度条与每日明细表", () => {
    let execCopyCalled = false;
    const payload = createSamplePayload();
    payload.feedbackReports[0].summary.claudeErrors = ["429 rate limit"];
    payload.feedbackReports[0].summary.recentToolErrors = ["proxy probe failed"];
    const dom = mountTemplate(payload, {
      url: "file:///C:/test/diag-report.html",
      clipboardUnavailable: true,
    });
    const { document } = dom.window;
    document.execCommand = (cmd) => {
      if (cmd === "copy") execCopyCalled = true;
      return true;
    };

    // P1-5: 离线模式底栏诚实文案
    assert.equal(document.getElementById("footer-sync-info").textContent, "离线快照模式 · 仅浏览器本地存储");

    // P1-5: #sync-popover 外部点击关闭
    document.getElementById("sync-pill").click();
    assert.equal(document.getElementById("sync-popover").classList.contains("open"), true);
    document.querySelector(".fd-main").click();
    assert.equal(document.getElementById("sync-popover").classList.contains("open"), false);

    // P1-5 & P1-6: 工单展开明细 + execCommand 兜底复制 + buildCompactTicketBrief 完整字段
    document.querySelector('#fb-tbody tr[data-row-id="fb:TK-1001"]').click();
    const expandText = document.querySelector(".expand-row").textContent;
    assert.match(expandText, /节点连通性/);
    assert.match(expandText, /72h 归因统计/);
    assert.match(expandText, /429 rate limit/);
    assert.match(expandText, /proxy probe failed/);
    document.querySelector("[data-copy-brief]").click();
    assert.equal(execCopyCalled, true);

    const brief = dom.window.__FD_DASHBOARD_API.buildCompactTicketBrief(payload.feedbackReports[0]);
    assert.match(brief, /未通过体检项/);
    assert.match(brief, /72h 归因/);
    assert.match(brief, /Claude 异常日志/);
    assert.match(brief, /工具报错/);
    assert.match(brief, /用户留言/);

    // P1-6: wish 排名列与热度进度条、growth 分布百分比与每日明细表、紧凑主题图标按钮
    assert.ok(document.querySelector("#wish-rank-tbody .rank-badge"));
    assert.ok(document.querySelector("#wish-rank-tbody .vote-cell .bar-fill"));
    assert.match(document.getElementById("growth-dist-card").textContent, /100%/);
    assert.match(document.getElementById("growth-chart-card").textContent, /DAU = 当日去重活跃设备数/);
    assert.match(document.getElementById("growth-daily-table-card").textContent, /2026-12-03/);
    assert.equal(document.getElementById("theme-toggle").classList.contains("btn-icon"), true);
    // L-05: 离线模式隐藏「关闭服务」按钮
    assert.equal(document.getElementById("btn-shutdown-server").style.display, "none");
    dom.window.close();
  });

  it("L-06: 在线模式顶栏「关闭服务」先 flush 备注再调 /api/shutdown，不白屏切灰态只读并停轮询", async () => {
    const payload = createSamplePayload({ serverMode: true });
    const calls = [];
    const dom = mountTemplate(payload, {
      url: "http://127.0.0.1:47890/",
      fetch: async (url, init) => {
        calls.push({ url: String(url), method: init?.method || "GET", body: init?.body });
        if (String(url).includes("/api/state")) {
          return { ok: true, status: 200, json: async () => ({ ok: true }) };
        }
        if (String(url).includes("/api/shutdown")) {
          return { ok: true, status: 200, json: async () => ({ ok: true, message: "shutting_down" }) };
        }
        return { ok: true, status: 200, json: async () => ({}) };
      },
    });
    try {
      const { document } = dom.window;
      const shutdownBtn = document.getElementById("btn-shutdown-server");
      assert.notEqual(shutdownBtn.style.display, "none");
      assert.equal(dom.window.__FD_DASHBOARD_API.isPollActive(), true);

      // 修改备注触发 300ms 防抖（尚未到 300ms 即点击关闭服务）
      const noteInput = document.querySelector("#fb-tbody input[data-note-key]");
      assert.ok(noteInput);
      noteInput.value = "关闭前紧急备注";
      noteInput.dispatchEvent(new dom.window.Event("input", { bubbles: true }));

      await dom.window.__FD_DASHBOARD_API.shutdownLocalServer();

      assert.equal(calls.some((c) => c.url.includes("/api/state") && c.method === "POST"), true);
      const stateIdx = calls.findIndex((c) => c.url.includes("/api/state"));
      const shutdownIdx = calls.findIndex((c) => c.url.includes("/api/shutdown"));
      assert.ok(stateIdx >= 0 && shutdownIdx > stateIdx, "必须先 flush /api/state 再调 /api/shutdown");

      assert.equal(dom.window.__FD_DASHBOARD_API.isServerClosed(), true);
      assert.equal(dom.window.__FD_DASHBOARD_API.isPollActive(), false);
      assert.equal(document.getElementById("sync-pill").classList.contains("is-closed"), true);
      assert.equal(document.getElementById("sync-pill-text").textContent, "本地服务已关闭");
      assert.equal(document.getElementById("btn-refresh-all").disabled, true);
      assert.equal(shutdownBtn.disabled, true);
      assert.match(document.getElementById("footer-sync-info").textContent, /本地服务已关闭/);
      assert.ok(document.querySelectorAll("#fb-tbody tr[data-row-id]").length > 0, "页面不白屏，保留已渲染数据");
    } finally {
      dom.window.close();
    }
  });

  it("GROWTH-DEV-01: 设备装机与在线清单支持总在线/守护时长、今日在线置顶、多维筛选及实时联动统计", () => {
    const payload = createSamplePayload({
      initialState: { ops: {}, wish: {}, hideQa: true, activeWs: "growth", theme: "light" },
    });
    payload.growth.summary = {
      totalInstalls: 3,
      online35m: 1,
      dauToday: 2,
      wau7d: 2,
      mau30d: 3,
      avgGuardMinutesToday: 98,
      avgClaudeMinutesToday: 53,
      todayGuardMinutesTotal: 195,
      todayClaudeMinutesTotal: 105,
      totalGuardMinutes: 640,
      totalClaudeMinutes: 310,
      totalActiveDays: 8,
    };
    // 故意以乱序传入：历史离线在前、今日在线在后，验证前端自动将今日在线置顶
    payload.growth.devices = [
      {
        installIdHash: "875640a6",
        firstVersion: "0.4.13",
        lastVersion: "0.4.13",
        osArch: "windows/x86_64",
        clientCountry: "SG",
        lastEvent: "stop",
        totalHeartbeats: 12,
        todayGuardMin: 0,
        todayClaudeMin: 0,
        totalGuardMin: 360,
        totalClaudeMin: 180,
        activeDays: 4,
        onlineNow: false,
        activeToday: false,
        active7d: false,
        active30d: true,
        firstSeenBj: "2026-11-20 10:00:00",
        lastSeenUnix: 1763600000,
        lastSeenBj: "2026-11-25 12:00:00",
      },
      {
        installIdHash: "c483bc4c",
        firstVersion: "0.4.30",
        lastVersion: "0.4.32",
        osArch: "windows/x86_64",
        clientCountry: "US",
        lastEvent: "stop",
        totalHeartbeats: 6,
        todayGuardMin: 35,
        todayClaudeMin: 15,
        totalGuardMin: 120,
        totalClaudeMin: 40,
        activeDays: 2,
        onlineNow: false,
        activeToday: true,
        active7d: true,
        active30d: true,
        firstSeenBj: "2026-12-01 09:00:00",
        lastSeenUnix: 1764740000,
        lastSeenBj: "2026-12-03 13:30:00",
      },
      {
        installIdHash: "750339fc",
        firstVersion: "0.4.32",
        lastVersion: "0.4.34",
        osArch: "windows/x86_64",
        clientCountry: "US",
        lastEvent: "tick",
        totalHeartbeats: 8,
        todayGuardMin: 160,
        todayClaudeMin: 90,
        totalGuardMin: 160,
        totalClaudeMin: 90,
        activeDays: 2,
        onlineNow: true,
        activeToday: true,
        active7d: true,
        active30d: true,
        firstSeenBj: "2026-12-02 08:00:00",
        lastSeenUnix: 1764741600,
        lastSeenBj: "2026-12-03 14:00:00",
      },
    ];

    const dom = mountTemplate(payload);
    try {
      const { document } = dom.window;

      // 1) 顶部 5 段全盘统计条展示总注册人数、日活 DAU、累计总在线时长(10h 40m)、累计总守护时长(5h 10m)
      const stripText = document.getElementById("growth-stat-strip").textContent;
      assert.match(stripText, /总注册人数/);
      assert.match(stripText, /今日日活 \(DAU\)/);
      assert.match(stripText, /10h 40m/);
      assert.match(stripText, /5h 10m/);

      // 2) 切换到「设备装机与在线清单」，筛选栏显示且默认将当前在线 -> 今日在线排在最上方
      assert.equal(document.getElementById("growth-device-filters").style.display, "none");
      document.querySelector('.sub-tab[data-tab="growth-devices"]').click();
      assert.equal(document.getElementById("growth-device-filters").style.display, "");

      const getRenderedHashes = () =>
        Array.from(document.querySelectorAll("#growth-dev-tbody tr td:first-child .mono")).map((el) => el.textContent);
      assert.deepEqual(getRenderedHashes(), ["750339fc", "c483bc4c", "875640a6"]);

      // 首行显示今日在线 2h 40m / 今日守护 1h 30m
      const firstRowText = document.querySelector("#growth-dev-tbody tr").textContent;
      assert.match(firstRowText, /2h 40m/);
      assert.match(firstRowText, /1h 30m/);
      assert.match(firstRowText, /在线/);

      // 3) 按地区筛选 US -> 筛选联动统计带实时重算为 2 / 3 人 (占比 67%)，累计在线 4h 40m (280m)，累计守护 2h 10m (130m)
      const regSel = document.getElementById("growth-region-filter");
      regSel.value = "US";
      regSel.dispatchEvent(new dom.window.Event("change", { bubbles: true }));
      assert.deepEqual(getRenderedHashes(), ["750339fc", "c483bc4c"]);
      const sumUsText = document.getElementById("growth-filter-summary").textContent;
      assert.match(sumUsText, /2 \/ 3 人/);
      assert.match(sumUsText, /占比 67%/);
      assert.match(sumUsText, /1 在线/);
      assert.match(sumUsText, /2 日活/);
      assert.match(sumUsText, /4h 40m/);
      assert.match(sumUsText, /2h 10m/);
      assert.equal(document.getElementById("btn-growth-filter-reset").style.display, "");

      // 4) 一键重置筛选并切换排序为「总在线时长 ↓」，验证离线大户 875640a6 (6h) 排第一
      document.getElementById("btn-growth-filter-reset").click();
      assert.equal(document.getElementById("btn-growth-filter-reset").style.display, "none");
      assert.deepEqual(getRenderedHashes(), ["750339fc", "c483bc4c", "875640a6"]);

      const sortSel = document.getElementById("growth-sort");
      sortSel.value = "total_guard_desc";
      sortSel.dispatchEvent(new dom.window.Event("change", { bubbles: true }));
      assert.deepEqual(getRenderedHashes(), ["875640a6", "750339fc", "c483bc4c"]);
    } finally {
      dom.window.close();
    }
  });

  it("FE-12: 后台 L2 遥测支持状态/备注编辑、顶部统计条区分待办与已结且设备追查透出处理态", () => {
    const dom = mountTemplate(createSamplePayload());
    try {
      const { document } = dom.window;

      // 初始状态：1 条待处理工单 + 1 条待处理遥测
      const stripBefore = document.getElementById("ops-stat-strip").textContent;
      assert.match(stripBefore, /待处理工单 1 \/ 待处理遥测 1/);
      assert.match(stripBefore, /历史累计 · 待办 1 \/ 已结 0/);

      // 切到「后台 L2 遥测」检查状态下拉框与备注框
      document.querySelector('.sub-tab[data-tab="ops-telemetry"]').click();
      const telStatusSel = document.querySelector('select[data-ops-status="tel:501"]');
      const telNoteInput = document.querySelector('input[data-note-key="tel:501"]');
      assert.ok(telStatusSel);
      assert.ok(telNoteInput);
      assert.equal(telStatusSel.value, "open");

      // 编辑备注并将状态切为「已解决」
      telNoteInput.value = "复测已确认根因并修复";
      telNoteInput.dispatchEvent(new dom.window.Event("input", { bubbles: true }));
      telStatusSel.value = "resolved";
      telStatusSel.dispatchEvent(new dom.window.Event("change", { bubbles: true }));

      const stripAfter = document.getElementById("ops-stat-strip").textContent;
      assert.match(stripAfter, /待处理工单 1 \/ 待处理遥测 0/);
      assert.match(stripAfter, /历史累计 · 待办 0 \/ 已结 1/);

      // 点击「追查该设备」验证时间线显示处理状态与备注
      const jumpBtn = document.querySelector('#tel-tbody [data-jump-device="dev-abc123"]');
      assert.ok(jumpBtn);
      jumpBtn.click();
      const timelineText = document.getElementById("device-timeline-box").textContent;
      assert.match(timelineText, /L2 遥测 · 已解决/);
      assert.match(timelineText, /复测已确认根因并修复/);
    } finally {
      dom.window.close();
    }
  });

  it("设备清单与总守护 KPI 正确展示网页端 / 客户端 / CLI 三端独立分钟数并支持按端检索", { skip: !HAS_LOCAL_PRIVATE }, async () => {
    const payload = createSamplePayload();
    payload.growth.summary = {
      ...payload.growth.summary,
      todayWebMinutesTotal: 25,
      todayDesktopMinutesTotal: 15,
      todayCliMinutesTotal: 10,
      totalWebMinutes: 90,
      totalDesktopMinutes: 45,
      totalCliMinutes: 30,
    };
    payload.growth.devices = [
      {
        installIdHash: "web-user-01",
        firstVersion: "0.4.32",
        lastVersion: "0.4.40",
        osArch: "windows/x86_64",
        clientCountry: "US",
        lastEvent: "tick",
        totalHeartbeats: 12,
        todayGuardMin: 60,
        todayClaudeMin: 25,
        todayWebMin: 25,
        todayDesktopMin: 0,
        todayCliMin: 0,
        totalGuardMin: 180,
        totalClaudeMin: 90,
        totalWebMin: 90,
        totalDesktopMin: 0,
        totalCliMin: 0,
        activeDays: 3,
        onlineNow: true,
        activeToday: true,
        active7d: true,
        active30d: true,
        lastSeenUnix: Math.floor(Date.now() / 1000) - 60,
        lastSeenBj: "2026-12-10 14:55:00",
      },
      {
        installIdHash: "cli-user-02",
        firstVersion: "0.4.39",
        lastVersion: "0.4.40",
        osArch: "windows/x86_64",
        clientCountry: "JP",
        lastEvent: "tick",
        totalHeartbeats: 8,
        todayGuardMin: 40,
        todayClaudeMin: 20,
        todayWebMin: 0,
        todayDesktopMin: 15,
        todayCliMin: 10,
        totalGuardMin: 120,
        totalClaudeMin: 60,
        totalWebMin: 0,
        totalDesktopMin: 45,
        totalCliMin: 30,
        activeDays: 2,
        onlineNow: true,
        activeToday: true,
        active7d: true,
        active30d: true,
        lastSeenUnix: Math.floor(Date.now() / 1000) - 90,
        lastSeenBj: "2026-12-10 14:54:00",
      },
    ];
    const dom = mountTemplate(payload);
    try {
      await new Promise((r) => setTimeout(r, 20));
      const { document } = dom.window;
      document.querySelector('[data-ws="growth"]').click();
      const kpiText = document.getElementById("growth-stat-strip").textContent;
      assert.match(kpiText, /网 1h 30m/);
      assert.match(kpiText, /端 45m/);
      assert.match(kpiText, /CLI 30m/);

      document.querySelector('.sub-tab[data-tab="growth-devices"]').click();
      const tbodyText = document.getElementById("growth-dev-tbody").textContent;
      assert.match(tbodyText, /网 25m/);
      assert.match(tbodyText, /网 1h 30m/);
      assert.match(tbodyText, /端 45m · CLI 30m/);

      // 按关键词「网页」搜索可精准过滤出网页端用户
      const searchInput = document.getElementById("growth-search");
      searchInput.value = "网页";
      searchInput.dispatchEvent(new dom.window.Event("input", { bubbles: true }));
      const filteredText = document.getElementById("growth-dev-tbody").textContent;
      assert.match(filteredText, /web-user-01/);
      assert.doesNotMatch(filteredText, /cli-user-02/);
    } finally {
      dom.window.close();
    }
  });
});

import { describe, it } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { pathToFileURL } from "node:url";
import { JSDOM } from "jsdom";

const REPO_ROOT = path.resolve(import.meta.dirname, "..", "..");
const TEMPLATE_FILE = path.join(REPO_ROOT, ".local-private", "diag-template.html");
const DASHBOARD_FILE = path.join(REPO_ROOT, ".local-private", "diag-dashboard.mjs");
const HAS_LOCAL_PRIVATE =
  process.env.FD_TEST_FORCE_NO_LOCAL_PRIVATE !== "1" &&
  fs.existsSync(TEMPLATE_FILE) &&
  fs.existsSync(DASHBOARD_FILE);

const dashMod = HAS_LOCAL_PRIVATE ? await import(pathToFileURL(DASHBOARD_FILE).href) : null;

function mountHtml(payload) {
  const tpl = fs.readFileSync(TEMPLATE_FILE, "utf8");
  const safeJson = JSON.stringify(payload).replace(/<\/script>/gi, "<\\/script>");
  const html = tpl.replace("__DIAG_DATA_JSON__", safeJson);
  return new JSDOM(html, {
    url: "http://127.0.0.1:47890/",
    runScripts: "dangerously",
    pretendToBeVisual: true,
  });
}

describe("看板 UI 布局、聚类归并与数据闭环回归测试", { skip: !HAS_LOCAL_PRIVATE }, () => {
  it("后端 normalizeClusterSignature 与 aggregateClusters 合并动态耗时并按最近触发时间倒序", () => {
    assert.equal(
      dashMod.normalizeClusterSignature("trigger=net_shift stage=recovered window_ms=2975 ks=false"),
      "trigger=net_shift stage=recovered window_ms=* ks=false"
    );
    const merged = dashMod.aggregateClusters([
      {
        app_version: "0.4.8",
        category: "tool_diag",
        event_type: "runtime_hot_killswitch",
        level: "error",
        signature: "old event",
        hits: 1,
        affected_users: 1,
        last_unix: 1700000100,
      },
      {
        app_version: "0.5.4",
        category: "tool_diag",
        event_type: "wake_preblock_exit",
        level: "info",
        signature: "trigger=net_shift stage=recovered window_ms=2975 ks=false",
        hits: 1,
        affected_users: 1,
        last_unix: 1700000300,
      },
      {
        app_version: "0.5.4",
        category: "tool_diag",
        event_type: "wake_preblock_exit",
        level: "info",
        signature: "trigger=net_shift stage=recovered window_ms=6032 ks=false",
        hits: 1,
        affected_users: 1,
        last_unix: 1700000200,
      },
    ]);

    assert.equal(merged.length, 2);
    assert.equal(merged[0].app_version, "0.5.4");
    assert.equal(merged[0].hits, 2);
    assert.match(merged[0].signature, /window_ms=\*/);
    assert.equal(merged[0].last_unix, 1700000300);
    assert.equal(merged[1].app_version, "0.4.8");
  });

  it("前端回归：L2 长签名防溢出类、聚类合并、筛选栏按子 Tab 显隐、版本分布聚合其他、GitHub 其他资产与祈愿气泡交互", () => {
    const payload = {
      serverMode: true,
      status: "ok",
      generatedAtIso: "2026-12-13T06:00:00.000Z",
      generatedAtBj: "2026-12-13 14:00:00",
      counts: { feedback_reports: 1, telemetry_events: 1, wishlist_submissions: 1, device_installs: 11 },
      syncMeta: { lastAttemptIso: "2026-12-13T06:00:00.000Z", lastSuccessIso: "2026-12-13T06:00:00.000Z", nextSyncAtIso: "2026-12-13T10:00:00.000Z", sources: {} },
      feedbackReports: [
        {
          ticketId: "TK-9001",
          installIdHash: "dev-1",
          appVersion: "0.5.4",
          createdAtUnix: 1765605600,
          createdAtBj: "2026-12-13 14:00:00",
          summary: { mustPassed: 8, mustTotal: 8, clashOnline: true, note: "", recentToolErrors: ["err-line-1", "err-line-2"] },
        },
      ],
      telemetryEvents: [
        {
          id: 99,
          installIdHash: "dev-1",
          appVersion: "0.5.4",
          category: "tool_diag",
          eventType: "fix_item_failed",
          level: "error",
          signature: "超长故障签名".repeat(40),
          createdAtUnix: 1765605600,
          createdAtBj: "2026-12-13 14:00:00",
        },
      ],
      clusters: [
        { app_version: "0.4.8", category: "tool_diag", event_type: "err_old", level: "error", signature: "legacy", hits: 1, affected_users: 1, last_unix: 1700000100, last_bj: "2026-12-01 12:00:00" },
        { app_version: "0.5.4", category: "tool_diag", event_type: "wake_preblock_exit", level: "info", signature: "stage=recovered window_ms=2975", hits: 1, affected_users: 1, last_unix: 1700000300, last_bj: "2026-12-13 12:00:00" },
        { app_version: "0.5.4", category: "tool_diag", event_type: "wake_preblock_exit", level: "info", signature: "stage=recovered window_ms=6032", hits: 1, affected_users: 1, last_unix: 1700000200, last_bj: "2026-12-13 11:00:00" },
      ],
      dailyTrends: [],
      wishlist: { tableReady: true, summary: { totalSubmissions: 0, uniqueDevices: 0, totalEffectiveVotes: 0, qaCount: 0, ranking: [], customRanking: [] }, submissions: [] },
      growth: {
        tableReady: true,
        summary: { totalInstalls: 11, online35m: 1, dauToday: 2, wau7d: 5, mau30d: 11 },
        versions: [
          { version: "0.5.8", count: 2 },
          { version: "0.5.4", count: 2 },
          { version: "0.5.3", count: 1 },
          { version: "0.5.2", count: 1 },
          { version: "0.5.0", count: 1 },
          { version: "0.4.39", count: 1 },
          { version: "0.4.38", count: 1 },
          { version: "0.4.36", count: 1 },
          { version: "0.4.13", count: 1 },
        ],
        countries: [{ country: "US", count: 11 }],
        daily: [],
        devices: [],
        github: {
          available: true,
          repo: "CaesarLastKing/FD-ClaudeGuard",
          totalInstallerDownloads: 16,
          releases: [
            { tag: "v0.5.4", prerelease: false, publishedAtBj: "2026-12-12 10:00:00", installerDownloads: 16, latestJsonDownloads: 72, totalAssetDownloads: 89 },
          ],
        },
      },
      initialState: { ops: {}, wish: {}, hideQa: true, activeWs: "ops", theme: "light" },
    };

    const dom = mountHtml(payload);
    try {
      const { document } = dom.window;

      // 1) 无留言时不出现 "Clash 在线-"
      const fbRowText = document.querySelector("#fb-tbody tr").textContent;
      assert.equal(fbRowText.includes("Clash 在线-"), false);

      // 2) L2 遥测签名使用可换行限宽的 .sig-text
      assert.ok(document.querySelector("#tel-tbody .sig-text"));

      // 3) 聚类已合并 window_ms=* 且 KPI 与表行数一致（2 条）
      assert.equal(document.querySelectorAll("#clusters-box tbody tr").length, 2);
      assert.match(document.querySelector("#clusters-box tbody tr").textContent, /window_ms=\*/);
      assert.match(document.getElementById("ops-stat-strip").textContent, /14 天故障聚类/);

      // 4) 切到按设备追查隐藏 ops 筛选栏，切回用户工单恢复显示
      document.querySelector('.sub-tab[data-tab="ops-device"]').click();
      assert.equal(document.getElementById("ops-list-filters").style.display, "none");
      document.querySelector('.sub-tab[data-tab="ops-feedback"]').click();
      assert.equal(document.getElementById("ops-list-filters").style.display, "");

      // 5) 祈愿池 ⓘ 气泡按钮支持点击展开与外部关闭
      const tipBtn = document.getElementById("wish-vote-tip");
      assert.equal(tipBtn.tagName, "BUTTON");
      tipBtn.click();
      assert.equal(tipBtn.classList.contains("open"), true);
      document.body.click();
      assert.equal(tipBtn.classList.contains("open"), false);

      // 6) 版本分布超过 8 项汇总为「其他 (2 项)」，总数 11 台不丢失；GitHub 表展示其他资产 = 1
      const distText = document.getElementById("growth-dist-card").textContent;
      assert.match(distText, /共 11 台/);
      assert.match(distText, /其他 \(2 项\)/);
      const ghRowCells = Array.from(document.querySelectorAll("#growth-panel-github tbody tr td")).map((td) => td.textContent.trim());
      assert.equal(ghRowCells[4], "1");
      assert.equal(ghRowCells[5], "89");

      // 7) 设备清单未筛选时隐藏重复的筛选统计带
      assert.equal(document.getElementById("growth-filter-summary").style.display, "none");
    } finally {
      dom.window.close();
    }
  });
});

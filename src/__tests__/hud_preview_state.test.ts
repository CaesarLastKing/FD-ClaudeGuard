import { beforeEach, describe, expect, it } from "vitest";
import {
  resolveHudPreviewConfigPatch,
  resolveHudPreviewSnapshotPatch,
} from "@/components/hudPreviewState";

describe("hudPreviewState 预览态配置与 6 种快照状态契约单测", () => {
  const fixedNow = Date.parse("2026-12-19T12:00:00.000Z");

  beforeEach(() => {
    document.documentElement.setAttribute("data-theme", "dark");
  });

  it("resolveHudPreviewSnapshotPatch 完整覆盖 ok / high / danger / warn / max7d / hold 六种合法状态", () => {
    const okPatch = resolveHudPreviewSnapshotPatch("ok", fixedNow);
    expect(okPatch).toMatchObject({
      healthLevel: "ok",
      statusLabel: "守护正常",
      clashOnline: true,
      killSwitchActive: false,
      quotaFiveHourPct: 24,
      quotaSevenDayPct: 12,
    });
    expect(okPatch?.quotaFiveHourResetsAt).toBe(
      new Date(fixedNow + (2 * 60 + 18) * 60_000).toISOString()
    );
    expect(okPatch?.quotaSevenDayResetsAt).toBe(
      new Date(fixedNow + 4 * 86_400_000).toISOString()
    );

    const highPatch = resolveHudPreviewSnapshotPatch("high", fixedNow);
    expect(highPatch).toMatchObject({
      healthLevel: "ok",
      bgClaudeProcs: 2,
      quotaFiveHourPct: 86,
      quotaSevenDayPct: 68,
    });

    const dangerPatch = resolveHudPreviewSnapshotPatch("danger", fixedNow);
    expect(dangerPatch).toMatchObject({
      healthLevel: "danger",
      statusLabel: "已自动熔断",
      regionCode: "HK",
      killSwitchActive: true,
      latencyMs: null,
      unreadLogCritical: 2,
      liveFlowAnomalies: 3,
      quotaFiveHourPct: 92,
    });

    const warnPatch = resolveHudPreviewSnapshotPatch("warn", fixedNow);
    expect(warnPatch).toMatchObject({
      healthLevel: "warn",
      statusLabel: "2 项待办",
      mustPassed: 10,
      unreadLogWarnings: 1,
      liveFlowAnomalies: 1,
      bgClaudeProcs: 2,
    });

    const max7dPatch = resolveHudPreviewSnapshotPatch("max7d", fixedNow);
    expect(max7dPatch).toMatchObject({
      healthLevel: "ok",
      quotaFiveHourPct: null,
      quotaFiveHourResetsAt: null,
      quotaSevenDayPct: 34,
    });

    const holdPatch = resolveHudPreviewSnapshotPatch("hold", fixedNow);
    expect(holdPatch).toMatchObject({
      healthLevel: "ok",
      regionCode: "JP",
      killHoldActive: true,
      killHoldRemainingSecs: 45,
      killHoldBlockedCount: 1,
      killHoldTxLocked: false,
    });
  });

  it("resolveHudPreviewSnapshotPatch 对 null、空串与非法 state 参数一律返回 null", () => {
    for (const invalid of [null, "", "unknown", "OK", "critical", "__proto__", "constructor"]) {
      expect(resolveHudPreviewSnapshotPatch(invalid, fixedNow)).toBeNull();
    }
  });

  it("resolveHudPreviewConfigPatch 解析合法 URL 参数并忽略非法参数值", () => {
    const p1 = resolveHudPreviewConfigPatch(
      new URLSearchParams("theme=light&folded=1&docked=true&side=left")
    );
    expect(p1).toEqual({
      theme: "light",
      hudFolded: true,
      hudEdgeDocked: true,
      hudDockSide: "left",
    });
    expect(document.documentElement.getAttribute("data-theme")).toBe("light");

    // docked=1 且 side 非法时默认回退 right
    const p2 = resolveHudPreviewConfigPatch(
      new URLSearchParams("theme=dark&folded=false&docked=1&side=top")
    );
    expect(p2).toEqual({
      theme: "dark",
      hudFolded: false,
      hudEdgeDocked: true,
      hudDockSide: "right",
    });

    // 仅传 docked=0 或独立合法 side
    expect(resolveHudPreviewConfigPatch(new URLSearchParams("docked=0"))).toEqual({
      hudEdgeDocked: false,
    });
    expect(resolveHudPreviewConfigPatch(new URLSearchParams("side=right"))).toEqual({
      hudDockSide: "right",
    });

    // 完全非法参数返回空对象且不篡改 data-theme
    document.documentElement.setAttribute("data-theme", "dark");
    expect(
      resolveHudPreviewConfigPatch(
        new URLSearchParams("theme=neon&folded=maybe&docked=2&side=bottom")
      )
    ).toEqual({});
    expect(document.documentElement.getAttribute("data-theme")).toBe("dark");
  });
});

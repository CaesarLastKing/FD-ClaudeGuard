import type { AppConfig, GuardSnapshot } from "@/types/guard";

export function resolveHudPreviewConfigPatch(params: URLSearchParams): Partial<AppConfig> {
  const patch: Partial<AppConfig> = {};
  const themeParam = params.get("theme");
  if (themeParam === "light" || themeParam === "dark") {
    document.documentElement.setAttribute("data-theme", themeParam);
    patch.theme = themeParam;
  }
  const foldedParam = params.get("folded");
  if (foldedParam === "1" || foldedParam === "true") patch.hudFolded = true;
  else if (foldedParam === "0" || foldedParam === "false") patch.hudFolded = false;

  const dockedParam = params.get("docked");
  const sideParam = params.get("side");
  if (dockedParam === "1" || dockedParam === "true") {
    patch.hudEdgeDocked = true;
    patch.hudDockSide = sideParam === "left" ? "left" : "right";
  } else if (dockedParam === "0" || dockedParam === "false") {
    patch.hudEdgeDocked = false;
  } else if (sideParam === "left" || sideParam === "right") {
    patch.hudDockSide = sideParam;
  }
  return patch;
}

export function resolveHudPreviewSnapshotPatch(
  stateParam: string | null,
  nowMs = Date.now()
): Partial<GuardSnapshot> | null {
  const reset5hIso = new Date(nowMs + (2 * 60 + 18) * 60_000).toISOString();
  const reset7dIso = new Date(nowMs + 4 * 86_400_000).toISOString();
  const baseOk = {
    healthLevel: "ok" as const,
    statusLabel: "守护正常",
    currentNode: "US-LA-Static-01",
    regionCode: "US",
    exitIpMasked: "104.28.xx.xx",
    latencyMs: 42,
    latencyLabel: "42ms",
    mustPassed: 12,
    mustTotal: 12,
    clashOnline: true,
    killSwitchActive: false,
    nodeDown: false,
    unreadLogAnomalies: 0,
    activeFlowAnomalies: 0,
    bgClaudeProcs: 0,
    quotaFiveHourResetsAt: reset5hIso,
    quotaSevenDayResetsAt: reset7dIso,
  };
  if (stateParam === "ok") {
    return {
      ...baseOk,
      unreadLogCritical: 0,
      unreadLogWarnings: 0,
      liveFlowAnomalies: 0,
      quotaFiveHourPct: 24,
      quotaSevenDayPct: 12,
      quotaSourceLabel: "状态栏实时",
      quotaStampShort: "刚刚",
      quotaStampTooltip: "状态栏实时 · 刚刚同步",
    };
  }
  if (stateParam === "high") {
    return {
      ...baseOk,
      latencyMs: 48,
      latencyLabel: "48ms",
      bgClaudeProcs: 2,
      quotaFiveHourPct: 86,
      quotaSevenDayPct: 68,
      quotaSourceLabel: "桌面端缓存",
      quotaStampShort: "2分钟前",
      quotaStampTooltip: "桌面端缓存 · 2分钟前采样",
    };
  }
  if (stateParam === "danger") {
    return {
      ...baseOk,
      healthLevel: "danger",
      statusLabel: "已自动熔断",
      currentNode: "HK-Edge-03 · 禁区阻断",
      regionCode: "HK",
      exitIpMasked: "防火墙已锁死全部出站",
      latencyMs: null,
      latencyLabel: "已断流",
      mustPassed: 10,
      killSwitchActive: true,
      unreadLogAnomalies: 2,
      unreadLogCritical: 2,
      unreadLogWarnings: 0,
      activeFlowAnomalies: 3,
      liveFlowAnomalies: 3,
      quotaFiveHourPct: 92,
      quotaSevenDayPct: 74,
      quotaSourceLabel: "桌面端缓存",
      quotaStampShort: "3分钟前",
      quotaStampTooltip: "桌面端缓存 · 3分钟前采样",
    };
  }
  if (stateParam === "warn") {
    return {
      ...baseOk,
      healthLevel: "warn",
      statusLabel: "2 项待办",
      mustPassed: 10,
      unreadLogAnomalies: 1,
      unreadLogCritical: 0,
      unreadLogWarnings: 1,
      activeFlowAnomalies: 1,
      liveFlowAnomalies: 1,
      bgClaudeProcs: 2,
      quotaFiveHourPct: 38,
      quotaSevenDayPct: 26,
      quotaSourceLabel: "桌面端缓存",
      quotaStampShort: "5分钟前",
      quotaStampTooltip: "桌面端缓存 · 5分钟前采样",
    };
  }
  if (stateParam === "max7d") {
    return {
      ...baseOk,
      quotaFiveHourPct: null,
      quotaFiveHourResetsAt: null,
      quotaSevenDayPct: 34,
      quotaSourceLabel: "桌面端缓存",
      quotaStampShort: "刚刚",
      quotaStampTooltip: "桌面端缓存 · 刚刚采样（Max 无 5h 限制，仅展示 7d 窗口）",
    };
  }
  if (stateParam === "hold") {
    return {
      ...baseOk,
      currentNode: "JP-TYO-02",
      regionCode: "JP",
      exitIpMasked: "45.32.xx.xx",
      latencyMs: 36,
      latencyLabel: "36ms",
      killHoldActive: true,
      killHoldRemainingSecs: 45,
      killHoldBlockedCount: 1,
      killHoldTxLocked: false,
      quotaFiveHourPct: 35,
      quotaSevenDayPct: 18,
      quotaSourceLabel: "状态栏实时",
      quotaStampShort: "刚刚",
      quotaStampTooltip: "状态栏实时 · 刚刚同步",
    };
  }
  return null;
}

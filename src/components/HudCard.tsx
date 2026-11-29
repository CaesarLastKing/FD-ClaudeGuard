import { useCallback, useEffect, useLayoutEffect, useRef, useState } from "react";
import {
  ArrowLeftFromLine,
  ArrowRightToLine,
  ChevronDown,
  ChevronLeft,
  ChevronUp,
  Pin,
  X,
} from "lucide-react";
import { DEFAULT_CONFIG, FALLBACK_SNAPSHOT, ipc, isTauriRuntime } from "@/lib/ipc";
import {
  extractRegionCode,
  formatCleanNodeName,
  formatRegionGeoLabel,
  formatResetCountdown,
} from "@/lib/protocol";
import type { AppConfig, GuardSnapshot, NavTab } from "@/types/guard";

interface HudCardProps {
  initialConfig?: AppConfig;
  initialSnapshot?: GuardSnapshot;
  onGoConsole?: (focusFirstFail?: boolean, tab?: NavTab, subTab?: string | null) => void;
}

/**
 * 桌面悬浮状态窗（双形态：卡片 276×132px ↔ 纯圆玻璃球 106×106px）：
 * - 同心套环实时额度：常规账号「外环 7D 灰 + 内环 5h 蓝」，仅展示 5h 百分比与重置倒计时；Max 无 5h 自动切单外环 7D 蓝
 * - 卡片右侧：上「出口归属 + 信号条测速」柔卡 / 下「日志 · 流量 · 进程」3 颗独立微胶囊
 * - 圆形悬浮球：左「测速延迟 / ● 归属地」｜右「5h 或 7D 额度」，底部 3 颗微状态点；轻点回主界面，按住拖动位置
 * - 支持在悬浮窗或主界面「常规设置」中自由二选一（卡片 / 圆形）
 */
export function HudCard({ initialConfig, initialSnapshot, onGoConsole }: HudCardProps) {
  const [config, setConfig] = useState<AppConfig>(initialConfig ?? DEFAULT_CONFIG);
  const [snapshot, setSnapshot] = useState<GuardSnapshot>(initialSnapshot ?? FALLBACK_SNAPSHOT);
  const [dockedOpen, setDockedOpen] = useState(false);
  const [dragging, setDragging] = useState(false);
  const [shellPos, setShellPos] = useState<{ left: number | null; top: number }>({
    left: null,
    top: 64,
  });

  const cardRef = useRef<HTMLDivElement | null>(null);
  const shellRef = useRef<HTMLDivElement | null>(null);
  const dockCloseTimerRef = useRef<number | null>(null);
  const suppressClickTimerRef = useRef<number | null>(null);
  const lastReportedSizeRef = useRef<{ w: number; h: number; dpr: number } | null>(null);

  // 整卡任意位置拖拽状态（5px 防误触死区）
  const dragStateRef = useRef({
    pending: false,
    active: false,
    suppressClick: false,
    startX: 0,
    startY: 0,
    grabOffsetX: 0,
    grabOffsetY: 0,
  });

  const tauriMode = isTauriRuntime();

  // 非 Tauri 预览态支持 URL 参数切换主题/状态/迷你档/折叠胶囊
  useEffect(() => {
    if (tauriMode || initialSnapshot) return;
    const params = new URLSearchParams(window.location.search);
    const themeParam = params.get("theme");
    if (themeParam === "light" || themeParam === "dark") {
      document.documentElement.setAttribute("data-theme", themeParam);
      setConfig((c) => ({ ...c, theme: themeParam }));
    }
    const foldedParam = params.get("folded");
    if (foldedParam === "1" || foldedParam === "true") {
      setConfig((c) => ({ ...c, hudFolded: true }));
    } else if (foldedParam === "0" || foldedParam === "false") {
      setConfig((c) => ({ ...c, hudFolded: false }));
    }

    const stateParam = params.get("state");
    const reset5hIso = new Date(Date.now() + (2 * 60 + 18) * 60_000).toISOString();
    const reset7dIso = new Date(Date.now() + 4 * 86_400_000).toISOString();
    if (stateParam === "ok") {
      setSnapshot((s) => ({
        ...s,
        healthLevel: "ok",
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
        unreadLogCritical: 0,
        unreadLogWarnings: 0,
        activeFlowAnomalies: 0,
        liveFlowAnomalies: 0,
        bgClaudeProcs: 0,
        quotaFiveHourPct: 24,
        quotaFiveHourResetsAt: reset5hIso,
        quotaSevenDayPct: 12,
        quotaSevenDayResetsAt: reset7dIso,
        quotaSourceLabel: "状态栏实时",
        quotaStampShort: "刚刚",
        quotaStampTooltip: "状态栏实时 · 刚刚同步",
      }));
    } else if (stateParam === "high") {
      setSnapshot((s) => ({
        ...s,
        healthLevel: "ok",
        statusLabel: "守护正常",
        currentNode: "US-LA-Static-01",
        regionCode: "US",
        exitIpMasked: "104.28.xx.xx",
        latencyMs: 48,
        latencyLabel: "48ms",
        mustPassed: 12,
        mustTotal: 12,
        clashOnline: true,
        killSwitchActive: false,
        nodeDown: false,
        unreadLogAnomalies: 0,
        activeFlowAnomalies: 0,
        bgClaudeProcs: 2,
        quotaFiveHourPct: 86,
        quotaFiveHourResetsAt: reset5hIso,
        quotaSevenDayPct: 68,
        quotaSevenDayResetsAt: reset7dIso,
        quotaSourceLabel: "桌面端缓存",
        quotaStampShort: "2分钟前",
        quotaStampTooltip: "桌面端缓存 · 2分钟前采样",
      }));
    } else if (stateParam === "danger") {
      setSnapshot((s) => ({
        ...s,
        healthLevel: "danger",
        statusLabel: "已自动熔断",
        currentNode: "HK-Edge-03 · 禁区阻断",
        regionCode: "HK",
        exitIpMasked: "防火墙已锁死全部出站",
        latencyMs: null,
        latencyLabel: "已断流",
        mustPassed: 10,
        mustTotal: 12,
        clashOnline: true,
        killSwitchActive: true,
        nodeDown: false,
        unreadLogAnomalies: 2,
        unreadLogCritical: 2,
        unreadLogWarnings: 0,
        activeFlowAnomalies: 3,
        liveFlowAnomalies: 3,
        bgClaudeProcs: 0,
        quotaFiveHourPct: 92,
        quotaFiveHourResetsAt: reset5hIso,
        quotaSevenDayPct: 74,
        quotaSevenDayResetsAt: reset7dIso,
        quotaSourceLabel: "桌面端缓存",
        quotaStampShort: "3分钟前",
        quotaStampTooltip: "桌面端缓存 · 3分钟前采样",
      }));
    } else if (stateParam === "warn") {
      setSnapshot((s) => ({
        ...s,
        healthLevel: "warn",
        statusLabel: "2 项待办",
        currentNode: "US-LA-Static-01",
        regionCode: "US",
        exitIpMasked: "104.28.xx.xx",
        latencyMs: 42,
        latencyLabel: "42ms",
        mustPassed: 10,
        mustTotal: 12,
        clashOnline: true,
        killSwitchActive: false,
        nodeDown: false,
        unreadLogAnomalies: 1,
        unreadLogCritical: 0,
        unreadLogWarnings: 1,
        activeFlowAnomalies: 1,
        liveFlowAnomalies: 1,
        bgClaudeProcs: 2,
        quotaFiveHourPct: 38,
        quotaFiveHourResetsAt: reset5hIso,
        quotaSevenDayPct: 26,
        quotaSevenDayResetsAt: reset7dIso,
        quotaSourceLabel: "桌面端缓存",
        quotaStampShort: "5分钟前",
        quotaStampTooltip: "桌面端缓存 · 5分钟前采样",
      }));
    } else if (stateParam === "max7d") {
      setSnapshot((s) => ({
        ...s,
        healthLevel: "ok",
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
        quotaFiveHourPct: null,
        quotaFiveHourResetsAt: null,
        quotaSevenDayPct: 34,
        quotaSevenDayResetsAt: reset7dIso,
        quotaSourceLabel: "桌面端缓存",
        quotaStampShort: "刚刚",
        quotaStampTooltip: "桌面端缓存 · 刚刚采样（Max 无 5h 限制，仅展示 7d 窗口）",
      }));
    } else if (stateParam === "hold") {
      setSnapshot((s) => ({
        ...s,
        healthLevel: "ok",
        statusLabel: "守护正常",
        currentNode: "JP-TYO-02",
        regionCode: "JP",
        exitIpMasked: "45.32.xx.xx",
        latencyMs: 36,
        latencyLabel: "36ms",
        mustPassed: 12,
        mustTotal: 12,
        clashOnline: true,
        killSwitchActive: false,
        killHoldActive: true,
        killHoldRemainingSecs: 45,
        killHoldBlockedCount: 1,
        killHoldTxLocked: false,
        nodeDown: false,
        unreadLogAnomalies: 0,
        activeFlowAnomalies: 0,
        bgClaudeProcs: 0,
        quotaFiveHourPct: 35,
        quotaFiveHourResetsAt: reset5hIso,
        quotaSevenDayPct: 18,
        quotaSevenDayResetsAt: reset7dIso,
        quotaSourceLabel: "状态栏实时",
        quotaStampShort: "刚刚",
        quotaStampTooltip: "状态栏实时 · 刚刚同步",
      }));
    }
  }, [tauriMode, initialSnapshot]);

  // 动态贴合 Tauri 独立窗口物理尺寸（带尺寸去重与 32ms 防抖）
  useLayoutEffect(() => {
    if (!tauriMode) return;
    if (config.hudEdgeDocked && !dockedOpen) {
      lastReportedSizeRef.current = null;
      return;
    }
    const el = cardRef.current;
    if (!el) return;
    let debounceTimer: number | null = null;
    const syncSize = () => {
      const h = Math.ceil(el.offsetHeight);
      const w = Math.max(88, Math.ceil(el.offsetWidth));
      if (h > 30) {
        const dpr = typeof window !== "undefined" ? window.devicePixelRatio || 1 : 1;
        const prev = lastReportedSizeRef.current;
        if (prev && prev.w === w && prev.h === h && prev.dpr === dpr) {
          return;
        }
        lastReportedSizeRef.current = { w, h, dpr };
        void ipc.resizeHudHeight(h + 12, w + 12, dpr);
      }
    };
    const scheduleSync = () => {
      if (debounceTimer !== null) {
        window.clearTimeout(debounceTimer);
      }
      debounceTimer = window.setTimeout(syncSize, 32);
    };
    syncSize();
    const rafId = window.requestAnimationFrame(syncSize);
    let ro: ResizeObserver | null = null;
    if (typeof ResizeObserver !== "undefined") {
      ro = new ResizeObserver(scheduleSync);
      ro.observe(el);
    }
    return () => {
      window.cancelAnimationFrame(rafId);
      if (debounceTimer !== null) {
        window.clearTimeout(debounceTimer);
      }
      ro?.disconnect();
    };
  }, [tauriMode, config.hudFolded, config.hudEdgeDocked, dockedOpen]);

  useEffect(() => {
    let mounted = true;
    const params = !tauriMode ? new URLSearchParams(window.location.search) : null;
    const hasPreviewOverride = Boolean(
      params && (params.get("state") || params.get("theme") || params.get("size") || params.get("folded"))
    );
    const sync = async () => {
      try {
        const [cfg, snap] = await Promise.all([ipc.getConfig(), ipc.getSnapshot()]);
        if (!mounted) return;
        if (!hasPreviewOverride) {
          document.documentElement.setAttribute("data-theme", cfg.theme);
          try {
            window.localStorage?.setItem("fd-guard-theme", cfg.theme);
          } catch {
            // 忽略受限存储异常
          }
          setConfig(cfg);
          setSnapshot(snap);
        }
      } catch {
        // 忽略启动瞬态 IPC 异常
      }
    };
    if (!initialConfig && !hasPreviewOverride) {
      void sync();
    } else if (initialConfig) {
      document.documentElement.setAttribute("data-theme", initialConfig.theme);
    }

    const unsubs: Array<() => void> = [];
    const register = (p: Promise<() => void>) => {
      void p.then((fn) => {
        if (!mounted) {
          fn();
        } else {
          unsubs.push(fn);
        }
      });
    };
    register(
      ipc.listenSnapshot((snap) => {
        if (mounted) setSnapshot(snap);
      })
    );
    register(
      ipc.listenConfigChanged((cfg) => {
        if (!mounted) return;
        document.documentElement.setAttribute("data-theme", cfg.theme);
        try {
          window.localStorage?.setItem("fd-guard-theme", cfg.theme);
        } catch {
          // 忽略受限存储异常
        }
        setConfig(cfg);
      })
    );

    const onWindowFocusOrVisible = () => {
      if (!mounted || hasPreviewOverride) return;
      if (document.visibilityState === "visible") {
        void sync();
      }
    };
    window.addEventListener("focus", onWindowFocusOrVisible);
    document.addEventListener("visibilitychange", onWindowFocusOrVisible);

    return () => {
      mounted = false;
      window.removeEventListener("focus", onWindowFocusOrVisible);
      document.removeEventListener("visibilitychange", onWindowFocusOrVisible);
      unsubs.forEach((fn) => fn());
      if (dockCloseTimerRef.current !== null) {
        window.clearTimeout(dockCloseTimerRef.current);
      }
      if (suppressClickTimerRef.current !== null) {
        window.clearTimeout(suppressClickTimerRef.current);
      }
    };
  }, [initialConfig, tauriMode]);

  const clearDockTimer = useCallback(() => {
    if (dockCloseTimerRef.current !== null) {
      window.clearTimeout(dockCloseTimerRef.current);
      dockCloseTimerRef.current = null;
    }
  }, []);

  const handleTogglePin = async () => {
    const prev = config.hudPinned;
    const next = !prev;
    setConfig((c) => ({ ...c, hudPinned: next }));
    try {
      await ipc.setHudPinned(next);
    } catch {
      setConfig((c) => ({ ...c, hudPinned: prev }));
    }
  };

  const handleToggleFold = async () => {
    const prev = config.hudFolded;
    const next = !prev;
    setConfig((c) => ({ ...c, hudFolded: next }));
    try {
      await ipc.setHudFolded(next);
    } catch {
      setConfig((c) => ({ ...c, hudFolded: prev }));
    }
  };

  const handleToggleEdgeDock = useCallback(async () => {
    clearDockTimer();
    const prev = config.hudEdgeDocked;
    const next = !prev;
    lastReportedSizeRef.current = null;
    setShellPos((p) => ({ left: null, top: p.top }));
    setDockedOpen(false);
    setConfig((c) => ({ ...c, hudEdgeDocked: next }));
    try {
      await ipc.setHudEdgeDocked(next, false);
    } catch {
      setConfig((c) => ({ ...c, hudEdgeDocked: prev }));
    }
  }, [clearDockTimer, config.hudEdgeDocked]);

  const handleEdgeEnter = useCallback(() => {
    if (!config.hudEdgeDocked) return;
    clearDockTimer();
    setDockedOpen(true);
    if (tauriMode) {
      void ipc.setHudEdgeDocked(true, true);
    }
  }, [clearDockTimer, config.hudEdgeDocked, tauriMode]);

  const handleShellLeave = useCallback(() => {
    if (!config.hudEdgeDocked || dragStateRef.current.active) return;
    clearDockTimer();
    dockCloseTimerRef.current = window.setTimeout(() => {
      setDockedOpen(false);
      if (tauriMode) {
        void ipc.setHudEdgeDocked(true, false);
      }
    }, 220);
  }, [clearDockTimer, config.hudEdgeDocked, tauriMode]);

  const handleNavigate = useCallback(
    (tab: NavTab = "console", subTab: string | null = null, focusFirstFail = false) => {
      if (dragStateRef.current.suppressClick) return;
      if (onGoConsole) {
        onGoConsole(focusFirstFail, tab, subTab);
        return;
      }
      void ipc.showMainWindow({
        tab,
        subTab,
        focusItemId: focusFirstFail ? "__first_fail__" : null,
      });
    },
    [onGoConsole]
  );

  // 整卡任意位置拖拽（5px 防误触死区）
  useEffect(() => {
    const onMouseMove = (e: MouseEvent) => {
      const ds = dragStateRef.current;
      if (!ds.pending) return;

      if (!ds.active) {
        const dist = Math.hypot(e.clientX - ds.startX, e.clientY - ds.startY);
        if (dist < 5) return;
        ds.active = true;
        setDragging(true);

        if (config.hudEdgeDocked) {
          clearDockTimer();
          setDockedOpen(false);
          setConfig((c) => ({ ...c, hudEdgeDocked: false }));
          void ipc.setHudEdgeDocked(false, false);
        }

        if (tauriMode) {
          ds.pending = false;
          ds.active = false;
          ds.suppressClick = true;
          setDragging(false);
          if (suppressClickTimerRef.current !== null) {
            window.clearTimeout(suppressClickTimerRef.current);
            suppressClickTimerRef.current = null;
          }
          // Tauri 原生拖拽期间持续屏蔽后续幽灵 click，直至下一次 mousedown 或被 clickCapture 消费
          void ipc.startDraggingCurrentWindow();
          return;
        }
      }

      if (!tauriMode) {
        const cardW = cardRef.current?.offsetWidth || 318;
        const cardH = cardRef.current?.offsetHeight || 132;
        const maxLeft = Math.max(8, window.innerWidth - cardW - 8);
        const maxTop = Math.max(16, window.innerHeight - cardH - 16);
        const clampedLeft = Math.max(8, Math.min(maxLeft, e.clientX - ds.grabOffsetX));
        const clampedTop = Math.max(16, Math.min(maxTop, e.clientY - ds.grabOffsetY));
        setShellPos({ left: clampedLeft, top: clampedTop });
      }
    };

    const onMouseUp = () => {
      const ds = dragStateRef.current;
      if (!ds.pending) return;
      if (ds.active) {
        ds.suppressClick = true;
        if (suppressClickTimerRef.current !== null) {
          window.clearTimeout(suppressClickTimerRef.current);
        }
        suppressClickTimerRef.current = window.setTimeout(() => {
          ds.suppressClick = false;
          suppressClickTimerRef.current = null;
        }, 180);
      }
      ds.pending = false;
      ds.active = false;
      setDragging(false);
    };

    window.addEventListener("mousemove", onMouseMove);
    window.addEventListener("mouseup", onMouseUp);
    return () => {
      window.removeEventListener("mousemove", onMouseMove);
      window.removeEventListener("mouseup", onMouseUp);
    };
  }, [clearDockTimer, config.hudEdgeDocked, tauriMode]);

  const handleCardMouseDown = (e: React.MouseEvent<HTMLDivElement>) => {
    if (e.button !== 0) return;
    if ((e.target as HTMLElement).closest("button")) return;
    const rect = cardRef.current?.getBoundingClientRect();
    dragStateRef.current = {
      pending: true,
      active: false,
      suppressClick: false,
      startX: e.clientX,
      startY: e.clientY,
      grabOffsetX: rect ? e.clientX - rect.left : 0,
      grabOffsetY: rect ? e.clientY - rect.top : 0,
    };
  };

  const handleCardClickCapture = (e: React.MouseEvent<HTMLDivElement>) => {
    if (dragStateRef.current.suppressClick) {
      dragStateRef.current.suppressClick = false;
      e.stopPropagation();
      e.preventDefault();
    }
  };

  const isDanger = snapshot.killSwitchActive || snapshot.nodeDown;
  const mustFail = Math.max(0, snapshot.mustTotal - snapshot.mustPassed);
  const regionCode =
    snapshot.regionCode && snapshot.regionCode !== "GL"
      ? snapshot.regionCode
      : extractRegionCode(snapshot.currentNode);
  const geoLabel = snapshot.killSwitchActive
    ? "禁区阻断"
    : !snapshot.clashOnline
    ? "代理离线"
    : snapshot.nodeDown
    ? "节点不可用"
    : formatRegionGeoLabel(regionCode);

  const holdActive = Boolean(snapshot.killHoldActive);
  const holdSecs = snapshot.killHoldRemainingSecs ?? 0;
  const holdTx = Boolean(snapshot.killHoldTxLocked);

  const chipTone = isDanger ? "danger" : mustFail > 0 ? "warn" : holdActive ? "hold" : "ok";
  const chipText = snapshot.killSwitchActive
    ? "已自动熔断"
    : snapshot.nodeDown
    ? "节点不可用"
    : mustFail > 0
    ? `${mustFail} 项待办`
    : holdActive
    ? "防复活盯防"
    : "守护正常";

  const dotClass = isDanger
    ? "guard-dot danger"
    : mustFail > 0
    ? "guard-dot warn"
    : holdActive
    ? "guard-dot hold"
    : "guard-dot";

  const logTotalCount = snapshot.unreadLogAnomalies ?? 0;
  const hasExplicitSplit =
    snapshot.unreadLogCritical !== undefined || snapshot.unreadLogWarnings !== undefined;
  const logCritCount = hasExplicitSplit ? snapshot.unreadLogCritical ?? 0 : logTotalCount;
  const logWarnCount = hasExplicitSplit ? snapshot.unreadLogWarnings ?? 0 : 0;
  const logAnomCount = hasExplicitSplit ? logCritCount + logWarnCount : logTotalCount;
  const logTileLabel =
    logCritCount > 0 && logWarnCount > 0
      ? `风险 ${logWarnCount} · 异常 ${logCritCount}`
      : logCritCount > 0
      ? `异常 ${logCritCount}`
      : logWarnCount > 0
      ? `风险 ${logWarnCount}`
      : "正常";

  const flowAnomCount = snapshot.activeFlowAnomalies ?? 0;
  const liveFlowCount = snapshot.liveFlowAnomalies ?? 0;
  const hasNodeDrift =
    Boolean(snapshot.nodeDriftWarn) ||
    (!snapshot.nodeDown && flowAnomCount > 0 && liveFlowCount === 0);
  const flowRouteSubTab =
    snapshot.killSwitchActive || liveFlowCount > 0
      ? "traffic"
      : snapshot.nodeDown || hasNodeDrift
      ? "quality"
      : "traffic";

  const logTileTone = logCritCount > 0 ? "is-fail" : logWarnCount > 0 ? "is-warn" : "is-ok";
  const flowTileTone =
    snapshot.killSwitchActive || snapshot.nodeDown
      ? "is-fail"
      : !snapshot.clashOnline || liveFlowCount > 0 || hasNodeDrift
      ? "is-warn"
      : "is-ok";
  const procTileTone = holdActive ? "is-hold" : snapshot.bgClaudeProcs > 0 ? "is-warn" : "is-ok";

  const flowValueText = snapshot.killSwitchActive
    ? "已断流"
    : snapshot.nodeDown
    ? "异常"
    : liveFlowCount > 0
    ? `${liveFlowCount} 拦截`
    : hasNodeDrift
    ? "漂移"
    : "纯净";

  const procValueText = holdActive
    ? holdTx
      ? "事务盯防"
      : `盯防 ${holdSecs}s`
    : snapshot.bgClaudeProcs > 0
    ? `${snapshot.bgClaudeProcs} 存活`
    : "0 残留";

  // 5h / 7D 实时额度（F-12 零风控本地透传，支持常规 5h+7D 与无 5h 仅 7D 的 Max 账号）
  const q5Pct = snapshot.quotaFiveHourPct ?? null;
  const q7Pct = snapshot.quotaSevenDayPct ?? null;
  const isSevenDayOnly = q5Pct == null && q7Pct != null;
  const hasDualRings = !isSevenDayOnly && q7Pct != null;
  const q5Reset = formatResetCountdown(snapshot.quotaFiveHourResetsAt, true);
  const q7Reset = formatResetCountdown(snapshot.quotaSevenDayResetsAt, true);
  const quotaTooltip =
    snapshot.quotaStampTooltip ||
    "本机尚无额度缓存，登录 Claude 或开启状态栏桥接后自动同步（点击前往账户审计）";

  // 统一同心套环配色与几何参数：
  // - 常规 5h+7D：外环 = 7D（灰），内环 = 5h（蓝），中心只显示 5h 额度（不显示 7D 数值）
  // - Max 仅 7D：单外环 = 7D（蓝），无内环，中心显示 7D 额度
  const ringSize = 54;
  const ringOuterR = 23.5;
  const ringOuterStroke = hasDualRings ? 3.5 : 3.8;
  const ringInnerR = 18.2;
  const ringInnerStroke = 3.4;
  const ringOuterCirc = 2 * Math.PI * ringOuterR;
  const ringInnerCirc = 2 * Math.PI * ringInnerR;
  const calcDashOffset = (pct: number | null, circ = ringOuterCirc) => {
    if (pct == null) return circ;
    const clamped = Math.max(0, Math.min(100, pct));
    return circ * (1 - clamped / 100);
  };
  const pctRingColor = (pct: number | null, base: string) =>
    pct != null && pct >= 90
      ? "var(--bad-dot)"
      : pct != null && pct >= 80
      ? "var(--warning-dot)"
      : base;

  const primaryPct = isSevenDayOnly ? q7Pct : q5Pct;
  const primaryColor = pctRingColor(primaryPct, "var(--hud-ring-primary)");
  const sevenDayOuterColor = pctRingColor(
    q7Pct,
    hasDualRings ? "var(--hud-ring-soft)" : "var(--hud-ring-primary)"
  );
  // 双环时外环画 7D（灰）、内环画 5h（蓝）；单环时外环画主指标（蓝）
  const outerRingPct = hasDualRings ? q7Pct : primaryPct;
  const outerRingColor = hasDualRings ? sevenDayOuterColor : primaryColor;
  const innerRingPct = hasDualRings ? q5Pct : null;
  const innerRingColor = primaryColor;

  // 纯圆折叠玻璃球（106×106）几何参数（与卡片保持完全一致的内外环语义）
  const orbPrimaryTag = isSevenDayOnly ? "7D" : q5Pct != null ? "5h" : "额度";
  const orbOuterCirc = 2 * Math.PI * 46.5;
  const orbInnerCirc = 2 * Math.PI * 39.8;
  const orbLatMatch = !isDanger && snapshot.clashOnline
    ? snapshot.latencyLabel.trim().match(/^(\d+)\s*(ms)$/i)
    : null;
  const orbLatencyNum = orbLatMatch ? orbLatMatch[1] : "—";
  const orbLatencyUnit = orbLatMatch ? orbLatMatch[2].toLowerCase() : "";

  const showAlertBar = isDanger || mustFail > 0 || logAnomCount > 0;
  const logOnlyFocus = !isDanger && mustFail === 0 && logAnomCount > 0;
  const ctaText = snapshot.killSwitchActive
    ? "防火墙已锁死出站 · 前往应急处理"
    : snapshot.nodeDown
    ? "当前节点不可用 · 前往更换节点"
    : mustFail > 0
    ? `${mustFail} 项启动体检待办 · 前往处理`
    : `检出日志提醒（${logTileLabel}）· 查看`;
  const ctaTargetTab: NavTab = snapshot.nodeDown
    ? "nodes"
    : logOnlyFocus
    ? "audit"
    : "console";

  const isDockedCollapsed = config.hudEdgeDocked && !dockedOpen;

  if (tauriMode && isDockedCollapsed) {
    return (
      <div
        data-testid="hud-shell"
        className="hud-shell docked"
        style={{ position: "fixed", inset: 0, width: 20, height: 84, right: 0, top: 0 }}
        onMouseEnter={handleEdgeEnter}
      >
        <div
          data-testid="edge-tab"
          className={`edge-tab ${isDanger ? "danger" : ""}`}
          title="鼠标悬浮展开 FD Claude Guard"
          style={{ display: "flex" }}
        >
          <span className={dotClass} />
          <span className="edge-grip" />
          <ChevronLeft size={10} strokeWidth={2} className="edge-chev" />
        </div>
        <style>{HUD_STYLES}</style>
      </div>
    );
  }

  const cardLogicalWidth = config.hudFolded ? 106 : 276;
  const shellClassName = [
    "hud-shell",
    !config.hudPinned ? "unpinned" : "",
    !tauriMode && config.hudEdgeDocked ? "docked" : "",
    !tauriMode && config.hudEdgeDocked && dockedOpen ? "docked-open" : "",
  ]
    .filter(Boolean)
    .join(" ");

  const shellStyle: React.CSSProperties = tauriMode
    ? {
        position: "relative",
        width: "100%",
        height: "100%",
        padding: 6,
      }
    : config.hudEdgeDocked
    ? {
        position: "fixed",
        top: shellPos.top,
        right: 0,
        left: "auto",
        width: dockedOpen ? cardLogicalWidth + 16 : 20,
      }
    : shellPos.left !== null
    ? {
        position: "fixed",
        top: shellPos.top,
        left: shellPos.left,
        right: "auto",
        width: cardLogicalWidth,
      }
    : {
        position: "fixed",
        top: shellPos.top,
        right: 16,
        left: "auto",
        width: cardLogicalWidth,
      };

  const renderHoverControls = () => (
    <div className="hud-ctrls">
      <button
        type="button"
        data-testid="hud-btn-fold"
        aria-label={config.hudFolded ? "切换为卡片悬浮窗" : "切换为圆形悬浮球"}
        aria-pressed={config.hudFolded}
        title={config.hudFolded ? "切换为卡片悬浮窗" : "切换为圆形悬浮球"}
        onClick={() => void handleToggleFold()}
        className={`h-btn ${config.hudFolded ? "is-folded" : ""}`}
      >
        {config.hudFolded ? <ChevronDown size={12} strokeWidth={1.85} /> : <ChevronUp size={12} strokeWidth={1.85} />}
      </button>
      <button
        type="button"
        data-testid="hud-btn-edge"
        aria-label={config.hudEdgeDocked ? "取消贴边自动隐藏" : "靠右贴边自动隐藏"}
        aria-pressed={config.hudEdgeDocked}
        title={config.hudEdgeDocked ? "已贴边（点击恢复固定）" : "靠右贴边自动隐藏"}
        onClick={() => void handleToggleEdgeDock()}
        className={`h-btn ${config.hudEdgeDocked ? "is-active" : ""}`}
      >
        {config.hudEdgeDocked ? (
          <ArrowLeftFromLine size={11.5} strokeWidth={1.75} />
        ) : (
          <ArrowRightToLine size={11.5} strokeWidth={1.75} />
        )}
      </button>
      <button
        type="button"
        data-testid="hud-btn-pin"
        aria-label={config.hudPinned ? "取消固定置顶" : "固定置顶"}
        aria-pressed={config.hudPinned}
        title={config.hudPinned ? "已固定置顶（点击取消）" : "点击固定置顶"}
        onClick={() => void handleTogglePin()}
        className={`h-btn ${config.hudPinned ? "is-active" : ""}`}
      >
        <Pin size={11} strokeWidth={1.75} fill={config.hudPinned ? "currentColor" : "none"} />
      </button>
      <button
        type="button"
        data-testid="hud-btn-close"
        aria-label="隐藏到托盘"
        title="隐藏到托盘"
        onClick={() => {
          setConfig((c) => ({ ...c, showHud: false }));
          void ipc.toggleHudWindow(false);
        }}
        className="h-btn close"
      >
        <X size={11.5} strokeWidth={1.85} />
      </button>
    </div>
  );

  return (
    <div
      ref={shellRef}
      data-testid="hud-shell"
      className={shellClassName}
      style={shellStyle}
      onMouseEnter={config.hudEdgeDocked && dockedOpen ? clearDockTimer : undefined}
      onMouseLeave={handleShellLeave}
    >
      {!tauriMode && (
        <div
          data-testid="edge-tab"
          className={`edge-tab ${isDanger ? "danger" : ""}`}
          title="鼠标悬浮展开 FD Claude Guard"
          onMouseEnter={handleEdgeEnter}
        >
          <span className={dotClass} />
          <span className="edge-grip" />
          <ChevronLeft size={10} strokeWidth={2} className="edge-chev" />
        </div>
      )}

      {/* 悬浮窗本体：双形态「卡片 276×132px ↔ 纯圆玻璃球 106×106px」 */}
      <div
        ref={cardRef}
        data-testid="hud-card"
        className={`hud-v3 tabular ${isDanger ? "danger" : ""} ${
          config.hudFolded ? "is-folded" : ""
        } ${dragging ? "is-dragging" : ""}`}
        onMouseDown={handleCardMouseDown}
        onClickCapture={handleCardClickCapture}
      >
        {config.hudFolded ? (
          /* ===================== 形态 1：106×106 纯圆左右分列玻璃悬浮球（外环 7D 灰 + 内环 5h 蓝；Max 单外环 7D 蓝） ===================== */
          <div
            className="hud-orb"
            data-testid="hud-header"
            title={`${quotaTooltip} · 出口：${geoLabel}（${snapshot.latencyLabel}）· 轻点打开主界面 · 按住拖动位置`}
            onClick={(e) => {
              if ((e.target as HTMLElement).closest("button")) return;
              handleNavigate("console", null, false);
            }}
          >
            <svg className="orb-svg" width={106} height={106} viewBox="0 0 106 106" aria-hidden="true">
              {/* 外环：双环时画 7D（灰）；Max 仅 7D 单环时画 7D（蓝） */}
              <circle
                className={hasDualRings ? "ring-bg-soft" : "ring-bg"}
                cx={53}
                cy={53}
                r={46.5}
                fill="none"
                strokeWidth={hasDualRings ? 3.8 : 4.2}
              />
              {outerRingPct != null && (
                <circle
                  className="ring-fg"
                  cx={53}
                  cy={53}
                  r={46.5}
                  fill="none"
                  stroke={outerRingColor}
                  strokeWidth={hasDualRings ? 3.8 : 4.2}
                  strokeLinecap="round"
                  strokeDasharray={orbOuterCirc.toFixed(2)}
                  strokeDashoffset={calcDashOffset(outerRingPct, orbOuterCirc).toFixed(2)}
                />
              )}
              {/* 内环：仅双环模式下绘制 5h（蓝），Max 无 5h 账号自动隐藏保持干净单环 */}
              {hasDualRings && (
                <>
                  <circle
                    className="ring-bg"
                    cx={53}
                    cy={53}
                    r={39.8}
                    fill="none"
                    strokeWidth={3.6}
                  />
                  {innerRingPct != null && (
                    <circle
                      className="ring-fg"
                      cx={53}
                      cy={53}
                      r={39.8}
                      fill="none"
                      stroke={innerRingColor}
                      strokeWidth={3.6}
                      strokeLinecap="round"
                      strokeDasharray={orbInnerCirc.toFixed(2)}
                      strokeDashoffset={calcDashOffset(innerRingPct, orbInnerCirc).toFixed(2)}
                    />
                  )}
                </>
              )}
            </svg>

            <div className="orb-center">
              <div className="orb-split">
                {/* 左列：上延迟（如 42ms），下中文归属（● 美国）去重不重复显示 US */}
                <div className="orb-col" data-testid="hud-node-hero">
                  <span className={`orb-lat-val ${isDanger || !snapshot.clashOnline ? "danger" : ""}`}>
                    {orbLatencyNum}
                    {orbLatencyUnit && <span className="orb-lat-unit">{orbLatencyUnit}</span>}
                  </span>
                  <span className="orb-sub-geo">
                    <span className={dotClass} />
                    <span className="orb-geo-name">{geoLabel}</span>
                  </span>
                </div>

                <span className="orb-sep" aria-hidden="true" />

                {/* 右列：仅显示 5h 额度（Max 无 5h 自动显示 7D 额度，不显示 7D 数值于双环模式） */}
                <div className="orb-col" data-testid="hud-quota">
                  <span className="orb-pct">
                    {primaryPct != null ? (
                      <>
                        {primaryPct}
                        <span className="orb-pct-sym">%</span>
                      </>
                    ) : (
                      "—"
                    )}
                  </span>
                  <span
                    className="orb-win-tag"
                    style={{
                      color:
                        primaryPct != null && primaryPct >= 80
                          ? primaryPct >= 90
                            ? "var(--bad-fg)"
                            : "var(--warning-fg)"
                          : primaryPct != null
                          ? "var(--primary)"
                          : "var(--text-3)",
                    }}
                  >
                    {orbPrimaryTag}
                  </span>
                </div>
              </div>
            </div>

            {/* 底部独立下沉的 3 颗微状态点（日志 / 流量 / 进程），间距拉开；悬停时平滑让位给展开微按钮 */}
            <div
              className="orb-dots"
              data-testid="hud-metrics"
              title={`日志${logTileLabel} · 流量${flowValueText} · 进程${procValueText}`}
            >
              <span data-testid="hud-tile-log" className={`orb-mini-dot ${logTileTone}`} />
              <span data-testid="hud-tile-flow" className={`orb-mini-dot ${flowTileTone}`} />
              <span data-testid="hud-tile-proc" className={`orb-mini-dot ${procTileTone}`} />
            </div>

            {/* 悬停在玻璃球下方时淡入极简切换微按钮（阻止冒泡，不触发打开主界面） */}
            <button
              type="button"
              data-testid="hud-btn-fold"
              aria-label="切换为卡片悬浮窗"
              aria-pressed={true}
              title="切换为卡片悬浮窗"
              onClick={(e) => {
                e.stopPropagation();
                void handleToggleFold();
              }}
              className="orb-expand-btn"
            >
              <ChevronDown size={11} strokeWidth={2} />
            </button>
          </div>
        ) : (
          /* ===================== 形态 2：276×132 同心套环卡片悬浮窗 ===================== */
          <>
            <div
              className="hud-hd"
              data-testid="hud-header"
              onDoubleClick={(e) => {
                if ((e.target as HTMLElement).closest("button")) return;
                void handleToggleFold();
              }}
            >
              <div
                className="hud-brand"
                title="点击打开 FD Claude Guard 控制台 · 双击切换为圆形悬浮球"
                onClick={() => handleNavigate("console", null, false)}
              >
                <img
                  src="/app-icon.png"
                  alt="FD Claude Guard"
                  data-testid="hud-app-icon"
                  width={15}
                  height={15}
                  className="hud-app-img"
                />
                <span className="hud-brand-name">FD Guard</span>
              </div>

              <div className="hud-hd-right">
                <span className={`hud-status-pill ${chipTone}`}>
                  <span className={dotClass} />
                  <span>{chipText}</span>
                </span>
                {renderHoverControls()}
              </div>
            </div>

            <div className="hud-grid">
              {/* 左侧：同心套环实时额度（外环 7D 灰 + 内环 5h 蓝，中心仅显示 5h 额度；Max 无 5h 单外环 7D 蓝） */}
              <div
                className="hud-rings-card"
                data-testid="hud-quota"
                title={quotaTooltip}
                onClick={() => handleNavigate("audit", "audit", false)}
              >
                <div className="ring-box">
                  <div className="ring-wrap" style={{ width: ringSize, height: ringSize }}>
                    <svg width={ringSize} height={ringSize} viewBox={`0 0 ${ringSize} ${ringSize}`}>
                      {/* 外环：双环画 7D（灰），单环画主指标（蓝） */}
                      <circle
                        className={hasDualRings ? "ring-bg-soft" : "ring-bg"}
                        cx={ringSize / 2}
                        cy={ringSize / 2}
                        r={ringOuterR}
                        fill="none"
                        strokeWidth={ringOuterStroke}
                      />
                      {outerRingPct != null && (
                        <circle
                          className="ring-fg"
                          cx={ringSize / 2}
                          cy={ringSize / 2}
                          r={ringOuterR}
                          fill="none"
                          stroke={outerRingColor}
                          strokeWidth={ringOuterStroke}
                          strokeLinecap="round"
                          strokeDasharray={ringOuterCirc.toFixed(2)}
                          strokeDashoffset={calcDashOffset(outerRingPct, ringOuterCirc).toFixed(2)}
                        />
                      )}
                      {/* 内环：仅双环模式下绘制 5h（蓝） */}
                      {hasDualRings && (
                        <>
                          <circle
                            className="ring-bg"
                            cx={ringSize / 2}
                            cy={ringSize / 2}
                            r={ringInnerR}
                            fill="none"
                            strokeWidth={ringInnerStroke}
                          />
                          {innerRingPct != null && (
                            <circle
                              className="ring-fg"
                              cx={ringSize / 2}
                              cy={ringSize / 2}
                              r={ringInnerR}
                              fill="none"
                              stroke={innerRingColor}
                              strokeWidth={ringInnerStroke}
                              strokeLinecap="round"
                              strokeDasharray={ringInnerCirc.toFixed(2)}
                              strokeDashoffset={calcDashOffset(innerRingPct, ringInnerCirc).toFixed(2)}
                            />
                          )}
                        </>
                      )}
                    </svg>
                    <span className="ring-val">{primaryPct != null ? `${primaryPct}%` : "—"}</span>
                  </div>

                  {hasDualRings ? (
                    <span className="ring-legend">
                      <span className="ring-leg-item is-primary">
                        <i className="ring-dot" style={{ background: innerRingColor }} />
                        <b className="ring-leg-key">5h</b>
                        {q5Reset && <span className="ring-leg-reset">{q5Reset}</span>}
                      </span>
                      <span className="ring-leg-item is-soft">
                        <i className="ring-dot" style={{ background: outerRingColor }} />
                        <span>7D</span>
                      </span>
                    </span>
                  ) : (
                    <span className="ring-legend">
                      <span className="ring-leg-item is-primary">
                        <i className="ring-dot" style={{ background: primaryColor }} />
                        <b className="ring-leg-key">{isSevenDayOnly ? "7D" : "5h"}</b>
                        {(isSevenDayOnly ? q7Reset : q5Reset) && (
                          <span className="ring-leg-reset">{isSevenDayOnly ? q7Reset : q5Reset}</span>
                        )}
                      </span>
                    </span>
                  )}
                </div>
              </div>

              {/* 右侧：上「出口归属 + 测速」，下「3 颗独立圆润微胶囊」 */}
              <div className="hud-r-col">
                <div
                  className="hud-geo-card"
                  data-testid="hud-node-hero"
                  title={`节点：${formatCleanNodeName(snapshot.currentNode)} · ${snapshot.exitIpMasked}（点击前往节点流量）`}
                  onClick={() => handleNavigate("nodes", "quality", false)}
                >
                  <div className="geo-l">
                    <span
                      data-testid="hud-region-badge"
                      className={`geo-code ${isDanger ? "is-fail" : ""}`}
                    >
                      {regionCode}
                    </span>
                    <span className="geo-name">{geoLabel}</span>
                  </div>
                  <span className={`geo-lat ${isDanger || !snapshot.clashOnline ? "is-fail" : ""}`}>
                    <span className={`sig-bars ${isDanger || !snapshot.clashOnline ? "is-fail" : ""}`}>
                      <i />
                      <i />
                      <i />
                    </span>
                    <span>{snapshot.latencyLabel}</span>
                  </span>
                </div>

                <div className="hud-pills" data-testid="hud-metrics">
                  <div
                    data-testid="hud-tile-log"
                    className={`hud-pill ${logTileTone}`}
                    title={
                      logAnomCount > 0
                        ? `点击前往账户审计 → 实时日志（风险 ${logWarnCount} · 异常 ${logCritCount}）`
                        : "点击前往账户审计 → 实时日志"
                    }
                    onClick={() => handleNavigate("audit", "logs", false)}
                  >
                    <span className="pill-k">
                      <span
                        className={`guard-dot ${
                          logCritCount > 0 ? "danger" : logWarnCount > 0 ? "warn" : ""
                        }`}
                      />
                      <span>日志</span>
                    </span>
                    <span className="pill-v">{logTileLabel}</span>
                  </div>

                  <div
                    data-testid="hud-tile-flow"
                    className={`hud-pill ${flowTileTone}`}
                    title={
                      snapshot.killSwitchActive
                        ? "已触发熔断断流 · 点击查看实时流量监控"
                        : liveFlowCount > 0
                        ? "检测到实时异常连接拦截 · 点击前往实时流量监控"
                        : snapshot.nodeDown || hasNodeDrift
                        ? "当前节点存在不可用或漂移风险 · 点击前往节点质量与容灾"
                        : "点击前往实时流量监控"
                    }
                    onClick={() => handleNavigate("nodes", flowRouteSubTab, false)}
                  >
                    <span className="pill-k">
                      <span
                        className={`guard-dot ${
                          snapshot.killSwitchActive || snapshot.nodeDown
                            ? "danger"
                            : liveFlowCount > 0 || hasNodeDrift
                            ? "warn"
                            : ""
                        }`}
                      />
                      <span>流量</span>
                    </span>
                    <span className="pill-v">{flowValueText}</span>
                  </div>

                  <div
                    data-testid="hud-tile-proc"
                    className={`hud-pill ${procTileTone}`}
                    title={
                      holdActive
                        ? `Kill-Hold 防复活持续盯防中（已拦 ${snapshot.killHoldBlockedCount ?? 0} 次）`
                        : "点击前往系统设置 → 清理恢复"
                    }
                    onClick={() => handleNavigate("maintain", null, false)}
                  >
                    <span className="pill-k">
                      <span
                        className={`guard-dot ${
                          holdActive ? "hold" : snapshot.bgClaudeProcs > 0 ? "warn" : ""
                        }`}
                      />
                      <span>进程</span>
                    </span>
                    <span className="pill-v">{procValueText}</span>
                  </div>
                </div>
              </div>
            </div>

            {/* 仅在待办 / 异常 / 熔断时按需浮现的 1 行紧凑行动条（全绿常态完全隐藏） */}
            {showAlertBar && (
              <button
                type="button"
                data-testid="hud-cta"
                className={`hud-alert-cta ${isDanger ? "is-danger" : "is-warn"}`}
                onClick={() =>
                  handleNavigate(
                    ctaTargetTab,
                    logOnlyFocus ? "logs" : null,
                    ctaTargetTab === "console" && (mustFail > 0 || isDanger)
                  )
                }
              >
                <span className="hud-alert-msg">{ctaText}</span>
                <span style={{ flexShrink: 0 }}>→</span>
              </button>
            )}
          </>
        )}
      </div>

      <style>{HUD_STYLES}</style>
    </div>
  );
}

const HUD_STYLES = `
  :root, [data-theme="dark"] {
    --hud-surface: linear-gradient(180deg, rgba(28, 30, 38, 0.96) 0%, rgba(20, 21, 27, 0.98) 100%);
    --hud-outer-border: rgba(255, 255, 255, 0.095);
    --hud-outer-shadow: 0 22px 48px -10px rgba(0, 0, 0, 0.66), 0 1px 0 rgba(255, 255, 255, 0.07) inset;
    --hud-sub-bg: rgba(255, 255, 255, 0.036);
    --hud-sub-hover: rgba(255, 255, 255, 0.072);
    --hud-sub-border: rgba(255, 255, 255, 0.068);
    --hud-quota-bg: rgba(255, 255, 255, 0.036);
    --hud-quota-border: rgba(255, 255, 255, 0.068);
    --hud-ring-track: rgba(255, 255, 255, 0.085);
    --hud-ring-primary: #4b9eff;
    --hud-ring-soft: #8592a6;
    --hud-ctrl-bg: rgba(255, 255, 255, 0.07);
    --hud-ctrl-hover: rgba(255, 255, 255, 0.14);
  }
  [data-theme="light"] {
    --hud-surface: rgba(255, 255, 255, 0.94);
    --hud-outer-border: rgba(255, 255, 255, 0.88);
    --hud-outer-shadow: 0 0 0 1px rgba(15, 23, 42, 0.075), 0 20px 44px -10px rgba(15, 23, 42, 0.15), 0 4px 12px -2px rgba(15, 23, 42, 0.05);
    --hud-sub-bg: #f6f8fb;
    --hud-sub-hover: #eef2f8;
    --hud-sub-border: rgba(15, 23, 42, 0.058);
    --hud-quota-bg: linear-gradient(160deg, #f6f9ff 0%, #f3f6fb 100%);
    --hud-quota-border: rgba(37, 99, 235, 0.088);
    --hud-ring-track: rgba(15, 23, 42, 0.072);
    --hud-ring-primary: #2563eb;
    --hud-ring-soft: #64748b;
    --hud-ctrl-bg: rgba(15, 23, 42, 0.055);
    --hud-ctrl-hover: rgba(15, 23, 42, 0.11);
  }

  .hud-shell {
    z-index: 80;
    transition: opacity 0.16s var(--ease);
  }
  .hud-shell.unpinned { opacity: 0.9; }
  .hud-shell.docked {
    width: 20px;
    height: 84px;
    pointer-events: none;
  }
  .hud-shell.docked.docked-open {
    height: auto;
    pointer-events: auto;
  }

  .edge-tab {
    display: none;
    position: absolute;
    right: 0;
    top: 0;
    width: 20px;
    height: 84px;
    border-radius: 10px 0 0 10px;
    background: var(--hud-surface);
    backdrop-filter: blur(20px) saturate(160%);
    border: 1px solid var(--border-strong);
    border-right: none;
    box-shadow: -4px 6px 20px rgba(0, 0, 0, 0.28);
    flex-direction: column;
    align-items: center;
    justify-content: center;
    gap: 8px;
    cursor: pointer;
    pointer-events: auto;
    transition: opacity 0.15s var(--ease), border-color 0.16s;
  }
  .edge-tab:hover { border-color: var(--text-3); }
  .edge-tab.danger { border-color: var(--bad-border); }
  .edge-grip { width: 2px; height: 22px; border-radius: 99px; background: var(--text-3); opacity: 0.45; }
  .edge-chev { color: var(--text-3); opacity: 0.65; }
  .hud-shell.docked .edge-tab { display: flex; }
  .hud-shell.docked .hud-v3 {
    position: absolute;
    right: 16px;
    top: 0;
    opacity: 0;
    pointer-events: none;
    transform: translateX(6px);
  }
  .hud-shell.docked.docked-open .edge-tab { opacity: 0; pointer-events: none; }
  .hud-shell.docked.docked-open .hud-v3 { opacity: 1; pointer-events: auto; transform: translateX(0); }

  /* 本体外壳：卡片 276px ↔ 圆形 106px */
  .hud-v3 {
    width: 276px;
    padding: 9px 10px 10px;
    background: var(--hud-surface);
    backdrop-filter: blur(24px) saturate(180%);
    border-radius: 16px;
    border: 1px solid var(--hud-outer-border);
    box-shadow: var(--hud-outer-shadow);
    display: flex;
    flex-direction: column;
    gap: 8px;
    color: var(--text-1);
    cursor: grab;
    transition: transform 0.18s var(--ease), opacity 0.16s, border-color 0.2s, width 0.18s var(--ease);
  }
  .hud-v3.is-folded {
    width: 106px;
    height: 106px;
    padding: 0;
    border-radius: 50%;
    gap: 0;
  }
  .hud-v3.danger {
    border-color: var(--bad-border);
  }
  .hud-v3.is-dragging { cursor: grabbing !important; transition: none !important; }
  .hud-v3.is-dragging * { cursor: grabbing !important; }

  .hud-app-img {
    border-radius: 4px;
    display: block;
    flex-shrink: 0;
  }

  /* 展开态顶栏 + Hover-Reveal 隐形窗控 */
  .hud-hd {
    height: 21px;
    padding: 0 2px;
    display: flex;
    align-items: center;
    justify-content: space-between;
    position: relative;
  }
  .hud-brand {
    display: flex;
    align-items: center;
    gap: 6px;
    cursor: pointer;
    min-width: 0;
  }
  .hud-brand-name {
    font-size: 11.5px;
    font-weight: 500;
    color: var(--text-strong);
    letter-spacing: -0.01em;
    white-space: nowrap;
  }
  .hud-hd-right {
    position: relative;
    height: 21px;
    display: flex;
    align-items: center;
    justify-content: flex-end;
  }
  .hud-status-pill {
    height: 19px;
    padding: 0 7.5px;
    border-radius: 99px;
    font-size: 10px;
    font-weight: 500;
    display: inline-flex;
    align-items: center;
    gap: 4.5px;
    white-space: nowrap;
    background: var(--ok-bg);
    border: 1px solid var(--ok-border);
    color: var(--ok-fg);
    transition: opacity 150ms var(--ease), transform 150ms var(--ease);
  }
  .hud-status-pill.warn {
    background: var(--warning-soft);
    border-color: var(--warning-border);
    color: var(--warning-fg);
  }
  .hud-status-pill.danger {
    background: var(--bad-bg);
    border-color: var(--bad-border);
    color: var(--bad-fg);
  }
  .hud-status-pill.hold {
    background: var(--primary-soft);
    border-color: var(--primary-border);
    color: var(--primary);
  }

  .hud-ctrls {
    position: absolute;
    right: 0;
    top: 50%;
    transform: translateY(-50%) translateX(4px);
    opacity: 0;
    pointer-events: none;
    display: flex;
    align-items: center;
    gap: 3px;
    transition: opacity 150ms var(--ease), transform 150ms var(--ease);
  }
  .hud-v3:hover .hud-status-pill,
  .hud-v3:focus-within .hud-status-pill {
    opacity: 0;
    transform: translateX(-4px);
    pointer-events: none;
  }
  .hud-v3:hover .hud-ctrls,
  .hud-v3:focus-within .hud-ctrls {
    opacity: 1;
    transform: translateY(-50%) translateX(0);
    pointer-events: auto;
  }

  .h-btn {
    width: 20px;
    height: 20px;
    border-radius: 6px;
    border: none;
    background: var(--hud-ctrl-bg);
    color: var(--text-2);
    display: grid;
    place-items: center;
    cursor: pointer;
    transition: background-color 140ms var(--ease), color 140ms var(--ease);
  }
  .h-btn:hover { background: var(--hud-ctrl-hover); color: var(--text-strong); }
  .h-btn.is-active { color: var(--text-strong); }
  .h-btn.close:hover { background: var(--bad-bg); color: var(--bad-fg); }

  /* 左右主体：左侧 96px 同心套环，右侧自适应展示归属测速与三胶囊 */
  .hud-grid {
    display: grid;
    grid-template-columns: 96px minmax(0, 1fr);
    gap: 8px;
    align-items: stretch;
  }

  /* 左侧：同心套环额度 */
  .hud-rings-card {
    background: var(--hud-quota-bg);
    border: 1px solid var(--hud-quota-border);
    border-radius: 11px;
    padding: 7px 5px 6px;
    display: flex;
    align-items: center;
    justify-content: center;
    cursor: pointer;
    transition: background-color 140ms var(--ease);
  }
  .hud-rings-card:hover { background: var(--hud-sub-hover); }
  .ring-box {
    display: flex;
    flex-direction: column;
    align-items: center;
    gap: 5px;
    min-width: 0;
  }
  .ring-wrap {
    position: relative;
    display: grid;
    place-items: center;
  }
  .ring-wrap svg { transform: rotate(-90deg); display: block; }
  .ring-bg { stroke: var(--hud-ring-track); }
  .ring-fg { transition: stroke-dashoffset 280ms var(--ease), stroke 200ms var(--ease); }
  .ring-val {
    position: absolute;
    font-size: 11.5px;
    font-weight: 500;
    color: var(--text-strong);
    letter-spacing: -0.02em;
  }
  .ring-legend {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    gap: 5px;
    font-size: 8.5px;
    color: var(--text-3);
    line-height: 1;
    letter-spacing: -0.02em;
    white-space: nowrap;
  }
  .ring-leg-item {
    display: inline-flex;
    align-items: center;
    gap: 2px;
  }
  .ring-leg-key {
    font-weight: 500;
    color: var(--primary);
  }
  .ring-leg-reset {
    color: var(--text-2);
    margin-left: 1px;
  }
  .ring-leg-item.is-soft {
    color: var(--text-3);
  }
  .ring-dot {
    width: 4px;
    height: 4px;
    border-radius: 50%;
    display: inline-block;
    flex-shrink: 0;
  }

  /* 右侧：上归属测速 / 下三颗独立微胶囊 */
  .hud-r-col {
    display: flex;
    flex-direction: column;
    gap: 6px;
    min-width: 0;
  }

  .hud-geo-card {
    height: 34px;
    background: var(--hud-sub-bg);
    border: 1px solid var(--hud-sub-border);
    border-radius: 10px;
    padding: 0 9px;
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 6px;
    cursor: pointer;
    transition: background-color 140ms var(--ease);
  }
  .hud-geo-card:hover { background: var(--hud-sub-hover); }
  .geo-l { display: flex; align-items: center; gap: 6px; min-width: 0; }
  .geo-code {
    font-size: 9.5px;
    font-weight: 500;
    color: var(--geo-fg);
    background: var(--geo-bg);
    padding: 1.5px 5px;
    border-radius: 5px;
    flex-shrink: 0;
  }
  .geo-code.is-fail { background: var(--bad-bg); color: var(--bad-fg); }
  .geo-name {
    font-size: 11.5px;
    font-weight: 500;
    color: var(--text-strong);
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
  }
  .geo-lat {
    font-size: 10.5px;
    font-weight: 500;
    color: var(--ok-fg);
    display: inline-flex;
    align-items: center;
    gap: 4px;
    flex-shrink: 0;
    white-space: nowrap;
  }
  .geo-lat.is-fail { color: var(--bad-fg); }

  .sig-bars { display: inline-flex; align-items: flex-end; gap: 1.5px; height: 9px; }
  .sig-bars i { width: 2px; border-radius: 1px; background: var(--ok-dot); display: block; }
  .sig-bars i:nth-child(1) { height: 3.5px; }
  .sig-bars i:nth-child(2) { height: 6px; }
  .sig-bars i:nth-child(3) { height: 9px; }
  .sig-bars.is-fail i { background: var(--bad-dot); opacity: 0.32; }
  .sig-bars.is-fail i:nth-child(1) { opacity: 1; }

  .hud-pills {
    flex: 1;
    display: grid;
    grid-template-columns: repeat(3, minmax(0, 1fr));
    gap: 5px;
  }

  .hud-pill {
    background: var(--hud-sub-bg);
    border: 1px solid var(--hud-sub-border);
    border-radius: 9px;
    padding: 5px 2px;
    display: flex;
    flex-direction: column;
    align-items: center;
    justify-content: center;
    gap: 3px;
    cursor: pointer;
    min-width: 0;
    transition: background-color 140ms var(--ease), border-color 140ms var(--ease);
  }
  .hud-pill:hover { background: var(--hud-sub-hover); }
  .hud-pill.is-warn { background: var(--warning-soft); border-color: var(--warning-border); }
  .hud-pill.is-fail { background: var(--bad-bg); border-color: var(--bad-border); }
  .hud-pill.is-hold { background: var(--primary-soft); border-color: var(--primary-border); }
  .hud-pill .guard-dot { width: 4.5px; height: 4.5px; }

  .pill-k {
    display: inline-flex;
    align-items: center;
    gap: 3px;
    font-size: 9px;
    color: var(--text-3);
    white-space: nowrap;
  }
  .pill-v {
    font-size: 10px;
    font-weight: 500;
    color: var(--text-1);
    line-height: 1.1;
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
    max-width: 100%;
  }
  .hud-pill.is-warn .pill-v { color: var(--warning-fg); }
  .hud-pill.is-fail .pill-v { color: var(--bad-fg); }
  .hud-pill.is-hold .pill-v { color: var(--primary); }

  /* 异常按需 1 行操作条 */
  .hud-alert-cta {
    width: 100%;
    height: 26px;
    padding: 0 9px;
    border-radius: 8px;
    font-family: var(--font-sans);
    font-size: 10.5px;
    font-weight: 500;
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 6px;
    cursor: pointer;
    transition: filter 140ms var(--ease);
  }
  .hud-alert-cta:hover { filter: brightness(0.97); }
  .hud-alert-cta.is-warn {
    background: var(--warning-soft);
    border: 1px solid var(--warning-border);
    color: var(--warning-fg);
  }
  .hud-alert-cta.is-danger {
    background: var(--bad-bg);
    border: 1px solid var(--bad-border);
    color: var(--bad-fg);
  }
  .hud-alert-msg {
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
  }

  /* ===================== 全新折叠态：106×106 纯圆左右分列玻璃悬浮球 ===================== */
  .hud-orb {
    position: relative;
    width: 100%;
    height: 100%;
    border-radius: 50%;
    display: grid;
    place-items: center;
    user-select: none;
    cursor: pointer;
  }
  .hud-v3.is-dragging .hud-orb {
    cursor: grabbing;
  }
  .orb-svg {
    position: absolute;
    inset: 0;
    width: 100%;
    height: 100%;
    transform: rotate(-90deg);
    display: block;
    pointer-events: none;
  }
  .ring-bg-soft {
    stroke: var(--hud-ring-track);
    opacity: 0.72;
  }
  .orb-center {
    position: relative;
    z-index: 2;
    width: 76px;
    display: flex;
    flex-direction: column;
    align-items: center;
    justify-content: center;
    margin-top: -8px;
  }
  .orb-split {
    width: 100%;
    display: grid;
    grid-template-columns: 1fr 1px 1fr;
    align-items: center;
  }
  .orb-col {
    display: flex;
    flex-direction: column;
    align-items: center;
    justify-content: center;
    gap: 3px;
    line-height: 1;
    min-width: 0;
  }
  .orb-sep {
    width: 1px;
    height: 22px;
    background: var(--divider-strong);
  }
  .orb-lat-val {
    font-size: 12.5px;
    font-weight: 500;
    letter-spacing: -0.025em;
    color: var(--ok-fg);
    white-space: nowrap;
  }
  .orb-lat-val.danger {
    color: var(--bad-fg);
  }
  .orb-lat-unit {
    font-size: 8px;
    font-weight: 500;
    opacity: 0.85;
    margin-left: 0.5px;
  }
  .orb-sub-geo {
    display: inline-flex;
    align-items: center;
    gap: 2.5px;
    font-size: 8.5px;
    font-weight: 500;
    color: var(--text-2);
    max-width: 35px;
  }
  .orb-sub-geo .guard-dot {
    width: 4px;
    height: 4px;
    flex-shrink: 0;
  }
  .orb-geo-name {
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
  }
  .orb-pct {
    font-size: 13px;
    font-weight: 500;
    letter-spacing: -0.025em;
    color: var(--text-strong);
  }
  .orb-pct-sym {
    font-size: 8.5px;
    color: var(--text-3);
    margin-left: 0.5px;
  }
  .orb-win-tag {
    font-size: 8.5px;
    font-weight: 500;
    letter-spacing: -0.01em;
  }
  .orb-dots {
    position: absolute;
    bottom: 24px;
    left: 50%;
    transform: translateX(-50%);
    z-index: 2;
    display: inline-flex;
    align-items: center;
    gap: 6.5px;
    transition: opacity 150ms var(--ease);
  }
  .hud-orb:hover .orb-dots,
  .hud-orb:focus-within .orb-dots {
    opacity: 0;
    pointer-events: none;
  }
  .orb-mini-dot {
    width: 4px;
    height: 4px;
    border-radius: 50%;
    background: var(--ok-dot);
    display: inline-block;
  }
  .orb-mini-dot.is-warn { background: var(--warning-dot); }
  .orb-mini-dot.is-fail { background: var(--bad-dot); }
  .orb-mini-dot.is-hold { background: var(--primary); }

  .orb-expand-btn {
    position: absolute;
    bottom: 18px;
    left: 50%;
    transform: translateX(-50%) translateY(2px);
    width: 26px;
    height: 15px;
    border: none;
    border-radius: 99px;
    background: var(--hud-ctrl-bg);
    color: var(--text-2);
    display: grid;
    place-items: center;
    cursor: pointer;
    opacity: 0;
    pointer-events: none;
    z-index: 3;
    transition: opacity 150ms var(--ease), transform 150ms var(--ease), background-color 140ms var(--ease);
  }
  .hud-orb:hover .orb-expand-btn,
  .hud-orb:focus-within .orb-expand-btn {
    opacity: 1;
    transform: translateX(-50%) translateY(0);
    pointer-events: auto;
  }
  .orb-expand-btn:hover {
    background: var(--hud-ctrl-hover);
    color: var(--text-strong);
  }
`;

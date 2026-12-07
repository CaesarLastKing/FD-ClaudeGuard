import { useCallback, useEffect, useLayoutEffect, useRef, useState } from "react";
import { Pin, X } from "lucide-react";
import { DEFAULT_CONFIG, FALLBACK_SNAPSHOT, ipc, isTauriRuntime } from "@/lib/ipc";
import {
  extractRegionCode,
  formatRegionGeoLabel,
  FIVE_HOUR_RESET_MAX_MS,
  SEVEN_DAY_RESET_MAX_MS,
  formatResetCountdown,
  isQuotaResetOutOfBounds,
} from "@/lib/protocol";
import type { AppConfig, GuardSnapshot, NavTab } from "@/types/guard";

interface HudCardProps {
  initialConfig?: AppConfig;
  initialSnapshot?: GuardSnapshot;
  onGoConsole?: (focusFirstFail?: boolean, tab?: NavTab, subTab?: string | null) => void;
}

/**
 * 桌面悬浮状态窗（双形态：卡片 276×132px / 纯圆玻璃球 106×106px，仅在系统设置中切换）：
 * - 同心套环实时额度：常规账号「外环 7D 灰 + 内环 5h 蓝」，仅展示 5h 百分比与重置倒计时；Max 无 5h 自动切单外环 7D 蓝
 * - 卡片右侧：上「出口归属 + 信号条测速」柔卡 / 下「日志 · 流量 · 进程」3 颗独立微胶囊（固定紧凑高度，不追加底部扩展条）
 * - 圆形悬浮球：左「测速延迟 / ● 归属地」｜右「5h 或 7D 额度」，底部 3 颗微状态点；轻点回主界面，按住拖动位置
 * - 两种形态均支持拖拽至屏幕左右外边缘自动吸附靠边或按钮靠边，本体平滑缩进仅露出一小部分，悬停丝滑滑出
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
  const ignoreEnterUntilRef = useRef<number>(0);
  const prevEdgeDockedRef = useRef<boolean>(Boolean((initialConfig ?? DEFAULT_CONFIG).hudEdgeDocked));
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
    const dockedParam = params.get("docked");
    const sideParam = params.get("side");
    if (dockedParam === "1" || dockedParam === "true") {
      setConfig((c) => ({
        ...c,
        hudEdgeDocked: true,
        hudDockSide: sideParam === "left" ? "left" : "right",
      }));
    } else if (dockedParam === "0" || dockedParam === "false") {
      setConfig((c) => ({ ...c, hudEdgeDocked: false }));
    } else if (sideParam === "left" || sideParam === "right") {
      setConfig((c) => ({ ...c, hudDockSide: sideParam }));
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

  // 动态贴合 Tauri 独立窗口物理尺寸（靠边态由后端锁定固定形态尺寸，避免反复 resize 抖动）
  useLayoutEffect(() => {
    if (!tauriMode) return;
    if (config.hudEdgeDocked) {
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
  }, [tauriMode, config.hudFolded, config.hudEdgeDocked]);

  useEffect(() => {
    let mounted = true;
    const params = !tauriMode ? new URLSearchParams(window.location.search) : null;
    const hasPreviewOverride = Boolean(
      params &&
        (params.get("state") ||
          params.get("theme") ||
          params.get("size") ||
          params.get("folded") ||
          params.get("docked") ||
          params.get("side"))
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
        if (cfg.hudEdgeDocked && !prevEdgeDockedRef.current) {
          ignoreEnterUntilRef.current = Date.now() + 450;
          setDockedOpen(false);
        }
        prevEdgeDockedRef.current = cfg.hudEdgeDocked;
        setConfig(cfg);
      })
    );
    register(
      ipc.listenHudDockHover((expanded) => {
        if (!mounted) return;
        if (dockCloseTimerRef.current !== null) {
          window.clearTimeout(dockCloseTimerRef.current);
          dockCloseTimerRef.current = null;
        }
        if (!expanded) {
          ignoreEnterUntilRef.current = Date.now() + 320;
        }
        setDockedOpen(expanded);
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

  const handleEdgeEnter = useCallback(() => {
    if (!config.hudEdgeDocked || dragStateRef.current.active) return;
    if (Date.now() < ignoreEnterUntilRef.current) return;
    clearDockTimer();
    if (!dockedOpen) {
      setDockedOpen(true);
      if (tauriMode) {
        void ipc.setHudDockHover(true);
      }
    }
  }, [clearDockTimer, config.hudEdgeDocked, dockedOpen, tauriMode]);

  const handleShellLeave = useCallback(() => {
    if (!config.hudEdgeDocked || dragStateRef.current.active) return;
    clearDockTimer();
    dockCloseTimerRef.current = window.setTimeout(() => {
      setDockedOpen(false);
      if (tauriMode) {
        void ipc.setHudDockHover(false);
      }
    }, 320);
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

  // 整卡任意位置拖拽（5px 防误触死区；拖离边缘立即取消靠边，拖近左右边缘自动靠边吸附）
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
          prevEdgeDockedRef.current = false;
          setConfig((c) => ({ ...c, hudEdgeDocked: false }));
          void ipc.setHudEdgeDocked(false, true, undefined, true);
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
        const cardW = cardRef.current?.offsetWidth || (config.hudFolded ? 88 : 238);
        const cardH = cardRef.current?.offsetHeight || (config.hudFolded ? 88 : 104);
        const maxLeft = Math.max(0, window.innerWidth - cardW);
        const maxTop = Math.max(12, window.innerHeight - cardH - 12);
        const clampedLeft = Math.max(0, Math.min(maxLeft, e.clientX - ds.grabOffsetX));
        const clampedTop = Math.max(12, Math.min(maxTop, e.clientY - ds.grabOffsetY));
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

        // 非 Tauri 预览态拖拽至左右边缘松手后立即自动折叠靠边
        if (!tauriMode) {
          const rect = cardRef.current?.getBoundingClientRect();
          if (rect) {
            const threshold = 16;
            if (rect.right >= window.innerWidth - threshold) {
              ignoreEnterUntilRef.current = Date.now() + 450;
              prevEdgeDockedRef.current = true;
              setConfig((c) => ({ ...c, hudEdgeDocked: true, hudDockSide: "right" }));
              setDockedOpen(false);
              setShellPos((p) => ({ left: null, top: p.top }));
            } else if (rect.left <= threshold) {
              ignoreEnterUntilRef.current = Date.now() + 450;
              prevEdgeDockedRef.current = true;
              setConfig((c) => ({ ...c, hudEdgeDocked: true, hudDockSide: "left" }));
              setDockedOpen(false);
              setShellPos((p) => ({ left: null, top: p.top }));
            }
          }
        }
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
  }, [clearDockTimer, config.hudEdgeDocked, config.hudFolded, tauriMode]);

  const handleCardMouseDown = (e: React.MouseEvent<HTMLDivElement>) => {
    if (e.button !== 0) return;
    if ((e.target as HTMLElement).closest("button")) {
      // 防止 Tauri 原生拖拽遗留 suppressClick 吞掉拖拽后首次点击 Pin / 关闭按钮
      dragStateRef.current.suppressClick = false;
      return;
    }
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
  const orbGeoLabel = snapshot.killSwitchActive
    ? "已阻断"
    : !snapshot.clashOnline
    ? "离线"
    : snapshot.nodeDown
    ? "异常"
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
  // P1-5：238px 卡片三等分胶囊单格净宽受限，同时存在 critical 与 warn 时必须优先显出最致命的 critical 异常数（完整明细放 aria-label，严守零原生 title 红线）
  const logTileLabel =
    logCritCount > 0
      ? `异常 ${logCritCount}`
      : logWarnCount > 0
      ? `风险 ${logWarnCount}`
      : "正常";
  const logTileTooltip =
    logCritCount > 0 && logWarnCount > 0
      ? `未读日志：风险 ${logWarnCount} · 异常 ${logCritCount}（点击查看取证详情）`
      : logCritCount > 0
      ? `未读高危异常 ${logCritCount} 条（点击查看取证详情）`
      : logWarnCount > 0
      ? `未读风险告警 ${logWarnCount} 条（点击查看取证详情）`
      : "日志监控正常（点击进入账户审计）";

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
    : !snapshot.clashOnline
    ? "离线"
    : "纯净";

  const procValueText = holdActive
    ? holdTx
      ? "事务盯防"
      : `盯防 ${holdSecs}s`
    : snapshot.bgClaudeProcs > 0
    ? `${snapshot.bgClaudeProcs} 存活`
    : "0 残留";

  // 30 秒轻量时钟刷新，防止挂机静止时 5h / 7d 额度重置倒计时永久冻结
  const [, setCountdownTick] = useState(0);
  useEffect(() => {
    if (!snapshot.quotaFiveHourResetsAt && !snapshot.quotaSevenDayResetsAt) return;
    const timer = window.setInterval(() => setCountdownTick((n) => n + 1), 30_000);
    return () => window.clearInterval(timer);
  }, [snapshot.quotaFiveHourResetsAt, snapshot.quotaSevenDayResetsAt]);

  // 5h / 7D 实时额度（F-12 零风控本地透传，支持常规 5h+7D 与无 5h 仅 7D 的 Max 账号）
  // P1-5 + 物理窗口上界防呆：实时检测重置点过窗或超上界（5h > 5h15m / 7d > 7d1h 整份拦截），且绝不把「5h 过窗/越界」误判成「Max 仅 7D」
  const nowMs = Date.now();
  const q5ResetsTs = snapshot.quotaFiveHourResetsAt ? Date.parse(snapshot.quotaFiveHourResetsAt) : NaN;
  const q7ResetsTs = snapshot.quotaSevenDayResetsAt ? Date.parse(snapshot.quotaSevenDayResetsAt) : NaN;
  const q5OutOfBounds = isQuotaResetOutOfBounds(snapshot.quotaFiveHourResetsAt, FIVE_HOUR_RESET_MAX_MS, nowMs);
  const q7OutOfBounds = isQuotaResetOutOfBounds(snapshot.quotaSevenDayResetsAt, SEVEN_DAY_RESET_MAX_MS, nowMs);
  const quotaOutOfBounds = q5OutOfBounds || q7OutOfBounds;
  const q5ClientExpired = Number.isFinite(q5ResetsTs) && q5ResetsTs <= nowMs;
  const q7ClientExpired = Number.isFinite(q7ResetsTs) && q7ResetsTs <= nowMs;
  const q5Expired = Boolean(snapshot.quotaFiveHourExpired) || q5ClientExpired || quotaOutOfBounds;
  const q5Pct = q5Expired ? null : (snapshot.quotaFiveHourPct ?? null);
  const q7Pct = q7ClientExpired || quotaOutOfBounds ? null : (snapshot.quotaSevenDayPct ?? null);
  const isSevenDayOnly = q5Pct == null && !q5Expired && q7Pct != null;
  const hasDualRings = !isSevenDayOnly && q7Pct != null;
  const q5Reset = quotaOutOfBounds
    ? "待刷新"
    : formatResetCountdown(snapshot.quotaFiveHourResetsAt, true, FIVE_HOUR_RESET_MAX_MS, nowMs) ??
      (q5Expired ? "待刷新" : null);
  const q7Reset = quotaOutOfBounds
    ? null
    : formatResetCountdown(snapshot.quotaSevenDayResetsAt, true, SEVEN_DAY_RESET_MAX_MS, nowMs);

  // 统一同心套环配色与几何参数：
  // - 常规 5h+7D：外环 = 7D（灰），内环 = 5h（蓝），中心只显示 5h 额度（不显示 7D 数值）
  // - Max 仅 7D：单外环 = 7D（蓝），无内环，中心显示 7D 额度
  const ringSize = 46;
  const ringOuterR = 20.0;
  const ringOuterStroke = hasDualRings ? 3.2 : 3.5;
  const ringInnerR = 15.2;
  const ringInnerStroke = 3.1;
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
  const primaryLabelColor =
    primaryPct != null && primaryPct >= 90
      ? "var(--bad-fg)"
      : primaryPct != null && primaryPct >= 80
      ? "var(--warning-fg)"
      : primaryPct != null
      ? "var(--primary)"
      : "var(--text-3)";
  const sevenDayOuterColor = pctRingColor(
    q7Pct,
    hasDualRings ? "var(--hud-ring-soft)" : "var(--hud-ring-primary)"
  );
  const sevenDayLabelColor =
    q7Pct != null && q7Pct >= 90
      ? "var(--bad-fg)"
      : q7Pct != null && q7Pct >= 80
      ? "var(--warning-fg)"
      : undefined;
  // 双环时外环画 7D（灰）、内环画 5h（蓝）；单环时外环画主指标（蓝）
  const outerRingPct = hasDualRings ? q7Pct : primaryPct;
  const outerRingColor = hasDualRings ? sevenDayOuterColor : primaryColor;
  const innerRingPct = hasDualRings ? q5Pct : null;
  const innerRingColor = primaryColor;

  // 纯圆折叠玻璃球（88×88 紧凑版）几何参数（外环紧贴圆周最外缘，消除黑边空白）
  const orbPrimaryTag = isSevenDayOnly ? "7D" : q5Pct != null ? "5h" : "额度";
  const orbOuterR = hasDualRings ? 41.9 : 41.7;
  const orbInnerR = 36.8;
  const orbOuterCirc = 2 * Math.PI * orbOuterR;
  const orbInnerCirc = 2 * Math.PI * orbInnerR;
  const orbLatMatch = !isDanger && snapshot.clashOnline
    ? snapshot.latencyLabel.trim().match(/^(\d+)\s*(ms)$/i)
    : null;
  const orbLatencyNum = orbLatMatch ? orbLatMatch[1] : "—";
  const orbLatencyUnit = orbLatMatch ? orbLatMatch[2].toLowerCase() : "";

  const dockSide: "left" | "right" = config.hudDockSide === "left" ? "left" : "right";
  const isDockPeeking = config.hudEdgeDocked && !dockedOpen;
  const cardLogicalWidth = config.hudFolded ? 88 : 238;
  const shellClassName = [
    "hud-shell",
    !config.hudPinned ? "unpinned" : "",
    !tauriMode && config.hudEdgeDocked ? "docked" : "",
    !tauriMode && config.hudEdgeDocked ? `dock-${dockSide}` : "",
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
        ...(dockSide === "left"
          ? { left: 0, right: "auto", paddingLeft: 6 }
          : { right: 0, left: "auto", paddingRight: 6 }),
        width: cardLogicalWidth + 6,
        boxSizing: "border-box",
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
        data-testid="hud-btn-pin"
        aria-label={config.hudPinned ? "取消固定置顶" : "固定置顶"}
        aria-pressed={config.hudPinned}
        onClick={(e) => {
          e.stopPropagation();
          e.currentTarget.blur();
          void handleTogglePin();
        }}
        className={`h-btn ${config.hudPinned ? "is-active" : ""}`}
      >
        <Pin size={11} strokeWidth={1.75} fill={config.hudPinned ? "currentColor" : "none"} />
      </button>
      <button
        type="button"
        data-testid="hud-btn-close"
        aria-label="隐藏到托盘"
        onClick={(e) => {
          e.stopPropagation();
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
      onMouseEnter={handleEdgeEnter}
      onMouseMove={!dockedOpen && config.hudEdgeDocked ? handleEdgeEnter : undefined}
      onMouseLeave={handleShellLeave}
    >
      {/* 悬浮窗本体：双形态「卡片 276×132px / 纯圆玻璃球 106×106px」（仅可在系统设置中切换；拖至边缘自动折叠，点击任意非按钮区唤起主界面） */}
      <div
        ref={cardRef}
        data-testid="hud-card"
        className={`hud-v3 tabular ${isDanger ? "danger" : ""} ${
          config.hudFolded ? "is-folded" : ""
        } ${isDockPeeking ? "is-dock-peeking" : ""} ${
          config.hudEdgeDocked ? `dock-side-${dockSide}` : ""
        } ${dragging ? "is-dragging" : ""}`}
        onMouseDown={handleCardMouseDown}
        onClickCapture={handleCardClickCapture}
        onClick={(e) => {
          if ((e.target as HTMLElement).closest("button")) return;
          handleNavigate("console", null, !config.hudFolded && (mustFail > 0 || isDanger));
        }}
      >
        {!config.hudFolded && config.hudEdgeDocked && (
          <span
            data-testid="hud-dock-indicator"
            className={`hud-dock-indicator ${chipTone}`}
            aria-hidden="true"
          />
        )}
        {config.hudFolded ? (
          /* ===================== 形态 1：88×88 紧凑纯圆左右分列悬浮球（外环紧贴最外缘，零黑边） ===================== */
          <div className="hud-orb" data-testid="hud-header">
            <svg className="orb-svg" width={88} height={88} viewBox="0 0 88 88" aria-hidden="true">
              {/* 外环：双环时画 7D（灰）；Max 仅 7D 单环时画 7D（蓝），紧贴外缘 */}
              <circle
                className={hasDualRings ? "ring-bg-soft" : "ring-bg"}
                cx={44}
                cy={44}
                r={orbOuterR}
                fill="none"
                strokeWidth={hasDualRings ? 3.2 : 3.6}
              />
              {outerRingPct != null && (
                <circle
                  className="ring-fg"
                  cx={44}
                  cy={44}
                  r={orbOuterR}
                  fill="none"
                  stroke={outerRingColor}
                  strokeWidth={hasDualRings ? 3.2 : 3.6}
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
                    cx={44}
                    cy={44}
                    r={orbInnerR}
                    fill="none"
                    strokeWidth={3.2}
                  />
                  {innerRingPct != null && (
                    <circle
                      className="ring-fg"
                      cx={44}
                      cy={44}
                      r={orbInnerR}
                      fill="none"
                      stroke={innerRingColor}
                      strokeWidth={3.2}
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
                    <span className="orb-geo-name">{orbGeoLabel}</span>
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
                    style={{ color: primaryLabelColor }}
                  >
                    {orbPrimaryTag}
                  </span>
                </div>
              </div>
            </div>

            {/* 底部独立下沉的 3 颗微状态点（日志 / 流量 / 进程），常驻清晰可见 */}
            <div className="orb-dots" data-testid="hud-metrics">
              <span data-testid="hud-tile-log" className={`orb-mini-dot ${logTileTone}`} />
              <span data-testid="hud-tile-flow" className={`orb-mini-dot ${flowTileTone}`} />
              <span data-testid="hud-tile-proc" className={`orb-mini-dot ${procTileTone}`} />
            </div>
          </div>
        ) : (
          /* ===================== 形态 2：276×132 固定紧凑高度同心套环卡片悬浮窗 ===================== */
          <>
            <div className="hud-hd" data-testid="hud-header">
              {/* P1-5：悬停窗控改为在左上角品牌区原地切换，右侧状态胶囊 1px 不动，彻底消除目标左移逃逸与误点关闭按钮 */}
              <div className="hud-brand-slot">
                <div
                  className="hud-brand"
                  onClick={(e) => {
                    e.stopPropagation();
                    handleNavigate("console", null, false);
                  }}
                >
                  <img
                    src="/app-icon.png"
                    alt="FD Claude Guard"
                    data-testid="hud-app-icon"
                    width={13}
                    height={13}
                    className="hud-app-img"
                  />
                  <span className="hud-brand-name">FD Guard</span>
                </div>
                {renderHoverControls()}
              </div>

              <div className="hud-hd-right">
                <span
                  className={`hud-status-pill ${chipTone}`}
                  onClick={(e) => {
                    e.stopPropagation();
                    handleNavigate("console", null, mustFail > 0 || isDanger);
                  }}
                >
                  <span className={dotClass} />
                  <span>{chipText}</span>
                </span>
              </div>
            </div>

            <div className="hud-grid">
              {/* 左侧：同心套环实时额度（外环 7D 灰 + 内环 5h 蓝，中心仅显示 5h 额度；Max 无 5h 单外环 7D 蓝） */}
              <div
                className="hud-rings-card"
                data-testid="hud-quota"
                onClick={(e) => {
                  e.stopPropagation();
                  handleNavigate("audit", "audit", false);
                }}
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
                        <b
                          className="ring-leg-key"
                          data-testid="hud-quota-primary-label"
                          style={{ color: primaryLabelColor }}
                        >
                          5h
                        </b>
                        {q5Reset && <span className="ring-leg-reset">{q5Reset}</span>}
                      </span>
                      <span className="ring-leg-item is-soft">
                        <i className="ring-dot" style={{ background: outerRingColor }} />
                        <span style={sevenDayLabelColor ? { color: sevenDayLabelColor } : undefined}>7D</span>
                      </span>
                    </span>
                  ) : (
                    <span className="ring-legend">
                      <span className="ring-leg-item is-primary">
                        <i className="ring-dot" style={{ background: primaryColor }} />
                        <b
                          className="ring-leg-key"
                          data-testid="hud-quota-primary-label"
                          style={{ color: primaryLabelColor }}
                        >
                          {isSevenDayOnly ? "7D" : "5h"}
                        </b>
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
                  onClick={(e) => {
                    e.stopPropagation();
                    handleNavigate("nodes", "quality", false);
                  }}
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
                    aria-label={logTileTooltip}
                    onClick={(e) => {
                      e.stopPropagation();
                      handleNavigate("audit", "logs", false);
                    }}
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
                    onClick={(e) => {
                      e.stopPropagation();
                      handleNavigate("nodes", flowRouteSubTab, false);
                    }}
                  >
                    <span className="pill-k">
                      <span
                        className={`guard-dot ${
                          snapshot.killSwitchActive || snapshot.nodeDown
                            ? "danger"
                            : !snapshot.clashOnline || liveFlowCount > 0 || hasNodeDrift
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
                    onClick={(e) => {
                      e.stopPropagation();
                      handleNavigate("maintain", null, false);
                    }}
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
          </>
        )}
      </div>

      <style>{HUD_STYLES}</style>
    </div>
  );
}

const HUD_STYLES = `
  :root, [data-theme="dark"] {
    --hud-surface: linear-gradient(180deg, rgba(28, 30, 38, 0.98) 0%, rgba(20, 21, 27, 0.99) 100%);
    --hud-outer-border: rgba(255, 255, 255, 0.13);
    --hud-outer-shadow: 0 0 0 1px rgba(0, 0, 0, 0.28), 0 1px 0 rgba(255, 255, 255, 0.07) inset;
    --hud-orb-shadow: none;
    --hud-sub-bg: rgba(255, 255, 255, 0.036);
    --hud-sub-hover: rgba(255, 255, 255, 0.072);
    --hud-sub-border: rgba(255, 255, 255, 0.068);
    --hud-quota-bg: rgba(255, 255, 255, 0.036);
    --hud-quota-border: rgba(255, 255, 255, 0.068);
    --hud-ring-track: rgba(255, 255, 255, 0.085);
    --hud-ring-primary: #4b9eff;
    --hud-ring-soft: #96a4b8;
    --hud-legend-reset: #b6bfcf;
    --hud-legend-soft: #9aa5b8;
    --hud-ctrl-bg: rgba(255, 255, 255, 0.07);
    --hud-ctrl-hover: rgba(255, 255, 255, 0.14);
  }
  [data-theme="light"] {
    --hud-surface: rgba(255, 255, 255, 0.98);
    --hud-outer-border: rgba(15, 23, 42, 0.12);
    --hud-outer-shadow: 0 1px 3px rgba(15, 23, 42, 0.06), 0 1px 0 rgba(255, 255, 255, 0.92) inset;
    --hud-orb-shadow: 0 1px 3px rgba(15, 23, 42, 0.08);
    --hud-sub-bg: #f6f8fb;
    --hud-sub-hover: #eef2f8;
    --hud-sub-border: rgba(15, 23, 42, 0.058);
    --hud-quota-bg: linear-gradient(160deg, #f6f9ff 0%, #f3f6fb 100%);
    --hud-quota-border: rgba(37, 99, 235, 0.088);
    --hud-ring-track: rgba(15, 23, 42, 0.072);
    --hud-ring-primary: #2563eb;
    --hud-ring-soft: #64748b;
    --hud-legend-reset: #475569;
    --hud-legend-soft: #64748b;
    --hud-ctrl-bg: rgba(15, 23, 42, 0.055);
    --hud-ctrl-hover: rgba(15, 23, 42, 0.11);
  }

  .hud-shell {
    z-index: 80;
    transition: opacity 0.16s var(--ease);
  }
  .hud-shell.unpinned { opacity: 0.9; }

  /* 浏览器预览态平滑本体靠边（固定尺寸平移露出 10px 卡片 / 12px 圆形；展开态整块桥接至屏幕最边缘 0px 死区，彻底消灭边缘振荡） */
  .hud-shell.docked {
    pointer-events: none;
  }
  .hud-shell.docked.docked-open {
    pointer-events: auto;
  }
  .hud-shell.docked .hud-v3 {
    pointer-events: auto;
    transition: transform 0.2s cubic-bezier(0.22, 1, 0.36, 1), opacity 0.16s, border-color 0.2s;
  }
  .hud-shell.docked.dock-right .hud-v3 {
    transform: translateX(calc(100% - 4px));
  }
  .hud-shell.docked.dock-right .hud-v3.is-folded {
    transform: translateX(calc(100% - 6px));
  }
  .hud-shell.docked.dock-right.docked-open .hud-v3 {
    transform: translateX(0);
  }
  .hud-shell.docked.dock-left .hud-v3 {
    transform: translateX(calc(-100% + 4px));
  }
  .hud-shell.docked.dock-left .hud-v3.is-folded {
    transform: translateX(calc(-100% + 6px));
  }
  .hud-shell.docked.dock-left.docked-open .hud-v3 {
    transform: translateX(0);
  }

  /* 本体外壳：卡片 238×~103px / 圆形 88×88px（压紧外边与缝隙，把空间还给文字） */
  .hud-v3 {
    position: relative;
    width: 238px;
    padding: 5px 6px 6px;
    background: var(--hud-surface);
    border-radius: 13px;
    border: 1px solid var(--hud-outer-border);
    box-shadow: var(--hud-outer-shadow);
    display: flex;
    flex-direction: column;
    gap: 4px;
    color: var(--text-1);
    cursor: pointer;
    transition: transform 0.18s var(--ease), opacity 0.16s, border-color 0.2s;
  }
  .hud-v3.is-folded {
    width: 88px;
    height: 88px;
    padding: 0;
    border-radius: 50%;
    border: none;
    box-shadow: var(--hud-orb-shadow);
    overflow: hidden;
    gap: 0;
  }
  .hud-v3.danger {
    border-color: var(--bad-border);
  }
  .hud-v3.is-folded.danger {
    border-color: transparent;
  }
  .hud-v3.is-dragging { cursor: grabbing !important; transition: none !important; }
  .hud-v3.is-dragging * { cursor: grabbing !important; }

  /* 靠边收起只露出一小部分时，内部文字/数字淡隐，避免半截裁切，仅留圆润外壳、外环弧光与状态指示条 */
  .hud-hd,
  .hud-grid,
  .orb-center,
  .orb-dots {
    transition: opacity 0.16s var(--ease);
  }
  .hud-v3.is-dock-peeking:not(.is-folded) .hud-hd,
  .hud-v3.is-dock-peeking:not(.is-folded) .hud-grid,
  .hud-v3.is-dock-peeking.is-folded .orb-center,
  .hud-v3.is-dock-peeking.is-folded .orb-dots {
    opacity: 0;
    pointer-events: none;
  }
  .hud-dock-indicator {
    position: absolute;
    top: 50%;
    transform: translateY(-50%);
    width: 3px;
    height: 24px;
    border-radius: 99px;
    background: var(--ok-dot);
    opacity: 0;
    pointer-events: none;
    transition: opacity 0.16s var(--ease);
    z-index: 4;
  }
  .hud-v3.dock-side-right .hud-dock-indicator { left: 3.5px; }
  .hud-v3.dock-side-left .hud-dock-indicator { right: 3.5px; }
  .hud-v3.is-dock-peeking .hud-dock-indicator { opacity: 0.92; }
  .hud-dock-indicator.warn { background: var(--warning-dot); }
  .hud-dock-indicator.danger { background: var(--bad-dot); }
  .hud-dock-indicator.hold { background: var(--primary); }

  .hud-app-img {
    border-radius: 3.5px;
    display: block;
    flex-shrink: 0;
  }

  /* 展开态顶栏 + Hover-Reveal 隐形窗控 */
  .hud-hd {
    height: 19px;
    padding: 0 2px;
    display: flex;
    align-items: center;
    justify-content: space-between;
    position: relative;
  }
  .hud-brand-slot {
    position: relative;
    height: 19px;
    display: flex;
    align-items: center;
    min-width: 0;
  }
  .hud-brand {
    display: flex;
    align-items: center;
    gap: 5px;
    cursor: pointer;
    min-width: 0;
    transition: opacity 140ms var(--ease);
  }
  .hud-brand-name {
    font-size: 11.5px;
    font-weight: 500;
    color: var(--text-strong);
    letter-spacing: -0.01em;
    white-space: nowrap;
  }
  .hud-hd-right {
    height: 19px;
    display: flex;
    align-items: center;
    justify-content: flex-end;
    flex-shrink: 0;
  }
  .hud-status-pill {
    height: 18px;
    padding: 0 7px;
    border-radius: 99px;
    font-size: 10px;
    font-weight: 500;
    display: inline-flex;
    align-items: center;
    gap: 4px;
    white-space: nowrap;
    flex-shrink: 0;
    cursor: pointer;
    background: var(--ok-bg);
    border: 1px solid var(--ok-border);
    color: var(--ok-fg);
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
    left: 0;
    top: 50%;
    transform: translateY(-50%);
    display: flex;
    align-items: center;
    gap: 4px;
    opacity: 0;
    pointer-events: none;
    transition: opacity 140ms var(--ease);
  }
  .hud-v3:hover .hud-brand,
  .hud-v3:focus-within .hud-brand {
    opacity: 0;
    pointer-events: none;
  }
  .hud-v3:hover .hud-ctrls,
  .hud-v3:focus-within .hud-ctrls {
    opacity: 1;
    pointer-events: auto;
  }

  .h-btn {
    width: 18px;
    height: 18px;
    flex-shrink: 0;
    border-radius: 5px;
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

  /* 左右主体：左侧 82px 同心套环，右侧自适应展示归属测速与三胶囊（缝隙 4px 让文字更舒展） */
  .hud-grid {
    display: grid;
    grid-template-columns: 82px minmax(0, 1fr);
    gap: 4px;
    align-items: stretch;
  }

  /* 左侧：同心套环额度 */
  .hud-rings-card {
    background: var(--hud-quota-bg);
    border: 1px solid var(--hud-quota-border);
    border-radius: 9px;
    padding: 4px 2px;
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
    gap: 3.5px;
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
    font-size: 11px;
    font-weight: 500;
    color: var(--text-strong);
    letter-spacing: -0.02em;
  }
  .ring-legend {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    gap: 3px;
    font-size: 8px;
    color: var(--text-3);
    line-height: 1;
    letter-spacing: -0.02em;
    white-space: nowrap;
  }
  .ring-leg-item {
    display: inline-flex;
    align-items: center;
    gap: 1.5px;
  }
  .ring-leg-key {
    font-weight: 500;
    color: var(--primary);
  }
  .ring-leg-reset {
    color: var(--hud-legend-reset);
    margin-left: 0.5px;
  }
  .ring-leg-item.is-soft {
    color: var(--hud-legend-soft);
  }
  .ring-dot {
    width: 3.5px;
    height: 3.5px;
    border-radius: 50%;
    display: inline-block;
    flex-shrink: 0;
  }

  /* 右侧：上归属测速 / 下三颗独立微胶囊（3px 窄缝释放内部呼吸感） */
  .hud-r-col {
    display: flex;
    flex-direction: column;
    gap: 3px;
    min-width: 0;
  }

  .hud-geo-card {
    height: 27px;
    background: var(--hud-sub-bg);
    border: 1px solid var(--hud-sub-border);
    border-radius: 8px;
    padding: 0 7px;
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 4px;
    cursor: pointer;
    transition: background-color 140ms var(--ease);
  }
  .hud-geo-card:hover { background: var(--hud-sub-hover); }
  .geo-l { display: flex; align-items: center; gap: 5px; min-width: 0; }
  .geo-code {
    font-size: 9px;
    font-weight: 500;
    color: var(--geo-fg);
    background: var(--geo-bg);
    padding: 1px 4.5px;
    border-radius: 4px;
    flex-shrink: 0;
  }
  .geo-code.is-fail { background: var(--bad-bg); color: var(--bad-fg); }
  .geo-name {
    font-size: 11px;
    font-weight: 500;
    color: var(--text-strong);
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
  }
  .geo-lat {
    font-size: 10px;
    font-weight: 500;
    color: var(--ok-fg);
    display: inline-flex;
    align-items: center;
    gap: 3px;
    flex-shrink: 0;
    white-space: nowrap;
  }
  .geo-lat.is-fail { color: var(--bad-fg); }

  .sig-bars { display: inline-flex; align-items: flex-end; gap: 1.5px; height: 8px; }
  .sig-bars i { width: 1.8px; border-radius: 1px; background: var(--ok-dot); display: block; }
  .sig-bars i:nth-child(1) { height: 3px; }
  .sig-bars i:nth-child(2) { height: 5.5px; }
  .sig-bars i:nth-child(3) { height: 8px; }
  .sig-bars.is-fail i { background: var(--bad-dot); opacity: 0.32; }
  .sig-bars.is-fail i:nth-child(1) { opacity: 1; }

  .hud-pills {
    flex: 1;
    display: grid;
    grid-template-columns: repeat(3, minmax(0, 1fr));
    gap: 3px;
  }

  .hud-pill {
    background: var(--hud-sub-bg);
    border: 1px solid var(--hud-sub-border);
    border-radius: 8px;
    padding: 4px 2px;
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
  .hud-pill .guard-dot { width: 4px; height: 4px; }

  .pill-k {
    display: inline-flex;
    align-items: center;
    gap: 2.5px;
    font-size: 9px;
    line-height: 1.1;
    color: var(--text-3);
    white-space: nowrap;
  }
  .pill-v {
    font-size: 10.5px;
    font-weight: 500;
    color: var(--text-1);
    line-height: 1.15;
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
    max-width: 100%;
  }
  .hud-pill.is-warn .pill-v { color: var(--warning-fg); }
  .hud-pill.is-fail .pill-v { color: var(--bad-fg); }
  .hud-pill.is-hold .pill-v { color: var(--primary); }

  /* ===================== 圆形悬浮球：88×88 紧凑纯圆左右分列 ===================== */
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
    width: 66px;
    display: flex;
    flex-direction: column;
    align-items: center;
    justify-content: center;
    margin-top: -6px;
  }
  .orb-split {
    width: 100%;
    display: grid;
    grid-template-columns: minmax(0, 1fr) 1px minmax(0, 1fr);
    align-items: center;
  }
  .orb-col {
    display: flex;
    flex-direction: column;
    align-items: center;
    justify-content: center;
    gap: 2.5px;
    line-height: 1;
    min-width: 0;
  }
  .orb-sep {
    width: 1px;
    height: 18px;
    justify-self: center;
    background: var(--divider-strong);
  }
  .orb-lat-val {
    font-size: 11px;
    font-weight: 500;
    letter-spacing: -0.025em;
    color: var(--ok-fg);
    white-space: nowrap;
  }
  .orb-lat-val.danger {
    color: var(--bad-fg);
  }
  .orb-lat-unit {
    font-size: 7.5px;
    font-weight: 500;
    opacity: 0.85;
    margin-left: 0.5px;
  }
  .orb-sub-geo {
    display: inline-flex;
    align-items: center;
    gap: 2px;
    font-size: 8px;
    font-weight: 500;
    color: var(--text-2);
    max-width: 31px;
  }
  .orb-sub-geo .guard-dot {
    width: 3.5px;
    height: 3.5px;
    flex-shrink: 0;
  }
  .orb-geo-name {
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
  }
  .orb-pct {
    font-size: 11.5px;
    font-weight: 500;
    letter-spacing: -0.025em;
    color: var(--text-strong);
  }
  .orb-pct-sym {
    font-size: 7.5px;
    color: var(--text-3);
    margin-left: 0.5px;
  }
  .orb-win-tag {
    font-size: 8px;
    font-weight: 500;
    letter-spacing: -0.01em;
  }
  .orb-dots {
    position: absolute;
    bottom: 17px;
    left: 50%;
    transform: translateX(-50%);
    z-index: 2;
    display: inline-flex;
    align-items: center;
    gap: 5.5px;
  }
  .orb-mini-dot {
    width: 3.5px;
    height: 3.5px;
    border-radius: 50%;
    background: var(--ok-dot);
    display: inline-block;
  }
  .orb-mini-dot.is-warn { background: var(--warning-dot); }
  .orb-mini-dot.is-fail { background: var(--bad-dot); }
  .orb-mini-dot.is-hold { background: var(--primary); }
`;

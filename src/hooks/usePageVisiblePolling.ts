import { useEffect, useRef } from "react";

interface PageVisiblePollingOptions {
  /** 是否启用轮询（例如仅在对应子页激活时为 true） */
  enabled: boolean;
  /** 首次可见及每次恢复可见、以及按 pollMs 周期触发的拉取回调 */
  onPoll: () => void;
  /** 主轮询间隔（毫秒） */
  pollMs: number;
  /** 可选高频 UI 计时回调（如 1s 连接时长刷新） */
  onTick?: () => void;
  /** 可选高频 UI 计时周期（毫秒） */
  tickMs?: number;
}

/**
 * 窗口可见性感知轮询 Hook：
 * - 页面隐藏（document.hidden === true，如主窗口最小化到托盘）时立即暂停所有定时器；
 * - 页面恢复可见时立即执行一次 onPoll 并重新启动定时器；
 * - 卸载或 enabled 变为 false 时完整清理监听器与定时器。
 */
export function usePageVisiblePolling({
  enabled,
  onPoll,
  pollMs,
  onTick,
  tickMs = 1000,
}: PageVisiblePollingOptions): void {
  const onPollRef = useRef(onPoll);
  const onTickRef = useRef(onTick);
  onPollRef.current = onPoll;
  onTickRef.current = onTick;

  useEffect(() => {
    if (!enabled) return;

    let cancelled = false;
    let pollTimer: number | null = null;
    let tickTimer: number | null = null;

    const stopTimers = () => {
      if (pollTimer !== null) {
        window.clearInterval(pollTimer);
        pollTimer = null;
      }
      if (tickTimer !== null) {
        window.clearInterval(tickTimer);
        tickTimer = null;
      }
    };

    const startTimers = () => {
      if (cancelled || document.hidden) return;
      stopTimers();
      onPollRef.current();
      pollTimer = window.setInterval(() => {
        onPollRef.current();
      }, pollMs);
      if (onTickRef.current) {
        tickTimer = window.setInterval(() => {
          onTickRef.current?.();
        }, tickMs);
      }
    };

    const handleVisibilityChange = () => {
      if (document.hidden) {
        stopTimers();
      } else {
        startTimers();
      }
    };

    if (!document.hidden) {
      startTimers();
    }
    document.addEventListener("visibilitychange", handleVisibilityChange);
    return () => {
      cancelled = true;
      document.removeEventListener("visibilitychange", handleVisibilityChange);
      stopTimers();
    };
  }, [enabled, pollMs, tickMs]);
}

import { useEffect, useState } from "react";
import { FULL_AUDIT_INTERVAL_MS } from "@/lib/protocol";
import { useGuardStore } from "@/stores/guardStore";

/**
 * 格式化控制台巡检状态倒计时文案，严格区分「复核执行中 / 倒计时等待 / 深检顺延 / 到达截止待触发」
 */
export function formatAuditCountdownLabel(params: {
  remainSec: number;
  refreshing: boolean;
  deepAuditRunning: boolean;
}): string {
  if (params.refreshing) return "复核中...";
  if (params.remainSec > 0) {
    const mm = String(Math.floor(params.remainSec / 60)).padStart(2, "0");
    const ss = String(params.remainSec % 60).padStart(2, "0");
    return `巡检 ${mm}:${ss}`;
  }
  if (params.deepAuditRunning) return "深检中已顺延";
  return "即将复核";
}

function computeRemainSec(targetEpochMs: number): number {
  const now = Date.now();
  return targetEpochMs > now ? Math.max(1, Math.round((targetEpochMs - now) / 1000)) : 0;
}

/**
 * 控制台页头巡检倒计时独立子组件：
 * - 仅订阅倒计时相关最小状态切片，避免每秒钟触发整个 ConsolePage 重渲染；
 * - 0 进程待机或页面隐藏（document.hidden === true）时自动暂停定时器，恢复可见时立即重算并重启。
 */
export function AuditCountdownSub() {
  const bgClaudeProcs = useGuardStore((s) => s.snapshot.bgClaudeProcs);
  const nextFullAuditEpochMs = useGuardStore((s) => s.snapshot.nextFullAuditEpochMs);
  const checking = useGuardStore((s) => s.checking);
  const deepAuditRunning = useGuardStore((s) => s.deepAudit.running);

  const [remainSec, setRemainSec] = useState<number>(() =>
    nextFullAuditEpochMs > 0
      ? computeRemainSec(nextFullAuditEpochMs)
      : Math.max(1, Math.round((FULL_AUDIT_INTERVAL_MS * 2) / 1000))
  );

  useEffect(() => {
    if (bgClaudeProcs <= 0) return;

    let timer: number | null = null;
    const syncRemain = () => {
      setRemainSec(computeRemainSec(nextFullAuditEpochMs));
    };
    const stopTimer = () => {
      if (timer !== null) {
        window.clearInterval(timer);
        timer = null;
      }
    };
    const startTimer = () => {
      if (typeof document !== "undefined" && document.hidden) return;
      stopTimer();
      syncRemain();
      // 按 wall-clock 目标时间戳重算剩余秒数，避免休眠或节流漂移
      timer = window.setInterval(syncRemain, 1000);
    };
    const handleVisibilityChange = () => {
      if (document.hidden) {
        stopTimer();
      } else {
        startTimer();
      }
    };

    if (typeof document === "undefined" || !document.hidden) {
      startTimer();
    }
    if (typeof document !== "undefined") {
      document.addEventListener("visibilitychange", handleVisibilityChange);
    }
    return () => {
      if (typeof document !== "undefined") {
        document.removeEventListener("visibilitychange", handleVisibilityChange);
      }
      stopTimer();
    };
  }, [bgClaudeProcs, nextFullAuditEpochMs]);

  const auditCountdownLabel = formatAuditCountdownLabel({
    remainSec,
    refreshing: checking,
    deepAuditRunning,
  });

  return (
    <span className="page-sub tabular" data-testid="console-audit-countdown">
      {bgClaudeProcs > 0
        ? `事件守护 · 30m 漂移复核 · ${auditCountdownLabel}`
        : "事件守护 · 0 进程待机省流"}
    </span>
  );
}

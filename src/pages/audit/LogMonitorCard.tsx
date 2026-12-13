import { Activity } from "lucide-react";
import type { LogUnreadVisual } from "@/pages/audit/accountAuditHelpers";
import type { AccountAuditReport } from "@/types/guard";

interface LogMonitorCardProps {
  report: AccountAuditReport;
  unreadLogsCount: number;
  nonDenoisedLogCount: number;
  logVisual: LogUnreadVisual;
  onOpenLogs: () => void;
}

/** 账户审计左栏「日志监控」分组与「实时异常日志流」联动入口卡 */
export function LogMonitorCard({
  report,
  unreadLogsCount,
  nonDenoisedLogCount,
  logVisual,
  onOpenLogs,
}: LogMonitorCardProps) {
  const summaryText =
    report.local.desktop.cookie403Hits > 0
      ? `捕获 ${report.local.desktop.cookie403Hits} 条退出回传 Cookie 403 高危前兆；${report.denoisedOauth403Count} 条 OAuth 403 已降噪。`
      : report.local.desktop.cfShield403Hits > 0
      ? `403 消歧：${report.local.desktop.cfShield403Hits} 条 CF 入口盾（非封号）；${report.denoisedOauth403Count} 条背景 OAuth 403 已自动降噪。`
      : unreadLogsCount > 0
      ? `捕获 ${unreadLogsCount} 条待核异常事件（含鉴权 / 403 预警，未降噪）；另有 ${report.denoisedOauth403Count} 条背景 OAuth 403 已静默降噪。`
      : nonDenoisedLogCount > 0
      ? `近 24 小时已确认留档 ${nonDenoisedLogCount} 条历史记录（未读已清零）；另有 ${report.denoisedOauth403Count} 条背景 OAuth 403 已静默降噪。`
      : `近 24 小时日志平稳；${report.denoisedOauth403Count} 条背景 OAuth 403 已静默降噪。`;

  return (
    <div className="audit-history-section" data-testid="audit-log-monitor-section">
      <div className="audit-pane-hd">
        <span
          className="audit-pane-title"
          style={{ display: "inline-flex", alignItems: "center", gap: 5 }}
        >
          <Activity size={11.5} strokeWidth={1.6} />
          <span>日志监控</span>
        </span>
      </div>

      <button
        type="button"
        data-testid="audit-pulse-card"
        className={`audit-live-pulse ${logVisual.cardToneClass}`}
        onClick={onOpenLogs}
      >
        <div
          style={{
            width: "100%",
            display: "flex",
            alignItems: "center",
            justifyContent: "space-between",
            gap: 10,
            fontSize: 12,
            fontWeight: 500,
            color: "var(--text-strong)",
          }}
        >
          <span style={{ display: "flex", alignItems: "center", gap: 6 }}>
            <span className={logVisual.dotClass} />
            实时异常日志流
          </span>
          <span
            data-testid="audit-pulse-unread-badge"
            className={`${logVisual.chipClass} tabular`}
            style={{ height: 19, padding: "0 6px", fontSize: 10.5 }}
          >
            {logVisual.leftBadgeText}
          </span>
        </div>
        <div style={{ fontSize: 11.5, color: "var(--text-2)", lineHeight: 1.48 }}>
          {summaryText}
        </div>
        <div style={{ fontSize: 11.5, color: logVisual.leftCtaColor, fontWeight: 500 }}>
          {logVisual.leftCtaText}
        </div>
      </button>
    </div>
  );
}

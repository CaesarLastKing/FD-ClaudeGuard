import type { AiPlatformFilter } from "@/pages/nodes/gptStatusHelpers";
import type { FlowFilterTab } from "@/pages/nodes/nodesTrafficHelpers";

export interface LiveConnectionsHeaderProps {
  activeAnomCount: number;
  rejectedCount: number;
  liveCount: number;
  endedCount: number;
  totalVisibleCount: number;
  surfaceBreakdownText: string;
  groupName: string;
}

export interface LiveConnectionsFilterBarProps {
  platformFilter: AiPlatformFilter;
  onPlatformFilterChange: (next: AiPlatformFilter) => void;
  totalVisibleCount: number;
  claudeCount: number;
  geminiCount: number;
  gptCount: number;
  flowFilter: FlowFilterTab;
  onFlowFilterChange: (next: FlowFilterTab) => void;
  platformPoolCount: number;
  hasOrcaPresence: boolean;
  orcaCount: number;
  hasSplitClientSurfaces: boolean;
  clientCount: number;
  cliCount: number;
  webCount: number;
  totalAnomCount: number;
  rejectedCount: number;
  unlistedDomainCount: number;
  showAuxDomains: boolean;
  onToggleAuxDomains: () => void;
  showRecentHistory: boolean;
  onToggleRecentHistory: () => void;
  customDomainTotal: number;
  customDrawerOpen: boolean;
  onToggleCustomDrawer: () => void;
  groupName: string;
}

const metricLblStyle: React.CSSProperties = { fontSize: 11, color: "var(--text-3)" };
const metricValStyle: React.CSSProperties = {
  fontSize: 15,
  fontWeight: 500,
  lineHeight: 1.2,
  color: "var(--text-strong)",
};
const metricSubStyle: React.CSSProperties = {
  marginTop: 3,
  fontSize: 10.5,
  color: "var(--text-3)",
  overflow: "hidden",
  textOverflow: "ellipsis",
  whiteSpace: "nowrap",
};

/** 实时连接顶部严格 4 等分统计条 */
export function LiveConnectionsMetricStrip(props: LiveConnectionsHeaderProps) {
  return (
    <div className="guard-card metric-strip-equal tabular">
      <div className="metric-cell">
        <div style={metricLblStyle}>12h 未确认异常</div>
        <div style={{ marginTop: 4, display: "flex", alignItems: "baseline", gap: 4 }}>
          <span
            style={{
              ...metricValStyle,
              color: props.activeAnomCount > 0 ? "var(--bad-fg)" : "var(--text-strong)",
            }}
          >
            {props.activeAnomCount}
          </span>
          <span style={{ fontSize: 11, color: "var(--text-3)" }}>条</span>
        </div>
        <div style={metricSubStyle}>含防回传拦截 {props.rejectedCount} 条</div>
      </div>

      <div className="metric-cell">
        <div style={metricLblStyle}>活跃 / 15m 历史</div>
        <div style={{ marginTop: 4, display: "flex", alignItems: "baseline", gap: 5 }}>
          <span style={{ ...metricValStyle, color: "var(--text-strong)" }}>{props.liveCount}</span>
          <span style={{ fontSize: 11, color: "var(--text-3)" }}>活跃</span>
          <span style={{ color: "var(--text-4)" }}>·</span>
          <span style={{ ...metricValStyle, color: "var(--text-2)" }}>{props.endedCount}</span>
          <span style={{ fontSize: 11, color: "var(--text-3)" }}>近期</span>
        </div>
        <div style={metricSubStyle}>短连接结束后保留 15 分钟</div>
      </div>

      <div className="metric-cell">
        <div style={metricLblStyle}>AI 总连接</div>
        <div style={{ marginTop: 4, display: "flex", alignItems: "baseline", gap: 4 }}>
          <span style={metricValStyle}>{props.totalVisibleCount}</span>
          <span style={{ fontSize: 11, color: "var(--text-3)" }}>条</span>
        </div>
        <div data-testid="flow-surface-breakdown" style={metricSubStyle}>
          {props.surfaceBreakdownText}
        </div>
      </div>

      <div className="metric-cell">
        <div style={metricLblStyle}>锁定策略组</div>
        <div
          style={{
            marginTop: 4,
            fontSize: 13.5,
            fontWeight: 500,
            color: "var(--text-strong)",
            overflow: "hidden",
            textOverflow: "ellipsis",
            whiteSpace: "nowrap",
          }}
        >
          {props.groupName}
        </div>
        <div style={metricSubStyle}>Claude / Gemini / GPT 统一锁入同出口</div>
      </div>
    </div>
  );
}

/** 实时连接三平台筛选分段 + 来源/状态过滤栏 */
export function LiveConnectionsFilterBar(props: LiveConnectionsFilterBarProps) {
  const platTabs: Array<{ id: AiPlatformFilter; label: string; count: number; dotCls?: string }> = [
    { id: "all", label: "全部平台", count: props.totalVisibleCount },
    { id: "claude", label: "Claude", count: props.claudeCount, dotCls: "is-claude" },
    { id: "gemini", label: "Gemini", count: props.geminiCount, dotCls: "is-gemini" },
    { id: "gpt", label: "GPT", count: props.gptCount, dotCls: "is-gpt" },
  ];

  return (
    <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 10, paddingTop: 2, flexWrap: "wrap" }}>
      <div style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
        <div className="plat-filter-seg" role="tablist" aria-label="AI 平台筛选">
          {platTabs.map((t) => (
            <button
              key={t.id}
              type="button"
              data-testid={`btn-filter-plat-${t.id}`}
              className={`plat-filter-btn ${props.platformFilter === t.id ? "active" : ""}`}
              onClick={() => props.onPlatformFilterChange(t.id)}
            >
              {t.dotCls && <span className={`plat-filter-dot ${t.dotCls}`} />}
              <span>{t.label}</span>
              <span className="tabular" style={{ fontSize: 10.5, color: "var(--text-3)" }}>
                {t.count}
              </span>
            </button>
          ))}
        </div>

        <span aria-hidden="true" style={{ width: 1, height: 14, background: "var(--divider-strong)" }} />

        <div style={{ display: "flex", alignItems: "center", gap: 4, flexWrap: "wrap" }}>
          <button type="button" className={`filter-tab ${props.flowFilter === "all" ? "active" : ""}`} onClick={() => props.onFlowFilterChange("all")}>
            <span>全部连接</span>
            <span className="tabular" style={{ fontSize: 11, color: "var(--text-3)" }}>{props.platformPoolCount}</span>
          </button>
          {props.hasOrcaPresence && (
            <button type="button" data-testid="btn-filter-orca-conns" className={`filter-tab ${props.flowFilter === "orca" ? "active" : ""}`} onClick={() => props.onFlowFilterChange("orca")}>
              <span>Orca</span>
              <span className="tabular" style={{ fontSize: 11, color: "var(--text-3)" }}>{props.orcaCount}</span>
            </button>
          )}
          <button
            type="button"
            data-testid="btn-filter-client-conns"
            className={`filter-tab ${props.flowFilter === "client" ? "active" : ""}`}
            title={props.hasSplitClientSurfaces ? "包含桌面客户端、独立 CLI 与 Orca 的全部非网页客户端连接" : "仅查看客户端连接"}
            onClick={() => props.onFlowFilterChange("client")}
          >
            <span>{props.hasSplitClientSurfaces ? "全部客户端" : "客户端"}</span>
            <span className="tabular" style={{ fontSize: 11, color: "var(--text-3)" }}>{props.clientCount}</span>
          </button>
          {props.cliCount > 0 && (
            <button type="button" data-testid="btn-filter-cli-conns" className={`filter-tab ${props.flowFilter === "cli" ? "active" : ""}`} onClick={() => props.onFlowFilterChange("cli")}>
              <span>独立 CLI</span>
              <span className="tabular" style={{ fontSize: 11, color: "var(--text-3)" }}>{props.cliCount}</span>
            </button>
          )}
          <button type="button" data-testid="btn-filter-web-conns" className={`filter-tab ${props.flowFilter === "web" ? "active" : ""}`} onClick={() => props.onFlowFilterChange("web")}>
            <span>网页端</span>
            <span className="tabular" style={{ fontSize: 11, color: "var(--text-3)" }}>{props.webCount}</span>
          </button>
          <button type="button" className={`filter-tab ${props.flowFilter === "anomaly" ? "active" : ""}`} onClick={() => props.onFlowFilterChange("anomaly")}>
            <span>仅看异常</span>
            <span className="tabular" style={{ fontSize: 11, color: "var(--text-3)" }}>{props.totalAnomCount}</span>
          </button>
          <button type="button" className={`filter-tab ${props.flowFilter === "rejected" ? "active" : ""}`} onClick={() => props.onFlowFilterChange("rejected")}>
            <span>遥测拦截</span>
            <span className="tabular" style={{ fontSize: 11, color: "var(--text-3)" }}>{props.rejectedCount}</span>
          </button>
          {props.unlistedDomainCount > 0 && (
            <button type="button" data-testid="btn-filter-unlisted-domains" className={`filter-tab ${props.flowFilter === "unlisted" ? "active" : ""}`} onClick={() => props.onFlowFilterChange("unlisted")}>
              <span>未收录新域</span>
              <span className="tabular" style={{ fontSize: 11, color: "var(--text-3)" }}>{props.unlistedDomainCount}</span>
            </button>
          )}
        </div>
      </div>

      <div style={{ display: "flex", alignItems: "center", gap: 6, flexShrink: 0 }}>
        <button type="button" data-testid="btn-toggle-aux-domains" className={`flow-toggle-chip ${props.showAuxDomains ? "is-on" : ""}`} onClick={props.onToggleAuxDomains} title="显示或隐藏 AI 进程访问的附属工具域与遥测域">
          <span className="dot" />
          <span>附属域</span>
        </button>
        <button type="button" data-testid="btn-toggle-recent-history" className={`flow-toggle-chip ${props.showRecentHistory ? "is-on" : ""}`} onClick={props.onToggleRecentHistory} title="保留最近 15 分钟已结束的短连接留痕，解决 CLI 闲置显示 0 条的问题">
          <span className="dot" />
          <span>15m 历史</span>
        </button>
        {props.customDomainTotal > 0 && (
          <button type="button" data-testid="btn-toggle-custom-domains" className={`custom-dom-pill ${props.customDrawerOpen ? "is-open" : ""}`} onClick={props.onToggleCustomDrawer} title={`查看或移出已收编的自定义域名（默认省略 :443 与 ${props.groupName}）`}>
            <span>已收编域</span>
            <span className="tabular" style={{ color: "var(--text-3)" }}>{props.customDomainTotal}</span>
            <span className="chev" aria-hidden="true">▾</span>
          </button>
        )}
      </div>
    </div>
  );
}

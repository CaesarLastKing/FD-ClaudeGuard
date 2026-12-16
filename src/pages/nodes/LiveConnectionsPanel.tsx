import { useEffect, useState, type MouseEvent } from "react";
import { resolveConnAiPlatform, type AiPlatformFilter } from "@/pages/nodes/gptStatusHelpers";
import { LiveConnectionsFilterBar, LiveConnectionsMetricStrip } from "@/pages/nodes/LiveConnectionsFilterBar";
import { LiveConnRow } from "@/pages/nodes/LiveConnRow";
import {
  isConnRejected,
  resolveConnClientSurface,
  resolveConnDomainKind,
  type FlowFilterTab,
} from "@/pages/nodes/nodesTrafficHelpers";
import type { ClaudeConn, CustomDomainAction } from "@/types/guard";

export interface LiveConnectionsPanelProps {
  conns: ClaudeConn[];
  connsError: string | null;
  nowMs: number;
  connected: boolean;
  groupName: string;
  ackedFlowIds: string[];
  bgClaudeOrcaProcs: number;
  customClaudeDomains: string[];
  customRejectDomains: string[];
  closingConnId: string | null;
  mutatingDomain: string | null;
  onReloadConns: () => void;
  onCloseConn: (id: string) => void;
  onCustomDomainAction: (rawHost: string, action: CustomDomainAction) => void;
  showTip: (e: MouseEvent<HTMLElement>, content: string) => void;
  hideTip: () => void;
}

function CustomDomainsDrawer({
  customClaudeDomains,
  customRejectDomains,
  mutatingDomain,
  onRemove,
  showTip,
  hideTip,
}: {
  customClaudeDomains: string[];
  customRejectDomains: string[];
  mutatingDomain: string | null;
  onRemove: (domain: string) => void;
  showTip: (e: MouseEvent<HTMLElement>, content: string) => void;
  hideTip: () => void;
}) {
  return (
    <div className="custom-dom-drawer" data-testid="custom-domains-drawer">
      <div className="custom-dom-chips">
        <span style={{ fontSize: 11, color: "var(--text-3)", marginRight: 2 }}>已收编规则：</span>
        {customClaudeDomains.map((d) => (
          <span key={`c-${d}`} className="custom-dom-chip">
            <span className="tag-dot" style={{ background: "var(--primary)" }} />
            <span>{d}</span>
            <span style={{ fontSize: 10, color: "var(--text-3)" }}>专用组</span>
            <button type="button" className="rm-btn" disabled={mutatingDomain !== null} data-testid={`btn-rm-custom-domain-${d}`} title="移出自定义规则" onClick={() => onRemove(d)}>
              ×
            </button>
          </span>
        ))}
        {customRejectDomains.map((d) => (
          <span key={`r-${d}`} className="custom-dom-chip">
            <span className="tag-dot" style={{ background: "var(--bad-dot)" }} />
            <span>{d}</span>
            <span style={{ fontSize: 10, color: "var(--text-3)" }}>已拦截</span>
            <button type="button" className="rm-btn" disabled={mutatingDomain !== null} data-testid={`btn-rm-custom-domain-${d}`} title="移出自定义规则" onClick={() => onRemove(d)}>
              ×
            </button>
          </span>
        ))}
      </div>
      <span
        style={{ fontSize: 10.5, color: "var(--text-3)", cursor: "help" }}
        onMouseEnter={(e) => showTip(e, "所有自定义域名规则均同步持久化至 Script.js 与生效配置，撤回时一键清空。")}
        onMouseLeave={hideTip}
      >
        已同步规则
      </span>
    </div>
  );
}

function filterConnsByFlow(pool: ClaudeConn[], flowFilter: FlowFilterTab): ClaudeConn[] {
  if (flowFilter === "orca") return pool.filter((c) => resolveConnClientSurface(c).kind === "orca");
  if (flowFilter === "client") {
    return pool.filter((c) => {
      const k = resolveConnClientSurface(c).kind;
      return k === "desktop" || k === "cli" || k === "orca";
    });
  }
  if (flowFilter === "cli") return pool.filter((c) => resolveConnClientSurface(c).kind === "cli");
  if (flowFilter === "web") return pool.filter((c) => resolveConnClientSurface(c).kind === "web");
  if (flowFilter === "anomaly") return pool.filter((c) => c.anomaly);
  if (flowFilter === "rejected") return pool.filter(isConnRejected);
  if (flowFilter === "unlisted") return pool.filter((c) => c.isUnlistedDomain);
  return pool;
}

function computeConnectionsStats(
  conns: ClaudeConn[],
  platformFilter: AiPlatformFilter,
  showAuxDomains: boolean,
  showRecentHistory: boolean,
  ackedFlowIds: string[],
  bgClaudeOrcaProcs: number
) {
  const visiblePool = conns.filter((c) => {
    if (!showRecentHistory && Boolean(c.endedAtMs)) return false;
    if (!showAuxDomains && resolveConnDomainKind(c) === "aux" && !isConnRejected(c) && !c.anomaly) return false;
    return true;
  });
  const claudeCount = visiblePool.filter((c) => resolveConnAiPlatform(c) === "claude").length;
  const geminiCount = visiblePool.filter((c) => resolveConnAiPlatform(c) === "gemini").length;
  const gptCount = visiblePool.filter((c) => resolveConnAiPlatform(c) === "gpt").length;
  const platformPool =
    platformFilter === "all" ? visiblePool : visiblePool.filter((c) => resolveConnAiPlatform(c) === platformFilter);
  const liveCount = platformPool.filter((c) => !c.endedAtMs).length;
  const endedCount = platformPool.length - liveCount;
  const activeAnomCount = platformPool.filter((c) => !c.endedAtMs && c.anomaly && !c.acked && !ackedFlowIds.includes(c.id)).length;
  const totalAnomCount = platformPool.filter((c) => c.anomaly).length;
  const rejectedCount = platformPool.filter(isConnRejected).length;
  const unlistedDomainCount = platformPool.filter((c) => c.isUnlistedDomain).length;
  const orcaCount = platformPool.filter((c) => resolveConnClientSurface(c).kind === "orca").length;
  const desktopCount = platformPool.filter((c) => resolveConnClientSurface(c).kind === "desktop").length;
  const cliCount = platformPool.filter((c) => resolveConnClientSurface(c).kind === "cli").length;
  const webCount = platformPool.filter((c) => resolveConnClientSurface(c).kind === "web").length;
  const hasOrcaPresence = orcaCount > 0 || bgClaudeOrcaProcs > 0;
  const hasSplitClientSurfaces = hasOrcaPresence || cliCount > 0;
  const surfaceBreakdownText =
    visiblePool.length === 0
      ? "等待捕获桌面端、CLI 与网页端连接"
      : geminiCount > 0 || gptCount > 0
      ? `Claude ${claudeCount} · Gemini ${geminiCount} · GPT ${gptCount}`
      : [
          ...(hasOrcaPresence ? [`Orca ${orcaCount}`] : []),
          `${hasSplitClientSurfaces ? "桌面客户端" : "客户端"} ${desktopCount}`,
          ...(cliCount > 0 ? [`CLI ${cliCount}`] : []),
          `网页端 ${webCount}`,
        ].join(" · ");
  return {
    visiblePool, claudeCount, geminiCount, gptCount, platformPool, liveCount, endedCount,
    activeAnomCount, totalAnomCount, rejectedCount, unlistedDomainCount, orcaCount,
    desktopCount, cliCount, webCount, hasOrcaPresence, hasSplitClientSurfaces, surfaceBreakdownText,
  };
}

/** 实时连接子页：支持 Claude / Gemini / GPT 三平台区分与多维筛选 */
export function LiveConnectionsPanel(props: LiveConnectionsPanelProps) {
  const {
    conns, connsError, nowMs, connected, groupName, ackedFlowIds, bgClaudeOrcaProcs,
    customClaudeDomains, customRejectDomains, closingConnId, mutatingDomain,
    onReloadConns, onCloseConn, onCustomDomainAction, showTip, hideTip,
  } = props;

  const [platformFilter, setPlatformFilter] = useState<AiPlatformFilter>("all");
  const [flowFilter, setFlowFilter] = useState<FlowFilterTab>("all");
  const [showAuxDomains, setShowAuxDomains] = useState(true);
  const [showRecentHistory, setShowRecentHistory] = useState(true);
  const [customDrawerOpen, setCustomDrawerOpen] = useState(false);

  const st = computeConnectionsStats(
    conns, platformFilter, showAuxDomains, showRecentHistory, ackedFlowIds, bgClaudeOrcaProcs
  );

  useEffect(() => {
    if ((flowFilter === "unlisted" && st.unlistedDomainCount === 0) || (flowFilter === "orca" && !st.hasOrcaPresence) || (flowFilter === "cli" && st.cliCount === 0)) {
      setFlowFilter("all");
    }
  }, [flowFilter, st.unlistedDomainCount, st.hasOrcaPresence, st.cliCount]);

  const customDomainTotal = customClaudeDomains.length + customRejectDomains.length;
  const shownConns = filterConnsByFlow(st.platformPool, flowFilter);

  return (
    <>
      <LiveConnectionsMetricStrip
        activeAnomCount={st.activeAnomCount}
        rejectedCount={st.rejectedCount}
        liveCount={st.liveCount}
        endedCount={st.endedCount}
        totalVisibleCount={st.visiblePool.length}
        surfaceBreakdownText={st.surfaceBreakdownText}
        groupName={groupName}
      />

      <LiveConnectionsFilterBar
        platformFilter={platformFilter}
        onPlatformFilterChange={setPlatformFilter}
        totalVisibleCount={st.visiblePool.length}
        claudeCount={st.claudeCount}
        geminiCount={st.geminiCount}
        gptCount={st.gptCount}
        flowFilter={flowFilter}
        onFlowFilterChange={setFlowFilter}
        platformPoolCount={st.platformPool.length}
        hasOrcaPresence={st.hasOrcaPresence}
        orcaCount={st.orcaCount}
        hasSplitClientSurfaces={st.hasSplitClientSurfaces}
        clientCount={st.desktopCount + st.cliCount + st.orcaCount}
        cliCount={st.cliCount}
        webCount={st.webCount}
        totalAnomCount={st.totalAnomCount}
        rejectedCount={st.rejectedCount}
        unlistedDomainCount={st.unlistedDomainCount}
        showAuxDomains={showAuxDomains}
        onToggleAuxDomains={() => setShowAuxDomains((v) => !v)}
        showRecentHistory={showRecentHistory}
        onToggleRecentHistory={() => setShowRecentHistory((v) => !v)}
        customDomainTotal={customDomainTotal}
        customDrawerOpen={customDrawerOpen}
        onToggleCustomDrawer={() => setCustomDrawerOpen((v) => !v)}
        groupName={groupName}
      />

      <div className="guard-card">
        {customDrawerOpen && customDomainTotal > 0 && (
          <CustomDomainsDrawer
            customClaudeDomains={customClaudeDomains}
            customRejectDomains={customRejectDomains}
            mutatingDomain={mutatingDomain}
            onRemove={(d) => onCustomDomainAction(d, "remove")}
            showTip={showTip}
            hideTip={hideTip}
          />
        )}
        {connsError && conns.length > 0 && (
          <div
            data-testid="live-conns-stale-banner"
            style={{
              padding: "8px 14px",
              fontSize: 11.5,
              color: "var(--bad-fg)",
              background: "var(--bad-bg)",
              borderBottom: "1px solid var(--bad-border)",
              display: "flex",
              alignItems: "center",
              justifyContent: "space-between",
              gap: 10,
            }}
          >
            <span>连接采集失败，当前展示上次缓存数据（已暂停计时）：{connsError}</span>
            <button type="button" className="guard-btn guard-btn-flat guard-btn-xs" onClick={onReloadConns}>
              立即重连
            </button>
          </div>
        )}
        <div className="table-scroll-x" data-testid="live-conns-table">
          <div className="conn-col-head">
            <span>目标 / 平台与进程</span>
            <span>链路意图</span>
            <span>状态</span>
            <span>命中规则</span>
            <span>出口 / 异常链路</span>
            <span>时长 / 流量</span>
            <span style={{ textAlign: "right" }}>操作</span>
          </div>

          {shownConns.length === 0 ? (
            <div style={{ padding: "28px 18px", textAlign: "center", fontSize: 12, color: "var(--text-3)" }}>
              {connsError
                ? `拉取实时连接失败：${connsError}（请点击右上角刷新重试）`
                : !connected
                ? "尚未连接 Clash Verge Mihomo 命名管道，暂无法采集实时连接流量。"
                : flowFilter === "unlisted"
                ? "当前连接均已命中已知 AI 业务或遥测清单，未发现未收录新域名。"
                : "当前条件下无实时连接记录。"}
            </div>
          ) : (
            <div>
              {shownConns.map((c) => (
                <LiveConnRow
                  key={c.id}
                  c={c}
                  nowMs={nowMs}
                  groupName={groupName}
                  acked={Boolean(c.acked) || ackedFlowIds.includes(c.id)}
                  closingConnId={closingConnId}
                  mutatingDomain={mutatingDomain}
                  onCloseConn={onCloseConn}
                  onCustomDomainAction={onCustomDomainAction}
                  showTip={showTip}
                  hideTip={hideTip}
                />
              ))}
            </div>
          )}
        </div>
      </div>
    </>
  );
}

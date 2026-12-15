import { useEffect, useRef, useState } from "react";
import { Check, Loader2, Radar, RefreshCw } from "lucide-react";
import { HoverTooltip, useHoverTooltip } from "@/components/HoverTooltip";
import { ThinScrollArea } from "@/components/ThinScrollArea";
import { usePageVisiblePolling } from "@/hooks/usePageVisiblePolling";
import { ipc } from "@/lib/ipc";
import {
  extractRegionCode,
  formatCleanNodeName,
} from "@/lib/protocol";
import { NodeQualityRow } from "@/pages/nodes/NodeQualityRow";
import {
  formatChainSummary,
  formatConnDuration,
  formatDisplayHost,
  formatEndedAgo,
  formatRuleSummary,
  isConnRejected,
  isCurrentLockedNodeUnavailable,
  isSameRegionNode,
  isVerifiedFixedSingleIpNode,
  isVerifiedPureFixedNode,
  resolveConnClientSurface,
  resolveConnDomainKind,
  sortNodesForDisplay,
  type FlowFilterTab,
  type NodeFilterTab,
} from "@/pages/nodes/nodesTrafficHelpers";
import { useGuardStore } from "@/stores/guardStore";
import type { ClaudeConn, CustomDomainAction, NodeItem } from "@/types/guard";

export { isVerifiedFixedSingleIpNode, isVerifiedPureFixedNode, resolveConnClientSurface };

export function NodesTrafficPage() {
  const subTab = useGuardStore((s) => s.nodesSubTab);
  const setSubTab = useGuardStore((s) => s.setNodesSubTab);
  const nodeFilter: NodeFilterTab = useGuardStore((s) => s.nodesQualityFilter);
  const setNodeFilter = useGuardStore((s) => s.setNodesQualityFilter);
  const [flowFilter, setFlowFilter] = useState<FlowFilterTab>("all");
  const [showAuxDomains, setShowAuxDomains] = useState(true);
  const [showRecentHistory, setShowRecentHistory] = useState(true);
  const [conns, setConns] = useState<ClaudeConn[]>([]);
  const [connsError, setConnsError] = useState<string | null>(null);
  const [nowMs, setNowMs] = useState<number>(() => Date.now());
  const [refreshingNodes, setRefreshingNodes] = useState(false);
  const [loadingConns, setLoadingConns] = useState(false);
  const [closingConnId, setClosingConnId] = useState<string | null>(null);
  const [customDrawerOpen, setCustomDrawerOpen] = useState(false);
  const [mutatingDomain, setMutatingDomain] = useState<string | null>(null);
  const connsReqSeqRef = useRef(0);
  const { tip, showTip, hideTip } = useHoverTooltip();

  const snapshot = useGuardStore((s) => s.snapshot);
  const nodeReport = useGuardStore((s) => s.nodeReport);
  const deepAudit = useGuardStore((s) => s.deepAudit);
  const config = useGuardStore((s) => s.config);
  const fixing = useGuardStore((s) => s.fixing);
  const switchingNodeName = useGuardStore((s) => s.switchingNodeName);
  const retestingCurrentNode = useGuardStore((s) => s.retestingCurrentNode);
  const ackedFlowIds = useGuardStore((s) => s.ackedFlowIds);
  const ackAllFlowIds = useGuardStore((s) => s.ackAllFlowIds);
  const refreshNodes = useGuardStore((s) => s.refreshNodes);
  const retestCurrentLockedNode = useGuardStore((s) => s.retestCurrentLockedNode);
  const startDeepNodeAudit = useGuardStore((s) => s.startDeepNodeAudit);
  const cancelDeepNodeAudit = useGuardStore((s) => s.cancelDeepNodeAudit);
  const switchNode = useGuardStore((s) => s.switchNode);
  const openRiskModal = useGuardStore((s) => s.openRiskModal);
  const pushToast = useGuardStore((s) => s.pushToast);

  const connsErrorRef = useRef<string | null>(null);

  const loadConns = async () => {
    if (loadingConns) return;
    const seq = ++connsReqSeqRef.current;
    setLoadingConns(true);
    try {
      const list = await ipc.getLiveConnections();
      if (seq !== connsReqSeqRef.current) return;
      setConns(list);
      connsErrorRef.current = null;
      setConnsError(null);
      setNowMs(Date.now());
    } catch (err) {
      if (seq !== connsReqSeqRef.current) return;
      const msg = String(err);
      connsErrorRef.current = msg;
      setConnsError(msg);
      pushToast("拉取实时连接失败", msg, "danger");
    } finally {
      // P0-3：无论期间 3s 轮询或切页是否推进了 connsReqSeqRef，手动刷新结束必须复位 loadingConns，绝不永久锁死刷新按钮
      setLoadingConns(false);
    }
  };

  const connsPollInFlightRef = useRef(false);

  useEffect(() => {
    hideTip();
  }, [subTab, hideTip]);

  usePageVisiblePolling({
    enabled: subTab === "traffic",
    pollMs: 3000,
    tickMs: 1000,
    onPoll: () => {
      if (connsPollInFlightRef.current) return;
      connsPollInFlightRef.current = true;
      const seq = ++connsReqSeqRef.current;
      void ipc
        .getLiveConnections()
        .then((list) => {
          if (seq !== connsReqSeqRef.current) return;
          const wasFailed = connsErrorRef.current !== null;
          setConns(list);
          connsErrorRef.current = null;
          setConnsError(null);
          setNowMs(Date.now());
          if (wasFailed) {
            void ipc.logFrontendEvent("INFO", "NodesTrafficPage", "实时连接采集已恢复");
          }
        })
        .catch((err) => {
          if (seq !== connsReqSeqRef.current) return;
          const msg = String(err);
          const firstFailure = connsErrorRef.current === null;
          connsErrorRef.current = msg;
          setConnsError(msg);
          if (firstFailure) {
            void ipc.logFrontendEvent("WARN", "NodesTrafficPage", `拉取实时连接失败: ${msg}`);
          }
        })
        .finally(() => {
          connsPollInFlightRef.current = false;
        });
    },
    onTick: () => {
      if (!connsErrorRef.current) {
        setNowMs(Date.now());
      }
    },
  });

  const handleCloseConn = async (id: string) => {
    if (closingConnId) return;
    setClosingConnId(id);
    try {
      await ipc.closeConnection(id);
      pushToast("已掐断异常连接", `已调用 Mihomo DELETE /connections/${id.slice(0, 8)}。`, "ok");
      await loadConns();
    } catch (err) {
      pushToast("掐断连接失败", String(err), "danger");
    } finally {
      setClosingConnId(null);
    }
  };

  /** ND-05：从「未收录新域雷达」一键锁入 Claude-Fixed、加入 REJECT 拦截，或移出自定义域名 */
  const handleCustomDomainAction = async (rawHost: string, action: CustomDomainAction) => {
    const clean = formatDisplayHost(rawHost).trim();
    if (!clean || mutatingDomain) return;
    setMutatingDomain(clean);
    try {
      const res = await ipc.manageCustomClaudeDomain(clean, action);
      useGuardStore.setState({ config: res.config });
      pushToast(
        action === "claude_fixed"
          ? "已锁入 Claude-Fixed"
          : action === "reject"
          ? "已加入遥测拦截"
          : "已移出自定义规则",
        res.message,
        "ok"
      );
      await loadConns();
    } catch (err) {
      pushToast("更新自定义域名规则失败", String(err), "danger");
    } finally {
      setMutatingDomain(null);
    }
  };

  const handleAckAllFlows = async () => {
    if (snapshot.killSwitchActive) {
      pushToast(
        "当前正处于熔断阻断状态",
        "必须先切回安全节点并实测通过后才可解除流量红灯。",
        "danger"
      );
      return;
    }
    const anomIds = conns.filter((c) => c.anomaly).map((c) => c.id);
    const ok = await ackAllFlowIds(anomIds);
    if (ok) {
      pushToast(
        "已清零当前异常拦截角标",
        "已同步消除侧边栏与悬浮窗报警灯，历史拦截明细仍保留在下方列表供查验。",
        "ok"
      );
    }
  };

  /** 严格比对当前节点与目标节点地区前缀（与列表「同区热备」100% 同源，绝不将未知 GL 或 JP -> US 误判为同区热备） */
  const requestSwitch = (nodeName: string) => {
    const curNode = nodeReport.currentNode;
    const curItem = nodeReport.nodes.find((n) => n.isCurrent);
    const targetItem = nodeReport.nodes.find((n) => n.name === nodeName);
    const sameRegion = isSameRegionNode(curItem, curNode, targetItem, nodeName);
    const fromCode = curItem?.regionCode || extractRegionCode(curNode);
    const toCode = targetItem?.regionCode || extractRegionCode(nodeName);
    const hasProcs = snapshot.bgClaudeProcs > 0;
    const calmLocked = config.calm24h && !snapshot.nodeDown;

    openRiskModal({
      tone: snapshot.nodeDown || calmLocked ? "danger" : sameRegion ? "ok" : "warn",
      badge: calmLocked ? "24h 冷静期硬锁" : sameRegion ? "同区热备" : "跨洲切换",
      title: snapshot.nodeDown
        ? "主节点故障 · 应急容灾切换"
        : calmLocked
        ? "24h 冷静保护期 · 严禁切换节点"
        : "节点切换风险评估",
      subtitle: calmLocked
        ? "当前节点健康可用，新号 / 刚付费 24 小时支付反欺诈复审窗口内默认禁止切换节点"
        : sameRegion
        ? "同地区热备切换，清零后台进程后可立即无缝接管"
        : "跨地区/跨洲切换，建议切换后静默等待 15 ~ 30 分钟再使用 Claude",
      routeCompare: {
        fromCode,
        fromName: curNode,
        fromRole: snapshot.nodeDown ? "当前失效" : "当前锁定",
        fromDanger: snapshot.nodeDown,
        toCode,
        toName: nodeName,
        toRole: sameRegion ? "同地区热备" : "跨区目标节点",
      },
      rows: [
        {
          label: "当前状态",
          value: hasProcs
            ? (snapshot.bgClaudeOrcaProcs ?? 0) > 0
              ? `检测到 ${snapshot.bgClaudeProcs} 个 Claude 进程（含 Orca CLI ×${snapshot.bgClaudeOrcaProcs}）；清退仅杀 Claude 子进程，不关闭 Orca`
              : `检测到 ${snapshot.bgClaudeProcs} 个 Claude 后台进程运行中；防火墙守护中`
            : "Claude 后台进程为 0（安全）；防火墙守护中",
          tone: hasProcs ? "danger" : "ok",
        },
        {
          label: "建议等待",
          value: sameRegion
            ? "同地区热备切换：清零进程后可立即接管，无需等待跨洲静默期"
            : "跨国/跨洲切换：建议完成后静默等待 15 ~ 30 分钟再启动 Claude，避免瞬移风控",
        },
        {
          label: "风控提示",
          value: calmLocked
            ? "24h 冷静保护已生效：当前节点正常时已默认拦截切点（仅节点真不可用时允许容灾切换）"
            : "确认切换将更新策略组并立即重跑出口 IP 实测",
          tone: calmLocked ? "danger" : "normal",
        },
      ],
      footTip: calmLocked
        ? "如需关闭冷静保护，可前往「系统设置 → 安全策略」关闭 24h 冷静保护模式"
        : hasProcs
        ? undefined
        : "切换后自动重跑出口归属地实测",
      primaryLabel: calmLocked
        ? "保持当前节点，取消切换"
        : hasProcs
        ? "先清零 Claude 进程并切换"
        : "确认切换并重测出口",
      onPrimary: calmLocked
        ? () => {}
        : async () => {
            if (hasProcs) {
              await ipc.killClaudeProcesses(true);
            }
            await switchNode(nodeName, true);
          },
      dangerLabel: calmLocked
        ? "忽略 24h 冷静保护，强制切换"
        : hasProcs
        ? "忽略风险，直接切换"
        : undefined,
      onDanger: calmLocked
        ? async () => {
            if (hasProcs) {
              await ipc.killClaudeProcesses(true);
            }
            await switchNode(nodeName, true);
          }
        : hasProcs
        ? async () => {
            await switchNode(nodeName, true);
          }
        : undefined,
    });
  };

  // ---- 节点分类统计 ----
  const usableNodes = nodeReport.nodes.filter((n) => !n.blocked && !n.cfBlocked);
  const fixedSingleIpNodes = usableNodes.filter(isVerifiedFixedSingleIpNode);
  const unusableNodes = nodeReport.nodes.filter((n) => n.blocked || n.cfBlocked);
  const curNodeItem = nodeReport.nodes.find((n) => n.isCurrent);
  const curNodeUnavailable = Boolean(
    snapshot.nodeDown ||
      (curNodeItem && isCurrentLockedNodeUnavailable(curNodeItem, snapshot.nodeDown))
  );
  const curRegionCode =
    curNodeItem?.regionCode || extractRegionCode(nodeReport.currentNode) || "GL";
  const sameRegionUsableNodes = usableNodes.filter(
    (n) => n.isCurrent || isSameRegionNode(curNodeItem, nodeReport.currentNode, n, n.name)
  );
  const landingBlockedNodes = unusableNodes.filter(
    (n) =>
      n.claudeStatus === "blocked" ||
      n.claudeLabel?.includes("禁区") ||
      n.asnShort?.includes("禁区") ||
      n.recommendation?.includes("禁区")
  );
  const otherUnusableNodes = unusableNodes.filter((n) => !landingBlockedNodes.includes(n));
  const timeoutNodes = unusableNodes.filter(
    (n) => n.claudeStatus === "offline" || n.claudeLabel?.includes("超时")
  );
  const nameBlockedCount =
    nodeReport.nameBlockedCount ??
    Math.max(0, nodeReport.filteredBlockedCount - landingBlockedNodes.length);
  const subscriptionTotalNodes =
    nodeReport.subscriptionTotalNodes && nodeReport.subscriptionTotalNodes >= nodeReport.nodes.length
      ? nodeReport.subscriptionTotalNodes
      : nodeReport.nodes.length + nameBlockedCount;

  // 当「当前锁定节点」处于不可用/隔离态时，在默认「可用节点」Tab 首行仍置顶展示以便第一时间原地重测（顶部可用数统计保持诚实不变）
  const rawDisplayedNodes: NodeItem[] =
    nodeFilter === "usable"
      ? curNodeItem && curNodeUnavailable && !usableNodes.some((n) => n.name === curNodeItem.name)
        ? [curNodeItem, ...usableNodes]
        : usableNodes
      : nodeFilter === "fixed"
      ? fixedSingleIpNodes
      : nodeFilter === "same"
      ? sameRegionUsableNodes
      : unusableNodes;
  const displayedNodes: NodeItem[] = sortNodesForDisplay(
    rawDisplayedNodes,
    curNodeItem,
    nodeReport.currentNode
  );

  const scopeRetestLabel =
    nodeFilter === "usable"
      ? "重测可用节点"
      : nodeFilter === "fixed"
      ? "重测固定单 IP"
      : nodeFilter === "same"
      ? "重测同区热备"
      : "重测隔离区";

  // ---- 实时流量统计（支持 15m 短连接历史 + 核心/附属域开关 + Orca/桌面/CLI/网页四端拆分） ----
  const visiblePool = conns.filter((c) => {
    const isEnded = Boolean(c.endedAtMs);
    if (!showRecentHistory && isEnded) return false;
    if (!showAuxDomains && resolveConnDomainKind(c) === "aux" && !isConnRejected(c) && !c.anomaly) {
      return false;
    }
    return true;
  });
  const liveConnsOnly = visiblePool.filter((c) => !c.endedAtMs);
  const endedConnsCount = visiblePool.length - liveConnsOnly.length;
  const activeAnomCount = liveConnsOnly.filter(
    (c) => c.anomaly && !c.acked && !ackedFlowIds.includes(c.id)
  ).length;
  const totalAnomCount = visiblePool.filter((c) => c.anomaly).length;
  const rejectedCount = visiblePool.filter(isConnRejected).length;
  const unlistedDomainCount = visiblePool.filter((c) => c.isUnlistedDomain).length;

  const orcaConnsCount = visiblePool.filter((c) => resolveConnClientSurface(c).kind === "orca").length;
  const desktopConnsCount = visiblePool.filter((c) => resolveConnClientSurface(c).kind === "desktop").length;
  const cliConnsCount = visiblePool.filter((c) => resolveConnClientSurface(c).kind === "cli").length;
  const clientConnsCount = desktopConnsCount + cliConnsCount + orcaConnsCount;
  const webConnsCount = visiblePool.filter((c) => resolveConnClientSurface(c).kind === "web").length;
  const hasOrcaPresence = orcaConnsCount > 0 || (snapshot.bgClaudeOrcaProcs ?? 0) > 0;

  useEffect(() => {
    if (flowFilter === "unlisted" && unlistedDomainCount === 0) {
      setFlowFilter("all");
    } else if (flowFilter === "orca" && !hasOrcaPresence) {
      setFlowFilter("all");
    } else if (flowFilter === "cli" && cliConnsCount === 0) {
      setFlowFilter("all");
    }
  }, [flowFilter, unlistedDomainCount, hasOrcaPresence, cliConnsCount]);
  const customClaudeDomains = config.customClaudeDomains ?? [];
  const customRejectDomains = config.customRejectDomains ?? [];
  const customDomainTotal = customClaudeDomains.length + customRejectDomains.length;

  const hasSplitClientSurfaces = hasOrcaPresence || cliConnsCount > 0;
  const surfaceBreakdownText =
    visiblePool.length === 0
      ? "等待捕获桌面端、CLI 与网页端连接"
      : [
          ...(hasOrcaPresence ? [`Orca ${orcaConnsCount}`] : []),
          `${hasSplitClientSurfaces ? "桌面客户端" : "客户端"} ${desktopConnsCount}`,
          ...(cliConnsCount > 0 ? [`CLI ${cliConnsCount}`] : []),
          `网页端 ${webConnsCount}`,
        ].join(" · ");

  const shownConns =
    flowFilter === "orca"
      ? visiblePool.filter((c) => resolveConnClientSurface(c).kind === "orca")
      : flowFilter === "client"
      ? visiblePool.filter((c) => {
          const k = resolveConnClientSurface(c).kind;
          return k === "desktop" || k === "cli" || k === "orca";
        })
      : flowFilter === "cli"
      ? visiblePool.filter((c) => resolveConnClientSurface(c).kind === "cli")
      : flowFilter === "web"
      ? visiblePool.filter((c) => resolveConnClientSurface(c).kind === "web")
      : flowFilter === "anomaly"
      ? visiblePool.filter((c) => c.anomaly)
      : flowFilter === "rejected"
      ? visiblePool.filter(isConnRejected)
      : flowFilter === "unlisted"
      ? visiblePool.filter((c) => c.isUnlistedDomain)
      : visiblePool;

  const renderNodeRow = (n: NodeItem) => (
    <NodeQualityRow
      key={n.name}
      node={n}
      curNodeItem={curNodeItem}
      currentNodeName={nodeReport.currentNode}
      nodeDown={snapshot.nodeDown}
      switchingNodeName={switchingNodeName}
      retestingCurrentNode={retestingCurrentNode}
      deepAuditRunning={deepAudit.running}
      deepAuditCurrentNode={deepAudit.currentNode}
      fixing={fixing}
      showTip={showTip}
      hideTip={hideTip}
      onRetestCurrent={() => void retestCurrentLockedNode()}
      onRequestSwitch={requestSwitch}
    />
  );

  return (
    <section
      style={{
        display: "flex",
        flex: 1,
        minHeight: 0,
        flexDirection: "column",
        background: "var(--bg-canvas)",
      }}
    >
      <HoverTooltip tip={tip} testId="node-hover-tooltip" />

      {/* 58px 单行页头 */}
      <div className="page-hd">
        <div className="page-hd-left">
          <h1 className="page-title">节点流量</h1>
          <span className="page-sub">Claude + AGY 双平台评估 · 同区容灾 · 12h 流量监控</span>
        </div>

        <div style={{ display: "flex", alignItems: "center", gap: 8, flexShrink: 0 }}>
          {subTab === "traffic" && activeAnomCount > 0 && !snapshot.killSwitchActive && (
            <button
              type="button"
              className="guard-btn guard-btn-flat"
              onClick={() => void handleAckAllFlows()}
            >
              <Check size={13} strokeWidth={1.55} style={{ color: "var(--text-2)" }} />
              <span>全部标为已处理</span>
            </button>
          )}

          <button
            type="button"
            disabled={refreshingNodes || loadingConns}
            className="guard-btn guard-btn-flat"
            onClick={async () => {
              if (subTab === "quality") {
                setRefreshingNodes(true);
                try {
                  const ok = await refreshNodes(false);
                  if (ok) {
                    const latest = useGuardStore.getState().nodeReport;
                    pushToast(
                      "已刷新节点状态",
                      `已加载 ${latest.nodes.length} 个合规节点的实时状态与持久化核验缓存。`,
                      "ok"
                    );
                  }
                } finally {
                  setRefreshingNodes(false);
                }
              } else {
                void loadConns();
              }
            }}
          >
            {refreshingNodes || loadingConns ? (
              <Loader2 size={13} strokeWidth={1.85} className="guard-spin" />
            ) : (
              <RefreshCw size={13} strokeWidth={1.45} style={{ color: "var(--text-2)" }} />
            )}
            <span>
              {subTab === "quality"
                ? refreshingNodes
                  ? "刷新中..."
                  : "刷新列表"
                : "刷新连接"}
            </span>
          </button>

          {subTab === "quality" &&
            (deepAudit.running ? (
              <button
                type="button"
                data-testid="btn-cancel-deep-audit"
                className="guard-btn guard-btn-flat tabular"
                style={{ color: "var(--warning-fg)", borderColor: "var(--warning-border)" }}
                onClick={() => void cancelDeepNodeAudit()}
                title={deepAudit.message}
              >
                <Loader2 size={12.5} strokeWidth={1.9} className="guard-spin" />
                <span>
                  核验中 {deepAudit.currentIndex}/{deepAudit.total || "?"} · 停止
                </span>
              </button>
            ) : (
              <button
                type="button"
                data-testid="btn-start-deep-audit"
                disabled={refreshingNodes || fixing || retestingCurrentNode}
                className="guard-btn guard-btn-flat"
                onClick={() => void startDeepNodeAudit(true)}
                title="在 Claude 0 进程时慢速逐个实测全部节点的真实 IP 类型、CF 盾与 AGY 限区并永久缓存 72h"
              >
                <Radar size={13} strokeWidth={1.45} style={{ color: "var(--text-2)" }} />
                <span>重新核验</span>
              </button>
            ))}

          <span
            aria-hidden="true"
            style={{ width: 1, height: 16, background: "var(--divider-strong)", margin: "0 2px" }}
          />

          <div className="in-seg" role="tablist">
            <button
              type="button"
              role="tab"
              aria-selected={subTab === "quality"}
              className={`in-seg-btn ${subTab === "quality" ? "active" : ""}`}
              onClick={() => setSubTab("quality")}
            >
              节点质量
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={subTab === "traffic"}
              className={`in-seg-btn ${subTab === "traffic" ? "active" : ""}`}
              onClick={() => setSubTab("traffic")}
            >
              实时连接
            </button>
          </div>
        </div>
      </div>

      {/* 主滚动区（单列全宽通透布局 + ThinScrollArea，边距对齐控制台与账户审计 14px/12px 标准） */}
      <ThinScrollArea onScrollCapture={hideTip}>
        <div
          style={{
            padding: "14px 12px 20px",
            display: "flex",
            flexDirection: "column",
            gap: 12,
          }}
        >
          {subTab === "quality" ? (
            <>
              {/* 顶部 4 段一体化统计条（策略组名归位第 4 格副行，管道文案沿用防歧义「管道已连接」） */}
              <div className="guard-card metric-strip-nodes tabular">
                <div className="metric-cell">
                  <div style={metricLblStyle}>当前锁定节点</div>
                  <div
                    style={{
                      marginTop: 4,
                      display: "flex",
                      alignItems: "center",
                      gap: 7,
                      minWidth: 0,
                    }}
                  >
                    <span
                      style={{
                        fontSize: 10,
                        padding: "1px 5.5px",
                        borderRadius: 4,
                        background: !nodeReport.connected
                          ? "var(--bg-subtle)"
                          : curNodeUnavailable
                          ? "var(--bad-bg)"
                          : retestingCurrentNode
                          ? "var(--warning-soft)"
                          : "var(--ok-bg)",
                        color: !nodeReport.connected
                          ? "var(--text-3)"
                          : curNodeUnavailable
                          ? "var(--bad-fg)"
                          : retestingCurrentNode
                          ? "var(--warning-fg)"
                          : "var(--ok-fg)",
                        border: `1px solid ${
                          !nodeReport.connected
                            ? "var(--divider)"
                            : curNodeUnavailable
                            ? "var(--bad-border)"
                            : retestingCurrentNode
                            ? "var(--warning-border)"
                            : "var(--ok-border)"
                        }`,
                        flexShrink: 0,
                      }}
                    >
                      {curRegionCode}
                    </span>
                    <span
                      title={nodeReport.currentNode}
                      style={{
                        fontSize: 13.5,
                        fontWeight: 500,
                        color: "var(--text-strong)",
                        overflow: "hidden",
                        textOverflow: "ellipsis",
                        whiteSpace: "nowrap",
                      }}
                    >
                      {formatCleanNodeName(nodeReport.currentNode)}
                    </span>
                  </div>
                  <div
                    title={nodeReport.currentExitSummary ?? undefined}
                    style={{
                      ...metricSubStyle,
                      color: retestingCurrentNode
                        ? "var(--warning-fg)"
                        : curNodeUnavailable
                        ? "var(--bad-fg)"
                        : metricSubStyle.color,
                    }}
                  >
                    {retestingCurrentNode
                      ? "正在原地实测当前锁定节点（不切换代理）..."
                      : curNodeUnavailable
                      ? curNodeItem
                        ? `节点不可用 · ${curNodeItem.claudeLabel || "超时无响应"}（可原地重测）`
                        : "当前锁定节点不可用或命中禁区，请切换合规节点"
                      : nodeReport.currentExitSummary ||
                        (curNodeItem
                          ? `${curNodeItem.asnShort ?? curNodeItem.nodeType} · ${
                              curNodeItem.delayMs !== null ? `${curNodeItem.delayMs} ms` : "待测"
                            }`
                          : "等待探测出口信息")}
                  </div>
                </div>

                <div className="metric-cell">
                  <div style={metricLblStyle}>可用节点</div>
                  <div style={{ marginTop: 4, display: "flex", alignItems: "baseline", gap: 5 }}>
                    <span data-testid="nodes-usable-count" style={metricValStyle}>
                      {usableNodes.length}
                    </span>
                    <span style={{ fontSize: 11, color: "var(--text-3)" }}>
                      / 订阅 {subscriptionTotalNodes}
                    </span>
                  </div>
                  <div data-testid="nodes-usable-breakdown" style={metricSubStyle}>
                    {nodeReport.nodes.length === 0
                      ? "暂无评估节点"
                      : `含 ${sameRegionUsableNodes.length} 个同区热备`}
                  </div>
                </div>

                <div className="metric-cell">
                  <div style={metricLblStyle}>隔离与禁区</div>
                  <div style={{ marginTop: 4, display: "flex", alignItems: "baseline", gap: 6 }}>
                    <span
                      data-testid="nodes-blocked-count"
                      style={{ ...metricValStyle, color: "var(--text-1)" }}
                    >
                      {unusableNodes.length}
                    </span>
                    <span style={{ fontSize: 11, color: "var(--text-3)" }}>
                      · 名称禁区 {nameBlockedCount}
                    </span>
                  </div>
                  <div data-testid="nodes-blocked-breakdown" style={metricSubStyle}>
                    落地禁区 {landingBlockedNodes.length} · 拉黑/超时 {otherUnusableNodes.length}
                  </div>
                </div>

                <div className="metric-cell">
                  <div style={metricLblStyle}>Mihomo 管道</div>
                  <div
                    data-testid="mihomo-conn-status"
                    style={{
                      marginTop: 4,
                      display: "flex",
                      alignItems: "center",
                      gap: 6,
                      minWidth: 0,
                    }}
                  >
                    <span
                      className={`guard-dot ${nodeReport.connected ? "" : "danger"}`}
                      style={{ width: 5.5, height: 5.5 }}
                    />
                    <span
                      style={{
                        fontSize: 13.5,
                        fontWeight: 500,
                        color: nodeReport.connected ? "var(--text-strong)" : "var(--bad-fg)",
                        overflow: "hidden",
                        textOverflow: "ellipsis",
                        whiteSpace: "nowrap",
                      }}
                    >
                      {nodeReport.connected ? "管道已连接" : "管道未连接"}
                    </span>
                  </div>
                  <div style={metricSubStyle}>
                    {`${nodeReport.groupName} · ${snapshot.clashVersion} · :${snapshot.clashPort}`}
                  </div>
                </div>
              </div>

              {/* 中段过滤胶囊 + 按类型批量重测 */}
              <div
                style={{
                  display: "flex",
                  alignItems: "center",
                  justifyContent: "space-between",
                  gap: 12,
                  paddingTop: 2,
                }}
              >
                <div style={{ display: "flex", alignItems: "center", gap: 4 }}>
                  <button
                    type="button"
                    data-testid="tab-nodes-usable"
                    className={`filter-tab ${nodeFilter === "usable" ? "active" : ""}`}
                    onClick={() => setNodeFilter("usable")}
                  >
                    <span>可用节点</span>
                    <span className="tabular" style={{ fontSize: 11, color: "var(--text-3)" }}>
                      {usableNodes.length}
                    </span>
                  </button>
                  <button
                    type="button"
                    data-testid="tab-nodes-fixed"
                    className={`filter-tab ${nodeFilter === "fixed" ? "active" : ""}`}
                    onClick={() => setNodeFilter("fixed")}
                    title="仅显示已通过深度核验、出口单 IP 恒定（非动态轮询池）、常规出口与 Claude 出口直出一致且 24h 0 漂移的节点"
                  >
                    <span>固定单 IP</span>
                    <span className="tabular" style={{ fontSize: 11, color: "var(--text-3)" }}>
                      {fixedSingleIpNodes.length}
                    </span>
                  </button>
                  <button
                    type="button"
                    data-testid="tab-nodes-same"
                    className={`filter-tab ${nodeFilter === "same" ? "active" : ""}`}
                    onClick={() => setNodeFilter("same")}
                  >
                    <span>同区热备</span>
                    <span className="tabular" style={{ fontSize: 11, color: "var(--text-3)" }}>
                      {sameRegionUsableNodes.length}
                    </span>
                  </button>
                  <button
                    type="button"
                    data-testid="tab-nodes-quarantine"
                    className={`filter-tab ${nodeFilter === "quarantine" ? "active" : ""}`}
                    onClick={() => setNodeFilter("quarantine")}
                  >
                    <span>隔离区</span>
                    <span className="tabular" style={{ fontSize: 11, color: "var(--text-3)" }}>
                      {unusableNodes.length}
                    </span>
                  </button>
                </div>

                <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
                  <span style={{ fontSize: 11, color: "var(--text-3)" }}>
                    悬停标签可看说明 · 性质缓存 72h
                  </span>
                  {nodeFilter === "quarantine" && (
                    <button
                      type="button"
                      data-testid="btn-retest-timeout"
                      disabled={
                        deepAudit.running ||
                        retestingCurrentNode ||
                        fixing ||
                        timeoutNodes.length === 0
                      }
                      className="guard-btn guard-btn-flat guard-btn-xs"
                      onClick={() =>
                        void startDeepNodeAudit(
                          true,
                          undefined,
                          timeoutNodes.map((n) => n.name)
                        )
                      }
                    >
                      <span>重测超时类 ({timeoutNodes.length})</span>
                    </button>
                  )}
                  <button
                    type="button"
                    data-testid="btn-scope-retest"
                    disabled={
                      deepAudit.running ||
                      retestingCurrentNode ||
                      fixing ||
                      displayedNodes.length === 0
                    }
                    className="guard-btn guard-btn-flat guard-btn-xs"
                    title="强制重测当前列表节点的真实出口 IP、Claude 连通性与 AGY (Google Antigravity) 地区准入"
                    onClick={() => void startDeepNodeAudit(true, undefined, displayedNodes.map((n) => n.name))}
                  >
                    {deepAudit.running ? (
                      <Loader2 size={11} strokeWidth={1.9} className="guard-spin" />
                    ) : (
                      <RefreshCw size={11} strokeWidth={1.5} style={{ opacity: 0.88 }} />
                    )}
                    <span>{deepAudit.running ? "重测中..." : scopeRetestLabel}</span>
                  </button>
                </div>
              </div>

              {/* 7 列正交实宽紧贴 + space-between 等距列表 */}
              <div className="guard-card">
                <div className="table-scroll-x" data-testid="nodes-eval-table">
                  <div className="node-col-head">
                    <span>{nodeFilter === "quarantine" ? "隔离节点 / 协议" : "节点 / 出口 IP"}</span>
                    <span>{nodeFilter === "quarantine" ? "阻断原因" : "平台支持"}</span>
                    <span>IP 类型</span>
                    <span>出口属性</span>
                    <span>网络质量</span>
                    <span>质量评分</span>
                    <span style={{ textAlign: "right" }}>
                      {nodeFilter === "quarantine" ? "状态" : "操作"}
                    </span>
                  </div>

                  {displayedNodes.length === 0 ? (
                    <div
                      style={{
                        padding: "28px 18px",
                        textAlign: "center",
                        fontSize: 12,
                        color: "var(--text-3)",
                      }}
                    >
                      {!nodeReport.connected
                        ? "尚未检测到在线的 Clash Verge Mihomo 命名管道，请先启动 Clash Verge Rev。"
                        : nodeFilter === "quarantine"
                        ? "当前隔离区为空，所有已评估节点均处于可用状态。"
                        : nodeFilter === "fixed"
                        ? "暂未检出通过深度核验的固定单 IP 节点（需出口单 IP 恒定、直出一致且 24h 0 漂移）。请点击右上角「重新核验」执行全量实测。"
                        : nodeFilter === "same"
                        ? "当前策略组内暂无同区热备节点。"
                        : nodeReport.nodes.length > 0
                        ? "当前组内评估节点均已移入隔离区，请切换「隔离区」查看或更换订阅。"
                        : "当前策略组中暂无非禁区代理节点，请检查 Clash 订阅或完成 Script.js 覆写配置。"}
                    </div>
                  ) : (
                    <div>{displayedNodes.map(renderNodeRow)}</div>
                  )}
                </div>
              </div>
            </>
          ) : (
            <>
              {/* 实时流量顶部严格 4 等分统计条 */}
              <div className="guard-card metric-strip-equal tabular">
                <div className="metric-cell">
                  <div style={metricLblStyle}>12h 未确认异常</div>
                  <div style={{ marginTop: 4, display: "flex", alignItems: "baseline", gap: 4 }}>
                    <span
                      style={{
                        ...metricValStyle,
                        color: activeAnomCount > 0 ? "var(--bad-fg)" : "var(--text-strong)",
                      }}
                    >
                      {activeAnomCount}
                    </span>
                    <span style={{ fontSize: 11, color: "var(--text-3)" }}>条</span>
                  </div>
                  <div style={metricSubStyle}>含防回传拦截 {rejectedCount} 条</div>
                </div>

                <div className="metric-cell">
                  <div style={metricLblStyle}>活跃 / 15m 历史</div>
                  <div style={{ marginTop: 4, display: "flex", alignItems: "baseline", gap: 5 }}>
                    <span style={{ ...metricValStyle, color: "var(--text-strong)" }}>
                      {liveConnsOnly.length}
                    </span>
                    <span style={{ fontSize: 11, color: "var(--text-3)" }}>活跃</span>
                    <span style={{ color: "var(--text-4)" }}>·</span>
                    <span style={{ ...metricValStyle, color: "var(--text-2)" }}>
                      {endedConnsCount}
                    </span>
                    <span style={{ fontSize: 11, color: "var(--text-3)" }}>近期</span>
                  </div>
                  <div style={metricSubStyle}>短连接结束后保留 15 分钟</div>
                </div>

                <div className="metric-cell">
                  <div style={metricLblStyle}>Claude 总连接</div>
                  <div style={{ marginTop: 4, display: "flex", alignItems: "baseline", gap: 4 }}>
                    <span style={metricValStyle}>{visiblePool.length}</span>
                    <span style={{ fontSize: 11, color: "var(--text-3)" }}>条</span>
                  </div>
                  <div data-testid="flow-surface-breakdown" style={metricSubStyle}>
                    {surfaceBreakdownText}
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
                    {nodeReport.groupName}
                  </div>
                  <div style={metricSubStyle}>常规连接已省略此组名前缀</div>
                </div>
              </div>

              {/* 中段过滤胶囊 */}
              <div
                style={{
                  display: "flex",
                  alignItems: "center",
                  justifyContent: "space-between",
                  gap: 12,
                  paddingTop: 2,
                }}
              >
                <div style={{ display: "flex", alignItems: "center", gap: 4, flexShrink: 0 }}>
                  <button
                    type="button"
                    className={`filter-tab ${flowFilter === "all" ? "active" : ""}`}
                    onClick={() => setFlowFilter("all")}
                  >
                    <span>全部连接</span>
                    <span className="tabular" style={{ fontSize: 11, color: "var(--text-3)" }}>
                      {visiblePool.length}
                    </span>
                  </button>
                  {hasOrcaPresence && (
                    <button
                      type="button"
                      data-testid="btn-filter-orca-conns"
                      className={`filter-tab ${flowFilter === "orca" ? "active" : ""}`}
                      onClick={() => setFlowFilter("orca")}
                    >
                      <span>Orca</span>
                      <span className="tabular" style={{ fontSize: 11, color: "var(--text-3)" }}>
                        {orcaConnsCount}
                      </span>
                    </button>
                  )}
                  <button
                    type="button"
                    data-testid="btn-filter-client-conns"
                    className={`filter-tab ${flowFilter === "client" ? "active" : ""}`}
                    title={
                      hasSplitClientSurfaces
                        ? "包含桌面客户端、独立 CLI 与 Orca 的全部非网页客户端连接"
                        : "仅查看客户端连接"
                    }
                    onClick={() => setFlowFilter("client")}
                  >
                    <span>{hasSplitClientSurfaces ? "全部客户端" : "客户端"}</span>
                    <span className="tabular" style={{ fontSize: 11, color: "var(--text-3)" }}>
                      {clientConnsCount}
                    </span>
                  </button>
                  {cliConnsCount > 0 && (
                    <button
                      type="button"
                      data-testid="btn-filter-cli-conns"
                      className={`filter-tab ${flowFilter === "cli" ? "active" : ""}`}
                      onClick={() => setFlowFilter("cli")}
                    >
                      <span>独立 CLI</span>
                      <span className="tabular" style={{ fontSize: 11, color: "var(--text-3)" }}>
                        {cliConnsCount}
                      </span>
                    </button>
                  )}
                  <button
                    type="button"
                    data-testid="btn-filter-web-conns"
                    className={`filter-tab ${flowFilter === "web" ? "active" : ""}`}
                    onClick={() => setFlowFilter("web")}
                  >
                    <span>网页端</span>
                    <span className="tabular" style={{ fontSize: 11, color: "var(--text-3)" }}>
                      {webConnsCount}
                    </span>
                  </button>
                  <button
                    type="button"
                    className={`filter-tab ${flowFilter === "anomaly" ? "active" : ""}`}
                    onClick={() => setFlowFilter("anomaly")}
                  >
                    <span>仅看异常</span>
                    <span className="tabular" style={{ fontSize: 11, color: "var(--text-3)" }}>
                      {totalAnomCount}
                    </span>
                  </button>
                  <button
                    type="button"
                    className={`filter-tab ${flowFilter === "rejected" ? "active" : ""}`}
                    onClick={() => setFlowFilter("rejected")}
                  >
                    <span>遥测拦截</span>
                    <span className="tabular" style={{ fontSize: 11, color: "var(--text-3)" }}>
                      {rejectedCount}
                    </span>
                  </button>
                  {unlistedDomainCount > 0 && (
                    <button
                      type="button"
                      data-testid="btn-filter-unlisted-domains"
                      className={`filter-tab ${flowFilter === "unlisted" ? "active" : ""}`}
                      onClick={() => setFlowFilter("unlisted")}
                    >
                      <span>未收录新域</span>
                      <span className="tabular" style={{ fontSize: 11, color: "var(--text-3)" }}>
                        {unlistedDomainCount}
                      </span>
                    </button>
                  )}
                </div>

                <div style={{ display: "flex", alignItems: "center", gap: 6, flexShrink: 0 }}>
                  <button
                    type="button"
                    data-testid="btn-toggle-aux-domains"
                    className={`flow-toggle-chip ${showAuxDomains ? "is-on" : ""}`}
                    onClick={() => setShowAuxDomains((v) => !v)}
                    title="显示或隐藏 Claude 进程访问的 GitHub 等附属工具域"
                  >
                    <span className="dot" />
                    <span>附属域</span>
                  </button>
                  <button
                    type="button"
                    data-testid="btn-toggle-recent-history"
                    className={`flow-toggle-chip ${showRecentHistory ? "is-on" : ""}`}
                    onClick={() => setShowRecentHistory((v) => !v)}
                    title="保留最近 15 分钟已结束的短连接留痕，解决 CLI 闲置显示 0 条的问题"
                  >
                    <span className="dot" />
                    <span>15m 历史</span>
                  </button>
                  {customDomainTotal > 0 && (
                    <button
                      type="button"
                      data-testid="btn-toggle-custom-domains"
                      className={`custom-dom-pill ${customDrawerOpen ? "is-open" : ""}`}
                      onClick={() => setCustomDrawerOpen((v) => !v)}
                      title={`查看或移出已收编的自定义域名（默认省略 :443 与 ${nodeReport.groupName}）`}
                    >
                      <span>已收编域</span>
                      <span className="tabular" style={{ color: "var(--text-3)" }}>
                        {customDomainTotal}
                      </span>
                      <span className="chev" aria-hidden="true">
                        ▾
                      </span>
                    </button>
                  )}
                </div>
              </div>

              {/* 7 列实宽紧贴 + space-between 绝对均分实时连接表 */}
              <div className="guard-card">
                {customDrawerOpen && customDomainTotal > 0 && (
                  <div className="custom-dom-drawer" data-testid="custom-domains-drawer">
                    <div className="custom-dom-chips">
                      <span style={{ fontSize: 11, color: "var(--text-3)", marginRight: 2 }}>
                        已收编规则：
                      </span>
                      {customClaudeDomains.map((d) => (
                        <span key={`c-${d}`} className="custom-dom-chip">
                          <span className="tag-dot" style={{ background: "var(--primary)" }} />
                          <span>{d}</span>
                          <span style={{ fontSize: 10, color: "var(--text-3)" }}>专用组</span>
                          <button
                            type="button"
                            className="rm-btn"
                            disabled={mutatingDomain !== null}
                            data-testid={`btn-rm-custom-domain-${d}`}
                            title="移出自定义规则"
                            onClick={() => void handleCustomDomainAction(d, "remove")}
                          >
                            ×
                          </button>
                        </span>
                      ))}
                      {customRejectDomains.map((d) => (
                        <span key={`r-${d}`} className="custom-dom-chip">
                          <span className="tag-dot" style={{ background: "var(--bad-dot)" }} />
                          <span>{d}</span>
                          <span style={{ fontSize: 10, color: "var(--text-3)" }}>已拦截</span>
                          <button
                            type="button"
                            className="rm-btn"
                            disabled={mutatingDomain !== null}
                            data-testid={`btn-rm-custom-domain-${d}`}
                            title="移出自定义规则"
                            onClick={() => void handleCustomDomainAction(d, "remove")}
                          >
                            ×
                          </button>
                        </span>
                      ))}
                    </div>
                    <span
                      style={{ fontSize: 10.5, color: "var(--text-3)", cursor: "help" }}
                      onMouseEnter={(e) =>
                        showTip(
                          e,
                          "所有自定义域名规则均同步持久化至 Script.js 与生效配置，撤回时一键清空。"
                        )
                      }
                      onMouseLeave={hideTip}
                    >
                      已同步规则
                    </span>
                  </div>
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
                    <button
                      type="button"
                      className="guard-btn guard-btn-flat guard-btn-xs"
                      onClick={() => void loadConns()}
                    >
                      立即重连
                    </button>
                  </div>
                )}
                <div className="table-scroll-x" data-testid="live-conns-table">
                  <div className="conn-col-head">
                    <span>目标 / 进程</span>
                    <span>链路意图</span>
                    <span>状态</span>
                    <span>命中规则</span>
                    <span>出口 / 异常链路</span>
                    <span>时长 / 流量</span>
                    <span style={{ textAlign: "right" }}>操作</span>
                  </div>

                  {shownConns.length === 0 ? (
                    <div
                      style={{
                        padding: "28px 18px",
                        textAlign: "center",
                        fontSize: 12,
                        color: "var(--text-3)",
                      }}
                    >
                      {connsError
                        ? `拉取实时连接失败：${connsError}（请点击右上角刷新重试）`
                        : !nodeReport.connected
                        ? "尚未连接 Clash Verge Mihomo 命名管道，暂无法采集实时连接流量。"
                        : flowFilter === "unlisted"
                        ? "当前连接均已命中已知 Claude 业务或遥测清单，未发现未收录新域名。"
                        : "当前条件下无实时连接记录。"}
                    </div>
                  ) : (
                    <div>
                      {shownConns.map((c) => {
                        const acked = Boolean(c.acked) || ackedFlowIds.includes(c.id);
                        const isRejected = isConnRejected(c);
                        const isEnded = Boolean(c.endedAtMs);
                        const cleanHost = formatDisplayHost(c.host);
                        const surface = resolveConnClientSurface(c);
                        const domainKind = resolveConnDomainKind(c);
                        const hostTip = `完整目标：${c.host}\n连接来源：${surface.tipDesc}`;
                        const ruleInfo = formatRuleSummary(c.rule, isRejected, c.anomaly);
                        const chainInfo = formatChainSummary(c, nodeReport.groupName, isRejected);
                        const refEndMs = c.endedAtMs ?? nowMs;
                        const durText = formatConnDuration(c, refEndMs, isRejected);
                        const endedLabel = c.endedAtMs ? formatEndedAgo(c.endedAtMs, nowMs) : null;
                        const durTip = isRejected
                          ? `触发时刻：${c.time}\n该连接已被规则即时阻断，未建立实际传输。`
                          : isEnded
                          ? `建连时刻：${c.time}（已结束 · ${endedLabel}）\n本次持续 ${durText}，累计流量 ${c.bytesLabel}。`
                          : `建连时刻：${c.time}\n当前持续时长 ${durText}，累计流量 ${c.bytesLabel}。`;
                        const purposeLabel = c.purposeLabel || "业务连接";
                        const purposeDetail = c.purposeDetail || c.action;
                        const purposeTip = `${domainKind === "core" ? "核心域" : "附属域"} · ${purposeLabel}\n${purposeDetail}`;

                        const pillCls = c.anomaly
                          ? acked
                            ? "guard-chip-neutral"
                            : "guard-chip-fail"
                          : isRejected
                          ? "guard-chip-neutral"
                          : "guard-chip-ok";
                        const pillTxt = c.anomaly
                          ? acked
                            ? "已确认"
                            : "脱组风险"
                          : isRejected
                          ? "已拦截"
                          : "安全放行";

                        return (
                          <div key={c.id} className={`conn-row-grid tabular ${isEnded ? "is-ended" : ""}`.trim()}>
                            {/* 列 1：目标 / 端来源与进程 */}
                            <div style={{ minWidth: 0 }}>
                              <div
                                style={{ display: "inline-block", maxWidth: "100%", cursor: "help" }}
                                onMouseEnter={(e) => showTip(e, hostTip)}
                                onMouseLeave={hideTip}
                              >
                                <div
                                  className="row-main"
                                  style={{
                                    color: "var(--text-strong)",
                                    overflow: "hidden",
                                    textOverflow: "ellipsis",
                                    whiteSpace: "nowrap",
                                  }}
                                >
                                  {cleanHost}
                                </div>
                                <div className="row-sub conn-surface-row">
                                  <span
                                    data-testid={`conn-surface-${c.id}`}
                                    className={`conn-surface-tag is-${surface.kind}`}
                                  >
                                    {surface.label}
                                  </span>
                                  <span
                                    style={{
                                      overflow: "hidden",
                                      textOverflow: "ellipsis",
                                      whiteSpace: "nowrap",
                                    }}
                                  >
                                    {surface.cleanProcess}
                                  </span>
                                </div>
                              </div>
                            </div>

                            {/* 列 2：链路意图（第 1 行核心/附属域+分类，第 2 行完整用途） */}
                            <div style={{ minWidth: 0 }}>
                              <div
                                data-testid={`conn-purpose-${c.id}`}
                                style={{ display: "inline-block", maxWidth: "100%", cursor: "help" }}
                                onMouseEnter={(e) => showTip(e, purposeTip)}
                                onMouseLeave={hideTip}
                              >
                                <div
                                  style={{
                                    display: "flex",
                                    alignItems: "center",
                                    gap: 6,
                                    minWidth: 0,
                                  }}
                                >
                                  <span className={`conn-domain-badge is-${domainKind}`}>
                                    {domainKind === "core" ? "核心域" : "附属域"}
                                  </span>
                                  <span
                                    className="row-main"
                                    style={{
                                      color: c.isUnlistedDomain
                                        ? "var(--warning-fg)"
                                        : isRejected
                                        ? "var(--text-2)"
                                        : "var(--text-1)",
                                      overflow: "hidden",
                                      textOverflow: "ellipsis",
                                      whiteSpace: "nowrap",
                                    }}
                                  >
                                    {purposeLabel}
                                  </span>
                                </div>
                                {!c.isUnlistedDomain && (
                                  <div
                                    className="row-sub"
                                    style={{
                                      overflow: "hidden",
                                      textOverflow: "ellipsis",
                                      whiteSpace: "nowrap",
                                    }}
                                  >
                                    {purposeDetail}
                                  </div>
                                )}
                              </div>
                              {c.isUnlistedDomain && (
                                <div className="conn-domain-actions">
                                  <button
                                    type="button"
                                    disabled={mutatingDomain !== null}
                                    data-testid={`btn-lock-domain-${c.id}`}
                                    className="conn-domain-act is-lock"
                                    onClick={() => void handleCustomDomainAction(c.host, "claude_fixed")}
                                  >
                                    + 锁入专用组
                                  </button>
                                  <button
                                    type="button"
                                    disabled={mutatingDomain !== null}
                                    data-testid={`btn-reject-domain-${c.id}`}
                                    className="conn-domain-act is-reject"
                                    onClick={() => void handleCustomDomainAction(c.host, "reject")}
                                  >
                                    × 加入拦截
                                  </button>
                                </div>
                              )}
                            </div>

                            {/* 列 3：状态 */}
                            <div>
                              <span className={`guard-chip ${pillCls}`}>{pillTxt}</span>
                            </div>

                            {/* 列 4：命中规则 */}
                            <div style={{ minWidth: 0 }}>
                              <div
                                style={{ display: "inline-block", maxWidth: "100%", cursor: "help" }}
                                onMouseEnter={(e) => showTip(e, ruleInfo.tip)}
                                onMouseLeave={hideTip}
                              >
                                <div
                                  className="row-main"
                                  style={{
                                    color: "var(--text-1)",
                                    overflow: "hidden",
                                    textOverflow: "ellipsis",
                                    whiteSpace: "nowrap",
                                  }}
                                >
                                  {ruleInfo.label}
                                </div>
                                <div
                                  className="row-sub"
                                  style={{
                                    overflow: "hidden",
                                    textOverflow: "ellipsis",
                                    whiteSpace: "nowrap",
                                  }}
                                >
                                  {ruleInfo.code}
                                </div>
                              </div>
                            </div>

                            {/* 列 5：出口 / 异常链路 */}
                            <div style={{ minWidth: 0 }}>
                              <div
                                style={{ display: "inline-block", maxWidth: "100%", cursor: "help" }}
                                onMouseEnter={(e) => showTip(e, chainInfo.tip)}
                                onMouseLeave={hideTip}
                              >
                                <div
                                  className="row-main"
                                  style={{
                                    color:
                                      chainInfo.tone === "muted"
                                        ? "var(--text-2)"
                                        : "var(--text-1)",
                                    overflow: "hidden",
                                    textOverflow: "ellipsis",
                                    whiteSpace: "nowrap",
                                  }}
                                >
                                  {chainInfo.main}
                                </div>
                                {chainInfo.sub && (
                                  <div
                                    className="row-sub"
                                    style={{
                                      color: "var(--text-3)",
                                      overflow: "hidden",
                                      textOverflow: "ellipsis",
                                      whiteSpace: "nowrap",
                                    }}
                                  >
                                    {chainInfo.sub}
                                  </div>
                                )}
                              </div>
                            </div>

                            {/* 列 6：时长 / 流量（区分实时活跃与 15m 已结束留痕） */}
                            <div style={{ minWidth: 0 }}>
                              <div
                                style={{ display: "inline-block", maxWidth: "100%", cursor: "help" }}
                                onMouseEnter={(e) => showTip(e, durTip)}
                                onMouseLeave={hideTip}
                              >
                                <div
                                  className="row-main"
                                  style={{
                                    display: "flex",
                                    alignItems: "center",
                                    gap: 5,
                                    color: isRejected || isEnded ? "var(--text-2)" : "var(--text-1)",
                                    overflow: "hidden",
                                    textOverflow: "ellipsis",
                                    whiteSpace: "nowrap",
                                  }}
                                >
                                  {!isEnded && !isRejected && <span className="guard-dot" />}
                                  <span>{isEnded ? endedLabel : durText}</span>
                                </div>
                                <div
                                  className="row-sub"
                                  style={{
                                    overflow: "hidden",
                                    textOverflow: "ellipsis",
                                    whiteSpace: "nowrap",
                                  }}
                                >
                                  {isEnded ? `${durText} · ${c.bytesLabel}` : c.bytesLabel}
                                </div>
                              </div>
                            </div>

                            {/* 列 7：操作（右对齐贴边；已结束短连接显示中性态不放假按钮） */}
                            <div style={{ display: "flex", alignItems: "center", justifyContent: "flex-end" }}>
                              {isEnded ? (
                                <span style={{ fontSize: 11, color: "var(--text-3)" }}>已结束</span>
                              ) : (
                                <button
                                  type="button"
                                  disabled={closingConnId !== null}
                                  className={`guard-btn ${
                                    c.anomaly && !acked ? "guard-btn-danger-soft" : "guard-btn-flat"
                                  } guard-btn-xs`}
                                  onClick={() => void handleCloseConn(c.id)}
                                >
                                  {closingConnId === c.id ? "掐断中..." : "掐断"}
                                </button>
                              )}
                            </div>
                          </div>
                        );
                      })}
                    </div>
                  )}
                </div>
              </div>
            </>
          )}
        </div>
      </ThinScrollArea>
    </section>
  );
}

const metricLblStyle: React.CSSProperties = {
  fontSize: 11,
  color: "var(--text-3)",
};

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

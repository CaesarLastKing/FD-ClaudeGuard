import { useEffect, useRef, useState } from "react";
import { Check, Loader2, Radar, RefreshCw } from "lucide-react";
import { HoverTooltip, useHoverTooltip } from "@/components/HoverTooltip";
import { ThinScrollArea } from "@/components/ThinScrollArea";
import { usePageVisiblePolling } from "@/hooks/usePageVisiblePolling";
import { ipc } from "@/lib/ipc";
import { extractRegionCode, formatCleanNodeName } from "@/lib/protocol";
import { LiveConnectionsPanel } from "@/pages/nodes/LiveConnectionsPanel";
import { NodeQualityRow } from "@/pages/nodes/NodeQualityRow";
import {
  buildSwitchTargetRiskPatch,
  formatDisplayHost,
  isCurrentLockedNodeUnavailable,
  isSameRegionNode,
  isVerifiedFixedSingleIpNode,
  isVerifiedPureFixedNode,
  resolveConnClientSurface,
  sortNodesForDisplay,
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
  const [conns, setConns] = useState<ClaudeConn[]>([]);
  const [connsError, setConnsError] = useState<string | null>(null);
  const [nowMs, setNowMs] = useState<number>(() => Date.now());
  const [refreshingNodes, setRefreshingNodes] = useState(false);
  const [loadingConns, setLoadingConns] = useState(false);
  const [closingConnId, setClosingConnId] = useState<string | null>(null);
  const [mutatingDomain, setMutatingDomain] = useState<string | null>(null);
  const [clearingAgyInferNode, setClearingAgyInferNode] = useState<string | null>(null);
  const connsReqSeqRef = useRef(0);
  const { tip, showTip, hideTip } = useHoverTooltip();

  const snapshot = useGuardStore((s) => s.snapshot);
  const nodeReport = useGuardStore((s) => s.nodeReport);
  const deepAudit = useGuardStore((s) => s.deepAudit);
  const config = useGuardStore((s) => s.config);
  const fixing = useGuardStore((s) => s.fixing);
  const switchingNodeName = useGuardStore((s) => s.switchingNodeName);
  const retestingCurrentNode = useGuardStore((s) => s.retestingCurrentNode);
  const verifyingAgyNode = useGuardStore((s) => s.verifyingAgyNode);
  const ackedFlowIds = useGuardStore((s) => s.ackedFlowIds);
  const ackAllFlowIds = useGuardStore((s) => s.ackAllFlowIds);
  const refreshNodes = useGuardStore((s) => s.refreshNodes);
  const retestCurrentLockedNode = useGuardStore((s) => s.retestCurrentLockedNode);
  const verifyAgyForCurrentNode = useGuardStore((s) => s.verifyAgyForCurrentNode);
  const startDeepNodeAudit = useGuardStore((s) => s.startDeepNodeAudit);
  const cancelDeepNodeAudit = useGuardStore((s) => s.cancelDeepNodeAudit);
  const switchNode = useGuardStore((s) => s.switchNode);
  const openRiskModal = useGuardStore((s) => s.openRiskModal);
  const pushToast = useGuardStore((s) => s.pushToast);
  const reportNodes = Array.isArray(nodeReport?.nodes) ? nodeReport.nodes : [];
  const currentNode = nodeReport?.currentNode ?? "";
  const safeConns = Array.isArray(conns) ? conns : [];

  const connsErrorRef = useRef<string | null>(null);

  const loadConns = async () => {
    if (loadingConns) return;
    const seq = ++connsReqSeqRef.current;
    setLoadingConns(true);
    try {
      const list = await ipc.getLiveConnections();
      if (seq !== connsReqSeqRef.current) return;
      setConns(Array.isArray(list) ? list : []);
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
          setConns(Array.isArray(list) ? list : []);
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
    const anomIds = safeConns.filter((c) => c.anomaly).map((c) => c.id);
    const ok = await ackAllFlowIds(anomIds);
    if (ok) {
      pushToast(
        "已清零当前异常拦截角标",
        "已同步消除侧边栏与悬浮窗报警灯，历史拦截明细仍保留在下方列表供查验。",
        "ok"
      );
    }
  };

  /** 手动清除单个节点及出口 IP 的 AGY 推理 400 限区标记并刷新列表 */
  const handleClearAgyInfer = async (nodeName: string, exitIp: string) => {
    if (clearingAgyInferNode) return;
    setClearingAgyInferNode(nodeName);
    try {
      const ok = await ipc.clearAgyInferRestriction(nodeName, exitIp);
      const displayName = formatCleanNodeName(nodeName);
      const refreshed = await refreshNodes(false);
      if (ok) {
        pushToast(
          "已清除 AGY 推理限区标记",
          refreshed
            ? `已清除「${displayName}」${exitIp ? `（${exitIp}）` : ""}的推理限区记录，列表已同步刷新。`
            : `已清除「${displayName}」${exitIp ? `（${exitIp}）` : ""}的推理限区记录，但列表刷新失败，请稍后手动刷新。`,
          refreshed ? "ok" : "info"
        );
      } else {
        pushToast(
          "未找到可清除的限区记录",
          refreshed
            ? `「${displayName}」当前无持久化 AGY 推理限区标记，已同步刷新列表。`
            : `「${displayName}」当前无持久化 AGY 推理限区标记，但列表刷新失败，请稍后手动刷新。`,
          "info"
        );
      }
    } catch (err) {
      pushToast("清除 AGY 推理限区失败", String(err), "danger");
    } finally {
      setClearingAgyInferNode(null);
    }
  };

  /** 严格比对当前节点与目标节点地区前缀（与列表「同区热备」100% 同源，绝不将未知 GL 或 JP -> US 误判为同区热备） */
  const requestSwitch = (nodeName: string) => {
    const curItem = reportNodes.find((n) => n.isCurrent);
    const targetItem = reportNodes.find((n) => n.name === nodeName);
    const sameRegion = isSameRegionNode(curItem, currentNode, targetItem, nodeName);
    const fromCode = curItem?.regionCode || extractRegionCode(currentNode);
    const toCode = targetItem?.regionCode || extractRegionCode(nodeName);
    const hasProcs = snapshot.bgClaudeProcs > 0;
    const calmLocked = config.calm24h && !snapshot.nodeDown;
    const targetRisk = buildSwitchTargetRiskPatch(targetItem, snapshot.nodeDown || calmLocked ? "danger" : sameRegion ? "ok" : "warn");
    const sameRegionWithRisk =
      targetRisk.extraRows.length > 0 && sameRegion && !calmLocked && !snapshot.nodeDown;

    openRiskModal({
      tone: targetRisk.tone,
      badge: calmLocked
        ? "24h 冷静期硬锁"
        : sameRegionWithRisk
        ? "同区热备 · 含风险"
        : sameRegion
        ? "同区热备"
        : "跨洲切换",
      title: snapshot.nodeDown
        ? "主节点故障 · 应急容灾切换"
        : calmLocked
        ? "24h 冷静保护期 · 严禁切换节点"
        : "节点切换风险评估",
      subtitle: calmLocked
        ? "当前节点健康可用，新号 / 刚付费 24 小时支付反欺诈复审窗口内默认禁止切换节点"
        : sameRegionWithRisk
        ? "目标为同区热备但存在风险标记，请先确认下方「目标风险」后再决定是否切换"
        : sameRegion
        ? "同地区热备切换，清零后台进程后可立即无缝接管"
        : "跨地区/跨洲切换，建议切换后静默等待 15 ~ 30 分钟再使用 Claude",
      routeCompare: {
        fromCode,
        fromName: formatCleanNodeName(currentNode),
        fromRole: snapshot.nodeDown ? "当前失效" : "当前锁定",
        fromDanger: snapshot.nodeDown,
        toCode,
        toName: formatCleanNodeName(nodeName),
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
        ...targetRisk.extraRows,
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
              let killRes;
              try {
                killRes = await ipc.killClaudeProcesses(true);
              } catch (err) {
                pushToast("清零 Claude 进程失败，已中止切换", String(err), "danger");
                return;
              }
              if (!killRes || typeof killRes.afterCount !== "number" || killRes.afterCount > 0) {
                pushToast(
                  "仍有 Claude 进程残留，已中止切换",
                  `清退后仍检测到 ${killRes?.afterCount ?? "未知"} 个 Claude 进程运行中，为防双 IP 封号已取消自动切换；请手动退出 Claude 后重试，或在风险弹窗中选择忽略风险。`,
                  "danger"
                );
                return;
              }
            }
            await switchNode(nodeName, false);
          },
      dangerLabel: calmLocked
        ? "忽略 24h 冷静保护，强制切换"
        : hasProcs
        ? "忽略风险，直接切换"
        : undefined,
      onDanger: calmLocked
        ? async () => {
            if (hasProcs) {
              try {
                const killRes = await ipc.killClaudeProcesses(true);
                if (!killRes || typeof killRes.afterCount !== "number" || killRes.afterCount > 0) {
                  pushToast(
                    "仍有 Claude 进程残留，已按强制切换继续",
                    `清退后仍检测到 ${killRes?.afterCount ?? "未知"} 个 Claude 进程运行中；由于选择了强制切换，将继续切换锁定节点。`,
                    "info"
                  );
                }
              } catch (err) {
                pushToast(
                  "清零 Claude 进程失败，已按强制切换继续",
                  `${String(err)}；由于选择了强制切换，将继续切换锁定节点。`,
                  "info"
                );
              }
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
  const usableNodes = reportNodes.filter((n) => !n.blocked && !n.cfBlocked);
  const fixedSingleIpNodes = usableNodes.filter(isVerifiedFixedSingleIpNode);
  const unusableNodes = reportNodes.filter((n) => n.blocked || n.cfBlocked);
  const curNodeItem = reportNodes.find((n) => n.isCurrent);
  const curNodeUnavailable = Boolean(
    snapshot.nodeDown ||
      (curNodeItem && isCurrentLockedNodeUnavailable(curNodeItem, snapshot.nodeDown))
  );
  const curRegionCode =
    curNodeItem?.regionCode || extractRegionCode(currentNode) || "GL";
  const sameRegionUsableNodes = usableNodes.filter(
    (n) => n.isCurrent || isSameRegionNode(curNodeItem, currentNode, n, n.name)
  );
  const landingBlockedNodes = unusableNodes.filter(
    (n) =>
      n.claudeStatus === "blocked" ||
      (typeof n.claudeLabel === "string" && n.claudeLabel.includes("禁区")) ||
      (typeof n.asnShort === "string" && n.asnShort.includes("禁区")) ||
      (typeof n.recommendation === "string" && n.recommendation.includes("禁区"))
  );
  const otherUnusableNodes = unusableNodes.filter((n) => !landingBlockedNodes.includes(n));
  const timeoutNodes = reportNodes.filter(
    (n) => n.claudeStatus === "offline" || n.recommendation === "超时待复测"
  );
  const nameBlockedCount =
    nodeReport?.nameBlockedCount ??
    Math.max(0, (nodeReport?.filteredBlockedCount ?? 0) - landingBlockedNodes.length);
  const subscriptionTotalNodes =
    nodeReport?.subscriptionTotalNodes && nodeReport.subscriptionTotalNodes >= reportNodes.length
      ? nodeReport.subscriptionTotalNodes
      : reportNodes.length + nameBlockedCount;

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
    currentNode
  );

  const scopeRetestLabel =
    nodeFilter === "usable"
      ? "重测可用节点"
      : nodeFilter === "fixed"
      ? "重测固定单 IP"
      : nodeFilter === "same"
      ? "重测同区热备"
      : "重测隔离区";

  // 页头「全部标为已处理」所需的未确认活跃异常连接数
  const activeAnomCount = safeConns.filter(
    (c) => !c.endedAtMs && c.anomaly && !c.acked && !ackedFlowIds.includes(c.id)
  ).length;
  const customClaudeDomains = config.customClaudeDomains ?? [];
  const customRejectDomains = config.customRejectDomains ?? [];

  const renderNodeRow = (n: NodeItem) => (
    <NodeQualityRow
      key={n.name}
      node={n}
      curNodeItem={curNodeItem}
      currentNodeName={currentNode}
      nodeDown={snapshot.nodeDown}
      switchingNodeName={switchingNodeName}
      retestingCurrentNode={retestingCurrentNode}
      verifyingAgyNode={verifyingAgyNode}
      deepAuditRunning={deepAudit.running}
      deepAuditCurrentNode={deepAudit.currentNode}
      fixing={fixing}
      showTip={showTip}
      hideTip={hideTip}
      onRetestCurrent={() => void retestCurrentLockedNode()}
      onVerifyAgyCurrent={() => void verifyAgyForCurrentNode(true, false)}
      clearingAgyInferNode={clearingAgyInferNode}
      onClearAgyInfer={(name, ip) => void handleClearAgyInfer(name, ip)}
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
          <span className="page-sub">Claude + AGY + GPT 三平台评估 · 同区容灾 · 12h 流量监控</span>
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
            disabled={
              refreshingNodes ||
              loadingConns ||
              (subTab === "quality" && (retestingCurrentNode || verifyingAgyNode))
            }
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
                      `已加载 ${(latest?.nodes ?? []).length} 个合规节点的实时状态与持久化核验缓存。`,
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
                disabled={refreshingNodes || fixing || retestingCurrentNode || verifyingAgyNode}
                className="guard-btn guard-btn-flat"
                onClick={() => void startDeepNodeAudit(true)}
                title="在 Claude 0 进程时慢速逐个实测全部节点的真实 IP 类型、Claude、AGY 与 GPT 连通性并永久缓存 72h"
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
                        background: !nodeReport?.connected
                          ? "var(--bg-subtle)"
                          : curNodeUnavailable
                          ? "var(--bad-bg)"
                          : retestingCurrentNode || verifyingAgyNode
                          ? "var(--warning-soft)"
                          : "var(--ok-bg)",
                        color: !nodeReport?.connected
                          ? "var(--text-3)"
                          : curNodeUnavailable
                          ? "var(--bad-fg)"
                          : retestingCurrentNode || verifyingAgyNode
                          ? "var(--warning-fg)"
                          : "var(--ok-fg)",
                        border: `1px solid ${
                          !nodeReport?.connected
                            ? "var(--divider)"
                            : curNodeUnavailable
                            ? "var(--bad-border)"
                            : retestingCurrentNode || verifyingAgyNode
                            ? "var(--warning-border)"
                            : "var(--ok-border)"
                        }`,
                        flexShrink: 0,
                      }}
                    >
                      {curRegionCode}
                    </span>
                    <span
                      title={formatCleanNodeName(currentNode)}
                      style={{
                        fontSize: 13.5,
                        fontWeight: 500,
                        color: "var(--text-strong)",
                        overflow: "hidden",
                        textOverflow: "ellipsis",
                        whiteSpace: "nowrap",
                      }}
                    >
                      {formatCleanNodeName(currentNode)}
                    </span>
                  </div>
                  <div
                    title={nodeReport?.currentExitSummary ?? undefined}
                    style={{
                      ...metricSubStyle,
                      color: retestingCurrentNode || verifyingAgyNode
                        ? "var(--warning-fg)"
                        : curNodeUnavailable
                        ? "var(--bad-fg)"
                        : metricSubStyle.color,
                    }}
                  >
                    {retestingCurrentNode
                      ? "正在原地实测当前锁定节点（不切换代理）..."
                      : verifyingAgyNode
                      ? "正在通过本机 agy.exe 验证真实登录准入并核对 Mihomo 出口..."
                      : curNodeUnavailable
                      ? curNodeItem
                        ? `节点不可用 · ${curNodeItem.claudeLabel || "超时无响应"}（可原地重测）`
                        : "当前锁定节点不可用或命中禁区，请切换合规节点"
                      : nodeReport?.currentExitSummary ||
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
                    {reportNodes.length === 0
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
                    落地禁区 {landingBlockedNodes.length} · 拉黑/异常 {otherUnusableNodes.length}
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
                      className={`guard-dot ${nodeReport?.connected ? "" : "danger"}`}
                      style={{ width: 5.5, height: 5.5 }}
                    />
                    <span
                      style={{
                        fontSize: 13.5,
                        fontWeight: 500,
                        color: nodeReport?.connected ? "var(--text-strong)" : "var(--bad-fg)",
                        overflow: "hidden",
                        textOverflow: "ellipsis",
                        whiteSpace: "nowrap",
                      }}
                    >
                      {nodeReport?.connected ? "管道已连接" : "管道未连接"}
                    </span>
                  </div>
                  <div style={metricSubStyle}>
                    {`${nodeReport?.groupName ?? ""} · ${snapshot.clashVersion} · :${snapshot.clashPort}`}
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
                    title="仅显示已通过深度核验、出口单 IP 恒定（非动态轮询池）、常规出口、Claude 与 AGY 出口直出一致且 24h 0 漂移的节点"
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
                  {(nodeFilter === "quarantine" || timeoutNodes.length > 0) && (
                    <button
                      type="button"
                      data-testid="btn-retest-timeout"
                      disabled={
                        deepAudit.running ||
                        retestingCurrentNode ||
                        verifyingAgyNode ||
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
                      verifyingAgyNode ||
                      fixing ||
                      displayedNodes.length === 0
                    }
                    className="guard-btn guard-btn-flat guard-btn-xs"
                    title="强制重测当前列表节点的真实出口 IP、Claude、AGY 与 GPT 连通性"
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
                      {!nodeReport?.connected
                        ? "尚未检测到在线的 Clash Verge Mihomo 命名管道，请先启动 Clash Verge Rev。"
                        : nodeFilter === "quarantine"
                        ? "当前隔离区为空，所有已评估节点均处于可用状态。"
                        : nodeFilter === "fixed"
                        ? "暂未检出通过深度核验的固定单 IP 节点（需出口单 IP 恒定、直出一致且 24h 0 漂移）。请点击右上角「重新核验」执行全量实测。"
                        : nodeFilter === "same"
                        ? "当前策略组内暂无同区热备节点。"
                        : reportNodes.length > 0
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
            <LiveConnectionsPanel
              conns={safeConns}
              connsError={connsError}
              nowMs={nowMs}
              connected={Boolean(nodeReport?.connected)}
              groupName={nodeReport?.groupName ?? ""}
              ackedFlowIds={ackedFlowIds}
              bgClaudeOrcaProcs={snapshot.bgClaudeOrcaProcs ?? 0}
              customClaudeDomains={customClaudeDomains}
              customRejectDomains={customRejectDomains}
              closingConnId={closingConnId}
              mutatingDomain={mutatingDomain}
              onReloadConns={() => void loadConns()}
              onCloseConn={(id) => void handleCloseConn(id)}
              onCustomDomainAction={(rawHost, action) => void handleCustomDomainAction(rawHost, action)}
              showTip={showTip}
              hideTip={hideTip}
            />
          )}
        </div>
      </ThinScrollArea>
    </section>
  );
}

const metricLblStyle: React.CSSProperties = { fontSize: 11, color: "var(--text-3)" };
const metricValStyle: React.CSSProperties = { fontSize: 15, fontWeight: 500, lineHeight: 1.2, color: "var(--text-strong)" };

const metricSubStyle: React.CSSProperties = {
  marginTop: 3,
  fontSize: 10.5,
  color: "var(--text-3)",
  overflow: "hidden",
  textOverflow: "ellipsis",
  whiteSpace: "nowrap",
};

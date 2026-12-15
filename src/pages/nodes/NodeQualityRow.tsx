import type { MouseEvent } from "react";
import { Check, Loader2, RefreshCw } from "lucide-react";
import {
  DROP_RATE_REDLINE,
  extractRegionCode,
  formatCleanNodeName,
} from "@/lib/protocol";
import {
  buildScoreBreakdownTip,
  getClaudeBadgeTip,
  getGeminiBadgeTip,
  getNodeTypeTip,
  isCurrentLockedNodeUnavailable,
  isSameRegionNode,
  resolveNodeExitAttribute,
} from "@/pages/nodes/nodesTrafficHelpers";
import type { NodeItem } from "@/types/guard";

export interface NodeQualityRowProps {
  node: NodeItem;
  curNodeItem: NodeItem | undefined;
  currentNodeName: string;
  nodeDown: boolean;
  switchingNodeName: string | null;
  retestingCurrentNode: boolean;
  deepAuditRunning: boolean;
  deepAuditCurrentNode: string;
  fixing: boolean;
  showTip: (e: MouseEvent<HTMLElement>, content: string) => void;
  hideTip: () => void;
  onRetestCurrent: () => void;
  onRequestSwitch: (name: string) => void;
}

function resolveNodeRiskBadge(n: NodeItem, isQ: boolean) {
  const riskLevel =
    n.riskLevel ??
    (n.cfBlocked || n.asnPurity?.includes("高危")
      ? "abuser"
      : n.asnPurity?.includes("共享")
      ? "proxy"
      : n.asnPurity?.includes("ISP")
      ? "isp"
      : n.asnPurity?.includes("机房")
      ? "hosting"
      : isQ
      ? "blocked"
      : "unknown");
  const asnShort =
    n.asnShort ??
    (riskLevel === "abuser"
      ? "高危滥用"
      : riskLevel === "proxy"
      ? "共享代理"
      : riskLevel === "isp"
      ? "ISP 住宅"
      : riskLevel === "hosting"
      ? "常规机房"
      : isQ
      ? "落地禁区"
      : "待验 IP");
  const riskDetail =
    n.riskDetail ??
    (riskLevel === "abuser"
      ? "命中滥用黑名单"
      : riskLevel === "proxy"
      ? "公共 VPN / 代理段"
      : riskLevel === "isp"
      ? "无代理标记"
      : riskLevel === "hosting"
      ? "0 滥用记录"
      : isQ
      ? "已隔离"
      : "切入后实测 IP");
  return { riskLevel, asnShort, riskDetail };
}

function resolveNodeRowViewModel(
  n: NodeItem,
  curNodeItem: NodeItem | undefined,
  currentNodeName: string,
  nodeDown: boolean
) {
  const isQ = Boolean(n.blocked || n.cfBlocked);
  const isCurUnavailable = isCurrentLockedNodeUnavailable(n, nodeDown);
  const isSame = !isQ && !n.isCurrent && isSameRegionNode(curNodeItem, currentNodeName, n, n.name);
  const claudeStatus = n.claudeStatus ?? (n.cfBlocked ? "cf_403" : isQ ? "blocked" : "ok");
  const claudeLabel =
    isCurUnavailable && !isQ && claudeStatus === "ok"
      ? "连接异常"
      : n.claudeLabel ?? (n.cfBlocked ? "Claude 拉黑" : isQ ? "落地禁区" : "Claude ✓");
  const claudeTip = getClaudeBadgeTip(
    isCurUnavailable && !isQ && claudeStatus === "ok" ? "offline" : claudeStatus,
    claudeLabel,
    n.claudeProbeDetail
  );
  const claudeIsOk = claudeStatus === "ok" && !isQ && !isCurUnavailable && !n.webCfChallenge;
  const claudeIsWarn =
    !isQ && !isCurUnavailable && (claudeStatus === "cf_challenge" || Boolean(n.webCfChallenge));
  const geminiStatus = n.geminiStatus ?? "unknown";
  const geminiLabel =
    n.geminiLabel === "Gemini 送中" ||
    n.geminiLabel === "Gemini ✗" ||
    n.geminiLabel === "Gemini 限区"
      ? "AGY 限区"
      : n.geminiLabel === "Gemini ✓"
      ? "AGY ✓"
      : n.geminiLabel ?? "AGY 待测";
  const geminiTip = getGeminiBadgeTip(geminiStatus, geminiLabel);
  const geminiIsOk = geminiStatus === "ok";
  const geminiIsWarn =
    geminiStatus === "cn_redirect" ||
    geminiStatus === "restricted" ||
    geminiStatus === "limited" ||
    geminiLabel.includes("限区");
  const { riskLevel, asnShort, riskDetail } = resolveNodeRiskBadge(n, isQ);
  const exitAttr = resolveNodeExitAttribute(n, isQ);
  const driftCount = n.driftCount24h ?? 0;
  const delayWarn = !isQ && n.delayMs !== null && n.delayMs > 300;
  const delayTimeout = !isQ && n.delayMs === null;
  const dropFail = n.dropRatePct >= DROP_RATE_REDLINE;
  const dropWarn = !isQ && !dropFail && n.dropRatePct > 0.5;
  const driftWarn = !isQ && driftCount > 0;
  const stabilityTip =
    driftCount > 0
      ? `最近 24 小时检测到该节点落地 IP 切换 ${driftCount} 次（抖动 ±${n.jitterMs} ms）。`
      : `多轮实测延迟抖动 ±${n.jitterMs} ms，最近 24 小时网络传输稳定。`;
  const isTypeWarn = !isQ && riskLevel === "proxy";
  const isBlockedLeak = Boolean(!isQ && n.ipv6LeakRisk && (n.ipv6LeakDetail || "").includes("禁区"));
  const boxCls =
    isQ || isBlockedLeak || isCurUnavailable
      ? "is-bad"
      : n.isCurrent
      ? "is-cur"
      : claudeIsWarn || isTypeWarn
      ? "is-warn"
      : "";
  const scoreBad = isBlockedLeak || isCurUnavailable;
  const scoreWarn = !isQ && !scoreBad && (claudeIsWarn || isTypeWarn);
  const scoreColor = isQ
    ? "var(--text-3)"
    : scoreBad
    ? "var(--bad-fg)"
    : scoreWarn
    ? "var(--warning-fg)"
    : "var(--text-strong)";
  const barColor =
    isQ || scoreBad ? "var(--bad-dot)" : scoreWarn ? "var(--warning-dot)" : "var(--ok-dot)";
  const nameRegionCode = extractRegionCode(n.name);
  const regionMismatch =
    n.regionCode &&
    n.regionCode !== "GL" &&
    nameRegionCode !== "GL" &&
    n.regionCode !== nameRegionCode;
  const baseSubRegion = n.regionLabel ?? `${n.regionCode} · ${n.nodeType}`;
  const regionOnly = baseSubRegion.split("·")[0]?.trim() || n.regionCode;
  const protoOnly = baseSubRegion.split("·")[1]?.trim() || n.nodeType;
  const maskedIpSuffix = n.maskedIp && n.maskedIp.trim() ? ` · ${n.maskedIp.trim()}` : "";
  const subRegion =
    (regionMismatch ? `实测${regionOnly}（名标 ${nameRegionCode}）· ${protoOnly}` : baseSubRegion) +
    maskedIpSuffix;
  const subRegionTip =
    (regionMismatch
      ? isQ
        ? `实测落地 ${baseSubRegion}（节点名标 ${nameRegionCode} · 已归入禁区隔离）`
        : `实测出口 ${baseSubRegion}（节点名标 ${nameRegionCode}）`
      : baseSubRegion) + maskedIpSuffix;
  return {
    isQ,
    isCurUnavailable,
    isSame,
    claudeLabel,
    claudeTip,
    claudeIsOk,
    claudeIsWarn,
    geminiLabel,
    geminiTip,
    geminiIsOk,
    geminiIsWarn,
    asnShort,
    riskDetail,
    nodeTypeTip: getNodeTypeTip(riskLevel, asnShort),
    isTypeWarn,
    exitAttr,
    driftCount,
    delayWarn,
    delayTimeout,
    dropFail,
    dropWarn,
    driftWarn,
    stabilityTip,
    boxCls,
    scoreBad,
    scoreWarn,
    scoreColor,
    barColor,
    scoreBreakdownTip: buildScoreBreakdownTip(n, asnShort, exitAttr.title, isQ),
    subRegion,
    subRegionTip,
    displayNodeName: formatCleanNodeName(n.name),
  };
}

function NodeActionCell({
  n,
  isQ,
  isCurUnavailable,
  isSwitchingThis,
  isRetestingThis,
  disabledRetest,
  fixing,
  showTip,
  hideTip,
  onRetestCurrent,
  onRequestSwitch,
}: {
  n: NodeItem;
  isQ: boolean;
  isCurUnavailable: boolean;
  isSwitchingThis: boolean;
  isRetestingThis: boolean;
  disabledRetest: boolean;
  fixing: boolean;
  showTip: (e: MouseEvent<HTMLElement>, content: string) => void;
  hideTip: () => void;
  onRetestCurrent: () => void;
  onRequestSwitch: (name: string) => void;
}) {
  return (
    <div style={{ display: "flex", alignItems: "center", justifyContent: "flex-end", gap: 6 }}>
      {n.isCurrent ? (
        <>
          <button
            type="button"
            data-testid="btn-retest-current-node"
            disabled={disabledRetest}
            className={`guard-btn guard-btn-xs ${
              isCurUnavailable ? "guard-btn-danger-soft" : "guard-btn-flat"
            }`}
            onClick={onRetestCurrent}
            onMouseEnter={(e) =>
              showTip(
                e,
                "仅原地实测当前锁定节点（不切换代理组、不带账号凭据，Claude 运行中也可安全重测）"
              )
            }
            onMouseLeave={hideTip}
          >
            {isRetestingThis ? (
              <Loader2 size={11} strokeWidth={2} className="guard-spin" />
            ) : (
              <RefreshCw size={11} strokeWidth={1.55} />
            )}
            <span>{isRetestingThis ? "重测中" : "重测"}</span>
          </button>
          {isCurUnavailable ? (
            <span
              data-testid="chip-current-node-unavailable"
              className="guard-chip guard-chip-fail"
            >
              当前不可用
            </span>
          ) : (
            <span className="guard-chip guard-chip-ok">当前锁定</span>
          )}
        </>
      ) : isQ ? (
        <span className="guard-chip guard-chip-fail">已隔离</span>
      ) : (
        <button
          type="button"
          disabled={fixing || disabledRetest}
          className="guard-btn guard-btn-flat guard-btn-xs"
          onClick={() => onRequestSwitch(n.name)}
        >
          {isSwitchingThis && <Loader2 size={11} strokeWidth={2} className="guard-spin" />}
          <span>{isSwitchingThis ? "切换中..." : "切换锁定"}</span>
        </button>
      )}
    </div>
  );
}

/** 节点质量 7 列单行展示组件 */
export function NodeQualityRow(props: NodeQualityRowProps) {
  const { node: n, showTip, hideTip } = props;
  const vm = resolveNodeRowViewModel(n, props.curNodeItem, props.currentNodeName, props.nodeDown);
  const isSwitchingThis = props.switchingNodeName === n.name;
  const isRetestingThis = n.isCurrent && props.retestingCurrentNode;
  const isAuditingThis =
    (props.deepAuditRunning && props.deepAuditCurrentNode === n.name) || isRetestingThis;

  return (
    <div className={`node-row-grid tabular ${n.isCurrent ? "is-cur" : ""}`}>
      <div style={{ display: "flex", alignItems: "center", gap: 11, minWidth: 0 }}>
        <div className={`region-box ${vm.boxCls}`}>{n.regionCode || "GL"}</div>
        <div style={{ minWidth: 0, flex: 1 }}>
          <div className="row-main" style={{ display: "flex", alignItems: "center", gap: 6, minWidth: 0 }}>
            <span
              title={n.name}
              style={{
                overflow: "hidden",
                textOverflow: "ellipsis",
                whiteSpace: "nowrap",
                color: vm.isQ ? "var(--text-2)" : n.isCurrent ? "var(--text-strong)" : "var(--text-1)",
                fontWeight: n.isCurrent ? 500 : 400,
              }}
            >
              {vm.displayNodeName}
            </span>
            {n.isCurrent && <span className="node-inline-tag is-current">当前</span>}
            {vm.isSame && <span className="node-inline-tag is-same">同区</span>}
          </div>
          <div className="row-sub" title={vm.subRegionTip} style={{ overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
            {vm.subRegion}
          </div>
        </div>
      </div>

      <div style={{ display: "flex", alignItems: "center", gap: 8, minWidth: 0 }}>
        {isAuditingThis ? (
          <span className="guard-chip guard-chip-warn" style={{ height: 19, fontSize: 10.5 }}>
            <Loader2 size={10} strokeWidth={2} className="guard-spin" />
            <span>检测中...</span>
          </span>
        ) : (
          <>
            {vm.claudeIsOk ? (
              <span className="plat-ok" onMouseEnter={(e) => showTip(e, vm.claudeTip)} onMouseLeave={hideTip}>
                <Check size={11} strokeWidth={2} />
                <span>Claude</span>
              </span>
            ) : (
              <span
                className={`guard-chip ${vm.claudeIsWarn ? "guard-chip-warn" : "guard-chip-fail"}`}
                style={{ height: 19, fontSize: 10.5, cursor: "help" }}
                onMouseEnter={(e) => showTip(e, vm.claudeTip)}
                onMouseLeave={hideTip}
              >
                {vm.claudeLabel}
              </span>
            )}
            {vm.geminiIsOk ? (
              <span className="plat-ok" onMouseEnter={(e) => showTip(e, vm.geminiTip)} onMouseLeave={hideTip}>
                <Check size={11} strokeWidth={2} />
                <span>AGY</span>
              </span>
            ) : (
              <span
                className={`guard-chip ${
                  vm.geminiIsWarn ? "guard-chip-warn" : vm.geminiLabel.includes("离线") ? "guard-chip-fail" : "guard-chip-neutral"
                }`}
                style={{ height: 19, fontSize: 10.5, cursor: "help" }}
                onMouseEnter={(e) => showTip(e, vm.geminiTip)}
                onMouseLeave={hideTip}
              >
                {vm.geminiLabel}
              </span>
            )}
          </>
        )}
      </div>

      <div style={{ minWidth: 0 }}>
        <div style={{ display: "inline-block", maxWidth: "100%", cursor: "help" }} onMouseEnter={(e) => showTip(e, vm.nodeTypeTip)} onMouseLeave={hideTip}>
          <div className="row-main" style={{ overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap", color: vm.isTypeWarn ? "var(--warning-fg)" : vm.isQ ? "var(--text-2)" : "var(--text-1)" }}>
            {vm.asnShort}
          </div>
          <div className="row-sub" style={{ overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap", color: "var(--text-3)" }}>
            {vm.riskDetail}
          </div>
        </div>
      </div>

      <div style={{ minWidth: 0 }}>
        <div style={{ display: "inline-block", maxWidth: "100%", cursor: "help" }} onMouseEnter={(e) => showTip(e, vm.exitAttr.tip)} onMouseLeave={hideTip}>
          <div className="row-main" style={{ overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap", color: vm.exitAttr.titleColor }}>
            {vm.exitAttr.title}
          </div>
          <div className="row-sub" style={{ overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap", color: vm.exitAttr.subColor }}>
            {vm.exitAttr.sub}
          </div>
        </div>
      </div>

      <div style={{ minWidth: 0 }}>
        <div className="row-main" style={{ overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap", color: vm.isQ ? "var(--text-2)" : "var(--text-1)" }}>
          <span style={{ color: vm.isQ ? "var(--text-2)" : vm.delayWarn || vm.delayTimeout ? "var(--warning-fg)" : "var(--text-1)" }}>
            {n.delayMs !== null ? `${n.delayMs} ms` : "超时"}
          </span>
          <span style={{ margin: "0 4px", color: "var(--text-4)" }}>·</span>
          <span style={{ color: vm.dropFail ? "var(--bad-fg)" : vm.dropWarn ? "var(--warning-fg)" : "var(--text-2)" }}>
            {n.dropRatePct.toFixed(1)}%
          </span>
        </div>
        <div
          className="row-sub"
          style={{ display: "inline-block", maxWidth: "100%", overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap", cursor: "help", color: "var(--text-3)" }}
          onMouseEnter={(e) => showTip(e, vm.stabilityTip)}
          onMouseLeave={hideTip}
        >
          {vm.driftWarn ? (
            <>
              <span>{`抖动 ±${n.jitterMs} ms`}</span>
              <span style={{ margin: "0 4px", color: "var(--text-4)" }}>·</span>
              <span style={{ color: "var(--warning-fg)" }}>{`${vm.driftCount} 漂移`}</span>
            </>
          ) : (
            `抖动 ±${n.jitterMs} ms · ${vm.driftCount > 0 ? `${vm.driftCount} 漂移` : "0 漂移"}`
          )}
        </div>
      </div>

      <div style={{ minWidth: 0, cursor: "help" }} onMouseEnter={(e) => showTip(e, vm.scoreBreakdownTip)} onMouseLeave={hideTip}>
        <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
          <span style={{ fontSize: 12.5, fontWeight: 500, color: vm.scoreColor }}>
            {n.score} <span style={{ fontSize: 10.5, fontWeight: 400, color: "var(--text-3)" }}>分</span>
          </span>
          <div className="mini-bar-track">
            <div className="mini-bar-fill" style={{ width: `${Math.min(100, Math.max(0, n.score))}%`, background: vm.barColor }} />
          </div>
        </div>
        <div className="row-sub" style={{ overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap", color: vm.scoreBad ? "var(--bad-fg)" : vm.scoreWarn ? "var(--warning-fg)" : "var(--text-3)" }}>
          {vm.isCurUnavailable ? "当前不可用" : n.recommendation || (vm.isQ ? "不可用" : "可用")}
        </div>
      </div>

      <NodeActionCell
        n={n}
        isQ={vm.isQ}
        isCurUnavailable={vm.isCurUnavailable}
        isSwitchingThis={isSwitchingThis}
        isRetestingThis={isRetestingThis}
        disabledRetest={props.retestingCurrentNode || props.deepAuditRunning || props.fixing}
        fixing={props.fixing}
        showTip={showTip}
        hideTip={hideTip}
        onRetestCurrent={props.onRetestCurrent}
        onRequestSwitch={props.onRequestSwitch}
      />
    </div>
  );
}

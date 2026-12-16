import type { MouseEvent } from "react";
import { Check, Loader2, RefreshCw, ShieldCheck } from "lucide-react";
import {
  DROP_RATE_REDLINE,
  extractRegionCode,
  formatCleanNodeName,
} from "@/lib/protocol";
import { resolveAgyDisplayState } from "@/pages/nodes/agyStatusHelpers";
import { resolveGptDisplayState, type GptDisplayState } from "@/pages/nodes/gptStatusHelpers";
import {
  buildScoreBreakdownTip,
  getClaudeBadgeTip,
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
  verifyingAgyNode?: boolean;
  deepAuditRunning: boolean;
  deepAuditCurrentNode: string;
  fixing: boolean;
  showTip: (e: MouseEvent<HTMLElement>, content: string) => void;
  hideTip: () => void;
  onRetestCurrent: () => void;
  onVerifyAgyCurrent?: () => void;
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
  const agyState = resolveAgyDisplayState(n, Date.now(), { isCurUnavailable });
  const gptState = resolveGptDisplayState(n, { isCurUnavailable });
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
    agyState,
    gptState,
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
  isVerifyingAgyThis,
  disabledActions,
  showTip,
  hideTip,
  onRetestCurrent,
  onVerifyAgyCurrent,
  onRequestSwitch,
}: {
  n: NodeItem;
  isQ: boolean;
  isCurUnavailable: boolean;
  isSwitchingThis: boolean;
  isRetestingThis: boolean;
  isVerifyingAgyThis: boolean;
  disabledActions: boolean;
  showTip: (e: MouseEvent<HTMLElement>, content: string) => void;
  hideTip: () => void;
  onRetestCurrent: () => void;
  onVerifyAgyCurrent: () => void;
  onRequestSwitch: (name: string) => void;
}) {
  return (
    <div style={{ display: "flex", alignItems: "center", justifyContent: "flex-end", gap: 4.5 }}>
      {n.isCurrent ? (
        <>
          <button
            type="button"
            data-testid="btn-retest-current-node"
            disabled={disabledActions}
            className={`guard-btn guard-btn-xs node-act-btn ${
              isCurUnavailable ? "guard-btn-danger-soft" : "guard-btn-flat"
            }`}
            onClick={onRetestCurrent}
            onMouseEnter={(e) =>
              showTip(
                e,
                "测节点可达：原地测当前节点延迟、出口 IP、Claude、AGY 与 GPT 匿名可达（不带账号凭据，0 风控）"
              )
            }
            onMouseLeave={hideTip}
          >
            {isRetestingThis ? (
              <Loader2 size={11} strokeWidth={2} className="guard-spin" />
            ) : (
              <RefreshCw size={11} strokeWidth={1.55} />
            )}
            <span>{isRetestingThis ? "测节点中" : "测节点"}</span>
          </button>
          <button
            type="button"
            data-testid="btn-verify-agy-current"
            disabled={disabledActions}
            className="guard-btn guard-btn-xs node-act-btn guard-btn-flat"
            onClick={onVerifyAgyCurrent}
            onMouseEnter={(e) =>
              showTip(
                e,
                "测 AGY 是否可用：调用本机已登录 agy.exe usage --json 并核对 Mihomo 出口（零对话配额消耗），通过后灰勾变绿勾"
              )
            }
            onMouseLeave={hideTip}
          >
            {isVerifyingAgyThis ? (
              <Loader2 size={11} strokeWidth={2} className="guard-spin" />
            ) : (
              <ShieldCheck size={11} strokeWidth={1.55} />
            )}
            <span>{isVerifyingAgyThis ? "验 AGY 中" : "验 AGY"}</span>
          </button>
          {isCurUnavailable && (
            <span
              data-testid="chip-current-node-unavailable"
              className="guard-chip guard-chip-fail"
            >
              当前不可用
            </span>
          )}
        </>
      ) : isQ ? (
        <span className="guard-chip guard-chip-fail">已隔离</span>
      ) : (
        <button
          type="button"
          disabled={disabledActions}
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

function NodePlatformCell({
  n,
  isCurUnavailable,
  isAuditingThis,
  isVerifyingAgyThis,
  claudeIsOk,
  claudeIsWarn,
  claudeLabel,
  claudeTip,
  agyState,
  gptState,
  showTip,
  hideTip,
}: {
  n: NodeItem;
  isCurUnavailable: boolean;
  isAuditingThis: boolean;
  isVerifyingAgyThis: boolean;
  claudeIsOk: boolean;
  claudeIsWarn: boolean;
  claudeLabel: string;
  claudeTip: string;
  agyState: ReturnType<typeof resolveAgyDisplayState>;
  gptState: GptDisplayState;
  showTip: (e: MouseEvent<HTMLElement>, content: string) => void;
  hideTip: () => void;
}) {
  const showFreshAgyTip = (e: MouseEvent<HTMLElement>) =>
    showTip(e, resolveAgyDisplayState(n, Date.now(), { isCurUnavailable }).tip);

  return (
    <div style={{ display: "flex", alignItems: "center", gap: 4.5, minWidth: 0, overflow: "hidden" }}>
      {isAuditingThis ? (
        <span className="guard-chip guard-chip-warn" style={{ height: 19, fontSize: 10.5 }}>
          <Loader2 size={10} strokeWidth={2} className="guard-spin" />
          <span>测节点中</span>
        </span>
      ) : (
        <>
          {claudeIsOk ? (
            <span className="plat-ok" onMouseEnter={(e) => showTip(e, claudeTip)} onMouseLeave={hideTip}>
              <Check size={11} strokeWidth={2} />
              <span>Claude</span>
            </span>
          ) : (
            <span
              className={`guard-chip ${claudeIsWarn ? "guard-chip-warn" : "guard-chip-fail"}`}
              style={{ height: 19, fontSize: 10.5, cursor: "help" }}
              onMouseEnter={(e) => showTip(e, claudeTip)}
              onMouseLeave={hideTip}
            >
              {claudeLabel}
            </span>
          )}
          {isVerifyingAgyThis ? (
            <span
              data-testid="agy-status-verifying"
              className="guard-chip guard-chip-neutral"
              style={{ height: 19, fontSize: 10.5, cursor: "help" }}
              onMouseEnter={(e) =>
                showTip(
                  e,
                  "正在调用本机 agy.exe usage --json 核验真实登录准入，并同步对账 Mihomo 出口链路..."
                )
              }
              onMouseLeave={hideTip}
            >
              <Loader2 size={10} strokeWidth={2} className="guard-spin" />
              <span>验 AGY 中</span>
            </span>
          ) : agyState.kind === "verified_ok" ? (
            <span
              data-testid={agyState.testId}
              className="plat-ok"
              onMouseEnter={showFreshAgyTip}
              onMouseLeave={hideTip}
            >
              <Check size={11} strokeWidth={2} />
              <span>{agyState.label}</span>
            </span>
          ) : agyState.kind === "reachable" ? (
            <span
              data-testid={agyState.testId}
              className="plat-gray-check"
              onMouseEnter={showFreshAgyTip}
              onMouseLeave={hideTip}
            >
              <Check size={11} strokeWidth={2} />
              <span>{agyState.label}</span>
            </span>
          ) : (
            <span
              data-testid={agyState.testId}
              className={`guard-chip guard-chip-${agyState.chipTone ?? "neutral"}`}
              style={{ height: 19, fontSize: 10.5, cursor: "help" }}
              onMouseEnter={showFreshAgyTip}
              onMouseLeave={hideTip}
            >
              {agyState.label}
            </span>
          )}
          {gptState.kind === "ok" ? (
            <span
              data-testid={gptState.testId}
              className="plat-ok"
              onMouseEnter={(e) => showTip(e, gptState.tip)}
              onMouseLeave={hideTip}
            >
              <Check size={11} strokeWidth={2} />
              <span>{gptState.label}</span>
            </span>
          ) : (
            <span
              data-testid={gptState.testId}
              className={`guard-chip guard-chip-${gptState.chipTone ?? "neutral"}`}
              style={{ height: 19, fontSize: 10.5, cursor: "help" }}
              onMouseEnter={(e) => showTip(e, gptState.tip)}
              onMouseLeave={hideTip}
            >
              {gptState.label}
            </span>
          )}
        </>
      )}
    </div>
  );
}

/** 节点质量 7 列单行展示组件 */
export function NodeQualityRow(props: NodeQualityRowProps) {
  const { node: n, showTip, hideTip } = props;
  const verifyingAgyNode = Boolean(props.verifyingAgyNode);
  const onVerifyAgyCurrent = props.onVerifyAgyCurrent ?? (() => {});
  const vm = resolveNodeRowViewModel(n, props.curNodeItem, props.currentNodeName, props.nodeDown);
  const isSwitchingThis = props.switchingNodeName === n.name;
  const isRetestingThis = n.isCurrent && props.retestingCurrentNode;
  const isVerifyingAgyThis = n.isCurrent && verifyingAgyNode;
  const isAuditingThis =
    (props.deepAuditRunning && props.deepAuditCurrentNode === n.name) || isRetestingThis;
  const disabledActions =
    props.retestingCurrentNode || verifyingAgyNode || props.deepAuditRunning || props.fixing;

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

      <NodePlatformCell
        n={n}
        isCurUnavailable={vm.isCurUnavailable}
        isAuditingThis={isAuditingThis}
        isVerifyingAgyThis={isVerifyingAgyThis}
        claudeIsOk={vm.claudeIsOk}
        claudeIsWarn={vm.claudeIsWarn}
        claudeLabel={vm.claudeLabel}
        claudeTip={vm.claudeTip}
        agyState={vm.agyState}
        gptState={vm.gptState}
        showTip={showTip}
        hideTip={hideTip}
      />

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
        isVerifyingAgyThis={isVerifyingAgyThis}
        disabledActions={disabledActions}
        showTip={showTip}
        hideTip={hideTip}
        onRetestCurrent={props.onRetestCurrent}
        onVerifyAgyCurrent={onVerifyAgyCurrent}
        onRequestSwitch={props.onRequestSwitch}
      />
    </div>
  );
}

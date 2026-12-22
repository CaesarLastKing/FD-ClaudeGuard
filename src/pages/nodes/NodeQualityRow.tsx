import type { MouseEvent } from "react";
import { Check, Loader2, RefreshCw, ShieldCheck } from "lucide-react";
import { asSafeStr } from "@/lib/protocol";
import { resolveAgyDisplayState } from "@/pages/nodes/agyStatusHelpers";
import { type GptDisplayState } from "@/pages/nodes/gptStatusHelpers";
import { resolveNodeRowViewModel } from "@/pages/nodes/nodeRowViewModel";
import type { NodeItem } from "@/types/guard";

export interface NodeQualityRowProps {
  node: NodeItem;
  curNodeItem: NodeItem | undefined;
  currentNodeName: string;
  nodeDown: boolean;
  switchingNodeName: string | null;
  retestingCurrentNode: boolean;
  verifyingAgyNode?: boolean;
  clearingAgyInferNode?: string | null;
  deepAuditRunning: boolean;
  deepAuditCurrentNode: string;
  fixing: boolean;
  showTip: (e: MouseEvent<HTMLElement>, content: string) => void;
  hideTip: () => void;
  onRetestCurrent: () => void;
  onVerifyAgyCurrent?: () => void;
  onClearAgyInfer?: (nodeName: string, exitIp: string) => void;
  onRequestSwitch: (name: string) => void;
}

function NodeActionCell({
  n,
  isQ,
  isCurUnavailable,
  isSwitchingThis,
  isRetestingThis,
  isVerifyingAgyThis,
  isInferRestricted,
  clearingAgyInferNode,
  disabledActions,
  showTip,
  hideTip,
  onRetestCurrent,
  onVerifyAgyCurrent,
  onClearAgyInfer,
  onRequestSwitch,
}: {
  n: NodeItem;
  isQ: boolean;
  isCurUnavailable: boolean;
  isSwitchingThis: boolean;
  isRetestingThis: boolean;
  isVerifyingAgyThis: boolean;
  isInferRestricted: boolean;
  clearingAgyInferNode?: string | null;
  disabledActions: boolean;
  showTip: (e: MouseEvent<HTMLElement>, content: string) => void;
  hideTip: () => void;
  onRetestCurrent: () => void;
  onVerifyAgyCurrent: () => void;
  onClearAgyInfer?: (nodeName: string, exitIp: string) => void;
  onRequestSwitch: (name: string) => void;
}) {
  const isClearingInferThis = clearingAgyInferNode === n.name;
  return (
    <div style={{ display: "flex", alignItems: "center", justifyContent: "flex-end", columnGap: 4.5, rowGap: 4, flexWrap: "wrap" }}>
      {isInferRestricted && onClearAgyInfer && (
        <button
          type="button"
          data-testid="btn-clear-agy-infer"
          title="清除该节点及出口 IP 的 AGY 推理 400 限区标记，清除后自动刷新列表"
          disabled={disabledActions || Boolean(clearingAgyInferNode)}
          className="guard-btn guard-btn-xs node-act-btn guard-btn-warn-soft"
          onClick={() => onClearAgyInfer(n.name, asSafeStr(n.maskedIp).trim() || asSafeStr(n.agyAuthExitIp).trim() || "")}
          onMouseEnter={(e) =>
            showTip(e, "清除该节点及出口 IP 的 AGY 推理 400 限区标记，清除后自动刷新列表")
          }
          onMouseLeave={hideTip}
        >
          {isClearingInferThis && <Loader2 size={11} strokeWidth={2} className="guard-spin" />}
          <span>{isClearingInferThis ? "清除中..." : "清限区"}</span>
        </button>
      )}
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
                "验 AGY 推理准入：先调 agy.exe usage --json 核验登录与 Mihomo 出口，再发 1 次极简最小推理探测（消耗极少量 token，约 5~10 秒）事前拦截 400 限区，通过后亮绿勾「AGY 推理」"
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
  claudeIsUnknown,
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
  claudeIsUnknown: boolean;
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
              className={`guard-chip ${
                claudeIsWarn
                  ? "guard-chip-warn"
                  : claudeIsUnknown
                  ? "guard-chip-neutral"
                  : "guard-chip-fail"
              }`}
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
                  "正在执行 AGY 真实登录与最小推理准入探测，并同步对账 Mihomo 出口链路（约 5~10 秒）..."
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

function NodeStabilityCell({
  vm,
  showTip,
  hideTip,
}: {
  vm: ReturnType<typeof resolveNodeRowViewModel>;
  showTip: (e: MouseEvent<HTMLElement>, content: string) => void;
  hideTip: () => void;
}) {
  const jitterColor = vm.jitterBad
    ? "var(--bad-fg)"
    : vm.jitterWarn
    ? "var(--warning-fg)"
    : undefined;
  return (
    <div style={{ minWidth: 0 }}>
      <div className="row-main" style={{ overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap", color: vm.isQ ? "var(--text-2)" : "var(--text-1)" }}>
        <span
          style={{
            color: vm.isQ
              ? "var(--text-2)"
              : vm.delayWarn || vm.delayTimeout
              ? "var(--warning-fg)"
              : vm.delayPending
              ? "var(--text-3)"
              : "var(--text-1)",
          }}
        >
          {vm.delayDisplayText}
        </span>
        <span style={{ margin: "0 4px", color: "var(--text-4)" }}>·</span>
        <span
          style={{
            color: !vm.dropHasData
              ? "var(--text-3)"
              : vm.dropFail
              ? "var(--bad-fg)"
              : vm.dropWarn
              ? "var(--warning-fg)"
              : "var(--text-2)",
          }}
        >
          {vm.dropDisplayText}
        </span>
      </div>
      <div
        className="row-sub"
        style={{ display: "inline-block", maxWidth: "100%", overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap", cursor: "help", color: "var(--text-3)" }}
        onMouseEnter={(e) => showTip(e, vm.stabilityTip)}
        onMouseLeave={hideTip}
      >
        <span style={jitterColor ? { color: jitterColor } : undefined}>{vm.jitterDisplayText}</span>
        <span style={{ margin: "0 4px", color: "var(--text-4)" }}>·</span>
        <span style={vm.driftWarn ? { color: "var(--warning-fg)" } : undefined}>
          {`${vm.driftCount} 漂移`}
        </span>
      </div>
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
  const isInferRestricted = Boolean(n.agyInferRestricted || n.agyAuthStatus === "infer_restricted");
  const isAuditingThis =
    (props.deepAuditRunning && props.deepAuditCurrentNode === n.name) || isRetestingThis;
  const disabledActions =
    props.retestingCurrentNode || verifyingAgyNode || props.deepAuditRunning || props.fixing;

  return (
    <div className={`node-row-grid tabular ${n.isCurrent ? "is-cur" : ""}`}>
      <div style={{ display: "flex", alignItems: "center", gap: 11, minWidth: 0 }}>
        <div className={`region-box ${vm.boxCls}`}>{asSafeStr(n.regionCode) || "GL"}</div>
        <div style={{ minWidth: 0, flex: 1 }}>
          <div className="row-main" style={{ display: "flex", alignItems: "center", gap: 6, minWidth: 0 }}>
            <span
              title={vm.displayNodeName}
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
        claudeIsUnknown={vm.claudeIsUnknown}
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

      <NodeStabilityCell vm={vm} showTip={showTip} hideTip={hideTip} />

      <div style={{ minWidth: 0, cursor: "help" }} onMouseEnter={(e) => showTip(e, vm.scoreBreakdownTip)} onMouseLeave={hideTip}>
        <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
          <span style={{ fontSize: 12.5, fontWeight: 500, color: vm.scoreColor }}>
            {vm.score} <span style={{ fontSize: 10.5, fontWeight: 400, color: "var(--text-3)" }}>分</span>
          </span>
          <div className="mini-bar-track">
            <div className="mini-bar-fill" style={{ width: `${Math.min(100, Math.max(0, vm.score))}%`, background: vm.barColor }} />
          </div>
        </div>
        <div className="row-sub" style={{ overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap", color: vm.scoreBad ? "var(--bad-fg)" : vm.scoreWarn ? "var(--warning-fg)" : "var(--text-3)" }}>
          {vm.recommendationText}
        </div>
      </div>

      <NodeActionCell
        n={n}
        isQ={vm.isQ}
        isCurUnavailable={vm.isCurUnavailable}
        isSwitchingThis={isSwitchingThis}
        isRetestingThis={isRetestingThis}
        isVerifyingAgyThis={isVerifyingAgyThis}
        isInferRestricted={isInferRestricted}
        clearingAgyInferNode={props.clearingAgyInferNode}
        disabledActions={disabledActions}
        showTip={showTip}
        hideTip={hideTip}
        onRetestCurrent={props.onRetestCurrent}
        onVerifyAgyCurrent={onVerifyAgyCurrent}
        onClearAgyInfer={props.onClearAgyInfer}
        onRequestSwitch={props.onRequestSwitch}
      />
    </div>
  );
}

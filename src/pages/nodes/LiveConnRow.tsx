import type { MouseEvent } from "react";
import { asSafeStr, formatCleanNodeName } from "@/lib/protocol";
import { getAiPlatformLabel, resolveConnAiPlatform } from "@/pages/nodes/gptStatusHelpers";
import {
  formatChainSummary,
  formatConnDuration,
  formatDisplayHost,
  formatEndedAgo,
  formatRuleSummary,
  isConnRejected,
  resolveConnClientSurface,
  resolveConnDomainKind,
} from "@/pages/nodes/nodesTrafficHelpers";
import type { ClaudeConn, CustomDomainAction } from "@/types/guard";

export interface LiveConnRowProps {
  c: ClaudeConn;
  nowMs: number;
  groupName: string;
  acked: boolean;
  closingConnId: string | null;
  mutatingDomain: string | null;
  onCloseConn: (id: string) => void;
  onCustomDomainAction: (rawHost: string, action: CustomDomainAction) => void;
  showTip: (e: MouseEvent<HTMLElement>, content: string) => void;
  hideTip: () => void;
}

const ellipsisStyle: React.CSSProperties = {
  overflow: "hidden",
  textOverflow: "ellipsis",
  whiteSpace: "nowrap",
};

function buildConnRowModel(c: ClaudeConn, nowMs: number, groupName: string, acked: boolean) {
  const isRejected = isConnRejected(c);
  const isEnded = Boolean(c.endedAtMs);
  const rawHost = asSafeStr(c.host);
  const safeHost = formatCleanNodeName(rawHost);
  const cleanHost = formatCleanNodeName(asSafeStr(formatDisplayHost(rawHost)));
  const surface = resolveConnClientSurface(c);
  const platform = resolveConnAiPlatform(c);
  const platformLabel = getAiPlatformLabel(platform);
  const domainKind = resolveConnDomainKind(c);
  const ruleInfo = formatRuleSummary(c.rule, isRejected, c.anomaly);
  const chainInfo = formatChainSummary(c, groupName, isRejected);
  const durText = formatConnDuration(c, c.endedAtMs ?? nowMs, isRejected);
  const endedLabel = c.endedAtMs ? formatEndedAgo(c.endedAtMs, nowMs) : null;
  const purposeLabel = formatCleanNodeName(asSafeStr(c.purposeLabel)) || "业务连接";
  const purposeDetail = formatCleanNodeName(asSafeStr(c.purposeDetail)) || formatCleanNodeName(asSafeStr(c.action));
  const safeTime = formatCleanNodeName(asSafeStr(c.time));
  const bytesLabel = formatCleanNodeName(asSafeStr(c.bytesLabel));
  const hostTip = `完整目标：${safeHost}\n归属平台：${platformLabel}\n连接来源：${surface.tipDesc}`;
  const purposeTip = `${platformLabel} · ${domainKind === "core" ? "核心域" : "附属域"} · ${purposeLabel}\n${purposeDetail}`;
  const durTip = isRejected
    ? `触发时刻：${safeTime}\n该连接已被规则即时阻断，未建立实际传输。`
    : isEnded
    ? `建连时刻：${safeTime}（已结束 · ${endedLabel}）\n本次持续 ${durText}，累计流量 ${bytesLabel}。`
    : `建连时刻：${safeTime}\n当前持续时长 ${durText}，累计流量 ${bytesLabel}。`;
  const pillCls = c.anomaly
    ? acked
      ? "guard-chip-neutral"
      : "guard-chip-fail"
    : isRejected
    ? "guard-chip-neutral"
    : "guard-chip-ok";
  const pillTxt = c.anomaly ? (acked ? "已确认" : "脱组风险") : isRejected ? "已拦截" : "安全放行";
  return {
    isRejected,
    isEnded,
    cleanHost,
    surface,
    platform,
    platformLabel,
    domainKind,
    ruleInfo,
    chainInfo,
    durText,
    endedLabel,
    purposeLabel,
    purposeDetail,
    bytesLabel,
    hostTip,
    purposeTip,
    durTip,
    pillCls,
    pillTxt,
  };
}

function ConnMetaCell({
  c,
  vm,
  showTip,
  hideTip,
}: {
  c: ClaudeConn;
  vm: ReturnType<typeof buildConnRowModel>;
  showTip: (e: MouseEvent<HTMLElement>, content: string) => void;
  hideTip: () => void;
}) {
  return (
    <div style={{ minWidth: 0 }}>
      <div
        style={{ display: "inline-block", maxWidth: "100%", cursor: "help" }}
        onMouseEnter={(e) => showTip(e, vm.hostTip)}
        onMouseLeave={hideTip}
      >
        <div className="row-main" style={{ color: "var(--text-strong)", ...ellipsisStyle }}>
          {vm.cleanHost}
        </div>
        <div className="row-sub conn-surface-row">
          <span data-testid={`conn-platform-${c.id}`} className={`conn-plat-tag is-${vm.platform}`}>
            <span className="conn-plat-dot" />
            <span>{vm.platformLabel}</span>
          </span>
          <span data-testid={`conn-surface-${c.id}`} className={`conn-surface-tag is-${vm.surface.kind}`}>
            {vm.surface.label}
          </span>
          <span style={ellipsisStyle}>{vm.surface.cleanProcess}</span>
        </div>
      </div>
    </div>
  );
}

function ConnPurposeCell({
  c,
  vm,
  mutatingDomain,
  onCustomDomainAction,
  showTip,
  hideTip,
}: {
  c: ClaudeConn;
  vm: ReturnType<typeof buildConnRowModel>;
  mutatingDomain: string | null;
  onCustomDomainAction: (rawHost: string, action: CustomDomainAction) => void;
  showTip: (e: MouseEvent<HTMLElement>, content: string) => void;
  hideTip: () => void;
}) {
  return (
    <div style={{ minWidth: 0 }}>
      <div
        data-testid={`conn-purpose-${c.id}`}
        style={{ display: "inline-block", maxWidth: "100%", cursor: "help" }}
        onMouseEnter={(e) => showTip(e, vm.purposeTip)}
        onMouseLeave={hideTip}
      >
        <div style={{ display: "flex", alignItems: "center", gap: 6, minWidth: 0 }}>
          <span className={`conn-domain-badge is-${vm.domainKind}`}>
            {vm.domainKind === "core" ? "核心域" : "附属域"}
          </span>
          <span
            className="row-main"
            style={{
              color: c.isUnlistedDomain ? "var(--warning-fg)" : vm.isRejected ? "var(--text-2)" : "var(--text-1)",
              ...ellipsisStyle,
            }}
          >
            {vm.purposeLabel}
          </span>
        </div>
        {!c.isUnlistedDomain && (
          <div className="row-sub" style={ellipsisStyle}>
            {vm.purposeDetail}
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
            onClick={() => onCustomDomainAction(c.host, "claude_fixed")}
          >
            + 锁入专用组
          </button>
          <button
            type="button"
            disabled={mutatingDomain !== null}
            data-testid={`btn-reject-domain-${c.id}`}
            className="conn-domain-act is-reject"
            onClick={() => onCustomDomainAction(c.host, "reject")}
          >
            × 加入拦截
          </button>
        </div>
      )}
    </div>
  );
}

/** 单条实时连接 7 列展示行（含三平台色标与端来源标签） */
export function LiveConnRow(props: LiveConnRowProps) {
  const { c, nowMs, groupName, acked, closingConnId, mutatingDomain, onCloseConn, onCustomDomainAction, showTip, hideTip } = props;
  const vm = buildConnRowModel(c, nowMs, groupName, acked);

  return (
    <div className={`conn-row-grid tabular ${vm.isEnded ? "is-ended" : ""}`.trim()}>
      <ConnMetaCell c={c} vm={vm} showTip={showTip} hideTip={hideTip} />
      <ConnPurposeCell
        c={c}
        vm={vm}
        mutatingDomain={mutatingDomain}
        onCustomDomainAction={onCustomDomainAction}
        showTip={showTip}
        hideTip={hideTip}
      />

      <div>
        <span className={`guard-chip ${vm.pillCls}`}>{vm.pillTxt}</span>
      </div>

      <div style={{ minWidth: 0 }}>
        <div
          style={{ display: "inline-block", maxWidth: "100%", cursor: "help" }}
          onMouseEnter={(e) => showTip(e, vm.ruleInfo.tip)}
          onMouseLeave={hideTip}
        >
          <div className="row-main" style={{ color: "var(--text-1)", ...ellipsisStyle }}>
            {vm.ruleInfo.label}
          </div>
          <div className="row-sub" style={ellipsisStyle}>
            {vm.ruleInfo.code}
          </div>
        </div>
      </div>

      <div style={{ minWidth: 0 }}>
        <div
          style={{ display: "inline-block", maxWidth: "100%", cursor: "help" }}
          onMouseEnter={(e) => showTip(e, vm.chainInfo.tip)}
          onMouseLeave={hideTip}
        >
          <div
            className="row-main"
            style={{
              color:
                vm.chainInfo.tone === "bad"
                  ? "var(--bad-fg)"
                  : vm.chainInfo.tone === "muted"
                  ? "var(--text-2)"
                  : "var(--text-1)",
              ...ellipsisStyle,
            }}
          >
            {vm.chainInfo.main}
          </div>
          {vm.chainInfo.sub && (
            <div
              className="row-sub"
              style={{ color: vm.chainInfo.tone === "bad" ? "var(--bad-fg)" : "var(--text-3)", ...ellipsisStyle }}
            >
              {vm.chainInfo.sub}
            </div>
          )}
        </div>
      </div>

      <div style={{ minWidth: 0 }}>
        <div
          style={{ display: "inline-block", maxWidth: "100%", cursor: "help" }}
          onMouseEnter={(e) => showTip(e, vm.durTip)}
          onMouseLeave={hideTip}
        >
          <div
            className="row-main"
            style={{
              display: "flex",
              alignItems: "center",
              gap: 5,
              color: vm.isRejected || vm.isEnded ? "var(--text-2)" : "var(--text-1)",
              ...ellipsisStyle,
            }}
          >
            {!vm.isEnded && !vm.isRejected && <span className="guard-dot" />}
            <span>{vm.isEnded ? vm.endedLabel : vm.durText}</span>
          </div>
          <div className="row-sub" style={ellipsisStyle}>
            {vm.isEnded ? `${vm.durText} · ${vm.bytesLabel}` : vm.bytesLabel}
          </div>
        </div>
      </div>

      <div style={{ display: "flex", alignItems: "center", justifyContent: "flex-end" }}>
        {vm.isEnded ? (
          <span style={{ fontSize: 11, color: "var(--text-3)" }}>已结束</span>
        ) : (
          <button
            type="button"
            disabled={closingConnId !== null}
            className={`guard-btn ${c.anomaly && !acked ? "guard-btn-danger-soft" : "guard-btn-flat"} guard-btn-xs`}
            onClick={() => onCloseConn(c.id)}
          >
            {closingConnId === c.id ? "掐断中..." : "掐断"}
          </button>
        )}
      </div>
    </div>
  );
}

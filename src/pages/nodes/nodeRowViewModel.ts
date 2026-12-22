import { deriveClaudeLabel, normalizeClaudeStatus } from "@/lib/ipcSanitize";
import * as protocol from "@/lib/protocol";
import {
  asSafeStr,
  DROP_SEVERE_PCT,
  DROP_WARN_MIN_PCT,
  extractRegionCode,
  formatCleanNodeName,
} from "@/lib/protocol";
import { resolveAgyDisplayState } from "@/pages/nodes/agyStatusHelpers";
import { resolveGptDisplayState } from "@/pages/nodes/gptStatusHelpers";
import {
  buildScoreBreakdownTip,
  getClaudeBadgeTip,
  getNodeTypeTip,
  isCurrentLockedNodeUnavailable,
  isSameRegionNode,
  resolveNodeExitAttribute,
} from "@/pages/nodes/nodesTrafficHelpers";
import type { NodeItem } from "@/types/guard";

// 优先复用 protocol.ts 的抖动预警阈值真源（兼容跨路并行尚未合并阶段）
const protocolThresholds = protocol as {
  JITTER_WARN_MS?: number;
  JITTER_BAD_MS?: number;
};
const JITTER_WARN_THRESHOLD_MS =
  typeof protocolThresholds.JITTER_WARN_MS === "number" ? protocolThresholds.JITTER_WARN_MS : 50;
const JITTER_BAD_THRESHOLD_MS =
  typeof protocolThresholds.JITTER_BAD_MS === "number" ? protocolThresholds.JITTER_BAD_MS : 150;
const DELAY_WARN_THRESHOLD_MS = 220;

/** 解析节点 IP 风险分级徽章文本 */
export function resolveNodeRiskBadge(n: NodeItem, isQ: boolean) {
  const purity = asSafeStr(n.asnPurity);
  const riskLevel =
    n.riskLevel ??
    (n.cfBlocked || purity.includes("高危")
      ? "abuser"
      : purity.includes("共享")
      ? "proxy"
      : purity.includes("ISP")
      ? "isp"
      : purity.includes("机房")
      ? "hosting"
      : isQ
      ? "blocked"
      : "unknown");
  const asnShort =
    asSafeStr(n.asnShort) ||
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

function buildStabilityTip(
  driftCount: number,
  jitterMs: number,
  isHighJitter: boolean,
  jitterWarn: boolean,
  jitterSamples: number,
  jitterSource?: "probe" | "mihomo" | "none"
): string {
  if (jitterSamples === 0) {
    return driftCount > 0
      ? `最近 24 小时检测到落地 IP 切换 ${driftCount} 次；尚无实测延迟样本，点击「测节点」或「深度核验」后生成真实抖动数据。`
      : "尚无实测延迟样本，点击「测节点」或「深度核验」后生成真实抖动数据。";
  }
  if (jitterSamples === 1) {
    return driftCount > 0
      ? `最近 24 小时检测到落地 IP 切换 ${driftCount} 次；仅完成 1 次延迟采样，需至少 2 轮实测才可计算真实抖动，暂不推断长期稳定性。`
      : "仅完成 1 次延迟采样，需至少 2 轮实测才可计算真实抖动，暂不推断长期稳定性。";
  }
  const sourceLabel = jitterSource === "mihomo" ? "Mihomo 历史" : "本地实测";
  const samplePrefix = `基于 ${jitterSamples} 轮${sourceLabel}，延迟抖动 ±${jitterMs} ms`;
  const driftSuffix =
    driftCount > 0
      ? `最近 24 小时检测到落地 IP 切换 ${driftCount} 次`
      : "当前观测期内未见 IP 漂移";
  if (isHighJitter) {
    return `${samplePrefix}，延迟抖动偏高，已降权；${driftSuffix}。`;
  }
  if (jitterWarn) {
    return `${samplePrefix}（波动偏高），建议留意连接稳定性；${driftSuffix}。`;
  }
  return `${samplePrefix}，${driftSuffix}。`;
}

/** 解析节点网络质量与稳定性观测指标（延迟/断连率/抖动/漂移与诚实提示文案） */
function resolveStabilityMetrics(
  n: NodeItem,
  isQ: boolean,
  claudeStatus: string,
  recStr: string
) {
  const driftCount = Number.isFinite(n.driftCount24h) ? (n.driftCount24h as number) : 0;
  const delayMs = typeof n.delayMs === "number" && Number.isFinite(n.delayMs) ? n.delayMs : null;
  const dropRatePct = Number.isFinite(n.dropRatePct) ? n.dropRatePct : 0;
  const jitterMs = Number.isFinite(n.jitterMs) ? n.jitterMs : 0;
  const hasStabilitySample =
    typeof n.stabilitySampleCount === "number" && Number.isFinite(n.stabilitySampleCount)
      ? n.stabilitySampleCount > 0
      : claudeStatus !== "unknown" || delayMs !== null || dropRatePct > 0 || driftCount > 0;
  const jitterSamples =
    typeof n.jitterSampleCount === "number" && Number.isFinite(n.jitterSampleCount)
      ? Math.max(0, Math.floor(n.jitterSampleCount))
      : hasStabilitySample
      ? 2
      : 0;
  const jitterSource =
    n.jitterSource === "probe" || n.jitterSource === "mihomo" || n.jitterSource === "none"
      ? n.jitterSource
      : undefined;
  const dropSev =
    n.dropSeverity === "ok" || n.dropSeverity === "warn" || n.dropSeverity === "bad"
      ? n.dropSeverity
      : dropRatePct >= DROP_SEVERE_PCT
      ? "bad"
      : dropRatePct > DROP_WARN_MIN_PCT
      ? "warn"
      : "ok";
  const dropFail = dropSev === "bad";
  const dropWarn = !isQ && dropSev === "warn";
  const dropHasData = hasStabilitySample || dropRatePct > 0;
  const dropDisplayText = dropHasData ? `${dropRatePct.toFixed(1)}%` : "待测";
  const delayWarn = !isQ && delayMs !== null && delayMs > DELAY_WARN_THRESHOLD_MS;
  const delayIsRealTimeout =
    delayMs === null && (claudeStatus === "offline" || dropFail || hasStabilitySample);
  const delayTimeout = !isQ && delayIsRealTimeout;
  const delayPending = delayMs === null && !delayIsRealTimeout;
  const delayDisplayText =
    delayMs !== null ? `${delayMs} ms` : delayIsRealTimeout ? "超时" : "待测";
  const hasMultiJitter = jitterSamples >= 2;
  const jitterBad = !isQ && hasMultiJitter && jitterMs >= JITTER_BAD_THRESHOLD_MS;
  const jitterWarn = !isQ && hasMultiJitter && !jitterBad && jitterMs >= JITTER_WARN_THRESHOLD_MS;
  const jitterDisplayText =
    jitterSamples === 0
      ? "待测"
      : jitterSamples === 1
      ? "单次采样"
      : `抖动 ±${jitterMs} ms`;
  const isHighJitter = !isQ && hasMultiJitter && (jitterBad || recStr === "抖动偏高");
  const driftWarn = !isQ && driftCount > 0;
  const stabilityTip = buildStabilityTip(
    driftCount,
    jitterMs,
    isHighJitter,
    jitterWarn,
    jitterSamples,
    jitterSource
  );
  return {
    driftCount,
    delayMs,
    delayDisplayText,
    delayPending,
    delayWarn,
    delayTimeout,
    jitterMs,
    jitterDisplayText,
    jitterBad,
    jitterWarn,
    isHighJitter,
    dropHasData,
    dropDisplayText,
    dropFail,
    dropWarn,
    driftWarn,
    stabilityTip,
  };
}

/** 构造节点质量单行展示视图模型（与 NodeQualityRow.tsx 解耦以严控单文件行数） */
export function resolveNodeRowViewModel(
  n: NodeItem,
  curNodeItem: NodeItem | undefined,
  currentNodeName: string,
  nodeDown: boolean
) {
  const isQ = Boolean(n.blocked || n.cfBlocked);
  const isCurUnavailable = isCurrentLockedNodeUnavailable(n, nodeDown);
  const isSame = !isQ && !n.isCurrent && isSameRegionNode(curNodeItem, currentNodeName, n, n.name);
  const rawClaudeStatus = asSafeStr(n.claudeStatus).trim();
  const normalizedStatus = normalizeClaudeStatus(rawClaudeStatus);
  const claudeStatus =
    rawClaudeStatus && normalizedStatus !== "unknown"
      ? normalizedStatus
      : rawClaudeStatus === "unknown"
      ? "unknown"
      : n.cfBlocked
      ? "cf_403"
      : isQ
      ? "blocked"
      : "unknown";
  const explicitClaudeLabel = asSafeStr(n.claudeLabel).trim();
  const claudeLabel =
    isCurUnavailable && !isQ && claudeStatus === "ok"
      ? "连接异常"
      : explicitClaudeLabel || deriveClaudeLabel(claudeStatus);
  const claudeTip = getClaudeBadgeTip(
    isCurUnavailable && !isQ && claudeStatus === "ok" ? "offline" : claudeStatus,
    claudeLabel,
    n.claudeProbeDetail
  );
  const claudeIsOk = claudeStatus === "ok" && !isQ && !isCurUnavailable && !n.webCfChallenge;
  const claudeIsWarn =
    !isQ && !isCurUnavailable && (claudeStatus === "cf_challenge" || Boolean(n.webCfChallenge));
  const claudeIsUnknown = !isQ && !isCurUnavailable && claudeStatus === "unknown";
  const agyState = resolveAgyDisplayState(n, Date.now(), { isCurUnavailable });
  const gptState = resolveGptDisplayState(n, { isCurUnavailable });
  const { riskLevel, asnShort, riskDetail } = resolveNodeRiskBadge(n, isQ);
  const exitAttr = resolveNodeExitAttribute(n, isQ);
  const score = Number.isFinite(n.score) ? n.score : 0;
  const recStr = asSafeStr(n.recommendation).trim();
  const recommendationText = isCurUnavailable
    ? "当前不可用"
    : recStr || (isQ ? "不可用" : claudeIsOk ? "可用" : "待核验");
  const stability = resolveStabilityMetrics(n, isQ, claudeStatus, recStr);
  const isTypeWarn = !isQ && riskLevel === "proxy";
  const isSoftFlaky =
    !isQ && Boolean(n.networkFlakyWarn || recStr.startsWith("偶发波动") || recStr === "超时待复测");
  const isBlockedLeak = Boolean(!isQ && n.ipv6LeakRisk && asSafeStr(n.ipv6LeakDetail).includes("禁区"));
  const boxCls =
    isQ || isBlockedLeak || isCurUnavailable
      ? "is-bad"
      : n.isCurrent
      ? "is-cur"
      : claudeIsWarn || isTypeWarn || isSoftFlaky || stability.isHighJitter
      ? "is-warn"
      : "";
  const scoreBad = isBlockedLeak || isCurUnavailable;
  const scoreWarn =
    !isQ &&
    !scoreBad &&
    (claudeIsWarn ||
      isTypeWarn ||
      isSoftFlaky ||
      stability.isHighJitter ||
      Boolean(n.agyInferRestricted) ||
      n.agyAuthStatus === "infer_restricted");
  const scoreColor = isQ
    ? "var(--text-3)"
    : scoreBad
    ? "var(--bad-fg)"
    : scoreWarn
    ? "var(--warning-fg)"
    : "var(--text-strong)";
  const barColor =
    isQ || scoreBad ? "var(--bad-dot)" : scoreWarn ? "var(--warning-dot)" : "var(--ok-dot)";
  const regionCode = asSafeStr(n.regionCode);
  const nameRegionCode = extractRegionCode(n.name);
  const regionMismatch =
    Boolean(regionCode) && regionCode !== "GL" && nameRegionCode !== "GL" && regionCode !== nameRegionCode;
  const baseSubRegion = asSafeStr(n.regionLabel) || `${regionCode} · ${asSafeStr(n.nodeType)}`;
  const regionOnly = baseSubRegion.split("·")[0]?.trim() || regionCode;
  const protoOnly = baseSubRegion.split("·")[1]?.trim() || asSafeStr(n.nodeType);
  const maskedIpTrim = asSafeStr(n.maskedIp).trim();
  const maskedIpSuffix = maskedIpTrim ? ` · ${maskedIpTrim}` : "";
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
    claudeIsUnknown,
    agyState,
    gptState,
    asnShort,
    riskDetail,
    nodeTypeTip: getNodeTypeTip(riskLevel, asnShort),
    isTypeWarn,
    exitAttr,
    ...stability,
    score,
    recommendationText,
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

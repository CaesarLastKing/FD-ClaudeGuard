import { asSafeStr } from "@/lib/protocol";
import type {
  ClaudeConn,
  GuardSnapshot,
  HudEventLine,
  NodeItem,
  NodeReport,
  PreflightItem,
  PreflightReport,
} from "@/types/guard";

/** 防御性列表最大上限（防恶意/异常后端载荷撑爆渲染进程内存） */
export const MAX_LIST_ITEMS = 2000;

const DANGEROUS_KEYS = new Set(["__proto__", "constructor", "prototype"]);
const CLAUDE_STATUS_SET = new Set(["ok", "cf_403", "cf_challenge", "blocked", "offline", "unknown"]);
const RISK_LEVEL_SET = new Set(["isp", "hosting", "proxy", "abuser", "blocked", "unknown"]);
const JITTER_SOURCE_SET = new Set(["probe", "mihomo", "none"]);

/** 按归一化后的 claudeStatus 派生诚实默认文案（绝不对非 ok 状态回退 "Claude ✓"） */
export function deriveClaudeLabel(status: string): string {
  switch (status) {
    case "ok":
      return "Claude ✓";
    case "cf_403":
      return "Claude 拉黑";
    case "cf_challenge":
      return "网页弹盾";
    case "blocked":
      return "落地禁区";
    case "offline":
      return "Claude 超时";
    default:
      return "待核验";
  }
}

/** 严格白名单归一化 claudeStatus，缺省/空串/非法值统一归一为 "unknown" */
export function normalizeClaudeStatus(raw: unknown): string {
  const cleaned = typeof raw === "string" ? stripBidiControls(raw).trim() : "";
  return CLAUDE_STATUS_SET.has(cleaned) ? cleaned : "unknown";
}
// 剥离 Unicode Bidi 控制符、零宽隐形符/BOM 以及 C0/C1 控制符（保留普通换行 \n 以免破坏多行说明排版）
const BIDI_AND_CTRL_RE =
  /[\u0000-\u0009\u000B-\u001F\u007F-\u009F\u061C\u200B-\u200F\u202A-\u202E\u2066-\u2069\uFEFF]/g;

/** 清除展示文本中的 Unicode Bidi 双向欺骗控制符与 C0/C1 控制符（绝不用于节点主键 name/currentNode/selectedNode） */
export function stripBidiControls(s: string): string {
  if (typeof s !== "string") return "";
  return s.replace(BIDI_AND_CTRL_RE, "");
}

function isRecord(v: unknown): v is Record<string, unknown> {
  return Boolean(v) && typeof v === "object" && !Array.isArray(v);
}

/** 过滤对象自身可枚举属性中的原型污染危险键，同时对透传的 checks 数组做防御性截断 */
function stripDangerousKeys<T extends object>(raw: Record<string, unknown>): Partial<T> {
  const clean: Record<string, unknown> = {};
  for (const key of Object.keys(raw)) {
    if (DANGEROUS_KEYS.has(key)) continue;
    const val = raw[key];
    clean[key] = key === "checks" && Array.isArray(val) ? val.slice(0, MAX_LIST_ITEMS) : val;
  }
  return clean as Partial<T>;
}

function capArray(v: unknown): unknown[] {
  return Array.isArray(v) ? v.slice(0, MAX_LIST_ITEMS) : [];
}

function safeFiniteNum(v: unknown, fallback = 0): number {
  return typeof v === "number" && Number.isFinite(v) ? v : fallback;
}

function safeOptFiniteNum(v: unknown): number | undefined {
  return typeof v === "number" && Number.isFinite(v) ? v : undefined;
}

function safeOptNonNegInt(v: unknown): number | undefined {
  return typeof v === "number" && Number.isFinite(v) && v >= 0 ? Math.floor(v) : undefined;
}

function safeNullableFiniteNum(v: unknown): number | null {
  return typeof v === "number" && Number.isFinite(v) ? v : null;
}

function safeDisplayStr(v: unknown): string {
  return stripBidiControls(asSafeStr(v));
}

function safeOptDisplayStr(v: unknown): string | undefined {
  return v === undefined ? undefined : stripBidiControls(asSafeStr(v));
}

function safeNullableDisplayStr(v: unknown): string | null {
  return typeof v === "string" ? stripBidiControls(v) : null;
}

function normalizeHudEvent(raw: Record<string, unknown>): HudEventLine {
  const lv = raw.level === "ok" || raw.level === "warn" || raw.level === "danger" ? raw.level : "ok";
  return {
    ...stripDangerousKeys<HudEventLine>(raw),
    message: safeDisplayStr(raw.message),
    time: safeDisplayStr(raw.time),
    level: lv,
  };
}

/**
 * 归一化后端返回的 GuardSnapshot：
 * 保证所有已知字符串字段为 string、数组为 Array 且有长度上限、数值有限、过滤原型污染键；
 * 严禁修改 currentNode / selectedNode 的业务字符，以免破坏后端 Mihomo 切点匹配。
 */
export function normalizeGuardSnapshot(raw: unknown): GuardSnapshot {
  const o = isRecord(raw) ? raw : {};
  const healthLevel =
    o.healthLevel === "ok" || o.healthLevel === "warn" || o.healthLevel === "danger"
      ? o.healthLevel
      : "warn";

  return {
    ...stripDangerousKeys<GuardSnapshot>(o),
    rev: safeOptFiniteNum(o.rev),
    healthLevel,
    statusLabel: safeDisplayStr(o.statusLabel),
    // 严禁对主键 currentNode 剥离或篡改字符
    currentNode: asSafeStr(o.currentNode),
    regionCode: safeDisplayStr(o.regionCode),
    exitIpMasked: safeDisplayStr(o.exitIpMasked),
    latencyMs: safeNullableFiniteNum(o.latencyMs),
    latencyLabel: safeDisplayStr(o.latencyLabel),
    bgClaudeProcs: safeFiniteNum(o.bgClaudeProcs, 0),
    bgClaudeOrcaProcs: safeOptFiniteNum(o.bgClaudeOrcaProcs),
    bgClaudeDesktopProcs: safeOptFiniteNum(o.bgClaudeDesktopProcs),
    bgClaudeCliProcs: safeOptFiniteNum(o.bgClaudeCliProcs),
    killSwitchActive: Boolean(o.killSwitchActive),
    killSwitchFirewallApplied:
      typeof o.killSwitchFirewallApplied === "boolean" ? o.killSwitchFirewallApplied : null,
    killHoldActive: o.killHoldActive === undefined ? undefined : Boolean(o.killHoldActive),
    killHoldRemainingSecs: safeOptFiniteNum(o.killHoldRemainingSecs),
    killHoldBlockedCount: safeOptFiniteNum(o.killHoldBlockedCount),
    killHoldTxLocked: o.killHoldTxLocked === undefined ? undefined : Boolean(o.killHoldTxLocked),
    killHoldReason: safeOptDisplayStr(o.killHoldReason),
    nodeDown: Boolean(o.nodeDown),
    nodeDriftWarn: o.nodeDriftWarn === undefined ? undefined : Boolean(o.nodeDriftWarn),
    mustPassed: safeFiniteNum(o.mustPassed, 0),
    mustTotal: safeFiniteNum(o.mustTotal, 0),
    optPassed: safeFiniteNum(o.optPassed, 0),
    optTotal: safeFiniteNum(o.optTotal, 0),
    clashVersion: safeDisplayStr(o.clashVersion),
    clashPort: safeFiniteNum(o.clashPort, 0),
    clashOnline: Boolean(o.clashOnline),
    clashInstalled: o.clashInstalled === undefined ? undefined : Boolean(o.clashInstalled),
    anthropicStatusIndicator: safeDisplayStr(o.anthropicStatusIndicator),
    anthropicStatusDesc: safeDisplayStr(o.anthropicStatusDesc),
    unreadLogAnomalies: safeFiniteNum(o.unreadLogAnomalies, 0),
    unreadLogCritical: safeOptFiniteNum(o.unreadLogCritical),
    unreadLogWarnings: safeOptFiniteNum(o.unreadLogWarnings),
    activeFlowAnomalies: safeFiniteNum(o.activeFlowAnomalies, 0),
    liveFlowAnomalies: safeOptFiniteNum(o.liveFlowAnomalies),
    nextFullAuditEpochMs: safeFiniteNum(o.nextFullAuditEpochMs, 0),
    triggeredPlaybookIds: capArray(o.triggeredPlaybookIds)
      .map((id) => asSafeStr(id))
      .filter(Boolean),
    hudEvents: capArray(o.hudEvents).filter(isRecord).map(normalizeHudEvent),
    quotaFiveHourPct: o.quotaFiveHourPct === undefined ? undefined : safeNullableFiniteNum(o.quotaFiveHourPct),
    quotaFiveHourExpired:
      o.quotaFiveHourExpired === undefined ? undefined : Boolean(o.quotaFiveHourExpired),
    quotaFiveHourResetsAt:
      o.quotaFiveHourResetsAt === undefined ? undefined : safeNullableDisplayStr(o.quotaFiveHourResetsAt),
    quotaSevenDayPct: o.quotaSevenDayPct === undefined ? undefined : safeNullableFiniteNum(o.quotaSevenDayPct),
    quotaSevenDayResetsAt:
      o.quotaSevenDayResetsAt === undefined ? undefined : safeNullableDisplayStr(o.quotaSevenDayResetsAt),
    quotaSourceLabel: safeOptDisplayStr(o.quotaSourceLabel),
    quotaStampShort: safeOptDisplayStr(o.quotaStampShort),
    quotaStampTooltip: safeOptDisplayStr(o.quotaStampTooltip),
  };
}

function normalizeNodeItem(raw: Record<string, unknown>): NodeItem {
  const dropSeverity =
    raw.dropSeverity === "ok" || raw.dropSeverity === "warn" || raw.dropSeverity === "bad"
      ? raw.dropSeverity
      : undefined;
  const claudeStatus = normalizeClaudeStatus(raw.claudeStatus);
  const rawClaudeLabel = typeof raw.claudeLabel === "string" ? stripBidiControls(raw.claudeLabel).trim() : "";
  const claudeLabel = rawClaudeLabel || deriveClaudeLabel(claudeStatus);
  const rawRiskLevel =
    typeof raw.riskLevel === "string" ? stripBidiControls(raw.riskLevel).trim().toLowerCase() : "";
  const riskLevel = RISK_LEVEL_SET.has(rawRiskLevel) ? rawRiskLevel : "unknown";
  const rawJitterSource =
    typeof raw.jitterSource === "string" ? stripBidiControls(raw.jitterSource).trim() : "";
  const jitterSource = JITTER_SOURCE_SET.has(rawJitterSource)
    ? (rawJitterSource as "probe" | "mihomo" | "none")
    : undefined;

  return {
    ...stripDangerousKeys<NodeItem>(raw),
    // 严禁修改节点主键 name 的业务字符（保持后端 Mihomo 切点精确匹配），仅强制保证为 string
    name: asSafeStr(raw.name),
    regionCode: safeDisplayStr(raw.regionCode),
    regionLabel: safeOptDisplayStr(raw.regionLabel),
    nodeType: safeDisplayStr(raw.nodeType),
    delayMs: safeNullableFiniteNum(raw.delayMs),
    jitterMs: safeFiniteNum(raw.jitterMs, 0),
    dropRatePct: safeFiniteNum(raw.dropRatePct, 0),
    blocked: Boolean(raw.blocked),
    isCurrent: Boolean(raw.isCurrent),
    score: safeFiniteNum(raw.score, 0),
    recommendation: safeDisplayStr(raw.recommendation),
    asnPurity: safeOptDisplayStr(raw.asnPurity),
    asnShort: safeOptDisplayStr(raw.asnShort),
    anthropicProbe: safeOptDisplayStr(raw.anthropicProbe),
    cfBlocked: raw.cfBlocked === undefined ? undefined : Boolean(raw.cfBlocked),
    claudeStatus,
    claudeLabel,
    claudeProbeDetail: safeOptDisplayStr(raw.claudeProbeDetail),
    geminiStatus: safeOptDisplayStr(raw.geminiStatus),
    geminiLabel: safeOptDisplayStr(raw.geminiLabel),
    gptStatus: safeOptDisplayStr(raw.gptStatus),
    gptLabel: safeOptDisplayStr(raw.gptLabel),
    gptProbeDetail: safeOptDisplayStr(raw.gptProbeDetail),
    dualAiOk: raw.dualAiOk === undefined ? undefined : Boolean(raw.dualAiOk),
    driftCount24h: safeOptFiniteNum(raw.driftCount24h),
    riskLevel,
    riskDetail: safeOptDisplayStr(raw.riskDetail),
    webCfChallenge: raw.webCfChallenge === undefined ? undefined : Boolean(raw.webCfChallenge),
    multiIpPool: raw.multiIpPool === undefined ? undefined : Boolean(raw.multiIpPool),
    multiIpSampleCount: safeOptNonNegInt(raw.multiIpSampleCount),
    ipv6LeakRisk: raw.ipv6LeakRisk === undefined ? undefined : Boolean(raw.ipv6LeakRisk),
    ipv6LeakDetail: safeOptDisplayStr(raw.ipv6LeakDetail),
    maskedIp: safeOptDisplayStr(raw.maskedIp),
    baseScore: safeOptFiniteNum(raw.baseScore),
    ipDelta: safeOptFiniteNum(raw.ipDelta),
    attrDelta: safeOptFiniteNum(raw.attrDelta),
    platDelta: safeOptFiniteNum(raw.platDelta),
    agyAuthStatus: safeOptDisplayStr(raw.agyAuthStatus),
    agyAuthRegion: safeOptDisplayStr(raw.agyAuthRegion),
    agyAuthDetail: safeOptDisplayStr(raw.agyAuthDetail),
    agyAuthExitChain: safeOptDisplayStr(raw.agyAuthExitChain),
    agyAuthVerifiedAtUnix: safeOptFiniteNum(raw.agyAuthVerifiedAtUnix),
    agyAuthExitIp: safeOptDisplayStr(raw.agyAuthExitIp),
    agyInferVerified: raw.agyInferVerified === undefined ? undefined : Boolean(raw.agyInferVerified),
    agyInferRestricted: raw.agyInferRestricted === undefined ? undefined : Boolean(raw.agyInferRestricted),
    agyInferRestrictedDetail: safeOptDisplayStr(raw.agyInferRestrictedDetail),
    networkFlakyWarn: raw.networkFlakyWarn === undefined ? undefined : Boolean(raw.networkFlakyWarn),
    agyCountryCode: safeOptDisplayStr(raw.agyCountryCode),
    agySplitCrossRegion: raw.agySplitCrossRegion === undefined ? undefined : Boolean(raw.agySplitCrossRegion),
    dropSeverity,
    scoreDetail: safeOptDisplayStr(raw.scoreDetail),
    exitTraceSuccessCount: safeOptNonNegInt(raw.exitTraceSuccessCount),
    exitIntegrityVerified:
      typeof raw.exitIntegrityVerified === "boolean" ? raw.exitIntegrityVerified : undefined,
    stabilitySampleCount: safeOptNonNegInt(raw.stabilitySampleCount),
    jitterSampleCount: safeOptNonNegInt(raw.jitterSampleCount),
    jitterSource,
  };
}

/** 归一化后端返回的 NodeReport（保留 currentNode 与 nodes[].name 原值字符，过滤原型污染键并截断超长列表） */
export function normalizeNodeReport(raw: unknown): NodeReport {
  const o = isRecord(raw) ? raw : {};
  return {
    ...stripDangerousKeys<NodeReport>(o),
    connected: Boolean(o.connected),
    endpoint: safeDisplayStr(o.endpoint),
    groupName: safeDisplayStr(o.groupName),
    currentNode: asSafeStr(o.currentNode),
    totalRawNodes: safeFiniteNum(o.totalRawNodes, 0),
    subscriptionTotalNodes: safeOptFiniteNum(o.subscriptionTotalNodes),
    nameBlockedCount: safeOptFiniteNum(o.nameBlockedCount),
    filteredBlockedCount: safeFiniteNum(o.filteredBlockedCount, 0),
    nodes: capArray(o.nodes).filter(isRecord).map(normalizeNodeItem),
    currentExitSummary:
      o.currentExitSummary === undefined ? undefined : safeNullableDisplayStr(o.currentExitSummary),
  };
}

function normalizePreflightItem(raw: Record<string, unknown>): PreflightItem {
  const part = raw.part === "opt" ? "opt" : "must";
  const status = raw.status === "ok" || raw.status === "fail" || raw.status === "warn" ? raw.status : "warn";
  return {
    ...stripDangerousKeys<PreflightItem>(raw),
    id: asSafeStr(raw.id),
    part,
    cat: safeDisplayStr(raw.cat),
    icon: safeDisplayStr(raw.icon),
    mode: safeDisplayStr(raw.mode),
    title: safeDisplayStr(raw.title),
    status,
    summary: safeDisplayStr(raw.summary),
    evidence: safeDisplayStr(raw.evidence),
    guide: safeDisplayStr(raw.guide),
    fixLabel: safeNullableDisplayStr(raw.fixLabel),
    isKillItem: Boolean(raw.isKillItem),
    isFailover: Boolean(raw.isFailover),
  };
}

/** 归一化后端返回的 PreflightReport */
export function normalizePreflightReport(raw: unknown): PreflightReport {
  const o = isRecord(raw) ? raw : {};
  return {
    ...stripDangerousKeys<PreflightReport>(o),
    checkedAt: safeDisplayStr(o.checkedAt),
    stage: safeDisplayStr(o.stage),
    items: capArray(o.items).filter(isRecord).map(normalizePreflightItem),
  };
}

/** 归一化后端返回的实时连接数组 ClaudeConn[] */
export function normalizeLiveConns(raw: unknown): ClaudeConn[] {
  if (!Array.isArray(raw)) return [];
  return capArray(raw).filter(isRecord).map((o) => {
    const domainKind = o.domainKind === "core" || o.domainKind === "aux" ? o.domainKind : undefined;
    const clientSurface =
      o.clientSurface === "desktop" ||
      o.clientSurface === "orca" ||
      o.clientSurface === "cli" ||
      o.clientSurface === "web" ||
      o.clientSurface === "unknown"
        ? o.clientSurface
        : undefined;
    const aiPlatform =
      o.aiPlatform === "claude" || o.aiPlatform === "gemini" || o.aiPlatform === "gpt"
        ? o.aiPlatform
        : undefined;
    return {
      ...stripDangerousKeys<ClaudeConn>(o),
      id: asSafeStr(o.id),
      anomaly: Boolean(o.anomaly),
      acked: o.acked === undefined ? undefined : Boolean(o.acked),
      process: safeDisplayStr(o.process),
      host: safeDisplayStr(o.host),
      rule: safeDisplayStr(o.rule),
      chain: safeDisplayStr(o.chain),
      action: safeDisplayStr(o.action),
      time: safeDisplayStr(o.time),
      startedAtMs: o.startedAtMs === undefined ? undefined : safeNullableFiniteNum(o.startedAtMs),
      bytesLabel: safeDisplayStr(o.bytesLabel),
      domainCategory: safeOptDisplayStr(o.domainCategory),
      domainKind,
      purposeLabel: safeOptDisplayStr(o.purposeLabel),
      purposeDetail: safeOptDisplayStr(o.purposeDetail),
      isUnlistedDomain: o.isUnlistedDomain === undefined ? undefined : Boolean(o.isUnlistedDomain),
      clientSurface,
      clientSurfaceLabel: safeOptDisplayStr(o.clientSurfaceLabel),
      endedAtMs: o.endedAtMs === undefined ? undefined : safeNullableFiniteNum(o.endedAtMs),
      severeLeak: o.severeLeak === undefined ? undefined : Boolean(o.severeLeak),
      aiPlatform,
    };
  });
}

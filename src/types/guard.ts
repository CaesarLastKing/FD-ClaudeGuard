export type ThemeMode = "dark" | "light";
export type NavTab = "console" | "audit" | "nodes" | "aitools" | "maintain" | "config" | "logs";
export type SettingsModalTab = "general" | "policy" | "recovery" | "update";
export type AuditSubTab = "audit" | "logs";
export type CheckStatus = "ok" | "fail" | "warn";
export type CheckPart = "must" | "opt";

export interface WindowPos { x: number; y: number; }

export interface AppConfig {
  configSchemaVersion?: number;
  theme: ThemeMode;
  showHud: boolean;
  notifyEnabled: boolean;
  bootStart: boolean;
  bootHudOnly: boolean;
  wakePreblockGuard: boolean;
  antiNakedGuard: boolean;
  autoKillSwitch: boolean;
  antiUploadFlush: boolean;
  safeExitPrompt: boolean;
  calm24h: boolean;
  hudPinned: boolean;
  hudFolded: boolean;
  hudEdgeDocked: boolean;
  hudDockSide?: "left" | "right";
  hudPosition: WindowPos | null;
  lockedNodeForIp?: string | null;
  lockedLandingIp?: string | null;
  boundPrimaryOrgId?: string | null;
  confirmedSingleAccountKey?: string | null;
  killHoldSeconds?: number;
  ackedLogIds?: string[];
  telemetryToolDiagEnabled?: boolean;
  telemetryClaudeSummaryEnabled?: boolean;
  lockCfAndStripeToClaude?: boolean;
  /** NET-02：企业双 VPN 兼容开关（默认 false 强制清洗 TUN 公网排除路由防旁路泄漏） */
  allowTunRouteExclude?: boolean;
  /** ND-05：用户从「未收录新域雷达」锁入 Claude-Fixed 的自定义扩展域名 */
  customClaudeDomains?: string[];
  /** ND-05：用户从「未收录新域雷达」加入 REJECT 的自定义遥测拦截域名 */
  customRejectDomains?: string[];
  /** 用户在控制台确认「已知悉风险，继续使用当前节点」的节点名列表（静音同节点非禁区动态池提醒） */
  ackedExitAdvisoryNodes?: string[];
  /** 主窗口持久化边界（只读透传） */
  mainWindowBounds?: { x: number; y: number; width: number; height: number; maximized?: boolean } | null;
  /** 是否已完成 statusLine 桥接自动初始化（只读透传） */
  statuslineBridgeAutoInitDone?: boolean;
  /** 启动时自动触发当前锁定节点的 AGY 真实登录验证 */
  autoVerifyAgyOnStartup?: boolean;
}

export type CustomDomainAction = "claude_fixed" | "reject" | "remove";

export interface CustomDomainUpdateResult {
  domain: string;
  action: CustomDomainAction;
  message: string;
  config: AppConfig;
}

/** 严格对齐后端 Rust AppConfigPatch（仅允许传入后端实际消费的 23 个配置项，防止误传只读字段被静默丢弃） */
export type AppConfigPatch = Pick<
  Partial<AppConfig>,
  | "theme" | "showHud" | "notifyEnabled" | "bootStart" | "bootHudOnly"
  | "wakePreblockGuard" | "antiNakedGuard" | "autoKillSwitch" | "antiUploadFlush" | "safeExitPrompt"
  | "calm24h" | "hudPinned" | "hudFolded" | "hudEdgeDocked" | "hudDockSide"
  | "hudPosition" | "boundPrimaryOrgId" | "killHoldSeconds" | "telemetryToolDiagEnabled"
  | "telemetryClaudeSummaryEnabled" | "lockCfAndStripeToClaude" | "allowTunRouteExclude"
  | "ackedExitAdvisoryNodes" | "autoVerifyAgyOnStartup"
>;

export interface PreflightItem {
  id: string;
  part: CheckPart;
  cat: string;
  icon: string;
  mode: string;
  title: string;
  status: CheckStatus;
  summary: string;
  evidence: string;
  guide: string;
  fixLabel: string | null;
  isKillItem: boolean;
  isFailover: boolean;
}

export interface PreflightReport {
  checkedAt: string;
  stage: string;
  items: PreflightItem[];
}

export interface StartupEntry {
  app: string;
  enabled: boolean;
  riskLevel: "ok" | "warn" | "neutral";
  detail: string;
}

export interface StartupAuditReport {
  entries: StartupEntry[];
  claudeAutostartRisk: boolean;
}

export interface HudEventLine {
  message: string;
  time: string;
  level: "ok" | "warn" | "danger";
  targetTab?: NavTab;
}

export interface GuardSnapshot {
  rev?: number;
  healthLevel: "ok" | "warn" | "danger";
  statusLabel: string;
  currentNode: string;
  regionCode: string;
  exitIpMasked: string;
  latencyMs: number | null;
  latencyLabel: string;
  bgClaudeProcs: number;
  bgClaudeOrcaProcs?: number;
  bgClaudeDesktopProcs?: number;
  bgClaudeCliProcs?: number;
  killSwitchActive: boolean;
  killSwitchFirewallApplied?: boolean | null;
  killHoldActive?: boolean;
  killHoldRemainingSecs?: number;
  killHoldBlockedCount?: number;
  killHoldTxLocked?: boolean;
  killHoldReason?: string;
  nodeDown: boolean;
  nodeDriftWarn?: boolean;
  mustPassed: number;
  mustTotal: number;
  optPassed: number;
  optTotal: number;
  clashVersion: string;
  clashPort: number;
  clashOnline: boolean;
  clashInstalled?: boolean;
  anthropicStatusIndicator: string;
  anthropicStatusDesc: string;
  unreadLogAnomalies: number;
  unreadLogCritical?: number;
  unreadLogWarnings?: number;
  activeFlowAnomalies: number;
  liveFlowAnomalies?: number;
  nextFullAuditEpochMs: number;
  triggeredPlaybookIds: string[];
  hudEvents: HudEventLine[];
  /** F-12 零风控 5h/7d 实时额度透传（供悬浮窗与主窗即时同步） */
  quotaFiveHourPct?: number | null;
  quotaFiveHourExpired?: boolean;
  quotaFiveHourResetsAt?: string | null;
  quotaSevenDayPct?: number | null;
  quotaSevenDayResetsAt?: string | null;
  quotaSourceLabel?: string;
  quotaStampShort?: string;
  quotaStampTooltip?: string;
}
export interface NavigatePayload {
  tab: NavTab;
  subTab?: string | null;
  focusItemId?: string | null;
  openPlaybook?: boolean | null;
}

export interface PlaybookRule {
  id: string;
  code: string;
  level: "fail" | "warn" | "neutral";
  tag: string;
  title: string;
  desc: string;
  hitText: string;
}

export interface ToastAction {
  label: string;
  onClick: () => void;
  tone?: "flat" | "danger";
}

export interface ToastMessage {
  id: string;
  title: string;
  body: string;
  type: "ok" | "info" | "danger";
  badge?: string;
  action?: ToastAction;
}

export interface RouteCompare {
  fromCode: string;
  fromName: string;
  fromRole: string;
  fromDanger?: boolean;
  toCode: string;
  toName: string;
  toRole: string;
}

export interface RiskModalState {
  id?: number;
  open: boolean;
  tone?: "ok" | "warn" | "danger";
  badge?: string;
  title: string;
  subtitle?: string;
  routeCompare?: RouteCompare;
  rows: Array<{ label: string; value: string; tone?: "normal" | "danger" | "ok" }>;
  footTip?: string;
  primaryLabel: string;
  onPrimary: () => void;
  secondaryLabel?: string;
  onSecondary?: () => void;
  dangerLabel?: string;
  onDanger?: () => void;
  /** 用户取消/按 Esc/点遮罩或关闭按钮放弃弹窗时的清理回调（执行操作按钮时不触发） */
  onCancel?: () => void;
}

export interface FixResult {
  itemId: string;
  success: boolean;
  requiresManualStep: boolean;
  actionOk?: boolean | null;
  message: string;
  report: PreflightReport;
  snapshot: GuardSnapshot;
}

export interface BatchFixResult {
  fixedIds: string[];
  skippedManualId: string | null;
  summary: string;
  report: PreflightReport;
  snapshot: GuardSnapshot;
}

export interface NodeItem {
  name: string;
  regionCode: string;
  regionLabel?: string;
  nodeType: string;
  delayMs: number | null;
  jitterMs: number;
  dropRatePct: number;
  blocked: boolean;
  isCurrent: boolean;
  score: number;
  recommendation: string;
  asnPurity?: string;
  asnShort?: string;
  anthropicProbe?: string;
  cfBlocked?: boolean;
  claudeStatus?: string;
  claudeLabel?: string;
  claudeProbeDetail?: string;
  geminiStatus?: string;
  geminiLabel?: string;
  gptStatus?: string;
  gptLabel?: string;
  gptProbeDetail?: string;
  dualAiOk?: boolean;
  driftCount24h?: number;
  riskLevel?: string;
  riskDetail?: string;
  webCfChallenge?: boolean;
  /** ND-06：多 IP 动态轮询池、独立出口 IP 数与远程 IPv6 逃逸风险 */
  multiIpPool?: boolean;
  multiIpSampleCount?: number;
  ipv6LeakRisk?: boolean;
  ipv6LeakDetail?: string;
  /** 实测脱敏出口 IP（如 "140.235.xx.xx"） */
  maskedIp?: string;
  /** 四维评分拆解：网络传输基础分 / IP 类型 / 出口属性 / 平台可达与网页弹盾加减分 */
  baseScore?: number;
  ipDelta?: number;
  attrDelta?: number;
  platDelta?: number;
  /** AGY 真实登录验证字段（状态/识别地区/详情/Mihomo 链路/验证时间戳/脱敏出口 IP/最小推理实测布尔标记） */
  agyAuthStatus?: string;
  agyAuthRegion?: string;
  agyAuthDetail?: string;
  agyAuthExitChain?: string;
  agyAuthVerifiedAtUnix?: number;
  agyAuthExitIp?: string;
  agyInferVerified?: boolean;
  /** A1/B1/v0.5.22：AGY 推理 400 限区、波动软降权、Google 分流国码与跨区标记、断链黄红级别与五维评分明细 */
  agyInferRestricted?: boolean;
  agyInferRestrictedDetail?: string;
  networkFlakyWarn?: boolean;
  agyCountryCode?: string;
  agySplitCrossRegion?: boolean;
  dropSeverity?: "ok" | "warn" | "bad";
  scoreDetail?: string;
  /** P1-1/P1-2：出口 trace 实际成功次数(0..=3)、后端出口固定单一真源与稳定性观测样本元数据 */
  exitTraceSuccessCount?: number;
  exitIntegrityVerified?: boolean;
  stabilitySampleCount?: number;
  jitterSampleCount?: number;
  jitterSource?: "probe" | "mihomo" | "none";
}

export interface NodeReport {
  connected: boolean;
  endpoint: string;
  groupName: string;
  currentNode: string;
  totalRawNodes: number;
  subscriptionTotalNodes?: number;
  nameBlockedCount?: number;
  filteredBlockedCount: number;
  nodes: NodeItem[];
  currentExitSummary?: string | null;
}

export interface SwitchNodeResult {
  switched: boolean;
  nodeName: string;
  message: string;
  report: PreflightReport;
  snapshot: GuardSnapshot;
  configPersisted?: boolean;
  cleanupFailed?: boolean;
  warnings?: string[];
}

export interface ClaudeConn {
  id: string;
  anomaly: boolean;
  acked?: boolean;
  process: string;
  host: string;
  rule: string;
  chain: string;
  action: string;
  time: string;
  startedAtMs?: number | null;
  bytesLabel: string;
  domainCategory?: string;
  /** 域大类：core（Claude 核心域/OAuth/KYC/已收编）| aux（GitHub 等附属工具域或第三方遥测） */
  domainKind?: "core" | "aux";
  purposeLabel?: string;
  purposeDetail?: string;
  isUnlistedDomain?: boolean;
  /** 连接来源端类型：desktop（桌面客户端）/ orca（Orca 或 Orca CLI）/ cli（独立 CLI）/ web（浏览器网页端）/ unknown（未识别） */
  clientSurface?: "desktop" | "orca" | "cli" | "web" | "unknown";
  /** 连接来源端紧凑中文标签：客户端 / Orca / Orca CLI / CLI / 网页端 / 未识别 */
  clientSurfaceLabel?: string;
  /** 若为 15 分钟短连接历史留痕记录，保存连接结束的 Unix 毫秒时间戳；缺省/null 表示实时活跃 */
  endedAtMs?: number | null;
  /** 是否属于高危直连/禁区泄漏（命中 DIRECT 或禁区节点且未被 REJECT） */
  severeLeak?: boolean;
  /** 连接归属的 AI 平台：claude | gemini | gpt */
  aiPlatform?: "claude" | "gemini" | "gpt";
}

export interface KillReport {
  beforeCount: number;
  afterCount: number;
  telemetryClearedBytes: number;
  message: string;
  killHoldActive?: boolean;
  killHoldRemainingSecs?: number;
}

export interface KillHoldSnapshot {
  active: boolean;
  remainingSecs: number;
  blockedCount: number;
  txLocked: boolean;
  reason: string;
}

export interface KillSwitchState {
  active: boolean;
  ruleName: string;
  targetExe: string | null;
  firewallApplied: boolean;
  firewallEvidenceKnown?: boolean;
  claudeConnectionsClosed: number;
  killedProcesses: number;
  telemetryClearedBytes: number;
  reason: string;
  updatedAt: string;
}

export interface LogEvent {
  id: string;
  ruleId: string | null;
  anomaly: boolean;
  simulated?: boolean;
  acked?: boolean;
  level: "fail" | "warn" | "ok";
  tag: string;
  time: string;
  file: string;
  line: number;
  title: string;
  cause: string;
  context: string;
  repeatCount?: number;
  collapsedIds?: string[];
  attributionClue?: string | null;
}

export interface TelemetryFilePreview {
  fileName: string;
  sizeBytes: number;
  sizeLabel: string;
  modifiedAt: string;
  previewText: string;
}

export interface TelemetryInspection {
  telemetryDir: string;
  totalFiles: number;
  totalBytes: number;
  totalSizeLabel: string;
  explanation: string;
  files: TelemetryFilePreview[];
}

export interface NoiseCategoryCount {
  label: string;
  count: number;
}

export interface LogStats {
  totalAnomalies: number;
  criticalCount?: number;
  warningCount?: number;
  regionOrRateCount: number;
  disconnectCount: number;
  telemetryOrDeviceCount: number;
  watchingFiles: string[];
  ignoredNoiseCount?: number;
  ignoredNoiseBreakdown?: NoiseCategoryCount[];
  timezoneJumpWarning?: string | null;
}

export interface ClaudeDataRootsSummary {
  classicDetected: boolean;
  msixPackages: string[];
  telemetryExists: boolean;
}

/** 本机 Claude Desktop 安装识别与版本快照（仅检测桌面端，不扫描 CLI） */
export interface ClaudeDesktopInstallInfo {
  installed: boolean;
  version: string | null;
  installKind: "msix" | "classic" | string | null;
  exePath: string | null;
}

export interface CleanupCategoryPreview {
  id: string;
  title: string;
  description: string;
  defaultSelected: boolean;
  willBackup: boolean;
  fileCount: number;
  totalBytes: number;
  sizeLabel: string;
  samplePaths: string[];
  accountSummary?: string | null;
}

export interface ProtectedSummary {
  fileCount: number;
  totalBytes: number;
  sizeLabel: string;
  reasons: string[];
}

export interface CleanupPlanPreview {
  detectedInstallModes: string[];
  activeClaudeProcs: number;
  categories: CleanupCategoryPreview[];
  protected: ProtectedSummary;
  scannedMs: number;
}

export interface LogAnalysisReport {
  events: LogEvent[];
  stats: LogStats;
}

export interface BackupInfo {
  fileName: string;
  fullPath: string;
  kind: string;
  createdAt: string;
  createdTs?: number;
  sizeBytes: number;
  sizeLabel: string;
  skippedBudgetFiles?: number;
  notice?: string;
}
export interface DiagnosticBundleResult {
  zipPath: string;
  promptMarkdown: string;
  manifestMagic: number;
}
export interface FeedbackReportResult {
  ticketId: string;
  createdAt: string;
  uploadedBytes: number;
  endpointUsed: string;
  message: string;
}

export interface DeepAuditProgress {
  running: boolean;
  phase: "idle" | "running" | "done" | "cancelled" | "blocked" | string;
  currentIndex: number;
  total: number;
  currentNode: string;
  originalNode: string;
  currentNodeVerified: boolean;
  message: string;
}

export interface RollbackItemStatus {
  id: string;
  title: string;
  category: string;
  touchedByGuard: boolean;
  canRollback: boolean;
  originalSummary: string;
  currentSummary: string;
  riskNote: string;
}

export interface RollbackOverview {
  baselineExists: boolean;
  baselinePath: string;
  isElevated: boolean;
  loopbackDnsAdapters: string[];
  activeFirewallRules: boolean;
  clashDnsDeadlockDetected?: boolean;
  clashGlobalDirectTrap?: boolean;
  touchedCount: number;
  items: RollbackItemStatus[];
}

export interface RollbackActionReport {
  itemId: string;
  ok: boolean;
  message: string;
  overview: RollbackOverview;
}

export interface RollbackBatchReport {
  allOk: boolean;
  revertedIds: string[];
  skippedIds: string[];
  failed: string[];
  summary: string;
  overview: RollbackOverview;
}

export interface RescueStepResult {
  step: string;
  ok: boolean;
  detail: string;
}

export interface NetworkRescueReport {
  ok: boolean;
  isElevated: boolean;
  directConnectivityOk: boolean;
  steps: RescueStepResult[];
  summary: string;
}

export type GeoConsistency =
  | "pending"
  | "match"
  | "same_continent_diff_country"
  | "cross_continent_mismatch";

export type AuditDataSource =
  | "statusline_bridge"
  | "local_config"
  | "official_probe"
  | "offline_jsonl"
  | "unknown";

export interface ScoreDeductionItem {
  id: string;
  weightMax: number;
  delta: number;
  deltaLabel: string;
  tone: "danger" | "warn" | "muted" | "ok" | string;
  title: string;
  desc: string;
}

export interface ScoreResult {
  score: number;
  maxScore: number;
  level: "safe" | "watch" | "mid_high" | "critical" | string;
  levelLabel: string;
  colorToken: "green" | "amber" | "orange" | "red" | string;
  confidence: "local_only" | "stale_7d" | "full_combined" | "cloud_only" | string;
  confidenceLabel: string;
  disclaimer: string;
  blindSpotNote?: string | null;
  deductions: ScoreDeductionItem[];
}

export interface QuotaDisplaySummary {
  fiveHourPct: number | null;
  sevenDayPct: number | null;
  fiveHourResetsAt?: string | null;
  sevenDayResetsAt?: string | null;
  stampShort: string;
  sourceLabel?: string;
  stampTooltip: string;
  fiveHourOfflineNote?: string | null;
  sevenDayOfflineNote?: string | null;
  softLocked: boolean;
  source: AuditDataSource;
}

export interface BackupAccountRecord {
  orgPrefix: string;
  emailMasked?: string | null;
  planLabel?: string | null;
  merchantChannel?: string | null;
  backupCount: number;
}

export interface CachedUsageSummary {
  fetchedAtMs?: number | null;
  fiveHourPct?: number | null;
  fiveHourResetsAt?: string | null;
  fiveHourLockedReason?: string | null;
  sevenDayPct?: number | null;
  sevenDayResetsAt?: string | null;
  sevenDayLockedReason?: string | null;
  cachedExtraUsageDisabledReason?: string | null;
}

export interface ClaudeJsonSummary {
  exists: boolean;
  parseError?: string | null;
  emailMasked?: string | null;
  orgUuidPrefix8?: string | null;
  accountUuidPrefix8?: string | null;
  cachedUsageAccountUuidPrefix8?: string | null;
  internalAccountMismatch?: boolean;
  planLabel?: string | null;
  billingType?: string | null;
  merchantChannel?: string | null;
  accountCreatedAt?: string | null;
  accountAgeDays?: number | null;
  accountAgeHours?: number | null;
  subscriptionCreatedAt?: string | null;
  subscriptionCreatedAtSource?: string | null;
  subscriptionAgeDays?: number | null;
  subscriptionAgeHours?: number | null;
  firstStartTime?: string | null;
  localDeviceAgeDays?: number | null;
  localDeviceAgeHours?: number | null;
  machineIdPrefix8?: string | null;
  userIdPrefix8?: string | null;
  cachedUsage?: CachedUsageSummary | null;
}

export interface CredentialsMetaSummary {
  exists: boolean;
  subscriptionType?: string | null;
  rateLimitTier?: string | null;
  scopes: string[];
  expiresAt?: string | null;
  isExpired?: boolean | null;
  mcpOauthProviders: string[];
}

export interface SettingsHygieneSummary {
  cliInstalled?: boolean;
  settingsExists: boolean;
  settingsPath?: string | null;
  privacyEnvFlags: Record<string, boolean>;
  privacyEnabledCount: number;
  privacyMissingKeys: string[];
  settingsNonOfficialEndpoint?: string | null;
  systemEnvEndpointConflicts: string[];
  telemetryFileCount: number;
  telemetryTotalBytes: number;
  scheduledTasksCount: number;
  activeScheduledTasksCount?: number;
  historicalScheduledTasksCount?: number;
  scheduledTasksDir?: string | null;
  backupFileCount: number;
  backupAccounts: BackupAccountRecord[];
  statuslineBridgeEnabled?: boolean;
  statuslineBridgePathStale?: boolean;
}

export interface WindowBehaviorStats {
  assistantTurns: number;
  sidechainTurns: number;
  inputTokens: number;
  outputTokens: number;
  cacheReadTokens: number;
}

export interface OfflineBehaviorSummary {
  projectsDirExists: boolean;
  filesScanned7d: number;
  desktopSessionsFiles7d?: number;
  last5h: WindowBehaviorStats;
  last24h: WindowBehaviorStats;
  last7d: WindowBehaviorStats;
  subagentRatio24hPct: number;
  activeHours24h: number;
  overnightBotRhythmSuspected: boolean;
}

export interface LocalLogSample {
  id: string;
  category: string;
  time: string;
  fileRef: string;
  rawSanitized: string;
  count: number;
}

export interface DesktopLogsSummary {
  discoveredDirs: string[];
  scannedLogFiles: number;
  orgIdPrefixes: string[];
  latestActiveOrgPrefix?: string | null;
  sessionDirOrgPrefixes?: string[];
  portalOrgPrefixes?: string[];
  accountBannedHits: number;
  portalVerifyHits: number;
  weakPersonaClueHits?: number;
  crossOrg404Hits: number;
  oauth403Hits: number;
  cookie403Hits: number;
  cfShield403Hits: number;
  rateLimit429Hits: number;
  planChangedHits: number;
  fiveHourSoftLockHits: number;
  maxSideSessionsSeen: number;
  highSideSessionHits: number;
  mcpErrorHits: number;
  mcpErrorStorm: boolean;
  disconnectHits: number;
  cachedUsage?: CachedUsageSummary | null;
  detectedPlan?: string | null;
  detectedPlanAtMs?: number | null;
  inferredPaidUpgradeAtMs?: number | null;
  inferredUpgradeOrgPrefix8?: string | null;
  recentSamples: LocalLogSample[];
}

export interface LocalAccountAudit {
  profileId: string;
  scannedAtMs: number;
  claudeJson: ClaudeJsonSummary;
  credentials: CredentialsMetaSummary;
  hygiene: SettingsHygieneSummary;
  behavior: OfflineBehaviorSummary;
  desktop: DesktopLogsSummary;
  crossClientOrgMismatch: boolean;
  allObservedOrgPrefixes: string[];
}

import type { CloudProbeSnapshot } from "./cloudProbe";
export type { CloudProbeSnapshot };

export interface AuditLogFlowItem {
  id: string;
  cat: "403" | "net" | "other" | string;
  denoised: boolean;
  chipLabel: string;
  chipTone: "danger" | "warn" | "neutral" | string;
  title: string;
  desc: string;
  timeLabel: string;
  rawSanitized: string;
  count: number;
}

export type AccountHygieneState =
  | "clean_empty" | "clean_synced_single" | "single_surface_clean"
  | "single_surface_stale_or_polluted" | "cross_surface_mix" | "high_risk_ban_contamination";

export interface TopologyEvidenceSummary {
  crossOrg404Hits: number;
  logBanHits: number;
  latchedExactBanOrgs: string[];
  unscopedLatchedBan?: boolean;
  cloudConfirmedBan?: boolean;
  cloudPortalHold?: boolean;
  unattributedBanResidue: boolean;
  pendingPortalOrgs: string[];
  unattributedPortalPending?: boolean;
  clearedPortalOrgs: string[];
  portalRawHits: number;
  portalLatestAtMs?: number | null;
  weakPersonaClueHits: number;
  riskKind: "none" | "confirmed_ban_or_race" | "portal_pending" | "env_ban_residue" | "mix_or_stale" | string;
  actionHint: "none" | "clean_both" | "reverify_portal" | "inspect_residue" | "clean_cli" | string;
}

export interface LocalAccountTopology {
  hygieneState: AccountHygieneState;
  headline: string;
  detail: string;
  desktopStatus: "empty" | "single" | "multi" | string;
  desktopAccounts: string[];
  cliStatus: "empty" | "active" | "stale_or_polluted" | string;
  cliAccount?: string | null;
  cliStaleReasons: string[];
  sessionDirOrphans: string[];
  hasCliCleanupTarget: boolean;
  evidenceSummary?: TopologyEvidenceSummary | null;
}

export interface DetectedAccountBadge {
  orgPrefix8: string;
  emailMasked?: string | null;
  plan?: string | null;
  clientSource: string;
  displayLabel: string;
  isPrimary: boolean;
}

export interface ArchivedAccountSummary {
  orgPrefix8: string;
  emailMasked: string;
  plan: string;
  merchantChannel?: string;
  workspaceGeo?: string | null;
  exitCountry?: string | null;
  score: number;
  scoreLevel: string;
  scoreLevelLabel: string;
  scoreColorToken: string;
  cloudVerified: boolean;
  verifyCount: number;
  hasDangerIssue: boolean;
  pendingIssueCount: number;
  personaKycStatus?: string | null;
  hasMonitoringNotice: boolean;
  isBanned: boolean;
  portalHold: boolean;
  fiveHourPct?: number | null;
  sevenDayPct?: number | null;
  auditedAtMs: number;
  hasFullReport: boolean;
}

export interface AccountAuditReport {
  profileId: string;
  auditedAtMs: number;
  emailMasked: string;
  orgIdPrefix8?: string | null;
  plan: string;
  merchantChannel: string;
  accountAgeDays?: number | null;
  accountAgeHours?: number | null;
  subscriptionAgeDays?: number | null;
  subscriptionAgeHours?: number | null;
  localDeviceAgeDays?: number | null;
  localDeviceAgeHours?: number | null;
  subscriptionRenewLabel: string;
  subscriptionRenewIsEstimated: boolean;
  workspaceGeo?: string | null;
  exitCountry?: string | null;
  exitColo?: string | null;
  exitIpPurity?: string | null;
  exitIpRiskLevel?: string | null;
  geoConsistency: GeoConsistency;

  cloudVerified: boolean;
  cloudStale: boolean;
  cloudAgeDays?: number | null;
  verifyCount: number;
  cloudSnapshot?: CloudProbeSnapshot | null;

  quota: QuotaDisplaySummary;
  scoreResult: ScoreResult;
  local: LocalAccountAudit;
  runtimeClashPort: number;
  runtimeProxyOk: boolean;
  runtimeBgProcs: number;
  runtimeKillHoldActive: boolean;
  runtimeKillHoldSecs: number;
  runtimeDisconnectGuardOk?: boolean;
  runtimeDisconnectGaps?: string[];

  denoisedOauth403Count: number;
  logFlowItems: AuditLogFlowItem[];
  pendingIssueCount: number;
  hasDangerIssue: boolean;
  inNewAcctWindow?: boolean;
  inPayWindow?: boolean;
  inKyc72hWindow?: boolean;
  recentLocalUpgrade24h?: boolean;
  primarySource?: string;
  detectedAccounts?: DetectedAccountBadge[];
  topology?: LocalAccountTopology;
  multiAcctQuotaRelaySuspected?: boolean;
  multiAcctQuotaRelayDetail?: string | null;
  archivedAccounts?: ArchivedAccountSummary[];
}

export interface AccountAuditActionResult {
  ok: boolean;
  action: string;
  message: string;
  report?: AccountAuditReport | null;
}

export interface AppUpdateInfo {
  currentVersion: string;
  available: boolean;
  latestVersion?: string | null;
  publishedAt?: string | null;
  notes?: string | null;
  viaProxy: boolean;
  message: string;
}

/**
 * 云端按需只读核验快照（与 Rust `account_audit::cloud_probe::CloudProbeSnapshot` 1:1 契约同步）。
 */
export interface CloudProbeSnapshot {
  verifiedAtMs: number;
  checkedAtIso: string;
  emailMasked?: string | null;
  orgIdPrefix8?: string | null;
  plan: string;
  merchantChannel?: string | null;
  workspaceGeo?: string | null;
  edgeCountry?: string | null;
  edgeColo?: string | null;
  accountAgeDays?: number | null;
  accountAgeHours?: number | null;
  accountCreatedAt?: string | null;
  subscriptionAgeDays?: number | null;
  subscriptionAgeHours?: number | null;
  subscriptionCreatedAt?: string | null;
  /** `subscriptionCreatedAt` 的字段来源：仅 `"current_period_start"` 表示官方当期计费周期起点 */
  subscriptionCreatedAtSource?: "current_period_start" | string | null;
  subscriptionEndsAt?: string | null;
  /** `subscriptionEndsAt` 的语义来源：`"next_charge"`（下次扣款日，不参与过期判断）| `"plan_ending"`（到期日） */
  subscriptionEndsAtKind?: "next_charge" | "plan_ending" | string | null;
  chatAvailable: boolean;
  /** 对话域真实探针三态："ok" | "restricted" | "unknown"（网络/CF 波动未测通时为 unknown，绝不当作畅通绿灯） */
  chatProbeState?: "ok" | "restricted" | "unknown" | string;
  isBanned: boolean;
  appealsRedirectEnabled: boolean;
  hasMonitoringNotice: boolean;
  activeFlagTypes: string[];
  warningSummaryZh?: string | null;
  personaKycStatus?: string | null;
  personaKycCompletedAt?: string | null;
  personaKycAgeHours?: number | null;
  kycProbeOk?: boolean;
  portalHold: boolean;
  portalState: string;
  fiveHourPct?: number | null;
  fiveHourResetsAt?: string | null;
  sevenDayPct?: number | null;
  sevenDayResetsAt?: string | null;
  warnings: string[];
}

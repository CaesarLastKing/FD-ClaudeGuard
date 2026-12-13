import type { CloudProbeSnapshot } from "../types/cloudProbe";
import type { AccountAuditReport } from "../types/guard";

export const SUBSCRIPTION_DATE_KIND_NEXT_CHARGE = "next_charge";
export const SUBSCRIPTION_DATE_KIND_PLAN_ENDING = "plan_ending";
export const SUBSCRIPTION_CREATED_AT_SOURCE_CURRENT_PERIOD = "current_period_start";

/**
 * P2-01：仅当云端快照明确标记 `subscriptionCreatedAtSource === "current_period_start"` 时，
 * 才允许回退采信云端快照中的当期订阅小时数与周期起点 ISO；
 * 防止升级后未重跑云端核验前误用 v0.5.4 历史缓存快照（无 source 标记）中的首次订阅日推算当期时长。
 */
export function pickTrustedCloudSubscriptionAgeSeed(
  cloudSnapshot?: Pick<
    CloudProbeSnapshot,
    "subscriptionAgeHours" | "subscriptionCreatedAt" | "subscriptionCreatedAtSource"
  > | null,
): [number | null, string | null] {
  if (
    cloudSnapshot?.subscriptionCreatedAtSource ===
    SUBSCRIPTION_CREATED_AT_SOURCE_CURRENT_PERIOD
  ) {
    return [
      cloudSnapshot.subscriptionAgeHours ?? null,
      cloudSnapshot.subscriptionCreatedAt ?? null,
    ];
  }
  return [null, null];
}

const ISO_DATETIME_IN_LABEL_RE =
  /\b(\d{4}-\d{2}-\d{2})T\d{2}:\d{2}(?::\d{2}(?:\.\d+)?)?(?:Z|[+-]\d{2}:?\d{2})?\b/g;

/**
 * 判断支付渠道或续费标签是否指向应用商店内购（Apple App Store / Google Play）。
 */
export function isStoreManagedChannel(
  merchantChannel?: string | null,
  renewLabel?: string | null,
): boolean {
  return (
    /App Store|Google Play/i.test(renewLabel || "") ||
    /Apple|Google/i.test(merchantChannel || "")
  );
}

/**
 * 判断续费标签本身是否为商店托管周期文案（`周期见 App Store` / `周期见 Google Play`）。
 */
export function isStoreManagedRenewLabel(renewLabel?: string | null): boolean {
  return /App Store|Google Play/.test(renewLabel || "");
}

/**
 * 判断当前报告是否属于「应用商店内购且无具体订阅起止日期」的付费账号。
 *
 * - Free 账号恒返回 `false`；
 * - 若已计算出订阅时长（`subAgeText != null`）或云端返回了明确日期（`subscriptionEndsAt` / `subscriptionCreatedAt`），返回 `false`；
 * - 仅当属于 Apple / Google 商店托管渠道且缺少日期时返回 `true`。
 */
export function isStoreManagedNoDate(
  report: Pick<
    AccountAuditReport,
    | "plan"
    | "merchantChannel"
    | "subscriptionRenewLabel"
    | "subscriptionAgeDays"
    | "subscriptionAgeHours"
    | "cloudSnapshot"
  >,
  subAgeText?: string | null,
): boolean {
  const isFreePlan = (report.plan || "").toLowerCase().includes("free");
  if (isFreePlan) {
    return false;
  }
  const hasKnownSubAge =
    subAgeText !== undefined
      ? subAgeText != null
      : report.subscriptionAgeDays != null || report.subscriptionAgeHours != null;
  if (hasKnownSubAge) {
    return false;
  }
  const hasCloudEndDate = Boolean(report.cloudSnapshot?.subscriptionEndsAt?.trim());
  if (hasCloudEndDate) {
    return false;
  }
  const channel = report.cloudSnapshot?.merchantChannel || report.merchantChannel;
  return isStoreManagedChannel(channel, report.subscriptionRenewLabel);
}

export interface PayWindowSummaryInput {
  isFreePlan: boolean;
  recentLocalUpgrade24h: boolean;
  isStoreManagedNoDate: boolean;
  subAgeText: string | null;
  inPayWindow: boolean;
}

/**
 * 生成「高敏观察窗」摘要中的支付窗口短语。
 */
export function payWindowSummary(input: PayWindowSummaryInput): string {
  if (input.isFreePlan) {
    return "Free 无订阅";
  }
  if (input.recentLocalUpgrade24h && input.subAgeText == null) {
    return "24h 内本地升级（敏感期）";
  }
  if (input.isStoreManagedNoDate) {
    return "扣款日见商店";
  }
  if (input.subAgeText == null) {
    return "支付时间待核";
  }
  return input.inPayWindow
    ? `支付 ${input.subAgeText}（24h 敏感期）`
    : `支付 ${input.subAgeText}（已过 24h）`;
}

/**
 * 判断订阅是否已过期：
 * - 严格仅基于“到期”语义（`plan_ending` 或旧缓存非 `下次扣款` 日期）判断；
 * - 下次扣款日（`subscriptionEndsAtKind === "next_charge"` 或标签以 `下次扣款` 开头）绝不参与过期判定；
 * - Free 账号或后端已否决旧云端日期（`subscriptionRenewIsEstimated === true`）时返回 `false`。
 */
export function isSubscriptionExpired(
  report: Pick<
    AccountAuditReport,
    "plan" | "subscriptionRenewLabel" | "subscriptionRenewIsEstimated" | "cloudSnapshot"
  >,
  nowMs: number,
): boolean {
  if ((report.plan || "").toLowerCase().includes("free")) {
    return false;
  }
  if (report.subscriptionRenewIsEstimated) {
    return false;
  }
  const snap = report.cloudSnapshot;
  const endsAtRaw = snap?.subscriptionEndsAt?.trim();
  if (!endsAtRaw || !/^\d{4}-\d{2}-\d{2}/.test(endsAtRaw)) {
    return false;
  }
  const kind = snap?.subscriptionEndsAtKind?.trim();
  if (kind === SUBSCRIPTION_DATE_KIND_NEXT_CHARGE) {
    return false;
  }
  if (!kind && (report.subscriptionRenewLabel || "").trim().startsWith("下次扣款")) {
    return false;
  }
  const parsed = Date.parse(endsAtRaw);
  if (!Number.isFinite(parsed)) {
    return false;
  }
  return parsed < nowMs - 86_400_000;
}

/**
 * 将续费/到期标签中可能残留的原始 ISO 时间串统一格式化为友好日期 `YYYY-MM-DD`，
 * 防止把 `2027-01-15T08:30:00Z` 原样展示到 UI。
 */
export function formatRenewLabelForDisplay(label: string | null | undefined): string {
  if (!label) {
    return "";
  }
  return label.replace(ISO_DATETIME_IN_LABEL_RE, "$1");
}

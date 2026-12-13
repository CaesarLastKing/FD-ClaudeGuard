import { describe, expect, it } from "vitest";
import {
  SUBSCRIPTION_CREATED_AT_SOURCE_CURRENT_PERIOD,
  SUBSCRIPTION_DATE_KIND_NEXT_CHARGE,
  SUBSCRIPTION_DATE_KIND_PLAN_ENDING,
  formatRenewLabelForDisplay,
  isStoreManagedNoDate,
  isSubscriptionExpired,
  payWindowSummary,
  pickTrustedCloudSubscriptionAgeSeed,
} from "../lib/subscriptionDisplay";

describe("v0.5.4 订阅展示与日期语义纯函数（F1/F2/F3）", () => {
  describe("isStoreManagedNoDate 正反例", () => {
    it("Apple / Google 内购且云端与本地均无订阅日期时返回 true", () => {
      expect(
        isStoreManagedNoDate(
          {
            plan: "Pro",
            merchantChannel: "Apple 内购",
            subscriptionRenewLabel: "周期见 App Store",
            subscriptionAgeDays: null,
            subscriptionAgeHours: null,
            cloudSnapshot: {
              merchantChannel: "Apple 内购",
              subscriptionCreatedAt: null,
              subscriptionEndsAt: null,
            } as never,
          },
          null,
        ),
      ).toBe(true);

      expect(
        isStoreManagedNoDate(
          {
            plan: "Max 5x",
            merchantChannel: "Google Play",
            subscriptionRenewLabel: "周期见 Google Play",
            subscriptionAgeDays: null,
            subscriptionAgeHours: null,
            cloudSnapshot: {
              merchantChannel: "Google Play",
              subscriptionCreatedAt: null,
              subscriptionEndsAt: null,
            } as never,
          },
          null,
        ),
      ).toBe(true);

      // 未传第二参数 subAgeText 时，也能直接依据 report 自身字段判定
      expect(
        isStoreManagedNoDate({
          plan: "Pro",
          merchantChannel: "Apple 内购",
          subscriptionRenewLabel: "周期见 App Store",
          subscriptionAgeDays: null,
          subscriptionAgeHours: null,
          cloudSnapshot: null,
        }),
      ).toBe(true);
    });

    it("反例：Free 账号、Stripe 渠道、已有订阅时长或云端返回明确日期时必须返回 false", () => {
      // Free 账号即使残留渠道字符串也不算商店托管付费无日期
      expect(
        isStoreManagedNoDate(
          {
            plan: "Free",
            merchantChannel: "Apple 内购",
            subscriptionRenewLabel: "Free 无订阅",
            subscriptionAgeDays: null,
            subscriptionAgeHours: null,
            cloudSnapshot: null,
          },
          null,
        ),
      ).toBe(false);

      // Stripe 渠道无日期 → false（仍走“支付时间待核”）
      expect(
        isStoreManagedNoDate(
          {
            plan: "Pro",
            merchantChannel: "Stripe 直付",
            subscriptionRenewLabel: "预计续费 未知",
            subscriptionAgeDays: null,
            subscriptionAgeHours: null,
            cloudSnapshot: null,
          },
          null,
        ),
      ).toBe(false);

      // Apple 内购但已有订阅时长 → false
      expect(
        isStoreManagedNoDate(
          {
            plan: "Pro",
            merchantChannel: "Apple 内购",
            subscriptionRenewLabel: "周期见 App Store",
            subscriptionAgeDays: 12,
            subscriptionAgeHours: 288,
            cloudSnapshot: null,
          },
          "12 天",
        ),
      ).toBe(false);

      // Apple 内购但云端返回了明确到期/扣款日期 → false
      expect(
        isStoreManagedNoDate(
          {
            plan: "Pro",
            merchantChannel: "Apple 内购",
            subscriptionRenewLabel: "到期 2027-01-15",
            subscriptionAgeDays: null,
            subscriptionAgeHours: null,
            cloudSnapshot: {
              merchantChannel: "Apple 内购",
              subscriptionCreatedAt: null,
              subscriptionEndsAt: "2027-01-15",
            } as never,
          },
          null,
        ),
      ).toBe(false);
    });
  });

  describe("payWindowSummary 正反例", () => {
    it("覆盖 Free / 24h 本地升级 / 商店托管无日期 / 待核 / 24h 敏感期 / 已过 24h 全分支", () => {
      expect(
        payWindowSummary({
          isFreePlan: true,
          recentLocalUpgrade24h: true,
          isStoreManagedNoDate: true,
          subAgeText: null,
          inPayWindow: true,
        }),
      ).toBe("Free 无订阅");

      expect(
        payWindowSummary({
          isFreePlan: false,
          recentLocalUpgrade24h: true,
          isStoreManagedNoDate: true,
          subAgeText: null,
          inPayWindow: true,
        }),
      ).toBe("24h 内本地升级（敏感期）");

      expect(
        payWindowSummary({
          isFreePlan: false,
          recentLocalUpgrade24h: false,
          isStoreManagedNoDate: true,
          subAgeText: null,
          inPayWindow: false,
        }),
      ).toBe("扣款日见商店");

      // 反例：非商店托管且无日期 → 支付时间待核（不可误报扣款日见商店）
      expect(
        payWindowSummary({
          isFreePlan: false,
          recentLocalUpgrade24h: false,
          isStoreManagedNoDate: false,
          subAgeText: null,
          inPayWindow: false,
        }),
      ).toBe("支付时间待核");

      expect(
        payWindowSummary({
          isFreePlan: false,
          recentLocalUpgrade24h: false,
          isStoreManagedNoDate: false,
          subAgeText: "6 小时",
          inPayWindow: true,
        }),
      ).toBe("支付 6 小时（24h 敏感期）");

      expect(
        payWindowSummary({
          isFreePlan: false,
          recentLocalUpgrade24h: false,
          isStoreManagedNoDate: false,
          subAgeText: "15 天",
          inPayWindow: false,
        }),
      ).toBe("支付 15 天（已过 24h）");
    });
  });

  describe("isSubscriptionExpired 语义守卫（F3）", () => {
    const nowMs = Date.parse("2026-12-10T12:00:00Z");

    it("仅基于到期语义（plan_ending）判定过期；下次扣款日（next_charge）绝不判过期", () => {
      // 到期语义且已过 24h → true
      expect(
        isSubscriptionExpired(
          {
            plan: "Pro",
            subscriptionRenewLabel: "到期 2026-12-01",
            subscriptionRenewIsEstimated: false,
            cloudSnapshot: {
              subscriptionEndsAt: "2026-12-01",
              subscriptionEndsAtKind: SUBSCRIPTION_DATE_KIND_PLAN_ENDING,
            } as never,
          },
          nowMs,
        ),
      ).toBe(true);

      // 反例：下次扣款日即使早于 nowMs - 24h，也不得参与过期判断
      expect(
        isSubscriptionExpired(
          {
            plan: "Pro",
            subscriptionRenewLabel: "下次扣款 2026-12-01",
            subscriptionRenewIsEstimated: false,
            cloudSnapshot: {
              subscriptionEndsAt: "2026-12-01",
              subscriptionEndsAtKind: SUBSCRIPTION_DATE_KIND_NEXT_CHARGE,
            } as never,
          },
          nowMs,
        ),
      ).toBe(false);

      // 反例：旧缓存缺 kind 字段，但标签以「下次扣款」开头，同样绝不判过期
      expect(
        isSubscriptionExpired(
          {
            plan: "Pro",
            subscriptionRenewLabel: "下次扣款 2026-12-01",
            subscriptionRenewIsEstimated: false,
            cloudSnapshot: {
              subscriptionEndsAt: "2026-12-01",
              subscriptionEndsAtKind: null,
            } as never,
          },
          nowMs,
        ),
      ).toBe(false);

      // 未过期的到期日 → false
      expect(
        isSubscriptionExpired(
          {
            plan: "Pro",
            subscriptionRenewLabel: "到期 2027-01-15",
            subscriptionRenewIsEstimated: false,
            cloudSnapshot: {
              subscriptionEndsAt: "2027-01-15",
              subscriptionEndsAtKind: SUBSCRIPTION_DATE_KIND_PLAN_ENDING,
            } as never,
          },
          nowMs,
        ),
      ).toBe(false);

      // 后端已否决旧云端日期（subscriptionRenewIsEstimated=true）→ false
      expect(
        isSubscriptionExpired(
          {
            plan: "Pro",
            subscriptionRenewLabel: "预计续费 ~01-06",
            subscriptionRenewIsEstimated: true,
            cloudSnapshot: {
              subscriptionEndsAt: "2026-12-01",
              subscriptionEndsAtKind: SUBSCRIPTION_DATE_KIND_PLAN_ENDING,
            } as never,
          },
          nowMs,
        ),
      ).toBe(false);

      // 反例：Free 账号即使残留已过期 plan_ending 日期也恒为 false
      expect(
        isSubscriptionExpired(
          {
            plan: "Free",
            subscriptionRenewLabel: "Free 无订阅",
            subscriptionRenewIsEstimated: false,
            cloudSnapshot: {
              subscriptionEndsAt: "2026-12-01",
              subscriptionEndsAtKind: SUBSCRIPTION_DATE_KIND_PLAN_ENDING,
            } as never,
          },
          nowMs,
        ),
      ).toBe(false);

      // 反例：非法或空白日期字符串绝不误判过期
      for (const badDate of ["", "   ", "N/A", "invalid-date"]) {
        expect(
          isSubscriptionExpired(
            {
              plan: "Pro",
              subscriptionRenewLabel: "到期 未知",
              subscriptionRenewIsEstimated: false,
              cloudSnapshot: {
                subscriptionEndsAt: badDate,
                subscriptionEndsAtKind: SUBSCRIPTION_DATE_KIND_PLAN_ENDING,
              } as never,
            },
            nowMs,
          ),
        ).toBe(false);
      }
    });
  });

  describe("formatRenewLabelForDisplay 剥离原始 ISO 时间串（F3）", () => {
    it("将原始 ISO 时间串规整为友好日期 YYYY-MM-DD，保留正常标签不变", () => {
      expect(formatRenewLabelForDisplay("下次扣款 2027-01-15T08:30:00Z")).toBe(
        "下次扣款 2027-01-15",
      );
      expect(formatRenewLabelForDisplay("到期 2027-01-15T23:59:59.000+08:00")).toBe(
        "到期 2027-01-15",
      );
      expect(formatRenewLabelForDisplay("到期 2027-01-15")).toBe("到期 2027-01-15");
      expect(formatRenewLabelForDisplay("周期见 App Store")).toBe("周期见 App Store");
      expect(formatRenewLabelForDisplay("Free 无订阅")).toBe("Free 无订阅");
      expect(formatRenewLabelForDisplay(null)).toBe("");
    });
  });

  describe("pickTrustedCloudSubscriptionAgeSeed 历史无 source 缓存隔离（P2-01）", () => {
    it("仅当 subscriptionCreatedAtSource === 'current_period_start' 时才允许回退云端订阅小时数与周期起点", () => {
      expect(
        pickTrustedCloudSubscriptionAgeSeed({
          subscriptionAgeHours: 360,
          subscriptionCreatedAt: "2026-11-25T00:00:00Z",
          subscriptionCreatedAtSource: SUBSCRIPTION_CREATED_AT_SOURCE_CURRENT_PERIOD,
        }),
      ).toEqual([360, "2026-11-25T00:00:00Z"]);
    });

    it("反例：v0.5.4 历史缓存缺失 source、source 为 null 或非 current_period_start 时一律返回 [null, null]", () => {
      // v0.5.4 历史缓存对象未携带 subscriptionCreatedAtSource
      expect(
        pickTrustedCloudSubscriptionAgeSeed({
          subscriptionAgeHours: 2040,
          subscriptionCreatedAt: "2026-09-16T12:00:00Z",
        }),
      ).toEqual([null, null]);

      expect(
        pickTrustedCloudSubscriptionAgeSeed({
          subscriptionAgeHours: 2040,
          subscriptionCreatedAt: "2026-09-16T12:00:00Z",
          subscriptionCreatedAtSource: null,
        }),
      ).toEqual([null, null]);

      expect(
        pickTrustedCloudSubscriptionAgeSeed({
          subscriptionAgeHours: 2040,
          subscriptionCreatedAt: "2026-09-16T12:00:00Z",
          subscriptionCreatedAtSource: "legacy_start_date",
        }),
      ).toEqual([null, null]);

      expect(pickTrustedCloudSubscriptionAgeSeed(null)).toEqual([null, null]);
      expect(pickTrustedCloudSubscriptionAgeSeed(undefined)).toEqual([null, null]);
    });
  });
});

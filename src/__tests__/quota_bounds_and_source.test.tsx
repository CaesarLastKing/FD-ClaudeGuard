import { render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { HudCard } from "@/components/HudCard";
import { DEFAULT_CONFIG, FALLBACK_PREFLIGHT, FALLBACK_SNAPSHOT, ipc } from "@/lib/ipc";
import {
  FIVE_HOUR_RESET_MAX_MS,
  SEVEN_DAY_RESET_MAX_MS,
  formatResetCountdown,
  isQuotaResetOutOfBounds,
} from "@/lib/protocol";
import { AccountAuditPage } from "@/pages/AccountAuditPage";
import { useGuardStore } from "@/stores/guardStore";
import type { AccountAuditReport, GuardSnapshot } from "@/types/guard";

describe("Claude 额度物理窗口上界防呆与显式来源标注回归单测", () => {
  beforeEach(() => {
    vi.restoreAllMocks();
    useGuardStore.setState({
      config: { ...DEFAULT_CONFIG, hudFolded: false },
      snapshot: { ...FALLBACK_SNAPSHOT },
      preflight: { ...FALLBACK_PREFLIGHT },
      accountAudit: null,
      initialized: true,
    });
  });

  it("protocol 格式化原语拦截超 5h15m 与超 7d1h 的异常重置倒计时", () => {
    const now = Date.now();
    const valid5h = new Date(now + 2 * 3_600_000).toISOString();
    const oob5h = new Date(now + 20 * 3_600_000 + 21 * 60_000).toISOString();
    const oob7d = new Date(now + 10 * 86_400_000).toISOString();

    expect(isQuotaResetOutOfBounds(valid5h, FIVE_HOUR_RESET_MAX_MS, now)).toBe(false);
    expect(isQuotaResetOutOfBounds(oob5h, FIVE_HOUR_RESET_MAX_MS, now)).toBe(true);
    expect(isQuotaResetOutOfBounds(oob7d, SEVEN_DAY_RESET_MAX_MS, now)).toBe(true);

    expect(formatResetCountdown(valid5h, true, FIVE_HOUR_RESET_MAX_MS)).toMatch(/1h|2h/);
    expect(formatResetCountdown(oob5h, true, FIVE_HOUR_RESET_MAX_MS)).toBeNull();
    expect(formatResetCountdown(oob7d, true, SEVEN_DAY_RESET_MAX_MS)).toBeNull();
  });

  it("HudCard 拦截 20h+ 越界 5h 快照，绝不展示假百分比或错误退化为假 7D", () => {
    const now = Date.now();
    const poisonedSnap: GuardSnapshot = {
      ...FALLBACK_SNAPSHOT,
      quotaFiveHourPct: 27,
      quotaFiveHourResetsAt: new Date(now + 20 * 3_600_000 + 21 * 60_000).toISOString(),
      quotaSevenDayPct: 15,
      quotaSevenDayResetsAt: new Date(now + 4 * 86_400_000).toISOString(),
      quotaSourceLabel: "状态栏实时",
      quotaStampShort: "8分钟前",
    };

    render(
      <HudCard
        initialConfig={{ ...DEFAULT_CONFIG, hudFolded: false }}
        initialSnapshot={poisonedSnap}
      />,
    );

    const quotaBox = screen.getByTestId("hud-quota");
    expect(quotaBox.textContent).not.toContain("27%");
    expect(quotaBox.textContent).not.toContain("15%");
    expect(quotaBox.textContent).not.toContain("20h");
    expect(quotaBox.textContent).toContain("待刷新");
  });

  it("AccountAuditPage 显式标明「Claude 额度」与本地来源，并拦截越界脏缓存", async () => {
    const base = await ipc.auditAccountLocal("default");
    const now = Date.now();
    const validReport: AccountAuditReport = {
      ...base,
      quota: {
        ...base.quota,
        fiveHourPct: 3,
        fiveHourResetsAt: new Date(now + 2 * 3_600_000 + 30 * 60_000).toISOString(),
        sevenDayPct: 0,
        sevenDayResetsAt: new Date(now + 4 * 86_400_000).toISOString(),
        sourceLabel: "状态栏实时",
        stampShort: "刚刚",
        stampTooltip: "状态栏实时 · 刚刚同步",
      },
    };
    vi.spyOn(ipc, "auditAccountLocal").mockResolvedValue(validReport);

    const { unmount } = render(<AccountAuditPage />);
    await waitFor(() => {
      const meta = screen.getByTestId("audit-quota-source-meta");
      expect(meta.textContent).toContain("Claude 额度");
      expect(meta.textContent).toContain("状态栏本地 · 刚刚");
    });
    const card = screen.getByTestId("audit-current-account-card");
    expect(card.textContent).toContain("3%");
    expect(card.textContent).toContain("0%");
    unmount();

    // 重置 store 缓存，避免复用上一轮挂载的 validReport
    useGuardStore.setState({ accountAudit: null });

    // 异常越界态：必须整份拦截，绝不出现 27% / 15% / 20h
    const poisonedReport: AccountAuditReport = {
      ...validReport,
      quota: {
        ...validReport.quota,
        fiveHourPct: 27,
        fiveHourResetsAt: new Date(now + 20 * 3_600_000 + 21 * 60_000).toISOString(),
        sevenDayPct: 15,
        sevenDayResetsAt: new Date(now + 4 * 86_400_000).toISOString(),
      },
    };
    vi.spyOn(ipc, "auditAccountLocal").mockResolvedValue(poisonedReport);

    render(<AccountAuditPage />);
    await waitFor(() => {
      const meta = screen.getByTestId("audit-quota-source-meta");
      expect(meta.textContent).toContain("Claude 额度");
      expect(meta.textContent).toContain("异常缓存已拦截");
    });
    const poisonedCard = screen.getByTestId("audit-current-account-card");
    expect(poisonedCard.textContent).not.toContain("27%");
    expect(poisonedCard.textContent).not.toContain("15%");
    expect(poisonedCard.textContent).not.toContain("20h");
    expect(poisonedCard.textContent).toContain("待同步");
  });

  it("AccountAuditPage 在 kycProbeOk=false 时显式提示「探测未完成」，绝不亮假绿灯", async () => {
    const base = await ipc.auditAccountLocal("default");
    const reportWithFailedKycProbe: AccountAuditReport = {
      ...base,
      cloudVerified: true,
      cloudStale: false,
      cloudSnapshot: {
        verifiedAtMs: Date.now(),
        checkedAtIso: new Date().toISOString(),
        plan: "Pro",
        chatAvailable: true,
        chatProbeState: "ok",
        isBanned: false,
        appealsRedirectEnabled: false,
        hasMonitoringNotice: false,
        activeFlagTypes: [],
        personaKycStatus: null,
        kycProbeOk: false,
        portalHold: false,
        portalState: "clear",
        warnings: [],
      },
    };
    vi.spyOn(ipc, "auditAccountLocal").mockResolvedValue(reportWithFailedKycProbe);

    render(<AccountAuditPage />);
    await waitFor(() => {
      expect(screen.getByText("探测未完成")).toBeInTheDocument();
    });
    expect(screen.getByText("本次网络或接口波动未测通，可稍后重验")).toBeInTheDocument();
  });
});

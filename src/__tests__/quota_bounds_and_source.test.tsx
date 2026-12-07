import { render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { HudCard } from "@/components/HudCard";
import { DEFAULT_CONFIG, FALLBACK_PREFLIGHT, FALLBACK_SNAPSHOT, ipc } from "@/lib/ipc";
import {
  FIVE_HOUR_RESET_MAX_MS,
  SEVEN_DAY_RESET_MAX_MS,
  formatDurationAge,
  formatResetCountdown,
  isQuotaResetOutOfBounds,
  resolveAgeHours,
} from "@/lib/protocol";
import { AccountAuditPage } from "@/pages/AccountAuditPage";
import { classifyTopbarUpdate, shouldHighlightTopbarUpdate } from "@/components/WindowChrome";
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

  it("formatDurationAge 精细展示小时级时长，且跨号/Free 账号绝不串用异号 CLI 订阅与注册时间", async () => {
    expect(formatDurationAge(0, 0)).toBe("不足 1h");
    expect(formatDurationAge(5, 0)).toBe("5h");
    expect(formatDurationAge(23, 0)).toBe("23h");
    expect(formatDurationAge(24, 1)).toBe("1 天 0h");
    expect(formatDurationAge(27, 1)).toBe("1 天 3h");
    expect(formatDurationAge(6 * 24, 6)).toBe("6 天 0h");
    expect(formatDurationAge(7 * 24, 7)).toBe("7 天");
    expect(formatDurationAge(7 * 24 + 5, 7)).toBe("7 天");
    expect(formatDurationAge(null, 0)).toBe("不足 1 天");
    expect(formatDurationAge(48, 2, { showHoursBelowDays: Number.NaN })).toBe("2 天 0h");
    expect(resolveAgeHours(null, "2026-12-06T00:00:00Z", Date.parse("2026-12-06T05:30:00Z"))).toBe(5);

    const base = await ipc.auditAccountLocal("default");
    // 模拟桌面端已核验的 Free 新号，而本机 CLI ~/.claude.json 残留另一个老 Pro 号的 90 天注册/30 天订阅时间戳
    const crossAccountFreeReport: AccountAuditReport = {
      ...base,
      plan: "Free",
      primarySource: "desktop_web",
      cloudVerified: true,
      cloudStale: false,
      accountAgeDays: null,
      accountAgeHours: null,
      subscriptionAgeDays: null,
      subscriptionAgeHours: null,
      local: {
        ...base.local,
        claudeJson: {
          ...base.local.claudeJson,
          accountCreatedAt: "2026-09-01T00:00:00Z",
          accountAgeDays: 96,
          accountAgeHours: 96 * 24,
          subscriptionCreatedAt: "2026-11-01T00:00:00Z",
          subscriptionAgeDays: 35,
          subscriptionAgeHours: 35 * 24,
        },
      },
      cloudSnapshot: {
        verifiedAtMs: Date.now(),
        checkedAtIso: new Date().toISOString(),
        plan: "Free",
        accountAgeDays: null,
        accountAgeHours: null,
        accountCreatedAt: null,
        subscriptionAgeDays: null,
        subscriptionAgeHours: null,
        subscriptionCreatedAt: null,
        chatAvailable: true,
        chatProbeState: "ok",
        isBanned: false,
        appealsRedirectEnabled: false,
        hasMonitoringNotice: false,
        activeFlagTypes: [],
        personaKycStatus: "not_required",
        kycProbeOk: true,
        portalHold: false,
        portalState: "clear",
        warnings: [],
      },
    };
    vi.spyOn(ipc, "auditAccountLocal").mockResolvedValue(crossAccountFreeReport);

    const { container } = render(<AccountAuditPage />);
    await waitFor(() => {
      const card = screen.getByTestId("audit-current-account-card");
      expect(card.textContent).toContain("年龄未知");
      expect(card.textContent).not.toContain("96 天");
      expect(container.textContent).toContain("注册 未知");
      expect(container.textContent).toContain("Free 免费版");
      expect(container.textContent).not.toContain("96 天");
      expect(container.textContent).not.toContain("35 天");
    });
  });

  it("classifyTopbarUpdate 剥离固定 SECURITY-AUDIT 页脚并支持全角/半角安全与重要标签", () => {
    const routinePatchNotes = [
      "## v0.4.32 - 常规体验微调",
      "",
      "- 修复列表排序细节",
      "",
      "---",
      "- 完整变更记录：[CHANGELOG.md](https://example.com) · 安全与隐私边界：[SECURITY-AUDIT.md](https://example.com/SECURITY-AUDIT.md)",
    ].join("\n");
    expect(classifyTopbarUpdate("0.4.31", "0.4.32", routinePatchNotes)).toBe("none");
    expect(shouldHighlightTopbarUpdate("0.4.31", "0.4.32", routinePatchNotes)).toBe(false);

    expect(classifyTopbarUpdate("0.4.31", "0.4.32", "## v0.4.32 [重要][安全] 红队加固")).toBe("security");
    expect(classifyTopbarUpdate("0.4.31", "0.4.32", "## v0.4.32 【安全】紧急修复")).toBe("security");
    expect(classifyTopbarUpdate("0.4.31", "0.4.32", "## v0.4.32 【重要】新功能")).toBe("feature");
    expect(classifyTopbarUpdate("0.4.31", "0.5.0", "## v0.5.0 常规次版本")).toBe("feature");
    expect(classifyTopbarUpdate(" v0.4.32 ", "0.4.32", "[安全] 同版本")).toBe("none");
    expect(classifyTopbarUpdate("0.4.33", "0.4.32", "[安全] 旧版本")).toBe("none");
  });

  it("云端致命高危态即使 pendingIssueCount=0 也绝不显示「状态安全」", async () => {
    const base = await ipc.auditAccountLocal("default");
    const dangerReport: AccountAuditReport = {
      ...base,
      pendingIssueCount: 0,
      hasDangerIssue: true,
    };
    vi.spyOn(ipc, "auditAccountLocal").mockResolvedValue(dangerReport);

    render(<AccountAuditPage />);
    await waitFor(() => {
      const card = screen.getByTestId("audit-current-account-card");
      expect(card.textContent).toContain("存在高危");
      expect(card.textContent).not.toContain("状态安全");
    });
  });

  it("RiskModal 覆写旧弹窗触发 onCancel、绝不递归重入且 closeRiskModalIf 绝不误关新弹窗", () => {
    const store = useGuardStore.getState();
    let cancelledA = 0;
    const idA = store.openRiskModal({
      title: "弹窗 A",
      rows: [],
      primaryLabel: "确认 A",
      onPrimary: () => {},
      onCancel: () => {
        cancelledA += 1;
      },
    });
    const idB = store.openRiskModal({
      title: "安全退出防呆 B",
      rows: [],
      primaryLabel: "退出",
      onPrimary: () => {},
    });
    expect(cancelledA).toBe(1);
    expect(idB).not.toBe(idA);
    store.closeRiskModalIf(idA);
    expect(useGuardStore.getState().riskModal?.id).toBe(idB);
    store.closeRiskModalIf(idB);
    expect(useGuardStore.getState().riskModal).toBeNull();
  });
});

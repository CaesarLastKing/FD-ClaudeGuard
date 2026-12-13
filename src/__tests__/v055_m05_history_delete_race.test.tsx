import { act, cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { DEFAULT_CONFIG, FALLBACK_PREFLIGHT, FALLBACK_SNAPSHOT, ipc } from "@/lib/ipc";
import { AccountAuditPage } from "@/pages/AccountAuditPage";
import { useGuardStore } from "@/stores/guardStore";
import type { AccountAuditReport, ArchivedAccountSummary } from "@/types/guard";

function createDeferred<T>() {
  let resolve!: (value: T | PromiseLike<T>) => void;
  let reject!: (reason?: unknown) => void;
  const promise = new Promise<T>((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

function buildArchiveItem(overrides: Partial<ArchivedAccountSummary> = {}): ArchivedAccountSummary {
  return {
    orgPrefix8: "aaaa1111",
    emailMasked: "histA***@example.com",
    plan: "Pro",
    merchantChannel: "Stripe",
    workspaceGeo: "US",
    exitCountry: "US",
    score: 80,
    scoreLevel: "safe",
    scoreLevelLabel: "低风险",
    scoreColorToken: "green",
    cloudVerified: true,
    verifyCount: 2,
    hasDangerIssue: false,
    pendingIssueCount: 0,
    personaKycStatus: "verified",
    hasMonitoringNotice: false,
    isBanned: false,
    portalHold: false,
    fiveHourPct: 12,
    sevenDayPct: 24,
    auditedAtMs: 1_760_000_000_000,
    hasFullReport: true,
    ...overrides,
  };
}

function buildMockReport(overrides: Partial<AccountAuditReport> = {}): AccountAuditReport {
  return {
    profileId: "default",
    auditedAtMs: 1_760_000_000_000,
    emailMasked: "curr1***@example.com",
    orgIdPrefix8: "curr1111",
    plan: "Pro",
    merchantChannel: "Stripe",
    subscriptionRenewLabel: "预计续费 2026-12-30",
    subscriptionRenewIsEstimated: true,
    workspaceGeo: "US",
    exitCountry: "US",
    exitColo: "SJC",
    exitIpPurity: "家宽",
    geoConsistency: "match",
    cloudVerified: true,
    cloudStale: false,
    verifyCount: 1,
    quota: {
      fiveHourPct: 20,
      sevenDayPct: 30,
      stampShort: "5h 20%",
      stampTooltip: "正常",
      softLocked: false,
      source: "official_probe",
    },
    scoreResult: {
      score: 70,
      maxScore: 100,
      level: "safe",
      levelLabel: "低风险",
      colorToken: "green",
      confidence: "high",
      confidenceLabel: "云端已验",
      disclaimer: "非官方黑盒分",
      deductions: [],
    },
    local: {
      profileId: "default",
      scannedAtMs: 1_760_000_000_000,
      claudeJson: { exists: false },
      credentials: { exists: false, scopes: [], mcpOauthProviders: [] },
      hygiene: {
        cliInstalled: false,
        settingsExists: false,
        privacyEnvFlags: {},
        privacyEnabledCount: 0,
        privacyMissingKeys: [],
        systemEnvEndpointConflicts: [],
        telemetryFileCount: 0,
        telemetryTotalBytes: 0,
        scheduledTasksCount: 0,
        activeScheduledTasksCount: 0,
        historicalScheduledTasksCount: 0,
        backupFileCount: 0,
        backupAccounts: [],
      },
      behavior: {
        projectsDirExists: false,
        filesScanned7d: 0,
        desktopSessionsFiles7d: 0,
        last5h: { assistantTurns: 0, sidechainTurns: 0, inputTokens: 0, outputTokens: 0, cacheReadTokens: 0 },
        last24h: { assistantTurns: 0, sidechainTurns: 0, inputTokens: 0, outputTokens: 0, cacheReadTokens: 0 },
        last7d: { assistantTurns: 0, sidechainTurns: 0, inputTokens: 0, outputTokens: 0, cacheReadTokens: 0 },
        subagentRatio24hPct: 0,
        activeHours24h: 0,
        overnightBotRhythmSuspected: false,
      },
      desktop: {
        discoveredDirs: ["Claude-Data"],
        scannedLogFiles: 1,
        orgIdPrefixes: ["curr1111"],
        accountBannedHits: 0,
        portalVerifyHits: 0,
        crossOrg404Hits: 0,
        oauth403Hits: 0,
        cookie403Hits: 0,
        cfShield403Hits: 0,
        rateLimit429Hits: 0,
        planChangedHits: 0,
        fiveHourSoftLockHits: 0,
        maxSideSessionsSeen: 0,
        highSideSessionHits: 0,
        mcpErrorHits: 0,
        mcpErrorStorm: false,
        disconnectHits: 0,
        recentSamples: [],
      },
      crossClientOrgMismatch: false,
      allObservedOrgPrefixes: ["curr1111"],
    },
    runtimeClashPort: 7890,
    runtimeProxyOk: true,
    runtimeBgProcs: 2,
    runtimeKillHoldActive: false,
    runtimeKillHoldSecs: 0,
    runtimeDisconnectGuardOk: true,
    runtimeDisconnectGaps: [],
    denoisedOauth403Count: 0,
    logFlowItems: [],
    pendingIssueCount: 0,
    hasDangerIssue: false,
    archivedAccounts: [],
    ...overrides,
  };
}

describe("M-05 账户审计删除历史档案竞态与慢查询失效", () => {
  beforeEach(() => {
    vi.restoreAllMocks();
    vi.spyOn(ipc, "listenQuotaUpdated").mockResolvedValue(() => {});
    useGuardStore.setState({
      initialized: true,
      activeTab: "audit",
      auditSubTab: "audit",
      accountAudit: null,
      accountAuditLoading: false,
      accountAuditError: null,
      preflight: FALLBACK_PREFLIGHT,
      snapshot: { ...FALLBACK_SNAPSHOT },
      config: { ...DEFAULT_CONFIG },
      toasts: [],
      riskModal: null,
      cleanModal: null,
    });
  });

  afterEach(() => {
    cleanup();
    vi.restoreAllMocks();
  });

  it("组合 1：删除等待期间切号/刷新当前报告，删除成功仅局部替换最新 archivedAccounts，绝不用旧闭包 R1 覆盖 R2", async () => {
    const archiveA = buildArchiveItem({ orgPrefix8: "aaaa1111", emailMasked: "histA***@example.com" });
    const archiveB = buildArchiveItem({ orgPrefix8: "bbbb2222", emailMasked: "histB***@example.com" });
    const reportR1 = buildMockReport({
      orgIdPrefix8: "curr1111",
      emailMasked: "curr1***@example.com",
      scoreResult: { ...buildMockReport().scoreResult, score: 70 },
      quota: { ...buildMockReport().quota, fiveHourPct: 20, stampShort: "5h 20%" },
      archivedAccounts: [archiveA, archiveB],
    });
    const reportR2 = buildMockReport({
      orgIdPrefix8: "curr2222",
      emailMasked: "curr2***@example.com",
      scoreResult: { ...buildMockReport().scoreResult, score: 95 },
      quota: { ...buildMockReport().quota, fiveHourPct: 5, stampShort: "5h 5%" },
      archivedAccounts: [archiveA, archiveB],
    });

    const delDeferred = createDeferred<ArchivedAccountSummary[]>();
    vi.spyOn(ipc, "deleteAccountAuditHistory").mockReturnValue(delDeferred.promise);

    useGuardStore.setState({ accountAudit: reportR1 });
    render(<AccountAuditPage />);

    // 点击删除档案 A 打开确认弹窗（此时闭包捕获的 report 为 R1）
    fireEvent.click(screen.getByTestId("btn-delete-history-aaaa1111"));
    const onPrimary = useGuardStore.getState().riskModal?.onPrimary;
    expect(onPrimary).toBeTypeOf("function");

    // 确认删除，IPC 进入等待；同时启动一个在途 refreshAccountAudit 验证删除不会打断并发刷新
    const refreshDeferred = createDeferred<AccountAuditReport>();
    vi.spyOn(ipc, "auditAccountLocal").mockReturnValue(refreshDeferred.promise);
    let inFlightRefresh!: Promise<void>;
    act(() => {
      inFlightRefresh = useGuardStore.getState().refreshAccountAudit(true);
    });

    let deletePromise!: Promise<void>;
    act(() => {
      deletePromise = Promise.resolve(onPrimary?.());
    });

    // 等待期间 store 已切号刷新为 R2（含并发刷新的新身份、额度、评分）
    act(() => {
      useGuardStore.setState({ accountAudit: reportR2 });
    });

    // 删除 IPC 完成返回剩余 [archiveB]
    await act(async () => {
      delDeferred.resolve([archiveB]);
      await deletePromise;
    });

    const latest = useGuardStore.getState();
    expect(latest.accountAudit?.orgIdPrefix8).toBe("curr2222");
    expect(latest.accountAudit?.emailMasked).toBe("curr2***@example.com");
    expect(latest.accountAudit?.scoreResult.score).toBe(95);
    expect(latest.accountAudit?.quota.fiveHourPct).toBe(5);
    expect(latest.accountAudit?.archivedAccounts?.map((a) => a.orgPrefix8)).toEqual(["bbbb2222"]);

    // 验证在途 refreshAccountAudit 未被 setAccountAudit 递增序号作废，返回后可正常落库
    const reportR3 = buildMockReport({ orgIdPrefix8: "curr3333", archivedAccounts: [archiveB] });
    await act(async () => {
      refreshDeferred.resolve(reportR3);
      await inFlightRefresh;
    });
    expect(useGuardStore.getState().accountAudit?.orgIdPrefix8).toBe("curr3333");
  });

  it("组合 2：同一档案慢查询晚于删除返回时被丢弃，且已查看态也能通过 ref 同步清理，绝不复活已删档案", async () => {
    const archiveA = buildArchiveItem({ orgPrefix8: "AAAA1111", emailMasked: "histA***@example.com" });
    const reportR1 = buildMockReport({
      orgIdPrefix8: "curr1111",
      emailMasked: "curr1***@example.com",
      archivedAccounts: [archiveA],
    });
    const historyReportA = buildMockReport({
      orgIdPrefix8: "AAAA1111",
      emailMasked: "histA-detail***@example.com",
      archivedAccounts: [],
    });

    const historyDeferred = createDeferred<AccountAuditReport | null>();
    vi.spyOn(ipc, "getAccountAuditHistoryReport").mockReturnValue(historyDeferred.promise);
    vi.spyOn(ipc, "deleteAccountAuditHistory").mockResolvedValue([]);

    useGuardStore.setState({ accountAudit: reportR1 });
    render(<AccountAuditPage />);

    // 先点击历史档案 A，慢查询在途
    fireEvent.click(screen.getByTestId("audit-history-card-AAAA1111"));

    // 随后点击删除档案 A（注意大小写混合或同 org）并确认删除成功
    fireEvent.click(screen.getByTestId("btn-delete-history-AAAA1111"));
    await act(async () => {
      await useGuardStore.getState().riskModal?.onPrimary();
    });

    // 稍后档案 A 的慢查询才返回，必须被丢弃
    await act(async () => {
      historyDeferred.resolve(historyReportA);
      await Promise.resolve();
    });

    // 详情区绝不复活展示已删档案 A，仍展示当前报告 R1
    expect(screen.queryByText(/histA-detail\*\*\*@example\.com/)).not.toBeInTheDocument();
    expect(screen.getAllByText(/curr1\*\*\*@example\.com/).length).toBeGreaterThanOrEqual(1);
    expect(useGuardStore.getState().accountAudit?.archivedAccounts).toEqual([]);
  });

  it("组合 2b：打开删除弹窗时未在看 A，弹窗期间切去查看 A 后点确认删除，仍能依据最新 ref 清空查看态", async () => {
    const archiveA = buildArchiveItem({ orgPrefix8: "aaaa1111", emailMasked: "histA***@example.com" });
    const reportR1 = buildMockReport({
      orgIdPrefix8: "curr1111",
      emailMasked: "curr1***@example.com",
      archivedAccounts: [archiveA],
    });
    const historyReportA = buildMockReport({
      orgIdPrefix8: "aaaa1111",
      emailMasked: "histA-detail***@example.com",
      archivedAccounts: [],
    });

    vi.spyOn(ipc, "getAccountAuditHistoryReport").mockResolvedValue(historyReportA);
    vi.spyOn(ipc, "deleteAccountAuditHistory").mockResolvedValue([]);

    useGuardStore.setState({ accountAudit: reportR1 });
    render(<AccountAuditPage />);

    // 打开删除弹窗时 viewingHistoryOrg 为 null
    fireEvent.click(screen.getByTestId("btn-delete-history-aaaa1111"));
    const staleOnPrimary = useGuardStore.getState().riskModal?.onPrimary;

    // 确认前点击查看档案 A，使 viewingHistoryOrg 变为 aaaa1111
    await act(async () => {
      fireEvent.click(screen.getByTestId("audit-history-card-aaaa1111"));
    });
    await waitFor(() => {
      expect(screen.getAllByText(/histA-detail\*\*\*@example\.com/).length).toBeGreaterThanOrEqual(1);
    });

    // 用最初弹窗回调执行删除，必须通过 ref 感知最新 viewingHistoryOrg 并退回 R1
    await act(async () => {
      await staleOnPrimary?.();
    });

    expect(screen.queryByText(/histA-detail\*\*\*@example\.com/)).not.toBeInTheDocument();
    expect(screen.getAllByText(/curr1\*\*\*@example\.com/).length).toBeGreaterThanOrEqual(1);
  });

  it("组合 3：查询档案 B 在途时删除档案 A，档案 B 正常展示；删除失败保持原列表与当前查看态不变", async () => {
    const archiveA = buildArchiveItem({ orgPrefix8: "aaaa1111", emailMasked: "histA***@example.com" });
    const archiveB = buildArchiveItem({ orgPrefix8: "bbbb2222", emailMasked: "histB***@example.com" });
    const reportR1 = buildMockReport({
      orgIdPrefix8: "curr1111",
      emailMasked: "curr1***@example.com",
      archivedAccounts: [archiveA, archiveB],
    });
    const historyReportB = buildMockReport({
      orgIdPrefix8: "bbbb2222",
      emailMasked: "histB-detail***@example.com",
      archivedAccounts: [],
    });

    const deferredB = createDeferred<AccountAuditReport | null>();
    vi.spyOn(ipc, "getAccountAuditHistoryReport").mockReturnValue(deferredB.promise);
    const deleteSpy = vi
      .spyOn(ipc, "deleteAccountAuditHistory")
      .mockResolvedValueOnce([archiveB])
      .mockRejectedValueOnce(new Error("disk busy"));

    useGuardStore.setState({ accountAudit: reportR1 });
    render(<AccountAuditPage />);

    // 1. 点击查询档案 B（在途），期间删除档案 A
    fireEvent.click(screen.getByTestId("audit-history-card-bbbb2222"));
    fireEvent.click(screen.getByTestId("btn-delete-history-aaaa1111"));
    await act(async () => {
      await useGuardStore.getState().riskModal?.onPrimary();
    });

    // 档案 B 查询稍后返回，应正常展示
    await act(async () => {
      deferredB.resolve(historyReportB);
      await Promise.resolve();
    });
    await waitFor(() => {
      expect(screen.getAllByText(/histB-detail\*\*\*@example\.com/).length).toBeGreaterThanOrEqual(1);
    });
    expect(useGuardStore.getState().accountAudit?.archivedAccounts?.map((a) => a.orgPrefix8)).toEqual(["bbbb2222"]);

    // 2. 删除正在查看的档案 B 失败时，原列表与档案 B 详情保持原状不变
    fireEvent.click(screen.getByTestId("btn-delete-history-bbbb2222"));
    await act(async () => {
      await useGuardStore.getState().riskModal?.onPrimary();
    });

    expect(deleteSpy).toHaveBeenCalledTimes(2);
    expect(screen.getAllByText(/histB-detail\*\*\*@example\.com/).length).toBeGreaterThanOrEqual(1);
    expect(useGuardStore.getState().accountAudit?.archivedAccounts?.map((a) => a.orgPrefix8)).toEqual(["bbbb2222"]);
    expect(useGuardStore.getState().toasts.some((t) => t.title === "删除历史记录失败")).toBe(true);
  });
});

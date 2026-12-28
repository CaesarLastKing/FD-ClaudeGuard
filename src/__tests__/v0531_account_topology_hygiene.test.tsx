import { describe, expect, it, vi } from "vitest";
import {
  buildHygieneAuditGroup,
  formatClearedPortalSubtext,
  formatHygieneEvidenceLine,
} from "@/components/accountAudit/HygieneEvidenceSummary";
import type { AccountAuditReport, TopologyEvidenceSummary } from "@/types/guard";

function makeBaseReport(overrides?: {
  hygieneState?: NonNullable<AccountAuditReport["topology"]>["hygieneState"];
  headline?: string;
  detail?: string;
  evidenceSummary?: TopologyEvidenceSummary | null;
  portalVerifyHits?: number;
  weakPersonaClueHits?: number;
  accountBannedHits?: number;
  crossOrg404Hits?: number;
  hasCliCleanupTarget?: boolean;
  cliStaleReasons?: string[];
  crossClientOrgMismatch?: boolean;
}): AccountAuditReport {
  return {
    profileId: "default",
    auditedAtMs: 1_798_365_600_000,
    emailMasked: "dem***01@example.test",
    orgIdPrefix8: "1b241955",
    plan: "Pro",
    merchantChannel: "Stripe",
    subscriptionRenewLabel: "",
    subscriptionRenewIsEstimated: false,
    workspaceGeo: "US",
    exitCountry: "US",
    exitColo: "SJC",
    geoConsistency: "match",
    cloudVerified: true,
    cloudStale: false,
    verifyCount: 1,
    cloudSnapshot: null,
    quota: {
      fiveHourPct: 5,
      sevenDayPct: 12,
      softLocked: false,
      source: "official_probe",
      sourceLabel: "云端核验",
      stampShort: "刚刚",
      stampTooltip: "刚刚",
    },
    scoreResult: {
      score: 100,
      maxScore: 100,
      level: "safe",
      levelLabel: "安全",
      colorToken: "green",
      confidence: "full_combined",
      confidenceLabel: "综合评估",
      disclaimer: "",
      deductions: [],
    },
    local: {
      profileId: "default",
      scannedAtMs: 1_798_365_600_000,
      claudeJson: {
        exists: true,
        emailMasked: "dem***01@example.test",
        orgUuidPrefix8: "1b241955",
        machineIdPrefix8: "11223344",
        userIdPrefix8: "55667788",
      },
      credentials: { exists: true, isExpired: false, scopes: [], mcpOauthProviders: [] },
      hygiene: {
        cliInstalled: true,
        settingsExists: true,
        privacyEnvFlags: {},
        privacyEnabledCount: 4,
        privacyMissingKeys: [],
        systemEnvEndpointConflicts: [],
        telemetryFileCount: 0,
        telemetryTotalBytes: 0,
        scheduledTasksCount: 0,
        backupFileCount: 0,
        backupAccounts: [],
      },
      behavior: {
        projectsDirExists: false,
        filesScanned7d: 0,
        last5h: { assistantTurns: 0, sidechainTurns: 0, inputTokens: 0, outputTokens: 0, cacheReadTokens: 0 },
        last24h: { assistantTurns: 0, sidechainTurns: 0, inputTokens: 0, outputTokens: 0, cacheReadTokens: 0 },
        last7d: { assistantTurns: 0, sidechainTurns: 0, inputTokens: 0, outputTokens: 0, cacheReadTokens: 0 },
        subagentRatio24hPct: 0,
        activeHours24h: 0,
        overnightBotRhythmSuspected: false,
      },
      desktop: {
        discoveredDirs: [],
        scannedLogFiles: 1,
        orgIdPrefixes: ["1b241955"],
        latestActiveOrgPrefix: "1b241955",
        accountBannedHits: overrides?.accountBannedHits ?? 0,
        portalVerifyHits: overrides?.portalVerifyHits ?? 0,
        weakPersonaClueHits: overrides?.weakPersonaClueHits ?? 0,
        crossOrg404Hits: overrides?.crossOrg404Hits ?? 0,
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
      crossClientOrgMismatch: overrides?.crossClientOrgMismatch ?? false,
      allObservedOrgPrefixes: ["1b241955"],
    },
    runtimeClashPort: 7897,
    runtimeProxyOk: true,
    runtimeBgProcs: 0,
    runtimeKillHoldActive: false,
    runtimeKillHoldSecs: 0,
    denoisedOauth403Count: 0,
    logFlowItems: [],
    pendingIssueCount: 0,
    hasDangerIssue: false,
    inNewAcctWindow: false,
    inPayWindow: false,
    inKyc72hWindow: false,
    primarySource: "cli_and_desktop",
    detectedAccounts: [
      {
        orgPrefix8: "1b241955",
        emailMasked: "dem***01@example.test",
        plan: "Pro",
        clientSource: "桌面端+CLI",
        displayLabel: "dem***01@example.test (Pro · 桌面端+CLI · 1b241955)",
        isPrimary: true,
      },
    ],
    topology: {
      hygieneState: overrides?.hygieneState ?? "clean_synced_single",
      headline: overrides?.headline ?? "桌面端与 CLI 同号一致",
      detail: overrides?.detail ?? "双端同号纯净",
      desktopStatus: "single",
      desktopAccounts: ["dem***01@example.test (Pro · 桌面端+CLI · 1b241955)"],
      cliStatus: overrides?.cliStaleReasons?.length ? "stale_or_polluted" : "active",
      cliAccount: "dem***01@example.test (Pro · 桌面端+CLI · 1b241955)",
      cliStaleReasons: overrides?.cliStaleReasons ?? [],
      sessionDirOrphans: [],
      hasCliCleanupTarget: overrides?.hasCliCleanupTarget ?? true,
      evidenceSummary: overrides?.evidenceSummary ?? null,
    },
  };
}

describe("v0.5.31 账户拓扑分项证据与零计数误点名修复回归", () => {
  it("C1：仅无归属环境封禁残留时显示「环境残留提醒」，不标高危污染、不诱导直接清双端", () => {
    const rep = makeBaseReport({
      hygieneState: "high_risk_ban_contamination",
      headline: "环境封禁残留预警：本机存在无归属历史封禁痕迹（未归属当前号）",
      evidenceSummary: {
        crossOrg404Hits: 0,
        logBanHits: 0,
        latchedExactBanOrgs: [],
        unattributedBanResidue: true,
        pendingPortalOrgs: [],
        clearedPortalOrgs: [],
        portalRawHits: 0,
        portalLatestAtMs: null,
        weakPersonaClueHits: 0,
        riskKind: "env_ban_residue",
        actionHint: "inspect_residue",
      },
    });
    const onOpenLogs = vi.fn();
    const grp = buildHygieneAuditGroup({
      report: rep,
      busyKey: null,
      isViewingHistory: false,
      onOpenCleanModal: vi.fn(),
      onCleanCliWithBackup: vi.fn(),
      onFocusCloudVerify: vi.fn(),
      onOpenLogs,
    });
    expect(grp.status).toBe("warn");
    expect(grp.statusText).toBe("环境残留提醒");
    expect(grp.metrics?.[0].btn?.primary).toBe(false);
    expect(grp.metrics?.[0].btn?.label).toContain("残留");
    expect(grp.readonlyMetrics?.[1].v).toContain("跨组织 404 0 · 日志封禁 0 · 身份验证 0 · 历史封禁缓存 0 · 环境残留 1");
    expect(grp.footerAction?.label).toContain("日志来源");
  });

  it("C3：同组织 Portal 已通过严格云端核验时，卡片恢复「双端一致」且顶部副文案与分项均标明已通过", () => {
    const rep = makeBaseReport({
      hygieneState: "clean_synced_single",
      portalVerifyHits: 1,
      evidenceSummary: {
        crossOrg404Hits: 0,
        logBanHits: 0,
        latchedExactBanOrgs: [],
        unattributedBanResidue: false,
        pendingPortalOrgs: [],
        clearedPortalOrgs: ["1b241955"],
        portalRawHits: 1,
        portalLatestAtMs: 1_797_760_800_000,
        weakPersonaClueHits: 0,
        riskKind: "none",
        actionHint: "none",
      },
    });
    const grp = buildHygieneAuditGroup({
      report: rep,
      busyKey: null,
      isViewingHistory: false,
      onOpenCleanModal: vi.fn(),
      onCleanCliWithBackup: vi.fn(),
      onFocusCloudVerify: vi.fn(),
    });
    expect(grp.status).toBe("ok");
    expect(grp.statusText).toBe("双端一致");
    expect(grp.readonlyMetrics?.[1].v).toContain("身份验证 1（已通过）");
    expect(grp.readonlyMetrics?.[1].boxState).toBe("");
    expect(formatClearedPortalSubtext(rep)).toBe("本地历史命中 1 次（云端核验已通过）");
  });

  it("C4：待复核身份验证时显示「待身份复核」，主按钮优先引导云端复核而非清双端", () => {
    const rep = makeBaseReport({
      hygieneState: "high_risk_ban_contamination",
      portalVerifyHits: 1,
      evidenceSummary: {
        crossOrg404Hits: 0,
        logBanHits: 0,
        latchedExactBanOrgs: [],
        unattributedBanResidue: false,
        pendingPortalOrgs: ["1b241955"],
        clearedPortalOrgs: [],
        portalRawHits: 1,
        portalLatestAtMs: 1_797_760_800_000,
        weakPersonaClueHits: 0,
        riskKind: "portal_pending",
        actionHint: "reverify_portal",
      },
    });
    const grp = buildHygieneAuditGroup({
      report: rep,
      busyKey: null,
      isViewingHistory: false,
      onOpenCleanModal: vi.fn(),
      onCleanCliWithBackup: vi.fn(),
      onFocusCloudVerify: vi.fn(),
    });
    expect(grp.status).toBe("warn");
    expect(grp.statusText).toBe("待身份复核");
    expect(grp.metrics?.[0].btn?.label).toContain("复核云端状态");
    expect(grp.metrics?.[0].btn?.primary).toBe(true);
    expect(grp.readonlyMetrics?.[1].v).toContain("身份验证 1（待复核");
    expect(formatClearedPortalSubtext(rep)).toBeNull();
  });

  it("C2 & 缺字段降级：精确封禁缓存仍为高危污染；缺失 evidenceSummary 时历史封禁缓存显「未知」", () => {
    const repBan = makeBaseReport({
      hygieneState: "high_risk_ban_contamination",
      evidenceSummary: {
        crossOrg404Hits: 0,
        logBanHits: 0,
        latchedExactBanOrgs: ["1b241955"],
        unattributedBanResidue: false,
        pendingPortalOrgs: [],
        clearedPortalOrgs: [],
        portalRawHits: 0,
        portalLatestAtMs: null,
        weakPersonaClueHits: 0,
        riskKind: "confirmed_ban_or_race",
        actionHint: "clean_both",
      },
    });
    const grpBan = buildHygieneAuditGroup({
      report: repBan,
      busyKey: null,
      isViewingHistory: false,
      onOpenCleanModal: vi.fn(),
      onCleanCliWithBackup: vi.fn(),
      onFocusCloudVerify: vi.fn(),
    });
    expect(grpBan.status).toBe("danger");
    expect(grpBan.statusText).toBe("高危污染");
    expect(grpBan.readonlyMetrics?.[1].v).toContain("历史封禁缓存 1");

    const repLegacy = makeBaseReport({ evidenceSummary: null, portalVerifyHits: 1 });
    const legacyLine = formatHygieneEvidenceLine(repLegacy.local, repLegacy.topology, 0, "none");
    expect(legacyLine.text).toContain("历史封禁缓存 未知");
    expect(legacyLine.text).toContain("身份验证 1（状态未知）");
  });

  it("P1-4：无归属待复核 Portal（pendingPortalOrgs 为空）不退化为裸数字且不误显已通过", () => {
    const rep = makeBaseReport({
      hygieneState: "high_risk_ban_contamination",
      portalVerifyHits: 1,
      evidenceSummary: {
        crossOrg404Hits: 0,
        logBanHits: 0,
        latchedExactBanOrgs: [],
        unattributedBanResidue: false,
        pendingPortalOrgs: [],
        unattributedPortalPending: true,
        clearedPortalOrgs: [],
        portalRawHits: 1,
        portalLatestAtMs: 1_797_760_800_000,
        weakPersonaClueHits: 0,
        riskKind: "portal_pending",
        actionHint: "reverify_portal",
      },
    });
    const grp = buildHygieneAuditGroup({
      report: rep,
      busyKey: null,
      isViewingHistory: false,
      onOpenCleanModal: vi.fn(),
      onCleanCliWithBackup: vi.fn(),
      onFocusCloudVerify: vi.fn(),
    });
    expect(grp.status).toBe("warn");
    expect(grp.statusText).toBe("待身份复核");
    expect(grp.readonlyMetrics?.[1].v).toContain("身份验证 1（待复核");
    expect(grp.readonlyMetrics?.[1].v).not.toMatch(/身份验证 1(?: ·|$)/);
    expect(grp.readonlyMetrics?.[1].boxState).toBe("is-warn");
    expect(formatClearedPortalSubtext(rep)).toBeNull();

    // 即使 clearedPortalOrgs 非空，存在无归属待复核时仍保留待复核与已通过双项且不返回已通过副文案
    const repWithCleared = makeBaseReport({
      hygieneState: "high_risk_ban_contamination",
      portalVerifyHits: 1,
      evidenceSummary: {
        crossOrg404Hits: 0,
        logBanHits: 0,
        latchedExactBanOrgs: [],
        unattributedBanResidue: false,
        pendingPortalOrgs: [],
        unattributedPortalPending: true,
        clearedPortalOrgs: ["1b241955"],
        portalRawHits: 1,
        portalLatestAtMs: 1_797_760_800_000,
        weakPersonaClueHits: 0,
        riskKind: "portal_pending",
        actionHint: "reverify_portal",
      },
    });
    const mixedLine = formatHygieneEvidenceLine(repWithCleared.local, repWithCleared.topology, 0, "none");
    expect(mixedLine.text).toContain("身份验证 1（待复核 · 已通过 1");
    expect(mixedLine.hasWarn).toBe(true);
    expect(mixedLine.hasHighlightBox).toBe(true);
    expect(formatClearedPortalSubtext(repWithCleared)).toBeNull();
  });

  it("P2-收口：unscopedLatchedBan 计入历史封禁缓存、复合 crossClientOrgMismatch 防 CLI 假绿、无归属待复核开启 allowReverify", () => {
    // 1) unscopedLatchedBan: true 应显示「历史封禁缓存 1」并触发高亮
    const repUnscopedBan = makeBaseReport({
      hygieneState: "high_risk_ban_contamination",
      evidenceSummary: {
        crossOrg404Hits: 0,
        logBanHits: 0,
        latchedExactBanOrgs: [],
        unscopedLatchedBan: true,
        unattributedBanResidue: false,
        pendingPortalOrgs: [],
        unattributedPortalPending: false,
        clearedPortalOrgs: [],
        portalRawHits: 0,
        portalLatestAtMs: null,
        weakPersonaClueHits: 0,
        riskKind: "confirmed_ban_or_race",
        actionHint: "clean_both",
      },
    });
    const unscopedLine = formatHygieneEvidenceLine(repUnscopedBan.local, repUnscopedBan.topology, 0, "confirmed_ban_or_race");
    expect(unscopedLine.text).toContain("历史封禁缓存 1");
    expect(unscopedLine.hasWarn).toBe(true);
    expect(unscopedLine.hasHighlightBox).toBe(true);

    const synced = buildHygieneAuditGroup({
      report: makeBaseReport({ hygieneState: "clean_synced_single", crossClientOrgMismatch: true }),
      busyKey: null, isViewingHistory: false, onOpenCleanModal: vi.fn(),
      onCleanCliWithBackup: vi.fn(), onFocusCloudVerify: vi.fn(),
    });
    expect(synced.metrics?.[1].cls).toBe("ok");

    // 2) 复合 crossClientOrgMismatch 与 env_ban_residue / portal_pending 并存时，CLI 侧标 warn 不假绿 ok
    for (const riskKind of ["env_ban_residue", "portal_pending"] as const) {
      const repMix = makeBaseReport({
        hygieneState: "high_risk_ban_contamination",
        crossClientOrgMismatch: true,
        evidenceSummary: {
          crossOrg404Hits: 0,
          logBanHits: 0,
          latchedExactBanOrgs: [],
          unscopedLatchedBan: false,
          unattributedBanResidue: riskKind === "env_ban_residue",
          pendingPortalOrgs: riskKind === "portal_pending" ? ["1b241955"] : [],
          unattributedPortalPending: false,
          clearedPortalOrgs: [],
          portalRawHits: riskKind === "portal_pending" ? 1 : 0,
          portalLatestAtMs: null,
          weakPersonaClueHits: 0,
          riskKind,
          actionHint: riskKind === "env_ban_residue" ? "inspect_residue" : "reverify_portal",
        },
      });
      const grpMix = buildHygieneAuditGroup({
        report: repMix,
        busyKey: null,
        isViewingHistory: false,
        onOpenCleanModal: vi.fn(),
        onCleanCliWithBackup: vi.fn(),
        onFocusCloudVerify: vi.fn(),
      });
      expect(grpMix.metrics?.[1].cls).toBe("warn");
      expect(grpMix.metrics?.[1].boxState).toBe("is-warn");
    }

    // 3) confirmed_ban_or_race + unattributedPortalPending（pendingPortalOrgs 为空）开启 allowReverify
    const repBanWithUnattributedPortal = makeBaseReport({
      hygieneState: "high_risk_ban_contamination",
      portalVerifyHits: 1,
      evidenceSummary: {
        crossOrg404Hits: 0,
        logBanHits: 1,
        latchedExactBanOrgs: [],
        unscopedLatchedBan: false,
        unattributedBanResidue: false,
        pendingPortalOrgs: [],
        unattributedPortalPending: true,
        clearedPortalOrgs: [],
        portalRawHits: 1,
        portalLatestAtMs: 1_797_760_800_000,
        weakPersonaClueHits: 0,
        riskKind: "confirmed_ban_or_race",
        actionHint: "clean_both",
      },
    });
    const grpLive = buildHygieneAuditGroup({
      report: repBanWithUnattributedPortal,
      busyKey: null,
      isViewingHistory: false,
      onOpenCleanModal: vi.fn(),
      onCleanCliWithBackup: vi.fn(),
      onFocusCloudVerify: vi.fn(),
    });
    expect(grpLive.allowReverify).toBe(true);

    const grpHistory = buildHygieneAuditGroup({
      report: repBanWithUnattributedPortal,
      busyKey: null,
      isViewingHistory: true,
      onOpenCleanModal: vi.fn(),
      onCleanCliWithBackup: vi.fn(),
      onFocusCloudVerify: vi.fn(),
    });
    expect(grpHistory.allowReverify).toBe(false);
  });

  it("纯云端 cloudPortalHold (portalRawHits=0) 标明云端挂起且不虚报本地拦截", () => {
    const rep = makeBaseReport({
      hygieneState: "high_risk_ban_contamination",
      headline: "身份验证待复核：云端核验触发 Portal 挂起（1b241955），请先完成官方身份验证后再重验云端",
      detail: "云端核验结果显示当前账号触发官方 Portal 挂起（本地日志无拦截记录）",
      portalVerifyHits: 0,
      evidenceSummary: {
        crossOrg404Hits: 0,
        logBanHits: 0,
        latchedExactBanOrgs: [],
        cloudPortalHold: true,
        unattributedBanResidue: false,
        pendingPortalOrgs: ["1b241955"],
        clearedPortalOrgs: [],
        portalRawHits: 0,
        portalLatestAtMs: null,
        weakPersonaClueHits: 0,
        riskKind: "portal_pending",
        actionHint: "reverify_portal",
      },
    });
    const grp = buildHygieneAuditGroup({
      report: rep,
      busyKey: null,
      isViewingHistory: false,
      onOpenCleanModal: vi.fn(),
      onCleanCliWithBackup: vi.fn(),
      onFocusCloudVerify: vi.fn(),
    });
    expect(grp.status).toBe("warn");
    const onOpenCleanModal = vi.fn();
    const options = { report: rep, busyKey: null, onOpenCleanModal, onCleanCliWithBackup: vi.fn(), onFocusCloudVerify: vi.fn() };
    const history = buildHygieneAuditGroup({ ...options, isViewingHistory: true });
    expect(history.footerAction).toBeUndefined();
    expect(onOpenCleanModal).not.toHaveBeenCalled();
    buildHygieneAuditGroup({ ...options, isViewingHistory: false }).footerAction?.onClick();
    expect(onOpenCleanModal).toHaveBeenCalledTimes(1);
    expect(grp.metrics?.[0].v).toContain("云端核验触发 Portal 挂起");
    expect(grp.readonlyMetrics?.[1].v).toContain("身份验证 云端挂起（待完成验证）");
  });
});

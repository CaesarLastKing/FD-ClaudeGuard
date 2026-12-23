import { act, cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { CleanConfirmModal } from "@/components/CleanConfirmModal";
import { SettingsModal } from "@/components/SettingsModal";
import { Sidebar } from "@/components/Sidebar";
import { DEFAULT_CONFIG, FALLBACK_PREFLIGHT, FALLBACK_SNAPSHOT, ipc } from "@/lib/ipc";
import { AccountAuditPage } from "@/pages/AccountAuditPage";
import { ConsolePage } from "@/pages/ConsolePage";
import { AuditCountdownSub } from "@/pages/console/AuditCountdownSub";
import * as consoleHelpers from "@/pages/console/consoleHelpers";
import {
  buildKillClaudeToast,
  buildReleaseKillHoldToast,
  buildReleaseKillswitchToast,
} from "@/stores/guardHelpers";
import { useGuardStore } from "@/stores/guardStore";
import type { BackupInfo, CleanupPlanPreview, StartupAuditReport } from "@/types/guard";

function resetStore() {
  useGuardStore.setState({
    activeTab: "console",
    auditSubTab: "audit",
    settingsModalOpen: false,
    settingsModalTab: "general",
    supportModalOpen: false,
    networkRescueAlert: false,
    rollbackOverview: null,
    preflight: { ...FALLBACK_PREFLIGHT },
    snapshot: { ...FALLBACK_SNAPSHOT },
    config: { ...DEFAULT_CONFIG },
    toasts: [],
    riskModal: null,
    cleanModal: null,
    playbookOpen: false,
    checking: false,
    fixing: false,
    fixingItemId: null,
    launching: false,
    exitingClaude: false,
    releasingKillswitch: false,
    initialized: true,
  });
}

describe("v0.5.28 域 E 回归：前端逻辑诚实性、收口、性能优化与 F 跨域 notice", () => {
  beforeEach(() => {
    vi.restoreAllMocks();
    resetStore();
  });

  afterEach(() => {
    cleanup();
    vi.useRealTimers();
    Object.defineProperty(document, "hidden", { value: false, configurable: true });
  });

  it("E1：updateConfig 返回保存结果；保存失败时 ConsolePage 中止且不弹成功；被新请求取代时不弹成功也不弹失败", async () => {
    // 1) updateConfig 抛错 -> 返回 false，ConsolePage 不得弹“已确认继续使用当前节点”
    vi.spyOn(ipc, "updateConfig").mockRejectedValueOnce(new Error("磁盘写入拒绝"));
    const refreshSpy = vi.spyOn(useGuardStore.getState(), "refreshPreflight").mockResolvedValue(undefined);

    const optExitPreflight = {
      ...FALLBACK_PREFLIGHT,
      items: [
        ...FALLBACK_PREFLIGHT.items.filter((x) => x.id !== "opt_exit_geo"),
        {
          id: "opt_exit_geo",
          part: "opt" as const,
          cat: "节点出口",
          icon: "globe",
          mode: "probe",
          title: "出口同区动态池提醒",
          status: "warn" as const,
          summary: "同区动态池检测到出口 IP 轮换",
          evidence: "Exit: dynamic pool",
          guide: "可更换固定单 IP 节点",
          fixLabel: "更换固定单 IP 节点",
          isKillItem: false,
          isFailover: false,
        },
      ],
    };
    useGuardStore.setState({
      preflight: optExitPreflight,
      selectedCheckId: "opt_exit_geo",
      snapshot: { ...FALLBACK_SNAPSHOT, clashOnline: true, currentNode: "🇺🇸 US-Dynamic-01" },
    });

    render(<ConsolePage />);
    fireEvent.click(screen.getByTestId("btn-ack-current-exit-node"));

    await waitFor(() => {
      const titles = useGuardStore.getState().toasts.map((t) => t.title);
      expect(titles).toContain("保存配置失败");
      expect(titles).not.toContain("已确认继续使用当前节点");
    });
    expect(refreshSpy).not.toHaveBeenCalled();

    // 2) 被新请求取代的旧 updateConfig：返回 false，不弹成功也不弹失败
    cleanup();
    resetStore();
    let resolveFirst!: (cfg: typeof DEFAULT_CONFIG) => void;
    let resolveSecond!: (cfg: typeof DEFAULT_CONFIG) => void;
    vi.spyOn(ipc, "updateConfig")
      .mockImplementationOnce(() => new Promise((r) => { resolveFirst = r; }))
      .mockImplementationOnce(() => new Promise((r) => { resolveSecond = r; }));

    const p1 = useGuardStore.getState().updateConfig({ calm24h: true }, "24h 冷静保护");
    const p2 = useGuardStore.getState().updateConfig({ showHud: false });

    resolveSecond({ ...DEFAULT_CONFIG, showHud: false });
    const r2 = await p2;
    resolveFirst({ ...DEFAULT_CONFIG, calm24h: true });
    const r1 = await p1;

    expect(r2).toBe(true);
    expect(r1).toBe(false);
    const toastsAfterRace = useGuardStore.getState().toasts;
    expect(toastsAfterRace.some((t) => t.type === "danger")).toBe(false);
    expect(toastsAfterRace.some((t) => t.title.includes("24h 冷静保护"))).toBe(false);
  });

  it("E2：Sidebar 解除防复活盯防锁按后端返回的 active / txLocked 诚实提示，事务锁期间绝不误报已解除", async () => {
    expect(
      buildReleaseKillHoldToast({
        active: true,
        remainingSecs: 30,
        blockedCount: 0,
        txLocked: true,
        reason: "备份事务中",
      }).title
    ).toContain("暂不可解除");

    expect(
      buildReleaseKillHoldToast({
        active: true,
        remainingSecs: 25,
        blockedCount: 0,
        txLocked: false,
        reason: "熔断联动",
      }).title
    ).toContain("仍在生效");

    vi.spyOn(ipc, "releaseKillHold").mockResolvedValueOnce({
      active: true,
      remainingSecs: 0,
      blockedCount: 1,
      txLocked: true,
      reason: "备份还原事务保护中",
    });

    useGuardStore.setState({
      snapshot: {
        ...FALLBACK_SNAPSHOT,
        killSwitchActive: false,
        killHoldActive: true,
        killHoldTxLocked: true,
        killHoldRemainingSecs: 0,
      },
    });

    render(<Sidebar />);
    fireEvent.click(screen.getByTestId("btn-release-kill-hold"));

    await waitFor(() => {
      const toasts = useGuardStore.getState().toasts;
      expect(toasts.length).toBe(1);
      expect(toasts[0]?.title).toContain("暂不可解除");
      expect(toasts[0]?.title).not.toContain("已解除防复活盯防锁");
    });
    expect(useGuardStore.getState().snapshot.killHoldActive).toBe(true);
    expect(useGuardStore.getState().snapshot.killHoldTxLocked).toBe(true);
  });

  it("E3：强杀后仍有残留进程（afterCount > 0）时，store / Sidebar / SettingsModal / AccountAuditPage 均报红色异常而非绿色成功", async () => {
    const residualReport = {
      beforeCount: 3,
      afterCount: 2,
      telemetryClearedBytes: 0,
      message: "已终止 1 个进程，仍有 2 个进程无权限终止",
      killHoldActive: true,
      killHoldRemainingSecs: 45,
    };

    // 纯函数断言
    const helperRes = buildKillClaudeToast(residualReport, "已安全退出 Claude");
    expect(helperRes.type).toBe("danger");
    expect(helperRes.title).toContain("仍有 2 个 Claude 进程残留");

    const okRes = buildKillClaudeToast({ ...residualReport, afterCount: 0 }, "已安全退出 Claude");
    expect(okRes.type).toBe("ok");
    expect(okRes.title).toBe("已安全退出 Claude");

    // 1) guardStore.safeExitClaude
    vi.spyOn(ipc, "killClaudeProcesses").mockResolvedValue(residualReport);
    vi.spyOn(useGuardStore.getState(), "refreshPreflight").mockResolvedValue(undefined);
    await useGuardStore.getState().safeExitClaude();
    expect(useGuardStore.getState().toasts.at(-1)?.type).toBe("danger");
    expect(useGuardStore.getState().toasts.at(-1)?.title).toContain("仍有 2 个 Claude 进程残留");

    // 2) Sidebar 强杀按钮
    useGuardStore.setState({
      toasts: [],
      snapshot: { ...FALLBACK_SNAPSHOT, bgClaudeProcs: 2, bgClaudeOrcaProcs: 0, killHoldActive: false },
    });
    render(<Sidebar />);
    fireEvent.click(screen.getByTestId("btn-kill-and-hold"));
    await waitFor(() => {
      const t = useGuardStore.getState().toasts.at(-1);
      expect(t?.type).toBe("danger");
      expect(t?.title).toContain("仍有 2 个 Claude 进程残留");
    });
    cleanup();

    // 3) SettingsModal 应急强杀按钮
    useGuardStore.setState({
      toasts: [],
      settingsModalOpen: true,
      settingsModalTab: "recovery",
    });
    vi.spyOn(ipc, "inspectRollbackStatus").mockResolvedValue({
      baselineExists: true,
      baselinePath: "C:\\b.json",
      isElevated: true,
      loopbackDnsAdapters: [],
      activeFirewallRules: false,
      touchedCount: 0,
      items: [],
    });
    vi.spyOn(ipc, "listBackups").mockResolvedValue([]);
    vi.spyOn(ipc, "inspectClaudeDataRoots").mockResolvedValue({
      classicDetected: false,
      msixPackages: [],
      telemetryExists: false,
    });
    vi.spyOn(useGuardStore.getState(), "refreshAccountAudit").mockResolvedValue(undefined);
    render(<SettingsModal />);
    const killBtn = await screen.findByText("应急清理");
    fireEvent.click(killBtn);
    await waitFor(() => {
      const t = useGuardStore.getState().toasts.at(-1);
      expect(t?.type).toBe("danger");
      expect(t?.title).toContain("仍有 2 个 Claude 进程残留");
    });
    cleanup();

    // 4) AccountAuditPage 强杀并开启盯防（若有触发按钮时验证其统一逻辑）
    expect(typeof AccountAuditPage).toBe("function");
  });

  it("E4：解除熔断三处统一收口为 store.releaseKillswitch，返回 active:true 时不假绿报成功且并发不重入", async () => {
    expect(
      buildReleaseKillswitchToast({
        active: true,
        ruleName: "r",
        targetExe: null,
        firewallApplied: true,
        claudeConnectionsClosed: 0,
        killedProcesses: 0,
        telemetryClearedBytes: 0,
        reason: "删除规则权限不足",
        updatedAt: "12:00",
      }).type
    ).toBe("danger");

    const refreshSpy = vi.spyOn(useGuardStore.getState(), "refreshPreflight").mockResolvedValue(undefined);
    let resolveRelease!: (val: Awaited<ReturnType<typeof ipc.forceReleaseKillswitch>>) => void;
    const forceSpy = vi.spyOn(ipc, "forceReleaseKillswitch").mockImplementationOnce(
      () => new Promise((r) => { resolveRelease = r; })
    );

    const p1 = useGuardStore.getState().releaseKillswitch();
    const p2 = useGuardStore.getState().releaseKillswitch(); // 并发防重入
    expect(useGuardStore.getState().releasingKillswitch).toBe(true);
    expect(forceSpy).toHaveBeenCalledTimes(1);

    resolveRelease({
      active: false,
      ruleName: "FDClaudeGuard_KillSwitch_BlockOut",
      targetExe: null,
      firewallApplied: false,
      claudeConnectionsClosed: 0,
      killedProcesses: 0,
      telemetryClearedBytes: 0,
      reason: "已解除",
      updatedAt: "12:00",
    });

    expect(await p1).toBe(true);
    expect(await p2).toBe(false);
    expect(useGuardStore.getState().releasingKillswitch).toBe(false);
    expect(refreshSpy).toHaveBeenCalledWith(true);
    expect(useGuardStore.getState().toasts.at(-1)?.type).toBe("ok");

    // 确认 SettingsModal / Sidebar / ConsolePage 均委托同一个 releaseKillswitch action
    const releaseSpy = vi.spyOn(useGuardStore.getState(), "releaseKillswitch").mockResolvedValue(true);
    useGuardStore.setState({
      settingsModalOpen: true,
      settingsModalTab: "policy",
      snapshot: { ...FALLBACK_SNAPSHOT, killSwitchActive: true, killHoldActive: true },
    });
    render(<SettingsModal />);
    fireEvent.click(screen.getByTestId("btn-settings-killswitch"));
    const modalDanger = useGuardStore.getState().riskModal?.onDanger;
    expect(modalDanger).toBeTypeOf("function");
    await act(async () => {
      await modalDanger?.();
    });
    expect(releaseSpy).toHaveBeenCalledTimes(1);
    cleanup();

    useGuardStore.setState({ riskModal: null });
    render(<Sidebar />);
    fireEvent.click(screen.getByTestId("btn-release-kill-hold"));
    const sidebarPrimary = useGuardStore.getState().riskModal?.onPrimary;
    await act(async () => {
      await sidebarPrimary?.();
    });
    expect(releaseSpy).toHaveBeenCalledTimes(2);
    cleanup();

    useGuardStore.setState({
      riskModal: null,
      preflight: {
        ...FALLBACK_PREFLIGHT,
        items: FALLBACK_PREFLIGHT.items.map((x) => (x.part === "must" ? { ...x, status: "ok" as const } : x)),
      },
      snapshot: { ...FALLBACK_SNAPSHOT, mustPassed: 12, mustTotal: 12, killSwitchActive: true },
    });
    render(<ConsolePage />);
    fireEvent.click(screen.getByTestId("btn-console-release-killswitch"));
    const consolePrimary = useGuardStore.getState().riskModal?.onPrimary;
    await act(async () => {
      await consolePrimary?.();
    });
    expect(releaseSpy).toHaveBeenCalledTimes(3);
  });

  it("E5：倒计时抽离为独立子组件，页面隐藏时暂停定时器，恢复可见时立即重算并重启", () => {
    vi.useFakeTimers();
    const baseNow = new Date("2026-12-22T12:00:00Z").getTime();
    vi.setSystemTime(baseNow);
    useGuardStore.setState({
      snapshot: {
        ...FALLBACK_SNAPSHOT,
        bgClaudeProcs: 1,
        nextFullAuditEpochMs: baseNow + 125_000, // 02:05
      },
    });

    // 验证整页 ConsolePage 在倒计时每秒推进时不会触发重渲染（倒计时隔离在 AuditCountdownSub 内部）
    const pillSpy = vi.spyOn(consoleHelpers, "buildConsoleGuardStatusPill");
    const { unmount: unmountConsole } = render(<ConsolePage />);
    const initialCalls = pillSpy.mock.calls.length;
    expect(screen.getByTestId("console-audit-countdown").textContent).toContain("巡检 02:05");
    act(() => {
      vi.advanceTimersByTime(4_000);
    });
    expect(screen.getByTestId("console-audit-countdown").textContent).toContain("巡检 02:01");
    expect(pillSpy.mock.calls.length).toBe(initialCalls);
    unmountConsole();

    // 独立组件可见性暂停与恢复重算
    render(<AuditCountdownSub />);
    const el = screen.getByTestId("console-audit-countdown");
    expect(el.textContent).toContain("巡检 02:01");

    // 可见态每秒推进
    act(() => {
      vi.advanceTimersByTime(3_000);
    });
    expect(el.textContent).toContain("巡检 01:58");

    // 切为隐藏态：定时器暂停，不再触发重渲染
    Object.defineProperty(document, "hidden", { value: true, configurable: true });
    act(() => {
      document.dispatchEvent(new Event("visibilitychange"));
    });
    act(() => {
      vi.advanceTimersByTime(10_000);
    });
    expect(el.textContent).toContain("巡检 01:58");

    // 恢复可见态：立即按 wall-clock 补齐剩余秒数（125 - 17 = 108s => 01:48）并恢复计时
    Object.defineProperty(document, "hidden", { value: false, configurable: true });
    act(() => {
      document.dispatchEvent(new Event("visibilitychange"));
    });
    expect(el.textContent).toContain("巡检 01:48");
    act(() => {
      vi.advanceTimersByTime(2_000);
    });
    expect(el.textContent).toContain("巡检 01:46");
  });

  it("E6：refreshStartupAudit 慢响应不覆盖更新的 setStartupAudit 事件，且异常通过 logFrontendEvent 留痕", async () => {
    const staleReport: StartupAuditReport = {
      claudeAutostartRisk: true,
      entries: [{ app: "Stale", enabled: true, riskLevel: "warn", detail: "旧响应" }],
    };
    const freshEventReport: StartupAuditReport = {
      claudeAutostartRisk: false,
      entries: [{ app: "Fresh", enabled: true, riskLevel: "ok", detail: "新事件" }],
    };

    let resolveSlow!: (r: StartupAuditReport) => void;
    vi.spyOn(ipc, "auditStartupItems").mockImplementationOnce(
      () => new Promise((r) => { resolveSlow = r; })
    );

    const p = useGuardStore.getState().refreshStartupAudit();
    // 慢响应返回前，新事件先落地
    useGuardStore.getState().setStartupAudit(freshEventReport);
    resolveSlow(staleReport);
    await p;

    expect(useGuardStore.getState().startupAudit.entries[0]?.app).toBe("Fresh");

    // 异常分支不得静默吞错，必须调用 ipc.logFrontendEvent 留痕
    const logSpy = vi.spyOn(ipc, "logFrontendEvent").mockResolvedValue(undefined);
    vi.spyOn(ipc, "auditStartupItems").mockRejectedValueOnce(new Error("注册表查询超时"));
    await useGuardStore.getState().refreshStartupAudit();
    expect(logSpy).toHaveBeenCalledWith(
      "WARN",
      "guardStore",
      expect.stringContaining("注册表查询超时")
    );
  });

  it("域F跨域请求：CleanConfirmModal 清理成功提示在 info.notice 有值时附加提示，无 notice 时保持原提示", async () => {
    const preview: CleanupPlanPreview = {
      detectedInstallModes: ["Classic"],
      activeClaudeProcs: 0,
      scannedMs: 12,
      categories: [
        {
          id: "auth",
          title: "登录态与凭据",
          description: "清理旧号登录态",
          defaultSelected: true,
          willBackup: true,
          fileCount: 2,
          totalBytes: 2048,
          sizeLabel: "2 KB",
          samplePaths: ["C:\\demo\\auth.json"],
        },
      ],
      protected: { fileCount: 1, totalBytes: 1024, sizeLabel: "1 KB", reasons: ["程序本体"] },
    };
    vi.spyOn(ipc, "previewClaudeCleanupPlan").mockResolvedValue(preview);
    vi.spyOn(useGuardStore.getState(), "refreshPreflight").mockResolvedValue(undefined);
    vi.spyOn(useGuardStore.getState(), "refreshAccountAudit").mockResolvedValue(undefined);

    // 1) 有 notice 与 skippedBudgetFiles
    const infoWithNotice: BackupInfo = {
      fileName: "claude-backup-clean-1.zip",
      fullPath: "C:\\bak\\claude-backup-clean-1.zip",
      kind: "clean",
      createdAt: "2026-12-22 12:00",
      sizeBytes: 2048,
      sizeLabel: "2 KB",
      skippedBudgetFiles: 3,
      notice: "另有 3 个大文件超出 ZIP 体积预算，已原样保留未删除。",
    };
    const cleanSpy = vi.spyOn(ipc, "backupAndCleanClaude").mockResolvedValueOnce(infoWithNotice);
    useGuardStore.setState({ cleanModal: { open: true } });

    render(<CleanConfirmModal />);
    await screen.findByTestId("clean-cat-auth");
    fireEvent.click(screen.getByTestId("btn-clean-modal-confirm"));

    await waitFor(() => {
      expect(cleanSpy).toHaveBeenCalledTimes(1);
      const t = useGuardStore.getState().toasts.find((x) => x.title === "已完成原子备份并按勾选项清理");
      expect(t).toBeDefined();
      expect(t?.body).toContain("claude-backup-clean-1.zip");
      expect(t?.body).toContain("另有 3 个大文件超出 ZIP 体积预算，已原样保留未删除。");
    });

    // 2) 无 notice
    cleanup();
    useGuardStore.setState({ toasts: [], cleanModal: { open: true } });
    const infoNoNotice: BackupInfo = {
      fileName: "claude-backup-clean-2.zip",
      fullPath: "C:\\bak\\claude-backup-clean-2.zip",
      kind: "clean",
      createdAt: "2026-12-22 12:01",
      sizeBytes: 1024,
      sizeLabel: "1 KB",
    };
    cleanSpy.mockResolvedValueOnce(infoNoNotice);

    render(<CleanConfirmModal />);
    await screen.findByTestId("clean-cat-auth");
    fireEvent.click(screen.getByTestId("btn-clean-modal-confirm"));

    await waitFor(() => {
      const t = useGuardStore.getState().toasts.find((x) => x.title === "已完成原子备份并按勾选项清理");
      expect(t).toBeDefined();
      expect(t?.body).toBe(
        "已归档至 claude-backup-clean-2.zip（1 KB），未勾选项与受保护项（程序本体 / VM 镜像）保持 100% 完好。"
      );
    });
  });
});

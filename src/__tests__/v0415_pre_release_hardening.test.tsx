import fs from "node:fs";
import path from "node:path";
import { act, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import App from "@/App";
import { HudCard } from "@/components/HudCard";
import { DEFAULT_CONFIG, FALLBACK_PREFLIGHT, FALLBACK_SNAPSHOT, ipc } from "@/lib/ipc";
import { OFFICIAL_ANTHROPIC_STATUS_URL } from "@/lib/protocol";
import { useGuardStore } from "@/stores/guardStore";
import type { AccountAuditReport, RollbackOverview } from "@/types/guard";

describe("v0.4.15 上线前红队深度排查核心回归（P0 / P1 全闭环）", () => {
  beforeEach(() => {
    vi.restoreAllMocks();
    useGuardStore.setState({
      activeTab: "console",
      nodesSubTab: "quality",
      auditSubTab: "audit",
      settingsModalOpen: false,
      settingsModalTab: "general",
      supportModalOpen: false,
      networkRescueAlert: false,
      rollbackOverview: null,
      updateInfo: null,
      updateChecking: false,
      updateError: null,
      accountAudit: null,
      accountAuditLoading: false,
      accountAuditError: null,
      preflight: FALLBACK_PREFLIGHT,
      snapshot: { ...FALLBACK_SNAPSHOT },
      config: { ...DEFAULT_CONFIG },
      toasts: [],
      riskModal: null,
      cleanModal: null,
      playbookOpen: false,
      initialized: true,
    });
  });

  it("P0-11：并发 refreshAccountAudit 期间收到 patchAccountQuota 绝不锁死 accountAuditLoading", async () => {
    const baseReport = await ipc.auditAccountLocal();
    useGuardStore.setState({ accountAudit: baseReport });

    let resolveAudit!: (rep: AccountAuditReport) => void;
    const pending = new Promise<AccountAuditReport>((res) => {
      resolveAudit = res;
    });
    vi.spyOn(ipc, "auditAccountLocal").mockReturnValueOnce(pending);
    const refreshPromise = useGuardStore.getState().refreshAccountAudit(true);
    expect(useGuardStore.getState().accountAuditLoading).toBe(true);

    // 模拟后台 20s guard://quota-updated 事件中途到达
    useGuardStore.getState().patchAccountQuota({
      ...baseReport.quota,
      fiveHourPct: 37,
      stampShort: "5H 37%",
    });
    expect(useGuardStore.getState().accountAudit?.quota.fiveHourPct).toBe(37);

    // 原 refreshAccountAudit 返回后必须正常落地并复位 loading=false
    resolveAudit(baseReport);
    await refreshPromise;
    expect(useGuardStore.getState().accountAuditLoading).toBe(false);
  });

  it("P0-09：控制台「Claude官网异常 ↗」点击调用官方状态页且失败时友好弹 Toast", async () => {
    const openSpy = vi
      .spyOn(ipc, "openExternalUrl")
      .mockRejectedValueOnce(new Error("模拟拒绝"));
    useGuardStore.setState({
      snapshot: {
        ...FALLBACK_SNAPSHOT,
        anthropicStatusIndicator: "major",
        anthropicStatusDesc: "Partial System Outage",
      },
    });

    render(<App />);
    const pill = screen.getByTestId("console-official-outage-pill");
    fireEvent.click(pill);
    await waitFor(() => expect(openSpy).toHaveBeenCalledWith(OFFICIAL_ANTHROPIC_STATUS_URL));
    await waitFor(() =>
      expect(useGuardStore.getState().toasts.some((t) => t.title === "打开官方状态页失败")).toBe(true)
    );
  });

  it("P1-20 & P1-21：版本更新未查时不假绿报「已是最新」，自动上传日志开关 Toast 不重复拼接", async () => {
    vi.spyOn(ipc, "updateConfig").mockImplementation(async (patch) => ({
      ...DEFAULT_CONFIG,
      ...patch,
    }));
    vi.spyOn(ipc, "inspectClaudeDesktopInstall").mockResolvedValue({
      installed: true,
      version: "v0.10.28",
      installKind: "msix",
      exePath: null,
    });
    vi.spyOn(ipc, "checkAppUpdate").mockResolvedValue({
      currentVersion: "0.4.14",
      latestVersion: null,
      available: false,
      notes: null,
      publishedAt: null,
      viaProxy: false,
      message: "ok",
    });

    // 1. 检查中态与未检查空态均绝不假绿显示「已是最新」
    useGuardStore.setState({
      settingsModalOpen: true,
      settingsModalTab: "update",
      updateInfo: null,
      updateChecking: true,
      updateError: null,
    });
    render(<App />);
    const updaterCard = screen.getByTestId("settings-updater-card");
    expect(updaterCard).toHaveTextContent("检查中...");
    expect(updaterCard).not.toHaveTextContent("已是最新");

    // 2. 切到常规开关点击「允许自动上传脱敏诊断日志」，校验 Toast 标题无重复拼接
    fireEvent.click(screen.getByTestId("settings-tab-general"));
    const row = await screen.findByTestId("row-auto-upload-diag");
    fireEvent.click(row);
    await waitFor(() => {
      const titles = useGuardStore.getState().toasts.map((t) => t.title);
      expect(titles.some((t) => t === "自动上传脱敏诊断日志已开启" || t === "自动上传脱敏诊断日志已关闭")).toBe(true);
      expect(titles.some((t) => t.includes("已开启自动上传脱敏诊断日志已开启"))).toBe(false);
    });
  });

  it("P1-19：系统设置单项撤回残留防火墙后同步消除侧边栏「需急救」红点", async () => {
    const dirtyOverview: RollbackOverview = {
      baselinePath: "C:\\baseline.json",
      baselineExists: true,
      isElevated: true,
      touchedCount: 1,
      activeFirewallRules: true,
      loopbackDnsAdapters: [],
      clashDnsDeadlockDetected: false,
      clashGlobalDirectTrap: false,
      items: [
        {
          id: "firewall",
          title: "Defender 防火墙阻断规则",
          category: "Windows 防火墙",
          touchedByGuard: true,
          canRollback: true,
          currentSummary: "存在残留规则",
          originalSummary: "无规则",
          riskNote: "清空规则恢复联网",
        },
      ],
    };
    const cleanOverview: RollbackOverview = {
      ...dirtyOverview,
      touchedCount: 0,
      activeFirewallRules: false,
      items: [{ ...dirtyOverview.items[0], touchedByGuard: false, canRollback: false }],
    };

    vi.spyOn(ipc, "inspectRollbackStatus").mockResolvedValue(dirtyOverview);
    vi.spyOn(ipc, "listBackups").mockResolvedValue([]);
    vi.spyOn(ipc, "inspectClaudeDataRoots").mockResolvedValue({
      classicDetected: false,
      msixPackages: [],
      telemetryExists: false,
    });
    vi.spyOn(ipc, "rollbackSingleItem").mockResolvedValue({
      itemId: "firewall",
      ok: true,
      message: "已清空全部防火墙规则",
      overview: cleanOverview,
    });

    useGuardStore.setState({
      settingsModalOpen: true,
      settingsModalTab: "recovery",
      networkRescueAlert: true,
      rollbackOverview: dirtyOverview,
    });

    render(<App />);
    const rollbackBtn = await screen.findByTestId("btn-rollback-firewall");
    fireEvent.click(rollbackBtn);
    const confirmBtn = await screen.findByText("确认撤回此项");
    fireEvent.click(confirmBtn);

    await waitFor(() => {
      expect(useGuardStore.getState().networkRescueAlert).toBe(false);
      expect(useGuardStore.getState().rollbackOverview?.activeFirewallRules).toBe(false);
    });
  });

  it("P1-18：HudCard 按钮 mousedown 复位 suppressClick，拖拽后首次点击置顶按钮不失灵", async () => {
    const pinSpy = vi.spyOn(ipc, "setHudPinned").mockResolvedValue({
      ...DEFAULT_CONFIG,
      hudPinned: false,
    });
    render(<HudCard />);
    const card = screen.getByTestId("hud-card");
    // 先模拟在卡片空白处按下并移动触发拖拽置位 suppressClick
    fireEvent.mouseDown(card, { button: 0, clientX: 20, clientY: 20 });
    fireEvent.mouseMove(window, { clientX: 60, clientY: 60 });
    fireEvent.mouseUp(window);

    // 紧接着直接点右上角置顶按钮：必须首次点击即响应（不被 suppressClick 吃掉）
    const pinBtn = screen.getByTestId("hud-btn-pin");
    fireEvent.mouseDown(pinBtn, { button: 0 });
    fireEvent.click(pinBtn);
    await waitFor(() => expect(pinSpy).toHaveBeenCalledWith(false));
  });

  it("P1-17：浅色主题禁用 .guard-btn-flat 拥有独立可见边框且不被暗色 :root 规则污染", () => {
    const css = fs.readFileSync(path.resolve(process.cwd(), "src/styles/theme.css"), "utf8");
    const styleEl = document.createElement("style");
    // 剔除 jsdom 不解析的 @import 行，保留其余完整规则交由浏览器 CSS 引擎做真实层叠计算
    styleEl.textContent = css.replace(/^\s*@import\s+[^;]+;\s*$/gm, "");
    document.head.appendChild(styleEl);

    const btn = document.createElement("button");
    btn.className = "guard-btn-flat";
    btn.disabled = true;
    document.body.appendChild(btn);

    try {
      document.documentElement.setAttribute("data-theme", "dark");
      const darkBorder = window.getComputedStyle(btn).borderColor;

      document.documentElement.setAttribute("data-theme", "light");
      const lightBorder = window.getComputedStyle(btn).borderColor;

      expect(darkBorder).toBe("rgba(255, 255, 255, 0.09)");
      expect(lightBorder).toBe("var(--divider-strong)");
      expect(lightBorder).not.toBe(darkBorder);
    } finally {
      btn.remove();
      styleEl.remove();
      document.documentElement.setAttribute("data-theme", "dark");
    }
  });

  it("v0.4.23：RiskModal 取消/关闭触发 onCancel 清空敏感草稿，点确认按钮不误触 onCancel", async () => {
    const onCancel = vi.fn();
    const onPrimary = vi.fn();
    useGuardStore.getState().openRiskModal({
      tone: "warn",
      title: "跨端账号确认测试",
      rows: [{ label: "说明", value: "测试取消回调" }],
      primaryLabel: "确认继续",
      onPrimary,
      onCancel,
    });
    render(<App />);
    fireEvent.click(await screen.findByText("取消"));
    expect(onCancel).toHaveBeenCalledTimes(1);
    expect(onPrimary).not.toHaveBeenCalled();

    // 再次打开并点主确认按钮：必须执行 onPrimary 且绝不触发 onCancel
    const onCancel2 = vi.fn();
    const onPrimary2 = vi.fn();
    act(() => {
      useGuardStore.getState().openRiskModal({
        tone: "warn",
        title: "跨端账号确认测试2",
        rows: [{ label: "说明", value: "测试确认路径" }],
        primaryLabel: "确认继续2",
        onPrimary: onPrimary2,
        onCancel: onCancel2,
      });
    });
    fireEvent.click(await screen.findByText("确认继续2"));
    await waitFor(() => {
      expect(onPrimary2).toHaveBeenCalledTimes(1);
      expect(screen.queryByTestId("risk-modal")).not.toBeInTheDocument();
    });
    expect(onCancel2).not.toHaveBeenCalled();
  });
});

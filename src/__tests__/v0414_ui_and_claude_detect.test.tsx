import { act, cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import App from "@/App";
import { DEFAULT_CONFIG, FALLBACK_PREFLIGHT, FALLBACK_SNAPSHOT, ipc } from "@/lib/ipc";
import { OFFICIAL_CLAUDE_MSSTORE_URL, OFFICIAL_CLAUDE_WEBSITE_URL } from "@/lib/protocol";
import { useGuardStore } from "@/stores/guardStore";

describe("v0.4.14 发布前回归：UI 规范对齐、Clash 卡片跳转、Claude Desktop 识别与日志监控分组", () => {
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

  afterEach(() => {
    cleanup();
  });

  it("点击左下角 Clash Verge 卡片直达「系统设置 → 版本更新」，并展示 Claude Desktop 单行卡（无 CLI）", async () => {
    const openUrlSpy = vi.spyOn(ipc, "openExternalUrl").mockResolvedValue(undefined);
    const detectSpy = vi.spyOn(ipc, "inspectClaudeDesktopInstall").mockResolvedValue({
      installed: true,
      version: "v0.10.28",
      installKind: "msix",
      exePath: "C:\\Program Files\\WindowsApps\\Claude_0.10.28.0_x64__pzs8sxrjxfjjc\\app\\claude.exe",
    });

    render(<App />);
    const clashSideCard = screen.getByTestId("sidebar-clash-card");
    expect(clashSideCard.tagName).toBe("BUTTON");
    expect((clashSideCard as HTMLElement).style.alignItems).toBe("stretch");

    // 点击侧边栏 Clash 卡片直达版本更新页签
    fireEvent.click(clashSideCard);
    expect(await screen.findByTestId("settings-modal")).toBeInTheDocument();
    expect(useGuardStore.getState().settingsModalTab).toBe("update");
    await waitFor(() => expect(detectSpy).toHaveBeenCalledTimes(1));

    // 校验区块自上而下顺序：Clash Verge Rev -> Claude Desktop -> FD Claude 安全启动器
    const clashCard = screen.getByTestId("settings-clash-verge-card");
    const claudeCard = screen.getByTestId("settings-claude-desktop-card");
    const updaterCard = screen.getByTestId("settings-updater-card");
    expect(clashCard.compareDocumentPosition(claudeCard) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
    expect(claudeCard.compareDocumentPosition(updaterCard) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();

    // 确认仅检测桌面端，不展示 Claude Code CLI；左侧显示「已就绪」，右侧按钮显示禁用态「已安装」（左右零重复）
    expect(within(claudeCard).getByText("Claude Desktop")).toBeInTheDocument();
    expect(await within(claudeCard).findByText("v0.10.28 · MSIX")).toBeInTheDocument();
    expect(within(claudeCard).getByText("已就绪")).toBeInTheDocument();
    expect(screen.queryByText("Claude Code CLI")).not.toBeInTheDocument();

    // 校验已安装态右侧对齐 Clash 卡片展示禁用态「已安装」，以及 Claude 官网跳转
    const installedBtn = screen.getByTestId("btn-settings-claude-installed");
    expect(installedBtn).toHaveTextContent("已安装");
    expect(installedBtn).toBeDisabled();
    expect(installedBtn).toHaveClass("guard-btn-flat");
    expect(screen.queryByTestId("btn-settings-claude-download")).not.toBeInTheDocument();

    const webBtn = screen.getByTestId("btn-settings-claude-website");
    expect(webBtn).toHaveTextContent("Claude 官网");
    fireEvent.click(webBtn);
    await waitFor(() => expect(openUrlSpy).toHaveBeenCalledWith(OFFICIAL_CLAUDE_WEBSITE_URL));
  });

  it("Claude Desktop 未安装态展示主蓝「商店下载」并直达微软商店，运行态展示「已运行」与禁用态「已安装」", async () => {
    const openUrlSpy = vi.spyOn(ipc, "openExternalUrl").mockResolvedValue(undefined);
    vi.spyOn(ipc, "inspectClaudeDesktopInstall").mockResolvedValue({
      installed: false,
      version: null,
      installKind: null,
      exePath: null,
    });

    useGuardStore.setState({
      settingsModalOpen: true,
      settingsModalTab: "update",
      snapshot: { ...FALLBACK_SNAPSHOT, bgClaudeProcs: 0 },
    });

    render(<App />);
    const claudeCard = await screen.findByTestId("settings-claude-desktop-card");
    expect(await within(claudeCard).findByText("未安装")).toBeInTheDocument();
    const dlBtn = screen.getByTestId("btn-settings-claude-download");
    expect(dlBtn).toHaveTextContent("商店下载");
    expect(dlBtn).toHaveClass("guard-btn-primary");
    fireEvent.click(dlBtn);
    await waitFor(() => expect(openUrlSpy).toHaveBeenCalledWith(OFFICIAL_CLAUDE_MSSTORE_URL));

    // 切换到运行态：即使路径未命中，运行进程 >0 仍诚实显示「已运行」且右侧显示禁用态「已安装」
    vi.spyOn(ipc, "getSnapshot").mockResolvedValue({
      ...FALLBACK_SNAPSHOT,
      bgClaudeProcs: 3,
    });
    cleanup();
    useGuardStore.setState({
      settingsModalOpen: true,
      settingsModalTab: "update",
      snapshot: { ...FALLBACK_SNAPSHOT, bgClaudeProcs: 3 },
    });
    render(<App />);
    const runningCard = await screen.findByTestId("settings-claude-desktop-card");
    expect(await within(runningCard).findByText("已运行")).toBeInTheDocument();
    const runningInstalledBtn = screen.getByTestId("btn-settings-claude-installed");
    expect(runningInstalledBtn).toBeDisabled();
    expect(runningInstalledBtn).toHaveTextContent("已安装");
  });

  it("控制台右侧遵循 v3.2 字阶规范：主标题对齐左 1（12.5px/500）、卡 2 扁平且异常仅左侧圆点", async () => {
    render(<App />);
    await act(async () => {
      await Promise.resolve();
    });
    // 选中「虚拟网卡接管」查看含异常/待实测 KV 行
    fireEvent.click(screen.getByText("虚拟网卡接管（Clash TUN）"));

    const title = screen.getByTestId("detail-item-title");
    expect(title.style.fontSize).toBe("12.5px");
    expect(title.style.fontWeight).toBe("500");

    // 扁平探针区存在左侧语义微色点，且右侧值不带染红/染橙类
    const dots = document.querySelectorAll(".c-kv-dot");
    expect(dots.length).toBeGreaterThan(0);
    expect(document.querySelector(".c-kv-v.is-bad")).toBeNull();
    expect(document.querySelector(".c-kv-v.is-warn")).toBeNull();

    // 原始探针代码折叠开关工作正常
    const rawBtn = screen.getByTestId("btn-toggle-probe-evidence");
    expect(rawBtn).toHaveAttribute("aria-expanded", "false");
    fireEvent.click(rawBtn);
    expect(rawBtn).toHaveAttribute("aria-expanded", "true");
    await act(async () => {
      await new Promise((r) => setTimeout(r, 20));
    });
  });

  it("账户审计左栏包含「日志监控」分组头并与「实时异常日志流」成组", async () => {
    useGuardStore.setState({ activeTab: "audit", auditSubTab: "audit" });
    render(<App />);
    const logSec = await screen.findByTestId("audit-log-monitor-section");
    expect(within(logSec).getByText("日志监控")).toBeInTheDocument();
    expect(within(logSec).getByTestId("audit-pulse-card")).toBeInTheDocument();
  });
});

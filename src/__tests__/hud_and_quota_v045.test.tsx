import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { HudCard } from "@/components/HudCard";
import { SettingsModal } from "@/components/SettingsModal";
import {
  DEFAULT_CONFIG,
  FALLBACK_PREFLIGHT,
  FALLBACK_SNAPSHOT,
  ipc,
} from "@/lib/ipc";
import { NodesTrafficPage, resolveConnClientSurface } from "@/pages/NodesTrafficPage";
import { ConsolePage, parseEvidenceKv } from "@/pages/ConsolePage";
import { useGuardStore } from "@/stores/guardStore";
import type { ClaudeConn, GuardSnapshot } from "@/types/guard";

function makeQuotaSnapshot(overrides: Partial<GuardSnapshot> = {}): GuardSnapshot {
  return {
    ...FALLBACK_SNAPSHOT,
    healthLevel: "ok",
    statusLabel: "守护正常",
    currentNode: "US-LA-Static-01",
    regionCode: "US",
    latencyMs: 42,
    latencyLabel: "42ms",
    mustPassed: 12,
    mustTotal: 12,
    clashOnline: true,
    killSwitchActive: false,
    nodeDown: false,
    unreadLogAnomalies: 0,
    unreadLogCritical: 0,
    activeFlowAnomalies: 0,
    bgClaudeProcs: 0,
    quotaFiveHourPct: 24,
    quotaFiveHourResetsAt: new Date(Date.now() + (2 * 60 + 18) * 60_000).toISOString(),
    quotaSevenDayPct: 12,
    quotaSevenDayResetsAt: new Date(Date.now() + 4 * 86_400_000).toISOString(),
    quotaSourceLabel: "状态栏实时",
    quotaStampShort: "刚刚",
    quotaStampTooltip: "状态栏实时 · 刚刚同步",
    ...overrides,
  };
}

describe("v0.4.5 双形态悬浮窗、Max 单 7D 与实时连接端来源回归单测", () => {
  beforeEach(() => {
    vi.restoreAllMocks();
    document.documentElement.setAttribute("data-theme", "dark");
    useGuardStore.setState({
      config: { ...DEFAULT_CONFIG, hudFolded: false },
      snapshot: makeQuotaSnapshot(),
      preflight: { ...FALLBACK_PREFLIGHT },
      settingsModalOpen: false,
      settingsModalTab: "general",
      ackedLogIds: [],
      ackedFlowIds: [],
      toasts: [],
      initialized: true,
    });
  });

  it("卡片模式 5h/7D 双环只展示 5h 百分比与重置倒计时，不展示 7D 数值，且移除了迷你尺寸切换按钮", () => {
    render(
      <HudCard
        initialConfig={{ ...DEFAULT_CONFIG, hudFolded: false }}
        initialSnapshot={makeQuotaSnapshot()}
      />
    );

    const quotaBox = screen.getByTestId("hud-quota");
    expect(quotaBox.textContent).toContain("24%");
    expect(quotaBox.textContent).toContain("5h");
    expect(quotaBox.textContent).toContain("7D");
    expect(quotaBox.textContent).not.toContain("12%");
    expect(screen.queryByTestId("hud-btn-size")).toBeNull();
  });

  it("卡片与圆形在 Max 无 5h 限制（仅 7D）时均自动切换为单 7D 展示", () => {
    const maxSnap = makeQuotaSnapshot({
      quotaFiveHourPct: null,
      quotaFiveHourResetsAt: null,
      quotaSevenDayPct: 34,
    });

    const { unmount } = render(
      <HudCard
        initialConfig={{ ...DEFAULT_CONFIG, hudFolded: false }}
        initialSnapshot={maxSnap}
      />
    );
    const cardQuota = screen.getByTestId("hud-quota");
    expect(cardQuota.textContent).toContain("34%");
    expect(cardQuota.textContent).toContain("7D");
    expect(cardQuota.textContent).not.toContain("5h");
    unmount();

    render(
      <HudCard
        initialConfig={{ ...DEFAULT_CONFIG, hudFolded: true }}
        initialSnapshot={maxSnap}
      />
    );
    const orbNode = screen.getByTestId("hud-node-hero");
    const orbQuota = screen.getByTestId("hud-quota");
    expect(orbNode.textContent).toContain("42ms");
    expect(orbNode.textContent).toContain("美国");
    expect(orbNode.textContent).not.toContain("US");
    expect(orbQuota.textContent).toContain("34%");
    expect(orbQuota.textContent).toContain("7D");
  });

  it("圆形悬浮球轻点直接返回主界面，按住拖动超过死区松手不触发打开主界面", () => {
    const onGoConsole = vi.fn();
    render(
      <HudCard
        initialConfig={{ ...DEFAULT_CONFIG, hudFolded: true }}
        initialSnapshot={makeQuotaSnapshot()}
        onGoConsole={onGoConsole}
      />
    );

    const orb = screen.getByTestId("hud-header");
    const card = screen.getByTestId("hud-card");

    // 1. 按住拖动超过 5px 死区再松手并触发 click -> 不得打开主界面
    fireEvent.mouseDown(card, { button: 0, clientX: 100, clientY: 100 });
    fireEvent.mouseMove(window, { clientX: 130, clientY: 120 });
    fireEvent.mouseUp(window);
    fireEvent.click(orb);
    expect(onGoConsole).not.toHaveBeenCalled();

    // 2. 原地轻点（未拖动）-> 立刻回调打开主界面
    fireEvent.mouseDown(card, { button: 0, clientX: 130, clientY: 120 });
    fireEvent.mouseUp(window);
    fireEvent.click(orb);
    expect(onGoConsole).toHaveBeenCalledTimes(1);
    expect(onGoConsole).toHaveBeenCalledWith(false, "console", null);
  });

  it("禁止在悬浮窗本体切换圆形/卡片、无任何 Tooltip、顶栏仅留置顶与隐藏，且点击卡片任意非按钮区唤起主界面", () => {
    const onGoConsole = vi.fn();
    const warnDangerSnap = makeQuotaSnapshot({
      healthLevel: "danger",
      killSwitchActive: true,
      mustPassed: 9,
      mustTotal: 12,
      unreadLogAnomalies: 2,
      unreadLogCritical: 2,
    });

    const { container, unmount } = render(
      <HudCard
        initialConfig={{ ...DEFAULT_CONFIG, hudFolded: false }}
        initialSnapshot={warnDangerSnap}
        onGoConsole={onGoConsole}
      />
    );
    expect(screen.queryByTestId("hud-btn-fold")).toBeNull();
    expect(screen.queryByTestId("hud-btn-edge")).toBeNull();
    expect(screen.queryByTestId("hud-cta")).toBeNull();
    expect(screen.getByTestId("hud-btn-pin")).toBeInTheDocument();
    expect(screen.getByTestId("hud-btn-close")).toBeInTheDocument();
    expect(container.querySelectorAll("[title]").length).toBe(0);

    // 双击卡片顶栏不得切换为圆形悬浮球
    fireEvent.doubleClick(screen.getByTestId("hud-header"));
    expect(screen.getByTestId("hud-card").className).not.toContain("is-folded");

    // 点击卡片外层任意非按钮区域直接唤起主界面
    fireEvent.click(screen.getByTestId("hud-card"));
    expect(onGoConsole).toHaveBeenCalledTimes(1);
    expect(onGoConsole).toHaveBeenCalledWith(true, "console", null);
    unmount();

    const { container: orbContainer } = render(
      <HudCard
        initialConfig={{ ...DEFAULT_CONFIG, hudFolded: true }}
        initialSnapshot={warnDangerSnap}
      />
    );
    expect(screen.queryByTestId("hud-btn-fold")).toBeNull();
    expect(orbContainer.querySelectorAll("[title]").length).toBe(0);
  });

  it("圆形悬浮球与卡片悬浮窗均支持左右外边缘平滑靠边只露出一小部分与悬停展开", async () => {
    const { unmount } = render(
      <HudCard
        initialConfig={{
          ...DEFAULT_CONFIG,
          hudFolded: true,
          hudEdgeDocked: true,
          hudDockSide: "left",
        }}
        initialSnapshot={makeQuotaSnapshot()}
      />
    );
    const orbShell = screen.getByTestId("hud-shell");
    const orbCard = screen.getByTestId("hud-card");
    expect(orbShell.className).toContain("docked");
    expect(orbShell.className).toContain("dock-left");
    expect(orbCard.className).toContain("is-folded");
    expect(orbCard.className).toContain("is-dock-peeking");
    expect(orbCard.className).toContain("dock-side-left");

    fireEvent.mouseEnter(orbShell);
    await waitFor(() => {
      expect(orbShell.className).toContain("docked-open");
      expect(orbCard.className).not.toContain("is-dock-peeking");
    });
    unmount();

    render(
      <HudCard
        initialConfig={{
          ...DEFAULT_CONFIG,
          hudFolded: false,
          hudEdgeDocked: true,
          hudDockSide: "right",
        }}
        initialSnapshot={makeQuotaSnapshot()}
      />
    );
    const cardShell = screen.getByTestId("hud-shell");
    const cardEl = screen.getByTestId("hud-card");
    expect(cardShell.className).toContain("docked");
    expect(cardShell.className).toContain("dock-right");
    expect(cardEl.className).toContain("is-dock-peeking");
    expect(screen.getByTestId("hud-dock-indicator")).toBeInTheDocument();
  });

  it("系统设置常规开关提供卡片/圆形二选一并持久化切换", async () => {
    const setFoldSpy = vi
      .spyOn(ipc, "setHudFolded")
      .mockResolvedValue({ ...DEFAULT_CONFIG, hudFolded: true });

    useGuardStore.setState({
      settingsModalOpen: true,
      settingsModalTab: "general",
      config: { ...DEFAULT_CONFIG, hudFolded: false },
    });

    render(<SettingsModal />);

    const cardBtn = screen.getByTestId("btn-hud-style-card");
    const orbBtn = screen.getByTestId("btn-hud-style-orb");
    expect(cardBtn.getAttribute("aria-checked")).toBe("true");
    expect(orbBtn.getAttribute("aria-checked")).toBe("false");

    fireEvent.click(orbBtn);
    await waitFor(() => {
      expect(setFoldSpy).toHaveBeenCalledWith(true);
      expect(useGuardStore.getState().config.hudFolded).toBe(true);
    });
  });

  it("节点-实时连接正确区分客户端、CLI 与网页端并支持按端来源筛选", async () => {
    const sampleConns: ClaudeConn[] = [
      {
        id: "c-desktop",
        anomaly: false,
        process: "Claude.exe",
        host: "api.anthropic.com:443",
        rule: "DomainSuffix",
        chain: "Claude-Fixed → US-1",
        action: "正常放行",
        time: "18:00:01",
        bytesLabel: "120 KB",
        purposeLabel: "核心 API",
        purposeDetail: "官方推理接口",
        clientSurface: "desktop",
        clientSurfaceLabel: "客户端",
      },
      {
        id: "c-cli",
        anomaly: false,
        process: "claude.exe",
        host: "api.anthropic.com:443",
        rule: "DomainSuffix",
        chain: "Claude-Fixed → US-1",
        action: "正常放行",
        time: "18:00:02",
        bytesLabel: "45 KB",
        purposeLabel: "核心 API",
        purposeDetail: "CLI 接口",
        clientSurface: "cli",
        clientSurfaceLabel: "CLI",
      },
      {
        id: "c-web",
        anomaly: false,
        process: "chrome.exe (网页端)",
        host: "claude.ai:443",
        rule: "DomainSuffix",
        chain: "Claude-Fixed → US-1",
        action: "正常放行",
        time: "18:00:03",
        bytesLabel: "88 KB",
        purposeLabel: "主站与会话",
        purposeDetail: "网页对话",
        clientSurface: "web",
        clientSurfaceLabel: "网页端",
      },
    ];

    expect(resolveConnClientSurface(sampleConns[2]).cleanProcess).toBe("chrome.exe");

    vi.spyOn(ipc, "getLiveConnections").mockResolvedValue(sampleConns);

    render(<NodesTrafficPage />);
    fireEvent.click(screen.getByRole("tab", { name: "实时连接" }));

    await waitFor(() => {
      expect(screen.getByTestId("conn-surface-c-desktop").textContent).toBe("客户端");
      expect(screen.getByTestId("conn-surface-c-cli").textContent).toBe("CLI");
      expect(screen.getByTestId("conn-surface-c-web").textContent).toBe("网页端");
    });

    expect(screen.getByTestId("flow-surface-breakdown").textContent).toContain("客户端 1");
    expect(screen.getByTestId("flow-surface-breakdown").textContent).toContain("CLI 1");
    expect(screen.getByTestId("flow-surface-breakdown").textContent).toContain("网页端 1");

    // 仅看网页端
    fireEvent.click(screen.getByTestId("btn-filter-web-conns"));
    expect(screen.queryByTestId("conn-surface-c-desktop")).toBeNull();
    expect(screen.queryByTestId("conn-surface-c-cli")).toBeNull();
    expect(screen.getByTestId("conn-surface-c-web")).toBeTruthy();

    // 仅看客户端（含桌面客户端 + CLI）
    fireEvent.click(screen.getByTestId("btn-filter-client-conns"));
    expect(screen.getByTestId("conn-surface-c-desktop")).toBeTruthy();
    expect(screen.getByTestId("conn-surface-c-cli")).toBeTruthy();
    expect(screen.queryByTestId("conn-surface-c-web")).toBeNull();
  });

  it("Windows 定位探针正确解析为结构化字段+安全说明，且未安装 Clash 点击按钮直达安装页", () => {
    const locEvidence = [
      "1. 设备级定位 (HKLM ConsentStore\\location): Deny",
      "2. 当前用户定位 (HKCU ConsentStore\\location): Deny",
      "3. 桌面应用定位 (HKCU ...\\NonPackaged): Deny",
      "4. 地理定位服务 (lfsvc): Disabled (4 · 已禁用) | 状态: STOPPED (已停止)",
    ].join("\n");
    const rows = parseEvidenceKv(locEvidence);
    expect(rows).not.toBeNull();
    expect(rows!.length).toBe(5);
    expect(rows![0]).toEqual({ k: "设备级定位权限", v: "已禁止（安全）", tone: "ok" });
    expect(rows![3]).toEqual({ k: "地理定位服务 (lfsvc)", v: "已禁用（安全）", tone: "ok" });
    expect(rows![4]).toEqual({ k: "服务运行状态", v: "已停止（安全）", tone: "ok" });

    // 未安装 Clash 时点击「安装 / 启动 Clash Verge 并探测端口状态」自动打开设置 -> 版本更新（Clash 安装卡片）
    useGuardStore.setState({
      snapshot: makeQuotaSnapshot({ clashOnline: false, clashInstalled: false }),
      preflight: { ...FALLBACK_PREFLIGHT },
      selectedCheckId: "node_proxy",
      settingsModalOpen: false,
      settingsModalTab: "general",
    });
    render(<ConsolePage />);
    const btn = screen.getByRole("button", { name: /安装 \/ 启动 Clash Verge 并探测端口状态/ });
    fireEvent.click(btn);
    expect(useGuardStore.getState().settingsModalOpen).toBe(true);
    expect(useGuardStore.getState().settingsModalTab).toBe("update");
  });

  it("v0.4.12 HUD 代理离线态下「流量」磁贴文案与警示圆点同步一致（杜绝琥珀框+绿点+纯净冲突）", () => {
    const offlineSnap = makeQuotaSnapshot({
      clashOnline: false,
      nodeDown: false,
      killSwitchActive: false,
      liveFlowAnomalies: 0,
      nodeDriftWarn: false,
    });
    const { container } = render(
      <HudCard
        initialSnapshot={offlineSnap}
        initialConfig={{ ...DEFAULT_CONFIG, hudFolded: false }}
      />
    );
    const flowTile = container.querySelector('[data-testid="hud-tile-flow"]');
    expect(flowTile).toBeTruthy();
    expect(flowTile?.className).toContain("is-warn");
    expect(flowTile?.textContent).toContain("离线");
    expect(flowTile?.textContent).not.toContain("纯净");
    const dot = flowTile?.querySelector(".guard-dot");
    expect(dot?.className).toContain("warn");
  });
});

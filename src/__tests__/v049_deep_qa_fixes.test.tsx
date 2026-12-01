import fs from "node:fs";
import path from "node:path";
import { act, cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { HudCard } from "@/components/HudCard";
import { SettingsModal } from "@/components/SettingsModal";
import { Sidebar } from "@/components/Sidebar";
import { DEFAULT_CONFIG, FALLBACK_PREFLIGHT, FALLBACK_SNAPSHOT, ipc } from "@/lib/ipc";
import { ConsolePage, isStackedKvValue } from "@/pages/ConsolePage";
import { useGuardStore } from "@/stores/guardStore";

describe("v0.4.9 深度实体验收待修复清单（QA-01 ~ QA-09 + ENG-03）针对性回归单测", () => {
  beforeEach(() => {
    vi.restoreAllMocks();
    document.documentElement.setAttribute("data-theme", "dark");
    useGuardStore.setState({
      activeTab: "console",
      settingsModalOpen: false,
      settingsModalTab: "general",
      supportModalOpen: false,
      networkRescueAlert: false,
      preflight: { ...FALLBACK_PREFLIGHT },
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

  it("QA-01 / QA-02 / QA-08：系统设置跨 Tab 自动重置 scrollTop，快照列展示完整路径，描述精简且版本更新卡右内边距对齐", async () => {
    const samplePath = "C:\\Users\\demo\\FDtools-Backups\\claude-backup-clean-20261130-223849.zip";
    vi.spyOn(ipc, "listBackups").mockResolvedValue([
      {
        fileName: "claude-backup-clean-20261130-223849.zip",
        fullPath: samplePath,
        kind: "clean",
        createdAt: "2026-11-30 22:38",
        sizeBytes: 24576,
        sizeLabel: "24 KB",
      },
    ]);

    useGuardStore.setState({
      settingsModalOpen: true,
      settingsModalTab: "general",
    });

    render(<SettingsModal />);

    // QA-08: 常规开关「桌面悬浮窗样式」描述精简完整
    const hudStyleRow = screen.getByTestId("settings-hud-style-row");
    expect(hudStyleRow.textContent).toContain("切换「卡片」或「圆形」形态，均支持双环额度与左右边缘自动靠边");

    // QA-01: 切到「安全策略」并模拟向下滚动后切回「清理恢复」，scrollTop 自动归零
    fireEvent.click(screen.getByTestId("settings-tab-policy"));
    const scrollBody = screen.getByTestId("settings-modal-scroll-body");
    scrollBody.scrollTop = 320;
    expect(scrollBody.scrollTop).toBe(320);

    fireEvent.click(screen.getByTestId("settings-tab-recovery"));
    await waitFor(() => {
      expect(scrollBody.scrollTop).toBe(0);
    });

    // QA-02: 备份文件名悬停 title 显示完整路径
    const bakNameEl = await screen.findByText("claude-backup-clean-20261130-223849.zip");
    expect(bakNameEl.getAttribute("title")).toBe(samplePath);

    // QA-08: 版本更新第 3 张卡左右内边距统一为 14px，与上方两卡严格对齐
    fireEvent.click(screen.getByTestId("settings-tab-update"));
    const updaterCard = await screen.findByTestId("settings-updater-card");
    expect(updaterCard.style.padding).toBe("12px 14px");
  });

  it("QA-05 / QA-09：悬浮窗高额度 5h 标签与圆环警示色一致，且圆形球分列网格与暗色图例对比度已校准", () => {
    const { container, unmount } = render(
      <HudCard
        initialConfig={{ ...DEFAULT_CONFIG, hudFolded: false, theme: "light" }}
        initialSnapshot={{
          ...FALLBACK_SNAPSHOT,
          quotaFiveHourPct: 86,
          quotaSevenDayPct: 68,
        }}
      />
    );
    const labelHigh = screen.getByTestId("hud-quota-primary-label");
    expect(labelHigh.style.color).toBe("var(--warning-fg)");
    expect(container.querySelector("style")?.textContent).toContain(
      "grid-template-columns: minmax(0, 1fr) 1px minmax(0, 1fr);"
    );
    expect(container.querySelector("style")?.textContent).toContain("--hud-legend-reset: #b6bfcf;");
    unmount();

    render(
      <HudCard
        initialConfig={{ ...DEFAULT_CONFIG, hudFolded: false, theme: "dark" }}
        initialSnapshot={{
          ...FALLBACK_SNAPSHOT,
          quotaFiveHourPct: 92,
          quotaSevenDayPct: 74,
        }}
      />
    );
    const labelCrit = screen.getByTestId("hud-quota-primary-label");
    expect(labelCrit.style.color).toBe("var(--bad-fg)");
  });

  it("QA-07：控制台右栏详情标题允许 2 行折行，长命名管道 KV 自动上下堆叠左对齐", () => {
    expect(isStackedKvValue("通信管道", "命名管道 \\\\.\\pipe\\verge-mihomo-*")).toEqual({
      stacked: true,
      mono: true,
    });
    expect(isStackedKvValue("代理内核", "mihomo")).toEqual({
      stacked: false,
      mono: false,
    });

    const items = FALLBACK_PREFLIGHT.items.map((it) =>
      it.id === "node_proxy"
        ? {
            ...it,
            title: "开机启动项顺序风险检查与代理通信管道核验",
            evidence: "Endpoint: Named Pipe \\\\.\\pipe\\verge-mihomo-*\nKernel: mihomo",
          }
        : it
    );
    useGuardStore.setState({
      preflight: { ...FALLBACK_PREFLIGHT, items },
      selectedCheckId: "node_proxy",
    });

    const { container } = render(<ConsolePage />);
    const titleEl = screen.getByTestId("detail-item-title");
    expect(titleEl.style.whiteSpace).not.toBe("nowrap");
    expect(titleEl.style.overflow).toBe("hidden");

    const stackedRows = container.querySelectorAll(".c-kv-row.is-stacked");
    expect(stackedRows.length).toBeGreaterThanOrEqual(1);
    expect(stackedRows[0].textContent).toContain("通信管道");
  });

  it("QA-03 / QA-04 / QA-06 / ENG-03：AI 工具箱生产产物含额度耗尽禁输、阵亡结算并发拦截、单行副标题与无障碍语义修复", () => {
    const root = process.cwd();
    const html = fs.readFileSync(path.join(root, "public/aitools-game/index.html"), "utf8");
    const gameJs = fs.readFileSync(path.join(root, "public/aitools-game/game.js"), "utf8");
    const themeCss = fs.readFileSync(path.join(root, "src/styles/theme.css"), "utf8");
    const auditCss = fs.readFileSync(path.join(root, "src/styles/account-audit.css"), "utf8");

    // QA-06: 祈愿池弹窗副标题单行精简
    expect(html).toContain("单选一项 AI 生态服务或在下方输入新心愿，点「提交祈愿」生效");

    // QA-03: 今日自定义名额 0/3 耗尽后禁用输入框并切换占位提示
    expect(gameJs).toContain("今日自定义名额已满（3/3），可直接选择上方预设项");
    expect(gameJs).toContain("inputEl.disabled = isFull;");

    // QA-04: 结算态禁用顶栏暂停与聚光灯导览并在入口早退拦截
    expect(gameJs).toContain("function isArenaControlsLocked()");
    expect(gameJs).toContain("function syncTopBarArenaControls()");
    expect(gameJs).toContain("if (isArenaControlsLocked()) return;");

    // ENG-03: 音效按钮 aria-pressed、关闭态弹窗 aria-hidden="true"、卡片外层不再用 role="button" 嵌套按钮
    expect(html).toMatch(/id="btn-sound"[^>]*aria-pressed="true"/);
    expect(html).toMatch(/id="spotlight-tour"[^>]*aria-hidden="true"/);
    expect(html).toMatch(/class="codex-modal"[^>]*aria-hidden="true"/);
    expect(html).toMatch(/class="hub-wish-modal"[^>]*aria-hidden="true"/);
    expect(html).not.toMatch(/<article[^>]*class="card-a[^"]*"[^>]*role="button"/);

    // QA-02 / QA-09 CSS 契约
    expect(themeCss).toContain("minmax(280px, 1.8fr)");
    expect(themeCss).toContain('[data-theme="dark"] .guard-btn-flat:disabled');
    expect(auditCss).not.toContain("margin: 5px 6px;");

    // v0.4.10 AI 工具箱入口卡片精致横向比例契约（避免卡片过大失调）
    expect(html).toContain("grid-template-columns: repeat(2, minmax(268px, 312px));");
    expect(html).toContain("min-height: 196px;");
  });

  it("v0.4.10 侧边栏「节点流量」Tab 在全绿正常态显示 OK，存在离线/断流/熔断/预检异常/异常流时切为红或橙计数", () => {
    const allOkPreflight = {
      ...FALLBACK_PREFLIGHT,
      items: FALLBACK_PREFLIGHT.items.map((x) => ({ ...x, status: "ok" as const })),
    };

    // 1. 全正常 -> 绿色 OK
    useGuardStore.setState({
      preflight: allOkPreflight,
      snapshot: {
        ...FALLBACK_SNAPSHOT,
        clashOnline: true,
        nodeDown: false,
        killSwitchActive: false,
        activeFlowAnomalies: 0,
      },
    });
    const { rerender } = render(<Sidebar />);
    const badge = screen.getByTestId("nav-badge-nodes");
    expect(badge).toHaveTextContent("OK");
    expect(badge.style.background).toBe("var(--ok-bg)");

    // 2. 仅存在实时异常连接 -> 橙色计数（非 OK）
    act(() => {
      useGuardStore.setState({
        snapshot: {
          ...useGuardStore.getState().snapshot,
          activeFlowAnomalies: 2,
          liveFlowAnomalies: 2,
        },
      });
    });
    rerender(<Sidebar />);
    expect(screen.getByTestId("nav-badge-nodes")).toHaveTextContent("2");
    expect(screen.getByTestId("nav-badge-nodes").style.background).toBe("var(--warning-soft)");

    // 3. 节点断流（后端 activeFlowAnomalies=1 但 liveFlowAnomalies=0）+ node_geo 失败 -> 红色计数 2（不重复叠加）
    act(() => {
      useGuardStore.setState({
        preflight: {
          ...allOkPreflight,
          items: allOkPreflight.items.map((x) =>
            x.id === "node_geo" ? { ...x, status: "fail" as const } : x
          ),
        },
        snapshot: {
          ...useGuardStore.getState().snapshot,
          nodeDown: true,
          activeFlowAnomalies: 1,
          liveFlowAnomalies: 0,
        },
      });
    });
    rerender(<Sidebar />);
    expect(screen.getByTestId("nav-badge-nodes")).toHaveTextContent("2");
    expect(screen.getByTestId("nav-badge-nodes").style.background).toBe("var(--bad-bg)");
    expect(screen.getByTestId("nav-badge-nodes").getAttribute("title")).not.toContain("异常实时连接");
  });
});

import fs from "node:fs";
import path from "node:path";
import vm from "node:vm";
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

  it("QA-03 / QA-04 / QA-06 / ENG-03：AI 工具箱 DOM 语义、CSS 层叠计算与 game.js 真实运行行为（额度耗尽禁输 / 结算态锁顶栏）", () => {
    const root = process.cwd();
    const html = fs.readFileSync(path.join(root, "public/aitools-game/index.html"), "utf8");
    const gameJs = fs.readFileSync(path.join(root, "public/aitools-game/game.js"), "utf8");
    const themeCss = fs.readFileSync(path.join(root, "src/styles/theme.css"), "utf8");
    const auditCss = fs.readFileSync(path.join(root, "src/styles/account-audit.css"), "utf8");

    // 1) 通过 DOMParser 解析真实 HTML 文档并验证 DOM 语义与无障碍属性（QA-06 / ENG-03）
    const parsedDoc = new DOMParser().parseFromString(html, "text/html");
    expect(parsedDoc.querySelector(".hub-wish-modal")?.textContent).toContain(
      "单选一项 AI 生态服务或在下方输入新心愿，点「提交祈愿」生效"
    );
    expect(parsedDoc.querySelector("#btn-sound")?.getAttribute("aria-pressed")).toBe("true");
    expect(parsedDoc.querySelector("#spotlight-tour")?.getAttribute("aria-hidden")).toBe("true");
    expect(parsedDoc.querySelector(".codex-modal")?.getAttribute("aria-hidden")).toBe("true");
    expect(parsedDoc.querySelector(".hub-wish-modal")?.getAttribute("aria-hidden")).toBe("true");
    const cardArticles = Array.from(parsedDoc.querySelectorAll("article.card-a"));
    expect(cardArticles.length).toBeGreaterThan(0);
    expect(cardArticles.every((el) => el.getAttribute("role") !== "button")).toBe(true);

    // 2) 通过真实 <style> + getComputedStyle / CSSOM 分别验证主应用样式与独立游戏页样式生效（QA-02 / QA-09 / v0.4.10）
    const styleTheme = document.createElement("style");
    styleTheme.textContent = themeCss.replace(/^\s*@import\s+[^;]+;\s*$/gm, "");
    const styleAudit = document.createElement("style");
    styleAudit.textContent = auditCss.replace(/^\s*@import\s+[^;]+;\s*$/gm, "");
    document.head.append(styleTheme, styleAudit);

    const bakRow = document.createElement("div");
    bakRow.className = "s-bak-row";
    const flatBtn = document.createElement("button");
    flatBtn.className = "guard-btn-flat";
    flatBtn.disabled = true;
    document.body.append(bakRow, flatBtn);

    try {
      document.documentElement.setAttribute("data-theme", "dark");
      expect(window.getComputedStyle(bakRow).gridTemplateColumns).toContain("minmax(280px, 1.8fr)");
      expect(window.getComputedStyle(flatBtn).borderColor).toBe("rgba(255, 255, 255, 0.09)");

      // 通过 CSSOM 遍历确认 account-audit.css 无残留 `margin: 5px 6px` 规则
      const auditRules = Array.from(styleAudit.sheet?.cssRules ?? []);
      const hasLegacyMargin = auditRules.some(
        (r) => "style" in r && (r as CSSStyleRule).style?.margin === "5px 6px"
      );
      expect(hasLegacyMargin).toBe(false);
    } finally {
      bakRow.remove();
      flatBtn.remove();
      styleTheme.remove();
      styleAudit.remove();
    }

    const styleGame = document.createElement("style");
    styleGame.textContent = Array.from(parsedDoc.querySelectorAll("style"))
      .map((s) => s.textContent || "")
      .join("\n");
    document.head.append(styleGame);
    const hubGridA = document.createElement("div");
    hubGridA.className = "hub-grid-a";
    const cardA = document.createElement("article");
    cardA.className = "card-a";
    document.body.append(hubGridA, cardA);
    try {
      expect(window.getComputedStyle(hubGridA).gridTemplateColumns).toBe(
        "repeat(2, minmax(268px, 312px))"
      );
      expect(window.getComputedStyle(cardA).minHeight).toBe("196px");
    } finally {
      hubGridA.remove();
      cardA.remove();
      styleGame.remove();
    }

    // 3) 在隔离 vm 中结合真实解析出的 index.html DOM 运行 game.js 验证 QA-03 / QA-04 真实行为
    const noop = () => {};
    const noopCtx = new Proxy(
      {
        canvas: { width: 960, height: 540 },
        measureText: (t: string) => ({ width: String(t || "").length * 8 }),
        createLinearGradient: () => ({ addColorStop: noop }),
        createRadialGradient: () => ({ addColorStop: noop }),
        getImageData: () => ({ data: new Uint8ClampedArray(16) }),
      },
      { get: (t, p) => (p in t ? (t as Record<PropertyKey, unknown>)[p] : noop) }
    );
    const canvas = parsedDoc.querySelector("canvas") as HTMLCanvasElement | null;
    if (canvas) {
      Object.defineProperty(canvas, "getContext", { value: () => noopCtx, configurable: true });
    }
    const memStore = new Map<string, string>();
    const fakeStorage = {
      getItem: (k: string) => (memStore.has(k) ? memStore.get(k)! : null),
      setItem: (k: string, v: string) => { memStore.set(k, String(v)); },
      removeItem: (k: string) => { memStore.delete(k); },
      clear: () => { memStore.clear(); },
    };
    const fakeWin: Record<string, unknown> = {
      document: parsedDoc,
      localStorage: fakeStorage,
      location: { origin: "http://localhost", hash: "#wish", search: "" },
      devicePixelRatio: 1,
      innerWidth: 1280,
      innerHeight: 800,
      __FD_INITIAL_THEME: "dark",
      addEventListener: noop,
      removeEventListener: noop,
      requestAnimationFrame: () => 1,
      cancelAnimationFrame: noop,
      setTimeout: () => 1,
      clearTimeout: noop,
      setInterval: () => 1,
      clearInterval: noop,
      postMessage: noop,
    };
    fakeWin.window = fakeWin;
    fakeWin.self = fakeWin;
    fakeWin.parent = fakeWin;

    const sandbox = {
      ...fakeWin,
      Element: window.Element,
      HTMLElement: window.HTMLElement,
      Image: class { complete = false; naturalWidth = 0; naturalHeight = 0; src = ""; },
      AudioContext: undefined,
      webkitAudioContext: undefined,
      performance: { now: () => 0 },
      navigator: { userAgent: "vitest-jsdom" },
      console,
      Math, Date, Set, Map, Array, Object, String, Number, Boolean, JSON, RegExp, Error, Promise,
      parseInt, parseFloat, isNaN, isFinite, URLSearchParams,
      crypto: globalThis.crypto,
    };
    vm.runInContext(gameJs, vm.createContext(sandbox), { filename: "public/aitools-game/game.js" });

    // QA-04 行为：hub / 锁定态下顶栏暂停与聚光灯导览按钮禁用且点击被拦截
    const pauseBtn = parsedDoc.getElementById("btn-pause") as HTMLButtonElement | null;
    const guideBtn = parsedDoc.getElementById("btn-help-guide") as HTMLButtonElement | null;
    const spotlight = parsedDoc.getElementById("spotlight-tour");
    expect(pauseBtn?.disabled).toBe(true);
    expect(pauseBtn?.getAttribute("aria-disabled")).toBe("true");
    expect(guideBtn?.disabled).toBe(true);
    expect(guideBtn?.getAttribute("aria-disabled")).toBe("true");
    guideBtn?.click();
    expect(spotlight?.classList.contains("show")).toBe(false);

    // QA-03 行为：连续提交 3 次自定义心愿耗尽今日名额后，输入框真实置为 disabled 并切换满额占位提示
    const inputEl = parsedDoc.getElementById("hub-custom-wish-input") as HTMLInputElement;
    const submitBtn = parsedDoc.getElementById("btn-hub-wish-submit") as HTMLButtonElement;
    expect(inputEl.disabled).toBe(false);
    for (const wish of ["测试心愿一", "测试心愿二", "测试心愿三"]) {
      inputEl.value = wish;
      inputEl.dispatchEvent(new Event("input", { bubbles: true }));
      expect(submitBtn.disabled).toBe(false);
      submitBtn.click();
    }
    expect(inputEl.disabled).toBe(true);
    expect(inputEl.placeholder).toBe("今日自定义名额已满（3/3），可直接选择上方预设项");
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
    expect(badge.style.background).toBe("transparent");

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

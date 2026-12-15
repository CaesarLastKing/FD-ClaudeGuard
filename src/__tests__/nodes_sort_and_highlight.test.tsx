import { act, cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  buildClaudeProcCountsPatch,
  resolveClaudeProcBreakdown,
} from "@/components/ClaudeProcHostChips";
import { DEFAULT_CONFIG, FALLBACK_PREFLIGHT, FALLBACK_SNAPSHOT, ipc } from "@/lib/ipc";
import { FULL_AUDIT_INTERVAL_MS } from "@/lib/protocol";
import { ConsolePage, formatAuditCountdownLabel } from "@/pages/ConsolePage";
import { NodesTrafficPage } from "@/pages/NodesTrafficPage";
import { NodeQualityRow } from "@/pages/nodes/NodeQualityRow";
import { sortNodesForDisplay } from "@/pages/nodes/nodesTrafficHelpers";
import { useGuardStore } from "@/stores/guardStore";
import type { ClaudeConn, NodeItem } from "@/types/guard";

function makeNode(overrides: Partial<NodeItem>): NodeItem {
  return {
    name: "US-01",
    regionCode: "US",
    regionLabel: "美国 · VLESS",
    nodeType: "VLESS",
    delayMs: 220,
    jitterMs: 99,
    dropRatePct: 0,
    blocked: false,
    isCurrent: false,
    score: 65,
    recommendation: "合规动态池",
    asnPurity: "常规机房",
    asnShort: "常规机房",
    anthropicProbe: "Claude ✓",
    cfBlocked: false,
    claudeStatus: "ok",
    claudeLabel: "Claude ✓",
    geminiStatus: "ok",
    geminiLabel: "AGY ✓",
    dualAiOk: true,
    driftCount24h: 0,
    riskLevel: "hosting",
    riskDetail: "0 滥用记录",
    webCfChallenge: false,
    multiIpPool: true,
    multiIpSampleCount: 2,
    ipv6LeakRisk: false,
    ...overrides,
  };
}

describe("节点列表排序与异常标黄收敛", () => {
  it("排序遵循：当前锁定置顶 → 同区优先 → 速度（延迟升序）→ 综合评分（降序）", () => {
    const cur = makeNode({ name: "US-Current", regionCode: "US", isCurrent: true, delayMs: 260, score: 68 });
    const sameSlowHighScore = makeNode({ name: "US-Slow", regionCode: "US", delayMs: 280, score: 92 });
    const sameFastLowScore = makeNode({ name: "US-Fast-Low", regionCode: "US", delayMs: 180, score: 58 });
    const sameFastHighScore = makeNode({ name: "US-Fast-High", regionCode: "US", delayMs: 180, score: 75 });
    const sameTimeout = makeNode({ name: "US-Timeout", regionCode: "US", delayMs: null, score: 85 });
    const otherFast = makeNode({ name: "JP-Fast", regionCode: "JP", delayMs: 95, score: 95 });
    const otherSlow = makeNode({ name: "SG-Slow", regionCode: "SG", delayMs: 150, score: 80 });

    const sorted = sortNodesForDisplay(
      [otherFast, sameSlowHighScore, sameTimeout, sameFastLowScore, otherSlow, cur, sameFastHighScore],
      cur,
      cur.name
    );

    expect(sorted.map((n) => n.name)).toEqual([
      "US-Current",
      "US-Fast-High",
      "US-Fast-Low",
      "US-Slow",
      "US-Timeout",
      "JP-Fast",
      "SG-Slow",
    ]);
  });

  it("同区存在 ≥3 个无延迟（delayMs 为 null 或 0）节点时，不因 Infinity-Infinity=NaN 失效，严格按 score 降序再按 name 升序", () => {
    const cur = makeNode({ name: "US-Cur", regionCode: "US", isCurrent: true, delayMs: 120, score: 80 });
    const nLow = makeNode({ name: "US-Z-Low", regionCode: "US", delayMs: null, score: 40 });
    const nMidB = makeNode({ name: "US-B-Mid", regionCode: "US", delayMs: 0, score: 75 });
    const nMidA = makeNode({ name: "US-A-Mid", regionCode: "US", delayMs: null, score: 75 });
    const nHigh = makeNode({ name: "US-C-High", regionCode: "US", delayMs: 0, score: 92 });

    const sorted = sortNodesForDisplay([nLow, nMidB, nHigh, nMidA, cur], cur, cur.name);
    expect(sorted.map((n) => n.name)).toEqual([
      "US-Cur",
      "US-C-High",
      "US-A-Mid",
      "US-B-Mid",
      "US-Z-Low",
    ]);
  });

  it("常规节点（≤300ms、0 漂移、中低分动态池）去掉黄色杂色；仅 >300ms 延迟与 >0 漂移标黄", () => {
    const noop = vi.fn();
    const normalNode = makeNode({
      name: "US-Normal",
      delayMs: 226,
      jitterMs: 99,
      driftCount24h: 0,
      score: 65,
      recommendation: "合规动态池",
    });

    const { rerender } = render(
      <NodeQualityRow
        node={normalNode}
        curNodeItem={normalNode}
        currentNodeName={normalNode.name}
        nodeDown={false}
        switchingNodeName={null}
        retestingCurrentNode={false}
        deepAuditRunning={false}
        deepAuditCurrentNode=""
        fixing={false}
        showTip={noop}
        hideTip={noop}
        onRetestCurrent={noop}
        onRequestSwitch={noop}
      />
    );

    expect(screen.getByText("226 ms")).toHaveStyle({ color: "var(--text-1)" });
    expect(screen.getByText("抖动 ±99 ms · 0 漂移")).toHaveStyle({ color: "var(--text-3)" });
    expect(screen.getByText("合规动态池")).toHaveStyle({ color: "var(--text-3)" });
    expect(screen.getByText("同区多 IP (2 个)")).toHaveStyle({ color: "var(--text-3)" });

    const warnNode = makeNode({
      name: "US-Warn",
      delayMs: 342,
      jitterMs: 31,
      driftCount24h: 2,
      score: 62,
      recommendation: "固定首选",
      multiIpPool: false,
    });

    rerender(
      <NodeQualityRow
        node={warnNode}
        curNodeItem={normalNode}
        currentNodeName={normalNode.name}
        nodeDown={false}
        switchingNodeName={null}
        retestingCurrentNode={false}
        deepAuditRunning={false}
        deepAuditCurrentNode=""
        fixing={false}
        showTip={noop}
        hideTip={noop}
        onRetestCurrent={noop}
        onRequestSwitch={noop}
      />
    );

    expect(screen.getByText("342 ms")).toHaveStyle({ color: "var(--warning-fg)" });
    expect(screen.getByText("抖动 ±31 ms")).not.toHaveStyle({ color: "var(--warning-fg)" });
    expect(screen.getByText("2 漂移")).toHaveStyle({ color: "var(--warning-fg)" });
    expect(screen.getByText("固定首选")).toHaveStyle({ color: "var(--text-3)" });
  });
});

function makeConn(overrides: Partial<ClaudeConn>): ClaudeConn {
  return {
    id: "c-1",
    anomaly: false,
    process: "claude.exe",
    host: "api.anthropic.com:443",
    rule: "DomainSuffix",
    chain: "Claude-Fixed → US-1",
    action: "正常放行",
    time: "18:00:01",
    bytesLabel: "12 KB",
    purposeLabel: "核心 API",
    purposeDetail: "对话请求",
    ...overrides,
  };
}

describe("实时连接 CLI Tab 归零回退、口径统一与 Orca 清退护航回归", () => {
  afterEach(() => {
    cleanup();
    vi.restoreAllMocks();
  });

  it("NodesTrafficPage：多端并存消除「客户端」同词异义，且 cli 连接归零后自动回退到全部连接不卡死", async () => {
    useGuardStore.setState({
      config: { ...DEFAULT_CONFIG },
      snapshot: { ...FALLBACK_SNAPSHOT, clashOnline: true, bgClaudeProcs: 3, bgClaudeOrcaProcs: 1 },
      nodesSubTab: "traffic",
      nodesQualityFilter: "usable",
      nodeReport: {
        connected: true,
        endpoint: "pipe",
        groupName: "Claude-Fixed",
        currentNode: "🇺🇸US-01",
        totalRawNodes: 1,
        filteredBlockedCount: 0,
        nodes: [],
      },
      toasts: [],
      ackedFlowIds: [],
      initialized: true,
    });

    const initialConns: ClaudeConn[] = [
      makeConn({ id: "c-orca", process: "orca.exe", clientSurface: "orca", clientSurfaceLabel: "Orca" }),
      makeConn({ id: "c-desk", process: "claude.exe", clientSurface: "desktop", clientSurfaceLabel: "桌面端" }),
      makeConn({ id: "c-cli", process: "node.exe", clientSurface: "cli", clientSurfaceLabel: "独立 CLI" }),
      makeConn({ id: "c-web", process: "chrome.exe", clientSurface: "web", clientSurfaceLabel: "网页端" }),
    ];
    const nextConnsWithoutCli: ClaudeConn[] = [
      makeConn({ id: "c-desk", process: "claude.exe", clientSurface: "desktop", clientSurfaceLabel: "桌面端" }),
      makeConn({ id: "c-web", process: "chrome.exe", clientSurface: "web", clientSurfaceLabel: "网页端" }),
    ];

    const spy = vi
      .spyOn(ipc, "getLiveConnections")
      .mockResolvedValueOnce(initialConns)
      .mockResolvedValue(nextConnsWithoutCli);

    render(<NodesTrafficPage />);

    await waitFor(() => {
      expect(screen.getByTestId("conn-surface-c-cli")).toBeTruthy();
    });

    // 卡片副行写「桌面客户端 1」，筛选 Tab 写「全部客户端 3」，不再同词异义
    const breakdown = screen.getByTestId("flow-surface-breakdown").textContent ?? "";
    expect(breakdown).toContain("Orca 1");
    expect(breakdown).toContain("桌面客户端 1");
    expect(breakdown).toContain("CLI 1");
    expect(breakdown).toContain("网页端 1");
    expect(screen.getByTestId("btn-filter-client-conns").textContent).toContain("全部客户端");
    expect(screen.getByTestId("btn-filter-client-conns").textContent).toContain("3");

    // 切入独立 CLI Tab，仅展示 CLI 连接
    fireEvent.click(screen.getByTestId("btn-filter-cli-conns"));
    expect(screen.getByTestId("conn-surface-c-cli")).toBeTruthy();
    expect(screen.queryByTestId("conn-surface-c-desk")).toBeNull();

    // 模拟下一次拉取时 CLI 与 Orca 全部归零（点击页头刷新），cli Tab 自动回退到全部连接
    act(() => {
      useGuardStore.setState({
        snapshot: { ...useGuardStore.getState().snapshot, bgClaudeOrcaProcs: 0 },
      });
    });
    fireEvent.click(screen.getByRole("button", { name: /刷新连接/ }));

    await waitFor(() => {
      expect(spy).toHaveBeenCalledTimes(2);
      expect(screen.getByTestId("conn-surface-c-desk")).toBeTruthy();
      expect(screen.getByTestId("conn-surface-c-web")).toBeTruthy();
    });
    expect(screen.queryByTestId("btn-filter-cli-conns")).toBeNull();
    expect(screen.getByTestId("btn-filter-client-conns").textContent).toContain("客户端");
    expect(screen.getByTestId("btn-filter-client-conns").textContent).toContain("1");
  });

  it("buildClaudeProcCountsPatch 归零及部分退出分项钳位正确，且 ConsolePage 节点异常态 Orca 清退弹护航弹窗", async () => {
    const snapWithHosts = {
      ...FALLBACK_SNAPSHOT,
      bgClaudeProcs: 3,
      bgClaudeOrcaProcs: 1,
      bgClaudeDesktopProcs: 1,
      bgClaudeCliProcs: 1,
    };
    expect(buildClaudeProcCountsPatch(snapWithHosts, 0)).toEqual({
      bgClaudeProcs: 0,
      bgClaudeOrcaProcs: 0,
      bgClaudeDesktopProcs: 0,
      bgClaudeCliProcs: 0,
    });
    // 未减少（prevSum <= afterCount）时保留精确分项
    expect(buildClaudeProcCountsPatch(snapWithHosts, 3)).toEqual({
      bgClaudeProcs: 3,
      bgClaudeOrcaProcs: 1,
      bgClaudeDesktopProcs: 1,
      bgClaudeCliProcs: 1,
    });
    // 部分退出反例：原分项 2/1/1（总计 4）、afterCount = 1 时必须钳位归零，绝不残留 Orca ×2 · 桌面 ×1 · CLI ×1
    const snapFourProcs = {
      ...FALLBACK_SNAPSHOT,
      bgClaudeProcs: 4,
      bgClaudeOrcaProcs: 2,
      bgClaudeDesktopProcs: 1,
      bgClaudeCliProcs: 1,
    };
    const partialExitPatch = buildClaudeProcCountsPatch(snapFourProcs, 1);
    expect(partialExitPatch).toEqual({
      bgClaudeProcs: 1,
      bgClaudeOrcaProcs: 0,
      bgClaudeDesktopProcs: 0,
      bgClaudeCliProcs: 0,
    });
    const clampedBreakdown = resolveClaudeProcBreakdown({
      ...snapFourProcs,
      ...partialExitPatch,
    });
    expect(clampedBreakdown.compactSummary).toBe("1 进程运行中");
    expect(clampedBreakdown.compactSummary).not.toContain("Orca");
    expect(clampedBreakdown.compactSummary).not.toContain("桌面");
    expect(clampedBreakdown.compactSummary).not.toContain("CLI");

    const exitSpy = vi.fn().mockResolvedValue(undefined);
    const origSafeExit = useGuardStore.getState().safeExitClaude;
    let unmount: (() => void) | null = null;
    try {
      useGuardStore.setState({
        config: { ...DEFAULT_CONFIG, killHoldSeconds: 45 },
        preflight: { ...FALLBACK_PREFLIGHT },
        snapshot: {
          ...FALLBACK_SNAPSHOT,
          nodeDown: true,
          killSwitchActive: false,
          bgClaudeProcs: 2,
          bgClaudeOrcaProcs: 1,
          bgClaudeDesktopProcs: 1,
          bgClaudeCliProcs: 0,
        },
        riskModal: null,
        safeExitClaude: exitSpy,
      });

      const rendered = render(<ConsolePage />);
      unmount = rendered.unmount;
      await waitFor(() => {
        expect(screen.getByTestId("btn-safe-exit-claude")).toBeInTheDocument();
      });
      const btn = screen.getByTestId("btn-safe-exit-claude");
      expect(btn.textContent).toContain("节点异常");
      expect(btn.textContent).toContain("Orca ×1 · 桌面 ×1");

      fireEvent.click(btn);
      expect(exitSpy).not.toHaveBeenCalled();
      const modal = useGuardStore.getState().riskModal;
      expect(modal?.open).toBe(true);
      expect(modal?.badge).toBe("清退与防复活");
      expect(modal?.rows[0]?.value).toBe("Orca ×1 · 桌面 ×1");
      unmount();
      unmount = null;
    } finally {
      unmount?.();
      useGuardStore.setState({ safeExitClaude: origSafeExit, riskModal: null });
    }
  });
});

describe("控制台自动巡检倒计时状态机（区分等待、顺延与实际执行中）", () => {
  afterEach(() => {
    cleanup();
    vi.useRealTimers();
    vi.restoreAllMocks();
  });

  it("formatAuditCountdownLabel 纯函数严格区分 4 种状态，且 FALLBACK_SNAPSHOT 对齐 30m 周期", () => {
    expect(
      formatAuditCountdownLabel({ remainSec: 65, refreshing: false, deepAuditRunning: false })
    ).toBe("巡检 01:05");
    expect(
      formatAuditCountdownLabel({ remainSec: 0, refreshing: false, deepAuditRunning: false })
    ).toBe("即将复核");
    expect(
      formatAuditCountdownLabel({ remainSec: 0, refreshing: false, deepAuditRunning: true })
    ).toBe("深检中已顺延");
    expect(
      formatAuditCountdownLabel({ remainSec: 0, refreshing: true, deepAuditRunning: false })
    ).toBe("复核中...");
    expect(
      formatAuditCountdownLabel({ remainSec: 120, refreshing: true, deepAuditRunning: true })
    ).toBe("复核中...");

    // FALLBACK_SNAPSHOT.nextFullAuditEpochMs 必须与 30m（FULL_AUDIT_INTERVAL_MS * 2）周期对齐
    const deltaMs = FALLBACK_SNAPSHOT.nextFullAuditEpochMs - Date.now();
    expect(deltaMs).toBeGreaterThan(FULL_AUDIT_INTERVAL_MS * 1.5);
    expect(deltaMs).toBeLessThanOrEqual(FULL_AUDIT_INTERVAL_MS * 2 + 5_000);
  });

  it("可控时钟下 ConsolePage 依次展现：巡检 MM:SS → 到期未执行（即将复核）→ 深检占用（深检中已顺延）→ 实际执行（复核中...）", () => {
    vi.useFakeTimers();
    const baseNow = new Date("2026-12-14T20:00:00.000Z").getTime();
    vi.setSystemTime(baseNow);

    const prevState = useGuardStore.getState();
    let unmount: (() => void) | null = null;
    try {
      useGuardStore.setState({
        config: { ...DEFAULT_CONFIG },
        preflight: { ...FALLBACK_PREFLIGHT },
        checking: false,
        deepAudit: {
          ...prevState.deepAudit,
          running: false,
          currentIndex: 0,
          total: 0,
          message: "",
        },
        snapshot: {
          ...FALLBACK_SNAPSHOT,
          bgClaudeProcs: 1,
          nextFullAuditEpochMs: baseNow + 65_000,
        },
      });

      const rendered = render(<ConsolePage />);
      unmount = rendered.unmount;

      const subEl = () => screen.getByTestId("console-audit-countdown");

      // ① 倒计时运行中（巡检 MM:SS）
      expect(subEl().textContent).toContain("巡检 01:05");
      expect(subEl().textContent).not.toContain("复核中...");

      // 推进 5 秒确认倒计时按 wall-clock 正常递减
      act(() => {
        vi.advanceTimersByTime(5_000);
      });
      expect(subEl().textContent).toContain("巡检 01:00");

      // ② 到达截止时间但后台尚未开始执行：显示「即将复核」，绝不提前显示「复核中...」
      act(() => {
        vi.advanceTimersByTime(61_000);
      });
      expect(subEl().textContent).toContain("即将复核");
      expect(subEl().textContent).not.toContain("复核中...");

      // ③ 深度审计占用：显示「深检中已顺延」
      act(() => {
        useGuardStore.setState({
          deepAudit: {
            ...useGuardStore.getState().deepAudit,
            running: true,
            currentIndex: 2,
            total: 10,
            message: "正在核验节点",
          },
        });
      });
      expect(subEl().textContent).toContain("深检中已顺延");
      expect(subEl().textContent).not.toContain("复核中...");

      // ④ 真实预检实际执行中（checking === true）：显示「复核中...」
      act(() => {
        useGuardStore.setState({ checking: true });
      });
      expect(subEl().textContent).toContain("复核中...");
    } finally {
      unmount?.();
      useGuardStore.setState({
        checking: prevState.checking,
        deepAudit: prevState.deepAudit,
        snapshot: prevState.snapshot,
      });
    }
  });
});

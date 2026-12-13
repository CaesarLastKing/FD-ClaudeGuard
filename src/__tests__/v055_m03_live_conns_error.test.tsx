import { act, render, screen } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { DEFAULT_CONFIG, FALLBACK_SNAPSHOT, ipc } from "@/lib/ipc";
import { NodesTrafficPage } from "@/pages/NodesTrafficPage";
import { useGuardStore } from "@/stores/guardStore";
import type { ClaudeConn } from "@/types/guard";

const SAMPLE_ANOMALY_CONN: ClaudeConn = {
  id: "conn-anom-1",
  anomaly: true,
  process: "Claude.exe",
  host: "api.anthropic.com:443",
  rule: "Match",
  chain: "DIRECT",
  action: "直连泄漏",
  time: "12:00:00",
  startedAtMs: 1_760_000_000_000,
  bytesLabel: "1.2 KB",
  domainCategory: "core_api",
  purposeLabel: "核心 API",
  purposeDetail: "主对话请求",
  isUnlistedDomain: false,
  clientSurface: "desktop",
  clientSurfaceLabel: "客户端",
  acked: false,
  severeLeak: true,
};

describe("M-03 NodesTrafficPage 连接采集失败与真实空列表分离", () => {
  beforeEach(() => {
    vi.useFakeTimers();
    vi.setSystemTime(new Date(1_760_000_010_000));
    vi.restoreAllMocks();
    Object.defineProperty(document, "hidden", {
      configurable: true,
      get: () => false,
    });
    useGuardStore.setState({
      config: { ...DEFAULT_CONFIG },
      snapshot: {
        ...FALLBACK_SNAPSHOT,
        clashOnline: true,
        bgClaudeProcs: 1,
        liveFlowAnomalies: 1,
        activeFlowAnomalies: 1,
      },
      nodesSubTab: "traffic",
      nodesQualityFilter: "usable",
      nodeReport: {
        connected: true,
        endpoint: "pipe",
        groupName: "Claude-Fixed",
        currentNode: "US-01",
        totalRawNodes: 1,
        filteredBlockedCount: 0,
        nodes: [],
      },
      toasts: [],
      ackedFlowIds: [],
      initialized: true,
    });
  });

  afterEach(() => {
    vi.useRealTimers();
  });

  it("三步序列：有 1 条未确认异常 → 连续两次采集失败（保留缓存列表/采样时间/角标=1，跃迁仅记 1 次日志）→ 恢复且返回 [] 才清零", async () => {
    let callIndex = 0;
    vi.spyOn(ipc, "getLiveConnections").mockImplementation(async () => {
      callIndex += 1;
      if (callIndex === 1) return [SAMPLE_ANOMALY_CONN];
      if (callIndex === 2 || callIndex === 3) {
        throw new Error("未检测到在线的 Clash Verge Mihomo 实例");
      }
      return [];
    });
    const logSpy = vi.spyOn(ipc, "logFrontendEvent").mockResolvedValue(undefined);

    render(<NodesTrafficPage />);

    // Step 1：首次拉取成功，返回 1 条未确认异常（已过 10s）
    await act(async () => {
      await Promise.resolve();
    });
    expect(screen.getByText("api.anthropic.com")).toBeTruthy();
    expect(screen.getByText("10s")).toBeTruthy();
    expect(useGuardStore.getState().snapshot.liveFlowAnomalies).toBe(1);
    expect(screen.queryByTestId("live-conns-stale-banner")).toBeNull();

    // Step 2a：推进 3s 触发首次采集失败 -> 保留列表与角标=1，计时在失联瞬间暂停在 12s（不再随后续 tick 增长），显示缓存横幅，记 1 次 WARN
    await act(async () => {
      await vi.advanceTimersByTimeAsync(3000);
    });
    const banner = screen.getByTestId("live-conns-stale-banner");
    expect(banner.textContent).toContain("连接采集失败，当前展示上次缓存数据");
    expect(screen.getByText("api.anthropic.com")).toBeTruthy();
    expect(useGuardStore.getState().snapshot.liveFlowAnomalies).toBe(1);
    expect(screen.getByText("12s")).toBeTruthy();
    expect(logSpy).toHaveBeenCalledTimes(1);
    expect(logSpy).toHaveBeenLastCalledWith(
      "WARN",
      "NodesTrafficPage",
      expect.stringContaining("拉取实时连接失败")
    );

    // Step 2b：再推进 3s 连续第二次失败 -> 采样计时保持冻结在 12s，不重复刷 WARN 日志
    await act(async () => {
      await vi.advanceTimersByTimeAsync(3000);
    });
    expect(screen.getByText("12s")).toBeTruthy();
    expect(logSpy).toHaveBeenCalledTimes(1);
    expect(useGuardStore.getState().snapshot.liveFlowAnomalies).toBe(1);

    // Step 3：再推进 3s 恢复成功并返回真实空列表 [] -> 模拟后端同步广播清零快照，前端清空列表、隐藏横幅并记录 1 次恢复日志
    await act(async () => {
      useGuardStore.setState((s) => ({
        snapshot: { ...s.snapshot, liveFlowAnomalies: 0, activeFlowAnomalies: 0 },
      }));
      await vi.advanceTimersByTimeAsync(3000);
    });
    expect(screen.queryByTestId("live-conns-stale-banner")).toBeNull();
    expect(screen.queryByText("api.anthropic.com")).toBeNull();
    expect(useGuardStore.getState().snapshot.liveFlowAnomalies).toBe(0);
    expect(logSpy).toHaveBeenCalledTimes(2);
    expect(logSpy).toHaveBeenLastCalledWith(
      "INFO",
      "NodesTrafficPage",
      expect.stringContaining("恢复")
    );
  });
});

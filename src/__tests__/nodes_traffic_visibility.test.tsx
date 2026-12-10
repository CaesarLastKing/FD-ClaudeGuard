import { act, render } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { DEFAULT_CONFIG, FALLBACK_SNAPSHOT, ipc } from "@/lib/ipc";
import { NodesTrafficPage } from "@/pages/NodesTrafficPage";
import { useGuardStore } from "@/stores/guardStore";

describe("NodesTrafficPage 窗口隐藏暂停实时连接轮询", () => {
  let hiddenValue = false;

  beforeEach(() => {
    vi.useFakeTimers();
    vi.restoreAllMocks();
    hiddenValue = false;
    Object.defineProperty(document, "hidden", {
      configurable: true,
      get: () => hiddenValue,
    });
    useGuardStore.setState({
      config: { ...DEFAULT_CONFIG },
      snapshot: { ...FALLBACK_SNAPSHOT, clashOnline: true, bgClaudeProcs: 2 },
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
  });

  afterEach(() => {
    vi.useRealTimers();
  });

  it("窗口隐藏后暂停 getLiveConnections 轮询，恢复可见时立即拉取并恢复 3s 轮询", async () => {
    const spy = vi.spyOn(ipc, "getLiveConnections").mockResolvedValue([]);
    render(<NodesTrafficPage />);

    // 挂载时首次立即拉取
    await act(async () => {
      await Promise.resolve();
    });
    expect(spy).toHaveBeenCalledTimes(1);

    // 可见态推进 3s，触发第 2 次轮询
    await act(async () => {
      await vi.advanceTimersByTimeAsync(3000);
    });
    expect(spy).toHaveBeenCalledTimes(2);

    // 模拟主窗口隐藏到托盘
    hiddenValue = true;
    await act(async () => {
      document.dispatchEvent(new Event("visibilitychange"));
      await vi.advanceTimersByTimeAsync(15000);
    });
    // 隐藏 15 秒期间 0 次额外轮询
    expect(spy).toHaveBeenCalledTimes(2);

    // 模拟主窗口重新可见
    hiddenValue = false;
    await act(async () => {
      document.dispatchEvent(new Event("visibilitychange"));
      await Promise.resolve();
    });
    expect(spy).toHaveBeenCalledTimes(3);

    // 恢复可见后继续按 3s 轮询
    await act(async () => {
      await vi.advanceTimersByTimeAsync(3000);
    });
    expect(spy).toHaveBeenCalledTimes(4);
  });
});

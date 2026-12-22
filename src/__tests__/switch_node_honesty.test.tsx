import { describe, it, expect, vi, afterEach } from "vitest";
import { render, screen, act, fireEvent, cleanup } from "@testing-library/react";
import { useGuardStore } from "@/stores/guardStore";
import { NodesTrafficPage } from "@/pages/NodesTrafficPage";
import { DEFAULT_CONFIG, FALLBACK_PREFLIGHT, FALLBACK_SNAPSHOT, ipc } from "@/lib/ipc";
import type { NodeItem, NodeReport } from "@/types/guard";

const baseRow: NodeItem = {
  name: "US-NEW",
  regionCode: "US",
  nodeType: "VMess",
  blocked: false,
  claudeStatus: "ok",
  claudeLabel: "Claude ✓",
  score: 80,
  delayMs: 85,
  dropRatePct: 0,
  jitterMs: 10,
  riskLevel: "isp",
  recommendation: "可用",
  isCurrent: false,
};

function makeReport(currentNode: string): NodeReport {
  return {
    connected: true,
    endpoint: "pipe",
    groupName: "Claude-Fixed",
    currentNode,
    totalRawNodes: 2,
    filteredBlockedCount: 0,
    nodes: ["US-OLD", "US-NEW"].map((name) => ({
      ...baseRow,
      name,
      isCurrent: name === currentNode,
    })),
  };
}

function setupStore(opts?: { bgClaudeProcs?: number; calm24h?: boolean }) {
  const snap = {
    ...FALLBACK_SNAPSHOT,
    currentNode: "US-OLD",
    bgClaudeProcs: opts?.bgClaudeProcs ?? 1,
    nodeDown: false,
    rev: 10,
  };
  useGuardStore.setState({
    snapshot: snap,
    nodeReport: makeReport("US-OLD"),
    toasts: [],
    riskModal: null,
    config: { ...DEFAULT_CONFIG, calm24h: opts?.calm24h ?? false },
    fixing: false,
    switchingNodeName: null,
    verifyingAgyNode: false,
    refreshNodes: async () => true,
    refreshAccountAudit: async () => {},
  });
  return snap;
}

describe("P1-4 & P1-5: 切节点清零残留拦截与读回诚实性", () => {
  afterEach(() => {
    cleanup();
    vi.restoreAllMocks();
  });

  it("P1-4: 普通主按钮清退后仍有残留进程时必须拦停并报 danger，绝不调用 switchLockedNode", async () => {
    setupStore({ bgClaudeProcs: 2, calm24h: false });
    vi.spyOn(ipc, "getLiveConnections").mockResolvedValue([]);
    vi.spyOn(ipc, "killClaudeProcesses").mockResolvedValue({
      beforeCount: 2,
      afterCount: 1,
      telemetryClearedBytes: 0,
      killHoldActive: true,
      message: "仍有残留",
    });
    const switchSpy = vi.spyOn(ipc, "switchLockedNode");

    render(<NodesTrafficPage />);
    fireEvent.click(await screen.findByText("切换锁定"));
    await act(async () => {
      await useGuardStore.getState().riskModal?.onPrimary();
    });

    expect(switchSpy).not.toHaveBeenCalled();
    const lastToast = useGuardStore.getState().toasts.at(-1);
    expect(lastToast?.type).toBe("danger");
    expect(lastToast?.title).toContain("残留");
  });

  it("P1-4: 普通主按钮清退抛出异常时必须拦停并报 danger，绝不调用 switchLockedNode", async () => {
    setupStore({ bgClaudeProcs: 1, calm24h: false });
    vi.spyOn(ipc, "getLiveConnections").mockResolvedValue([]);
    vi.spyOn(ipc, "killClaudeProcesses").mockRejectedValue(new Error("权限不足"));
    const switchSpy = vi.spyOn(ipc, "switchLockedNode");

    render(<NodesTrafficPage />);
    fireEvent.click(await screen.findByText("切换锁定"));
    await act(async () => {
      await useGuardStore.getState().riskModal?.onPrimary();
    });

    expect(switchSpy).not.toHaveBeenCalled();
    const lastToast = useGuardStore.getState().toasts.at(-1);
    expect(lastToast?.type).toBe("danger");
    expect(lastToast?.title).toContain("失败");
  });

  it("P1-4: 普通主按钮确认清零(afterCount=0)后必须以 forceIgnoreRisk=false 发起切点", async () => {
    const snap = setupStore({ bgClaudeProcs: 1, calm24h: false });
    vi.spyOn(ipc, "getLiveConnections").mockResolvedValue([]);
    vi.spyOn(ipc, "getNodesAndQuality").mockResolvedValue(makeReport("US-NEW"));
    vi.spyOn(ipc, "killClaudeProcesses").mockResolvedValue({
      beforeCount: 1,
      afterCount: 0,
      telemetryClearedBytes: 0,
      killHoldActive: true,
      message: "已清零",
    });
    const switchSpy = vi.spyOn(ipc, "switchLockedNode").mockResolvedValue({
      switched: true,
      nodeName: "US-NEW",
      report: FALLBACK_PREFLIGHT,
      snapshot: { ...snap, rev: 11, currentNode: "US-NEW", bgClaudeProcs: 0 },
      message: "已切换",
    });

    render(<NodesTrafficPage />);
    fireEvent.click(await screen.findByText("切换锁定"));
    await act(async () => {
      await useGuardStore.getState().riskModal?.onPrimary();
    });

    expect(switchSpy).toHaveBeenCalledWith("US-NEW", false);
    expect(useGuardStore.getState().toasts.at(-1)?.type).toBe("ok");
  });

  it("P1-4: 独立强制切换按钮(onDanger)保留 forceIgnoreRisk=true 语义", async () => {
    const snap = setupStore({ bgClaudeProcs: 1, calm24h: false });
    vi.spyOn(ipc, "getLiveConnections").mockResolvedValue([]);
    vi.spyOn(ipc, "getNodesAndQuality").mockResolvedValue(makeReport("US-NEW"));
    const switchSpy = vi.spyOn(ipc, "switchLockedNode").mockResolvedValue({
      switched: true,
      nodeName: "US-NEW",
      report: FALLBACK_PREFLIGHT,
      snapshot: { ...snap, rev: 11, currentNode: "US-NEW", bgClaudeProcs: 1 },
      message: "已强切",
    });

    render(<NodesTrafficPage />);
    fireEvent.click(await screen.findByText("切换锁定"));
    await act(async () => {
      await useGuardStore.getState().riskModal?.onDanger?.();
    });

    expect(switchSpy).toHaveBeenCalledWith("US-NEW", true);
  });

  it("P1-5: 读回双旧(US-OLD)即使 switched=true 也必须报 danger 严禁报 ok", async () => {
    const snap = setupStore({ bgClaudeProcs: 0 });
    vi.spyOn(ipc, "getNodesAndQuality").mockResolvedValue(makeReport("US-OLD"));
    vi.spyOn(ipc, "switchLockedNode").mockResolvedValue({
      switched: true,
      nodeName: "US-NEW",
      report: FALLBACK_PREFLIGHT,
      snapshot: { ...snap, rev: 11, currentNode: "US-OLD" },
      message: "已切换",
    });

    await useGuardStore.getState().switchNode("US-NEW", false);
    const lastToast = useGuardStore.getState().toasts.at(-1);
    expect(lastToast?.type).toBe("danger");
    expect(lastToast?.title).toContain("读回不一致");
  });

  it("P1-5: 快照为新节点但节点列表读回旧节点必须报 danger", async () => {
    const snap = setupStore({ bgClaudeProcs: 0 });
    vi.spyOn(ipc, "getNodesAndQuality").mockResolvedValue(makeReport("US-OLD"));
    vi.spyOn(ipc, "switchLockedNode").mockResolvedValue({
      switched: true,
      nodeName: "US-NEW",
      report: FALLBACK_PREFLIGHT,
      snapshot: { ...snap, rev: 11, currentNode: "US-NEW" },
      message: "已切换",
    });

    await useGuardStore.getState().switchNode("US-NEW", false);
    const lastToast = useGuardStore.getState().toasts.at(-1);
    expect(lastToast?.type).toBe("danger");
    expect(lastToast?.title).toContain("读回不一致");
  });

  it("P1-5: 附属节点列表刷新失败但快照已证实切换到新节点时保留 ok 并附带刷新失败说明", async () => {
    const snap = setupStore({ bgClaudeProcs: 0 });
    vi.spyOn(ipc, "getNodesAndQuality").mockRejectedValue(new Error("timeout"));
    vi.spyOn(ipc, "switchLockedNode").mockResolvedValue({
      switched: true,
      nodeName: "US-NEW",
      report: FALLBACK_PREFLIGHT,
      snapshot: { ...snap, rev: 11, currentNode: "US-NEW" },
      message: "已切换锁定节点至 US-NEW",
    });

    await useGuardStore.getState().switchNode("US-NEW", false);
    const lastToast = useGuardStore.getState().toasts.at(-1);
    expect(lastToast?.type).toBe("ok");
    expect(lastToast?.body).toContain("US-NEW");
    expect(lastToast?.body).toContain("节点面板暂未刷新");
  });

  it("P1-5: 运行态双端已证实成功但写盘失败或存在告警时必须报 info 而非纯 ok", async () => {
    const snap = setupStore({ bgClaudeProcs: 0 });
    vi.spyOn(ipc, "getNodesAndQuality").mockResolvedValue(makeReport("US-NEW"));
    vi.spyOn(ipc, "switchLockedNode").mockResolvedValue({
      switched: true,
      nodeName: "US-NEW",
      report: FALLBACK_PREFLIGHT,
      snapshot: { ...snap, rev: 11, currentNode: "US-NEW" },
      message: "运行态已切换至 US-NEW，但写盘失败",
      configPersisted: false,
      cleanupFailed: false,
      warnings: ["本地锁定配置写盘失败（重启后可能回退）"],
    } as Awaited<ReturnType<typeof ipc.switchLockedNode>>);

    await useGuardStore.getState().switchNode("US-NEW", false);
    const lastToast = useGuardStore.getState().toasts.at(-1);
    expect(lastToast?.type).toBe("info");
    expect(lastToast?.title).toContain("部分告警");
    expect(lastToast?.body).toContain("写盘失败");
  });

  it("P1-5: 双端读回一致且无告警时正常报 ok", async () => {
    const snap = setupStore({ bgClaudeProcs: 0 });
    vi.spyOn(ipc, "getNodesAndQuality").mockResolvedValue(makeReport("US-NEW"));
    vi.spyOn(ipc, "switchLockedNode").mockResolvedValue({
      switched: true,
      nodeName: "US-NEW",
      report: FALLBACK_PREFLIGHT,
      snapshot: { ...snap, rev: 11, currentNode: "US-NEW" },
      message: "已切换锁定节点至 US-NEW",
      configPersisted: true,
      cleanupFailed: false,
      warnings: [],
    } as Awaited<ReturnType<typeof ipc.switchLockedNode>>);

    await useGuardStore.getState().switchNode("US-NEW", false);
    const lastToast = useGuardStore.getState().toasts.at(-1);
    expect(lastToast?.type).toBe("ok");
    expect(lastToast?.title).toBe("已切换锁定节点");
  });
});

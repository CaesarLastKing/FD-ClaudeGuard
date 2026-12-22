import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen, within } from "@testing-library/react";
import { ipc } from "@/lib/ipc";
import { NodesTrafficPage } from "@/pages/NodesTrafficPage";
import {
  buildAgyVerifyOutcomeToast,
  canAutoVerifyAgyOnBootstrap,
  formatRelativeVerifyTime,
  hasAgyInferProof,
  resolveAgyDisplayState,
} from "@/pages/nodes/agyStatusHelpers";
import { useGuardStore } from "@/stores/guardStore";
import type { GuardStore } from "@/stores/guardStoreTypes";
import type { NodeItem, NodeReport } from "@/types/guard";

function makeNode(overrides: Partial<NodeItem> = {}): NodeItem {
  return {
    name: "UnitedStates 04",
    nodeType: "Vless",
    regionCode: "US",
    regionLabel: "美国 · Vless",
    maskedIp: "38.190.xx.11",
    delayMs: 185,
    jitterMs: 32,
    dropRatePct: 0,
    score: 86,
    asnPurity: "ISP 住宅",
    asnShort: "ISP 住宅",
    anthropicProbe: "可达",
    cfBlocked: false,
    blocked: false,
    isCurrent: false,
    recommendation: "固定首选",
    claudeStatus: "ok",
    claudeLabel: "Claude ✓",
    geminiStatus: "ok",
    geminiLabel: "AGY ✓",
    ...overrides,
  };
}

function renderQualityNodes(
  nodes: NodeItem[],
  currentNode = "UnitedStates 04",
  storeOverrides: Partial<GuardStore> = {}
) {
  useGuardStore.setState({
    nodesSubTab: "quality",
    nodesQualityFilter: "usable",
    retestingCurrentNode: false,
    verifyingAgyNode: false,
    fixing: false,
    switchingNodeName: null,
    snapshot: { ...useGuardStore.getState().snapshot, nodeDown: false },
    nodeReport: {
      connected: true,
      endpoint: "\\\\.\\pipe\\verge-mihomo",
      groupName: "Claude-Fixed",
      currentNode,
      totalRawNodes: nodes.length,
      filteredBlockedCount: 0,
      nodes,
    } as NodeReport,
    ...storeOverrides,
  });
  return render(<NodesTrafficPage />);
}

describe("AGY 真实登录验证交互、状态区分与辅助函数单测", () => {
  const origRetest = useGuardStore.getState().retestCurrentLockedNode;
  const origVerifyAgy = useGuardStore.getState().verifyAgyForCurrentNode;

  const resetStore = () =>
    useGuardStore.setState({
      retestCurrentLockedNode: origRetest,
      verifyAgyForCurrentNode: origVerifyAgy,
      retestingCurrentNode: false,
      verifyingAgyNode: false,
      switchingNodeName: null,
      activeTab: "console",
      initialized: false,
      toasts: [],
    });

  beforeEach(() => {
    vi.restoreAllMocks();
    resetStore();
  });

  afterEach(() => {
    cleanup();
    resetStore();
  });

  it("平台支持列区分绿勾（实测通过）与灰勾（仅匿名接口可达），悬停气泡说明明确", () => {
    const nowSec = Math.floor(Date.now() / 1000);
    renderQualityNodes([
      makeNode({
        name: "UnitedStates 04",
        isCurrent: true,
        agyAuthStatus: "verified_ok",
        agyAuthVerifiedAtUnix: nowSec - 20,
        agyAuthExitChain: "Claude-Fixed → UnitedStates 04",
      }),
      makeNode({
        name: "UnitedStates 01",
        isCurrent: false,
        agyAuthStatus: undefined,
        geminiStatus: "ok",
        geminiLabel: "AGY ✓",
      }),
    ]);

    const verified = screen.getByTestId("agy-status-verified");
    expect(verified).toHaveClass("plat-ok");
    expect(verified).toHaveTextContent("AGY");
    fireEvent.mouseEnter(verified);
    const verifiedTip = screen.getByTestId("node-hover-tooltip");
    expect(verifiedTip).toHaveTextContent("已通过配额登录验证");
    expect(verifiedTip).toHaveTextContent("请点右侧「验 AGY」复核");
    fireEvent.mouseLeave(verified);

    const reachable = screen.getByTestId("agy-status-reachable");
    expect(reachable).toHaveClass("plat-gray-check");
    expect(reachable).toHaveTextContent("AGY");
    fireEvent.mouseEnter(reachable);
    const reachableTip = screen.getByTestId("node-hover-tooltip");
    expect(reachableTip).toHaveTextContent("仅匿名网络可达");
    expect(reachableTip).toHaveTextContent("未验 AGY 推理准入");
    expect(reachableTip).not.toHaveTextContent("未见送中");
    fireEvent.mouseLeave(reachable);
  });

  it("平台支持列正确渲染实测限区、匿名限区、未登录、出口未确认与待测状态", () => {
    renderQualityNodes(
      [
        makeNode({
          name: "UnitedStates 02",
          isCurrent: true,
          agyAuthStatus: "verified_restricted",
          agyAuthRegion: "CN",
        }),
        makeNode({
          name: "Japan 01",
          regionCode: "JP",
          agyAuthStatus: undefined,
          geminiStatus: "cn_redirect",
          geminiLabel: "AGY 限区",
        }),
        makeNode({ name: "Japan 02", regionCode: "JP", agyAuthStatus: "unauthenticated" }),
        makeNode({ name: "Singapore 01", regionCode: "SG", agyAuthStatus: "exit_unconfirmed" }),
        makeNode({
          name: "Singapore 04",
          regionCode: "SG",
          agyAuthStatus: undefined,
          geminiStatus: "unknown",
          geminiLabel: "AGY 待测",
        }),
      ],
      "UnitedStates 02"
    );

    expect(screen.getByText("AGY 限区 · CN")).toHaveClass("guard-chip-fail");
    expect(screen.getByText("AGY 限区")).toHaveClass("guard-chip-warn");
    expect(screen.getByText("AGY 未登录")).toHaveClass("guard-chip-neutral");
    expect(screen.getByText("AGY 出口未确认")).toHaveClass("guard-chip-warn");
    expect(screen.getByText("AGY 待测")).toHaveClass("guard-chip-neutral");
  });

  it("操作列并排展示「测节点」「验 AGY」且各司其职，平台支持列不包含任何按钮", () => {
    const retestMock = vi.fn().mockResolvedValue(true);
    const verifyMock = vi.fn().mockResolvedValue(true);
    renderQualityNodes(
      [makeNode({ name: "UnitedStates 04", isCurrent: true, agyAuthStatus: "verified_ok" })],
      "UnitedStates 04",
      { retestCurrentLockedNode: retestMock, verifyAgyForCurrentNode: verifyMock }
    );

    const retestBtn = screen.getByTestId("btn-retest-current-node");
    const verifyBtn = screen.getByTestId("btn-verify-agy-current");
    expect(retestBtn).toHaveTextContent("测节点");
    expect(verifyBtn).toHaveTextContent("验 AGY");
    expect(retestBtn.parentElement).toBe(verifyBtn.parentElement);

    const row = screen.getByTestId("agy-status-verified").closest(".node-row-grid") as HTMLElement;
    expect(within(row.children[1] as HTMLElement).queryAllByRole("button")).toHaveLength(0);

    fireEvent.click(retestBtn);
    expect(retestMock).toHaveBeenCalledTimes(1);
    expect(verifyMock).not.toHaveBeenCalled();

    retestMock.mockClear();
    fireEvent.click(verifyBtn);
    expect(verifyMock).toHaveBeenCalledTimes(1);
    expect(verifyMock).toHaveBeenCalledWith(true, false);
    expect(retestMock).not.toHaveBeenCalled();
  });

  it("verifyingAgyNode 为 true 时禁用双按钮与刷新列表，且 AGY 列显示「验 AGY 中」", () => {
    renderQualityNodes(
      [makeNode({ name: "UnitedStates 04", isCurrent: true, agyAuthStatus: "verified_ok" })],
      "UnitedStates 04",
      { verifyingAgyNode: true }
    );

    expect(screen.getByTestId("btn-retest-current-node")).toBeDisabled();
    expect(screen.getByTestId("btn-verify-agy-current")).toBeDisabled();
    expect(screen.getByRole("button", { name: "刷新列表" })).toBeDisabled();
    expect(screen.getByTestId("agy-status-verifying")).toHaveTextContent("验 AGY 中");
  });

  it("当前锁定节点不可用且 agyAuthStatus 为 verified_ok 时降级显示「AGY 历史通过」而非绿勾", () => {
    renderQualityNodes(
      [makeNode({ name: "UnitedStates 04", isCurrent: true, agyAuthStatus: "verified_ok" })],
      "UnitedStates 04",
      { snapshot: { ...useGuardStore.getState().snapshot, nodeDown: true } }
    );

    expect(screen.queryByTestId("agy-status-verified")).toBeNull();
    const chip = screen.getByText("AGY 历史通过");
    expect(chip).toHaveClass("guard-chip-neutral");
    fireEvent.mouseEnter(chip);
    const tip = screen.getByTestId("node-hover-tooltip");
    expect(tip).toHaveTextContent("当前锁定节点不可用");
    expect(tip).toHaveTextContent("恢复后请重验");
    fireEvent.mouseLeave(chip);
  });

  it("setActiveTab 切入 nodes 在 verifyingAgyNode 为 true 时不调用 getNodesAndQuality 打断验真", () => {
    const getNodesSpy = vi.spyOn(ipc, "getNodesAndQuality").mockResolvedValue(useGuardStore.getState().nodeReport);
    useGuardStore.setState({ verifyingAgyNode: true, activeTab: "console" });
    useGuardStore.getState().setActiveTab("nodes");
    expect(useGuardStore.getState().activeTab).toBe("nodes");
    expect(getNodesSpy).not.toHaveBeenCalled();
  });

  it("verifyAgyForCurrentNode 走 catch 且期间发生跳过事件时触发补偿刷新，并守卫互斥", async () => {
    let rejectVerify!: (err: Error) => void;
    vi.spyOn(ipc, "verifyAgyForCurrentNode").mockImplementation(
      () => new Promise((_, rej) => { rejectVerify = rej; })
    );
    const getNodesSpy = vi.spyOn(ipc, "getNodesAndQuality").mockResolvedValue(useGuardStore.getState().nodeReport);
    useGuardStore.setState({ initialized: true, activeTab: "nodes" });

    const verifyPromise = useGuardStore.getState().verifyAgyForCurrentNode(true, true);
    expect(useGuardStore.getState().verifyingAgyNode).toBe(true);
    expect(await useGuardStore.getState().retestCurrentLockedNode()).toBe(false);

    useGuardStore.getState().setPreflightFromEvent({ ...useGuardStore.getState().preflight });
    expect(getNodesSpy).not.toHaveBeenCalled();

    rejectVerify(new Error("mock verify fail"));
    expect(await verifyPromise).toBe(false);
    expect(useGuardStore.getState().verifyingAgyNode).toBe(false);
    expect(getNodesSpy).toHaveBeenCalledTimes(1);
    expect(getNodesSpy).toHaveBeenCalledWith(false);
  });

  it("agyStatusHelpers：相对时间格式化、出口 IP 变更提示与 Toast 全分支", () => {
    const nowMs = 1_700_000_000_000;
    const nowSec = Math.floor(nowMs / 1000);
    expect(formatRelativeVerifyTime(undefined, nowMs)).toBe("历史记录");
    expect(formatRelativeVerifyTime(nowSec - 45, nowMs)).toBe("刚刚");
    expect(formatRelativeVerifyTime(nowSec - 15 * 60, nowMs)).toBe("15分前");
    expect(formatRelativeVerifyTime(nowSec - 3 * 3600, nowMs)).toBe("3小时前");
    expect(formatRelativeVerifyTime(nowSec - 2 * 86400, nowMs)).toBe("2天前");

    const ipChanged = resolveAgyDisplayState(
      makeNode({
        isCurrent: true,
        maskedIp: "38.190.xx.99",
        agyAuthStatus: "verified_ok",
        agyAuthExitIp: "38.190.xx.11",
        agyAuthVerifiedAtUnix: nowSec - 120,
      }),
      nowMs
    );
    expect(ipChanged.tip).toContain("38.190.xx.99");
    expect(ipChanged.tip).toContain("38.190.xx.11");
    expect(ipChanged.tip).toContain("建议重验");

    const ipSame = resolveAgyDisplayState(
      makeNode({
        isCurrent: true,
        maskedIp: "38.190.xx.11",
        agyAuthStatus: "verified_ok",
        agyAuthExitIp: "38.190.xx.11",
        agyAuthVerifiedAtUnix: nowSec - 120,
      }),
      nowMs
    );
    expect(ipSame.tip).not.toContain("建议重验");

    const okToast = buildAgyVerifyOutcomeToast(
      makeNode({ agyAuthStatus: "verified_ok", agyAuthExitChain: "Claude-Fixed → UnitedStates 04" }),
      "UnitedStates 04"
    );
    expect(okToast.ok).toBe(true);
    expect(okToast.type).toBe("ok");
    expect(okToast.title).toBe("AGY 配额登录验证通过");
    expect(okToast.body).toContain("→ 绿勾 ✓ AGY");
    expect(okToast.body).not.toContain("✓ AGY 推理");

    const inferToast = buildAgyVerifyOutcomeToast(
      makeNode({
        agyAuthStatus: "verified_ok",
        agyInferVerified: true,
        agyAuthExitChain: "Claude-Fixed → UnitedStates 04",
      }),
      "UnitedStates 04"
    );
    expect(inferToast.ok).toBe(true);
    expect(inferToast.type).toBe("ok");
    expect(inferToast.title).toBe("AGY 推理准入验证通过");
    expect(inferToast.body).toContain("→ 绿勾 ✓ AGY 推理");

    const restricted = buildAgyVerifyOutcomeToast(
      makeNode({ agyAuthStatus: "verified_restricted", agyAuthRegion: "CN" }),
      "UnitedStates 02"
    );
    expect(restricted.ok).toBe(false);
    expect(restricted.type).toBe("danger");
    expect(restricted.title).toContain("CN");

    const unauth = buildAgyVerifyOutcomeToast(makeNode({ agyAuthStatus: "unauthenticated" }), "US 04");
    expect(unauth.ok).toBe(false);
    expect(unauth.title).toContain("未登录");
    expect(unauth.body).toContain("agy login");

    const unconfirmed = buildAgyVerifyOutcomeToast(
      makeNode({ agyAuthStatus: "exit_unconfirmed", agyAuthDetail: "探测期间切换节点" }),
      "US 04"
    );
    expect(unconfirmed.ok).toBe(false);
    expect(unconfirmed.title).toContain("出口未确认");
    expect(unconfirmed.body).toContain("探测期间切换节点");

    const missing = buildAgyVerifyOutcomeToast(makeNode({ agyAuthStatus: "cli_missing" }), "US 04");
    expect(missing.ok).toBe(false);
    expect(missing.title).toContain("agy.exe");

    const err = buildAgyVerifyOutcomeToast(
      makeNode({ agyAuthStatus: "error", agyAuthDetail: "子进程超时" }),
      "US 04"
    );
    expect(err.ok).toBe(false);
    expect(err.type).toBe("danger");
    expect(err.body).toContain("子进程超时");

    // 启动静默验真门禁：拒绝断网、离线、禁区与已知 AGY 推理限区节点，仅放行健康在线锁定节点
    expect(canAutoVerifyAgyOnBootstrap({ connected: true, currentNode: "US 04", nodes: [makeNode({ isCurrent: true, delayMs: 120 })] }, false, false)).toBe(true);
    expect(canAutoVerifyAgyOnBootstrap({ connected: true, currentNode: "US 04", nodes: [makeNode({ isCurrent: true, delayMs: 120 })] }, true, false)).toBe(false);
    expect(canAutoVerifyAgyOnBootstrap({ connected: true, currentNode: "US 04", nodes: [makeNode({ isCurrent: true, blocked: true, delayMs: 120 })] }, false, false)).toBe(false);
    expect(canAutoVerifyAgyOnBootstrap({ connected: true, currentNode: "US 04", nodes: [makeNode({ isCurrent: true, claudeStatus: "offline", delayMs: null })] }, false, false)).toBe(false);
    expect(canAutoVerifyAgyOnBootstrap({ connected: true, currentNode: "US 04", nodes: [makeNode({ isCurrent: true, delayMs: 120, agyInferRestricted: true })] }, false, false)).toBe(false);
    expect(canAutoVerifyAgyOnBootstrap({ connected: true, currentNode: "US 04", nodes: [makeNode({ isCurrent: true, delayMs: 120, agyAuthStatus: "infer_restricted" })] }, false, false)).toBe(false);
  });

  it("在途验 AGY 期间调用 refreshPreflight 绝不递推 nodesReqSeq 吞掉刚验出的绿勾", async () => {
    const initialReport: NodeReport = {
      connected: true,
      endpoint: "\\\\.\\pipe\\verge-mihomo",
      groupName: "Claude-Fixed",
      currentNode: "UnitedStates 04",
      totalRawNodes: 1,
      filteredBlockedCount: 0,
      nodes: [makeNode({ name: "UnitedStates 04", isCurrent: true, geminiStatus: "ok", agyAuthStatus: "" })],
    };
    const updatedReport: NodeReport = {
      ...initialReport,
      nodes: [makeNode({ name: "UnitedStates 04", isCurrent: true, agyAuthStatus: "verified_ok", agyAuthVerifiedAtUnix: 1700000000 })],
    };
    useGuardStore.setState({ nodeReport: initialReport });
    let resolveVerify!: (r: NodeReport) => void;
    const verifySpy = vi.spyOn(ipc, "verifyAgyForCurrentNode").mockImplementation(
      () => new Promise<NodeReport>((resolve) => { resolveVerify = resolve; })
    );
    const getNodesSpy = vi.spyOn(ipc, "getNodesAndQuality").mockResolvedValue(initialReport);
    vi.spyOn(ipc, "runPreflightChecks").mockResolvedValue(useGuardStore.getState().preflight);
    vi.spyOn(ipc, "auditStartupItems").mockResolvedValue(useGuardStore.getState().startupAudit);
    vi.spyOn(ipc, "getSnapshot").mockResolvedValue(useGuardStore.getState().snapshot);

    const verifyPromise = useGuardStore.getState().verifyAgyForCurrentNode(true, false);
    await useGuardStore.getState().refreshPreflight(true);
    expect(getNodesSpy).not.toHaveBeenCalled();

    resolveVerify(updatedReport);
    const ok = await verifyPromise;
    expect(ok).toBe(true);
    expect(verifySpy).toHaveBeenCalledTimes(1);
    expect(verifySpy).toHaveBeenCalledWith(true, false);
    expect(useGuardStore.getState().nodeReport.nodes[0].agyAuthStatus).toBe("verified_ok");
  });

  it("P2-5：在途验 AGY 期间并发 refreshNodes 推进 nodesReqSeq 时，手动点击仍弹 toast 且 finally 补刷新", async () => {
    const initialReport: NodeReport = {
      connected: true,
      endpoint: "\\\\.\\pipe\\verge-mihomo",
      groupName: "Claude-Fixed",
      currentNode: "UnitedStates 04",
      totalRawNodes: 1,
      filteredBlockedCount: 0,
      nodes: [makeNode({ name: "UnitedStates 04", isCurrent: true, geminiStatus: "ok", agyAuthStatus: "" })],
    };
    const verifiedReport: NodeReport = {
      ...initialReport,
      nodes: [
        makeNode({
          name: "UnitedStates 04",
          isCurrent: true,
          agyAuthStatus: "verified_ok",
          agyAuthExitChain: "Claude-Fixed → UnitedStates 04",
          agyAuthVerifiedAtUnix: 1700000000,
        }),
      ],
    };
    useGuardStore.setState({ nodeReport: initialReport, toasts: [] });
    let resolveVerify!: (r: NodeReport) => void;
    vi.spyOn(ipc, "verifyAgyForCurrentNode").mockImplementation(
      () => new Promise<NodeReport>((resolve) => { resolveVerify = resolve; })
    );
    const getNodesSpy = vi
      .spyOn(ipc, "getNodesAndQuality")
      .mockResolvedValueOnce(initialReport)
      .mockResolvedValueOnce(verifiedReport);

    const verifyPromise = useGuardStore.getState().verifyAgyForCurrentNode(true, false);
    // 并发直接刷新节点列表，推进 nodesReqSeq
    await useGuardStore.getState().refreshNodes(false);
    expect(getNodesSpy).toHaveBeenCalledTimes(1);

    resolveVerify(verifiedReport);
    const ok = await verifyPromise;
    expect(ok).toBe(true);
    // 手动触发绝不静默丢弃反馈 toast
    expect(useGuardStore.getState().toasts.some((t) => t.title.includes("AGY 配额登录验证通过"))).toBe(true);
    // finally 触发补刷新拉取最新落盘状态
    await vi.waitFor(() => {
      expect(getNodesSpy).toHaveBeenCalledTimes(2);
      expect(useGuardStore.getState().nodeReport.nodes[0].agyAuthStatus).toBe("verified_ok");
    });
  });

  it("P2-4：autoSilent 模式下透传 autoSilent=true，且 preflight_busy_skipped 静默处理不弹红错", async () => {
    const verifySpy = vi
      .spyOn(ipc, "verifyAgyForCurrentNode")
      .mockRejectedValue(new Error("preflight_busy_skipped"));
    useGuardStore.setState({ toasts: [] });

    const ok = await useGuardStore.getState().verifyAgyForCurrentNode(false, true);
    expect(ok).toBe(false);
    expect(verifySpy).toHaveBeenCalledWith(false, true);
    expect(useGuardStore.getState().toasts).toHaveLength(0);
  });

  it("hostingNote 独立覆盖仅 hosting、仅 aicode.googleapis.com 与非当前节点主语区分，ISP+cloudcode-pa 不冗余提示", () => {
    const nowSec = Math.floor(Date.now() / 1000);
    const hostingOnlyCurrent = resolveAgyDisplayState(
      makeNode({
        isCurrent: true,
        riskLevel: "hosting",
        agyAuthStatus: "verified_ok",
        agyAuthDetail: "Mihomo 确认 daily-cloudcode-pa.googleapis.com 经由 Claude-Fixed → US-Host",
        agyAuthVerifiedAtUnix: nowSec - 30,
      })
    );
    expect(hostingOnlyCurrent.kind).toBe("verified_ok");
    expect(hostingOnlyCurrent.tip).toContain("当前节点为机房/共享 IP 或仅命中配额域");
    expect(hostingOnlyCurrent.tip).toContain("若报 400 请换选 ISP 住宅节点");
    expect(hostingOnlyCurrent.tip).toContain("ISP 住宅");

    const quotaHostOnlyCurrent = resolveAgyDisplayState(
      makeNode({
        isCurrent: true,
        riskLevel: "isp",
        agyAuthStatus: "verified_ok",
        agyAuthDetail: "Mihomo 确认 aicode.googleapis.com 经由 Claude-Fixed → US-ISP",
        agyAuthVerifiedAtUnix: nowSec - 30,
      })
    );
    expect(quotaHostOnlyCurrent.kind).toBe("verified_ok");
    expect(quotaHostOnlyCurrent.tip).toContain("当前节点为机房/共享 IP 或仅命中配额域");

    const nonCurrentHosting = resolveAgyDisplayState(
      makeNode({
        isCurrent: false,
        riskLevel: "hosting",
        agyAuthStatus: "verified_ok",
        agyAuthDetail: "Mihomo 确认 daily-cloudcode-pa.googleapis.com 经由 Claude-Fixed → US-Host-02",
        agyAuthVerifiedAtUnix: nowSec - 60,
      })
    );
    expect(nonCurrentHosting.kind).toBe("verified_ok");
    expect(nonCurrentHosting.tip).toContain("该节点为机房/共享 IP 或仅命中配额域");
    expect(nonCurrentHosting.tip).not.toContain("当前节点为机房/共享 IP");

    const ispState = resolveAgyDisplayState(
      makeNode({
        isCurrent: true,
        riskLevel: "isp",
        agyAuthStatus: "verified_ok",
        agyAuthDetail: "配额 + 最小推理实测通过（4.2s）；Mihomo 确认 daily-cloudcode-pa.googleapis.com 经由 Claude-Fixed → US-01",
        agyAuthVerifiedAtUnix: nowSec - 30,
      })
    );
    expect(ispState.kind).toBe("verified_ok");
    expect(ispState.label).toBe("AGY 推理");
    expect(ispState.tip).toContain("已通过配额 + 最小推理真实验证");
    expect(ispState.tip).not.toContain("若报 400 请换选 ISP 住宅节点");

    // OPT-P2-14：结构化 agyInferVerified: true（无中文子串）仍亮「AGY 推理」绿勾；显式 false 时优先信任结构化布尔值
    const structuredInferTrue = makeNode({
      isCurrent: true,
      riskLevel: "hosting",
      agyAuthStatus: "verified_ok",
      agyInferVerified: true,
      agyAuthDetail: "Mihomo confirmed via Claude-Fixed -> US-Structured",
      agyAuthVerifiedAtUnix: nowSec - 15,
    });
    expect(hasAgyInferProof(structuredInferTrue)).toBe(true);
    const structuredState = resolveAgyDisplayState(structuredInferTrue, nowSec * 1000);
    expect(structuredState.kind).toBe("verified_ok");
    expect(structuredState.label).toBe("AGY 推理");
    expect(structuredState.tip).toContain("已通过配额 + 最小推理真实验证");
    expect(structuredState.tip).not.toContain("若报 400 请换选 ISP 住宅节点");

    const structuredInferFalse = makeNode({
      isCurrent: true,
      agyAuthStatus: "verified_ok",
      agyInferVerified: false,
      agyAuthDetail: "历史缓存包含最小推理实测通过关键字",
      agyAuthVerifiedAtUnix: nowSec - 15,
    });
    expect(hasAgyInferProof(structuredInferFalse)).toBe(false);
    expect(resolveAgyDisplayState(structuredInferFalse, nowSec * 1000).label).toBe("AGY");
    expect(buildAgyVerifyOutcomeToast(structuredInferFalse, "US-01").title).toBe("AGY 配额登录验证通过");
  });
});

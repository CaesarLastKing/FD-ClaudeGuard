import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { act, cleanup, fireEvent, render, screen } from "@testing-library/react";
import { ipc } from "@/lib/ipc";
import { NodesTrafficPage } from "@/pages/NodesTrafficPage";
import {
  buildAgyVerifyOutcomeToast,
  resolveAgyDisplayState,
} from "@/pages/nodes/agyStatusHelpers";
import {
  buildScoreBreakdownTip,
  buildSwitchTargetRiskPatch,
  getClaudeBadgeTip,
  getGeminiBadgeTip,
  isCurrentLockedNodeUnavailable,
  isVerifiedFixedSingleIpNode,
  resolveAgySplitInfo,
  resolveNodeExitAttribute,
  sortNodesForDisplay,
} from "@/pages/nodes/nodesTrafficHelpers";
import { useGuardStore } from "@/stores/guardStore";
import type { NodeItem, NodeReport } from "@/types/guard";

function makeNode(overrides: Partial<NodeItem> = {}): NodeItem {
  return {
    name: "[A]US PrivateNET 01", nodeType: "Vless", regionCode: "US", regionLabel: "美国 · Vless",
    maskedIp: "38.190.xx.11", delayMs: 165, jitterMs: 18, dropRatePct: 0, score: 92,
    asnPurity: "ISP 住宅", asnShort: "ISP 住宅", riskLevel: "isp", anthropicProbe: "可达",
    cfBlocked: false, blocked: false, isCurrent: false, recommendation: "固定首选",
    claudeStatus: "ok", claudeLabel: "Claude ✓", geminiStatus: "ok", geminiLabel: "AGY 连通",
    multiIpPool: false, multiIpSampleCount: 1, exitTraceSuccessCount: 3,
    ...overrides,
  };
}

function renderQualityTab(
  nodes: NodeItem[],
  filter: "usable" | "quarantine" = "usable",
  currentNode = "[A]US PrivateNET 01"
) {
  useGuardStore.setState({
    nodesSubTab: "quality", nodesQualityFilter: filter, retestingCurrentNode: false,
    verifyingAgyNode: false, fixing: false, switchingNodeName: null,
    snapshot: { ...useGuardStore.getState().snapshot, nodeDown: false },
    nodeReport: {
      connected: true, endpoint: "\\\\.\\pipe\\verge-mihomo", groupName: "Claude-Fixed",
      currentNode, totalRawNodes: nodes.length,
      filteredBlockedCount: nodes.filter((n) => n.blocked || n.cfBlocked).length, nodes,
    } as NodeReport,
  });
  return render(<NodesTrafficPage />);
}

describe("AGY 推理 400 限区与网络波动分级 UI 单测", () => {
  beforeEach(() => vi.restoreAllMocks());
  afterEach(() => cleanup());

  it("agyInferRestricted 或 infer_restricted 优先渲染「AGY 推理限区」且不被普通 verified_ok 洗白", () => {
    const nowSec = Math.floor(Date.now() / 1000);
    const n1 = makeNode({
      name: "US-38190-01",
      isCurrent: true,
      agyAuthStatus: "verified_ok",
      agyAuthVerifiedAtUnix: nowSec - 30,
      agyInferRestricted: true,
      agyInferRestrictedDetail: "同出口 IP（38.190.xx.11）近期实测推理 400（命中 3 次）",
      recommendation: "仅 Claude · AGY 推理限区",
    });
    const state1 = resolveAgyDisplayState(n1, nowSec * 1000);
    expect(state1.kind).toBe("chip");
    expect(state1.chipTone).toBe("fail");
    expect(state1.label).toBe("AGY 推理限区");
    expect(state1.tip).toContain("配额可能通过但推理实测触发 400");
    expect(state1.tip).toContain("38.190.xx.11");

    const n2 = makeNode({
      name: "US-38190-02",
      agyAuthStatus: "infer_restricted",
      agyAuthVerifiedAtUnix: nowSec - 60,
      recommendation: "仅 Claude · AGY 推理限区",
    });
    renderQualityTab([n1, n2], "usable", "US-38190-01");
    expect(screen.queryByTestId("agy-status-verified")).toBeNull();
    const chips = screen.getAllByText("AGY 推理限区");
    expect(chips).toHaveLength(2);
    expect(chips[0]).toHaveClass("guard-chip-fail");
    fireEvent.mouseEnter(chips[0]);
    expect(screen.getByTestId("node-hover-tooltip")).toHaveTextContent("38.190.xx.11");
    fireEvent.mouseLeave(chips[0]);
  });

  it("匿名 geminiStatus=ok 无真实登录结论时渲染中性灰态「AGY 连通」而非绿勾", () => {
    const anonNode = makeNode({
      name: "JP-Anon-01",
      regionCode: "JP",
      agyAuthStatus: undefined,
      geminiStatus: "ok",
      geminiLabel: "AGY 连通",
    });
    const st = resolveAgyDisplayState(anonNode);
    expect(st.kind).toBe("reachable");
    expect(st.label).toBe("AGY 连通");
    expect(st.tip).toContain("仅匿名网络可达（未验 AGY 推理准入");
    expect(st.tip).not.toContain("未见送中");

    renderQualityTab([anonNode], "usable", "JP-Anon-01");
    expect(screen.queryByTestId("agy-status-verified")).toBeNull();
    const el = screen.getByTestId("agy-status-reachable");
    expect(el).toHaveClass("plat-gray-check");
    expect(el).toHaveTextContent("AGY 连通");
  });

  it("「偶发波动」与「超时待复测」留在可用区，安全红线与持续离线正常进隔离区", () => {
    const flakyNode = makeNode({
      name: "[A]US PrivateNET 01",
      isCurrent: true,
      blocked: false,
      dropRatePct: 8.3,
      score: 79,
      recommendation: "偶发波动",
      networkFlakyWarn: true,
    });
    const firstTimeoutNode = makeNode({
      name: "[A]US PrivateNET 02",
      blocked: false,
      claudeStatus: "offline",
      claudeLabel: "Claude 超时",
      score: 52,
      recommendation: "超时待复测",
      networkFlakyWarn: true,
    });
    const safetyBlockedNode = makeNode({
      name: "HK-Blocked-01",
      regionCode: "HK",
      blocked: true,
      cfBlocked: true,
      score: 25,
      recommendation: "禁区不可用",
    });
    const sustainedOfflineNode = makeNode({
      name: "SG-Offline-02",
      regionCode: "SG",
      blocked: true,
      claudeStatus: "offline",
      delayMs: null,
      score: 30,
      recommendation: "持续离线不可用",
    });

    const allNodes = [flakyNode, firstTimeoutNode, safetyBlockedNode, sustainedOfflineNode];

    renderQualityTab(allNodes, "usable", "[A]US PrivateNET 01");
    expect(screen.getAllByText("[A]US PrivateNET 01").length).toBeGreaterThanOrEqual(1);
    expect(screen.getByText("偶发波动")).toBeInTheDocument();
    expect(screen.getByText("[A]US PrivateNET 02")).toBeInTheDocument();
    expect(screen.getByText("超时待复测")).toBeInTheDocument();
    expect(screen.queryByText("HK-Blocked-01")).toBeNull();
    expect(screen.queryByText("SG-Offline-02")).toBeNull();

    cleanup();
    renderQualityTab(allNodes, "quarantine", "[A]US PrivateNET 01");
    expect(screen.getByText("HK-Blocked-01")).toBeInTheDocument();
    expect(screen.getAllByText("禁区不可用").length).toBeGreaterThanOrEqual(1);
    expect(screen.getByText("SG-Offline-02")).toBeInTheDocument();
    expect(screen.getAllByText("持续离线不可用").length).toBeGreaterThanOrEqual(1);
    expect(screen.queryByText("偶发波动")).toBeNull();
    expect(screen.queryByText("超时待复测")).toBeNull();
  });

  it("buildAgyVerifyOutcomeToast 优先拦截 infer_restricted 与 agyInferRestricted，输出脱敏 IP 与 400 说明", () => {
    const t1 = buildAgyVerifyOutcomeToast(
      makeNode({
        name: "US-Infer-01",
        maskedIp: "38.190.xx.11",
        agyAuthStatus: "verified_ok",
        agyInferRestricted: true,
        agyInferRestrictedDetail: "同段 400 命中 2 次",
      }),
      "US-Infer-01"
    );
    expect(t1.ok).toBe(false);
    expect(t1.type).toBe("danger");
    expect(t1.title).toBe("AGY 运行时推理限区");
    expect(t1.body).toContain("38.190.xx.11");
    expect(t1.body).toContain("配额可能通过但推理实测触发 400");

    const t2 = buildAgyVerifyOutcomeToast(
      makeNode({
        name: "US-Infer-02",
        agyAuthExitIp: "45.67.xx.89",
        maskedIp: "",
        agyAuthStatus: "infer_restricted",
      }),
      "US-Infer-02"
    );
    expect(t2.ok).toBe(false);
    expect(t2.type).toBe("danger");
    expect(t2.title).toBe("AGY 运行时推理限区");
    expect(t2.body).toContain("45.67.xx.89");
  });

  it("当前锁定节点仅命中单次超时软降权 networkFlakyWarn 时不判不可用、不涂红框、不吞超时待复测与 AGY 绿勾", () => {
    const nowSec = Math.floor(Date.now() / 1000);
    const curFlakyTimeout = makeNode({
      name: "[A]US PrivateNET 01",
      isCurrent: true,
      blocked: false,
      cfBlocked: false,
      claudeStatus: "offline",
      claudeLabel: "Claude 超时",
      recommendation: "超时待复测",
      networkFlakyWarn: true,
      agyAuthStatus: "verified_ok",
      agyAuthVerifiedAtUnix: nowSec - 20,
      score: 52,
    });
    expect(isCurrentLockedNodeUnavailable(curFlakyTimeout, false)).toBe(false);
    expect(isCurrentLockedNodeUnavailable(curFlakyTimeout, true)).toBe(true);

    const { container } = renderQualityTab([curFlakyTimeout], "usable", "[A]US PrivateNET 01");
    expect(screen.getByText("超时待复测")).toBeInTheDocument();
    expect(screen.getByTestId("agy-status-verified")).toHaveTextContent("AGY");
    expect(container.querySelector(".region-box.is-bad")).toBeNull();
    expect(screen.queryByTestId("chip-current-node-unavailable")).toBeNull();
  });

  it("重测超时类全量覆盖可用区「超时待复测」与隔离区 offline 节点，且切点弹窗对波动/超时/推理限区降级并追加目标风险行", () => {
    const startAuditSpy = vi.fn().mockResolvedValue(undefined);
    useGuardStore.setState({ startDeepNodeAudit: startAuditSpy });

    const curOk = makeNode({
      name: "US-Cur-01",
      isCurrent: true,
      regionCode: "US",
    });
    const usableTimeout = makeNode({
      name: "US-Timeout-02",
      regionCode: "US",
      blocked: false,
      claudeStatus: "offline",
      claudeLabel: "Claude 超时",
      recommendation: "超时待复测",
      networkFlakyWarn: true,
    });
    const usableInfer = makeNode({
      name: "US-Infer-03",
      regionCode: "US",
      blocked: false,
      agyAuthStatus: "infer_restricted",
      recommendation: "仅 Claude · AGY 推理限区",
    });
    const quarantineOffline = makeNode({
      name: "SG-Offline-04",
      regionCode: "SG",
      blocked: true,
      claudeStatus: "offline",
      delayMs: null,
      recommendation: "持续离线不可用",
    });

    renderQualityTab([curOk, usableTimeout, usableInfer, quarantineOffline], "usable", "US-Cur-01");

    // 可用区即可直接看到「重测超时类 (2)」，涵盖可用区超时待复测 + 隔离区 offline
    const retestBtn = screen.getByTestId("btn-retest-timeout");
    expect(retestBtn).toHaveTextContent("重测超时类 (2)");
    fireEvent.click(retestBtn);
    expect(startAuditSpy).toHaveBeenCalledWith(true, undefined, ["US-Timeout-02", "SG-Offline-04"]);

    // 可用区按名称排序后 switchBtns[0] 对应 US-Infer-03，switchBtns[1] 对应 US-Timeout-02
    const switchBtns = screen.getAllByRole("button", { name: "切换锁定" });
    expect(switchBtns).toHaveLength(2);

    // 同区切向 AGY 推理限区目标时，弹窗由 ok 降级为 warn、badge 改为「同区热备 · 含风险」并追加「目标风险」行
    fireEvent.click(switchBtns[0]);
    const modalInfer = useGuardStore.getState().riskModal;
    expect(modalInfer?.tone).toBe("warn");
    expect(modalInfer?.badge).toBe("同区热备 · 含风险");
    expect(modalInfer?.subtitle).toContain("目标风险");
    expect(modalInfer?.subtitle).not.toContain("可立即无缝接管");
    expect(modalInfer?.rows.some((r) => r.label === "目标风险" && r.value.includes("AGY 运行时推理 400 限区"))).toBe(true);

    // 同区切向「超时待复测」目标时，弹窗由 ok 降级为 warn、badge 改为「同区热备 · 含风险」并追加「目标风险」行
    fireEvent.click(switchBtns[1]);
    const modalTimeout = useGuardStore.getState().riskModal;
    expect(modalTimeout?.tone).toBe("warn");
    expect(modalTimeout?.badge).toBe("同区热备 · 含风险");
    expect(modalTimeout?.rows.some((r) => r.label === "目标风险" && r.value.includes("超时待复测"))).toBe(true);

    // buildSwitchTargetRiskPatch 纯函数边界：原为 danger 时保持 danger 不被稀释
    expect(buildSwitchTargetRiskPatch(usableInfer, "danger").tone).toBe("danger");

    // P2 文案口径同步校验
    expect(getClaudeBadgeTip("offline", "Claude 超时")).toContain("单次超时仅软降权留在可用区");
    expect(getGeminiBadgeTip("ok", "AGY 连通")).toContain("仅匿名网络可达（未验 AGY 推理准入");
    expect(getGeminiBadgeTip("ok", "AGY 连通")).not.toContain("未见送中");
    expect(screen.getByTestId("nodes-blocked-breakdown")).toHaveTextContent("拉黑/异常");
    // 验 AGY 按钮提示文案诚实说明含最小推理探测
    fireEvent.mouseEnter(screen.getByTestId("btn-verify-agy-current"));
    expect(screen.getByTestId("node-hover-tooltip")).toHaveTextContent("最小推理探测");
    expect(screen.getByTestId("node-hover-tooltip")).toHaveTextContent("AGY 推理");
    fireEvent.mouseLeave(screen.getByTestId("btn-verify-agy-current"));
  });

  it("点击「清除限区」调用 ipc.clearAgyInferRestriction 并触发节点列表刷新", async () => {
    const clearSpy = vi.spyOn(ipc, "clearAgyInferRestriction").mockResolvedValue(true);
    const refreshSpy = vi.fn().mockResolvedValue(true);
    const origRefresh = useGuardStore.getState().refreshNodes;
    useGuardStore.setState({ refreshNodes: refreshSpy, toasts: [] });

    try {
      const inferNode = makeNode({
        name: "US-Infer-Clear-01",
        isCurrent: true,
        maskedIp: "38.190.xx.55",
        agyInferRestricted: true,
        agyAuthStatus: "infer_restricted",
        recommendation: "仅 Claude · AGY 推理限区",
      });
      renderQualityTab([inferNode], "usable", "US-Infer-Clear-01");

      const clearBtn = screen.getByTestId("btn-clear-agy-infer");
      expect(clearBtn).toHaveTextContent("清限区");
      await act(async () => {
        fireEvent.click(clearBtn);
        await new Promise((r) => setTimeout(r, 0));
      });
      expect(clearSpy).toHaveBeenCalledTimes(1);
      expect(clearSpy).toHaveBeenCalledWith("US-Infer-Clear-01", "38.190.xx.55");
      expect(refreshSpy).toHaveBeenCalledWith(false);
      expect(useGuardStore.getState().toasts.some((t) => t.title.includes("已清除 AGY 推理限区标记"))).toBe(true);
      expect(screen.getByTestId("btn-clear-agy-infer")).toHaveTextContent("清限区");
      expect(screen.getByTestId("btn-clear-agy-infer")).not.toBeDisabled();
    } finally {
      cleanup();
      useGuardStore.setState({ refreshNodes: origRefresh });
    }
  });

  it("清除限区返回 false 仍触发刷新以清理界面残留，且 maskedIp 为空时回退传递 agyAuthExitIp", async () => {
    const clearSpy = vi.spyOn(ipc, "clearAgyInferRestriction").mockResolvedValue(false);
    const refreshSpy = vi.fn().mockResolvedValue(true);
    const origRefresh = useGuardStore.getState().refreshNodes;
    useGuardStore.setState({ refreshNodes: refreshSpy, toasts: [] });

    try {
      const fallbackNode = makeNode({
        name: "US-Infer-Fallback-02",
        isCurrent: true,
        maskedIp: "   ",
        agyAuthExitIp: "45.67.xx.89",
        agyInferRestricted: true,
        agyAuthStatus: "infer_restricted",
        recommendation: "仅 Claude · AGY 推理限区",
      });
      renderQualityTab([fallbackNode], "usable", "US-Infer-Fallback-02");

      await act(async () => {
        fireEvent.click(screen.getByTestId("btn-clear-agy-infer"));
        await new Promise((r) => setTimeout(r, 0));
      });
      expect(clearSpy).toHaveBeenCalledTimes(1);
      expect(clearSpy).toHaveBeenCalledWith("US-Infer-Fallback-02", "45.67.xx.89");
      expect(refreshSpy).toHaveBeenCalledTimes(1);
      expect(refreshSpy).toHaveBeenCalledWith(false);
      expect(useGuardStore.getState().toasts.some((t) => t.title.includes("未找到可清除的限区记录"))).toBe(true);
      expect(screen.getByTestId("btn-clear-agy-infer")).toHaveTextContent("清限区");
      expect(screen.getByTestId("btn-clear-agy-infer")).not.toBeDisabled();
    } finally {
      cleanup();
      useGuardStore.setState({ refreshNodes: origRefresh });
    }
  });

  it("「偶发波动」+「AGY 推理限区」并发渲染时保留当前节点 .region-box.is-cur 正向样式，并区分隔离区高断连与离线自愈提示", () => {
    const curFlakyInfer = makeNode({
      name: "US-Combo-01",
      isCurrent: true,
      networkFlakyWarn: true,
      recommendation: "偶发波动",
      agyInferRestricted: true,
      agyAuthStatus: "infer_restricted",
    });
    const peerFlakyInfer = makeNode({
      name: "US-Combo-02",
      isCurrent: false,
      networkFlakyWarn: true,
      recommendation: "偶发波动",
      agyInferRestricted: true,
    });

    const { container } = renderQualityTab(
      [curFlakyInfer, peerFlakyInfer],
      "usable",
      "US-Combo-01"
    );
    expect(screen.getAllByText("AGY 推理限区")).toHaveLength(2);
    expect(screen.getAllByText("偶发波动")).toHaveLength(2);
    expect(container.querySelector(".region-box.is-cur")).not.toBeNull();
    expect(container.querySelector(".region-box.is-warn")).not.toBeNull();
    expect(container.querySelector(".region-box.is-bad")).toBeNull();

    // 软降权不豁免 cf_403 / blocked
    expect(
      isCurrentLockedNodeUnavailable(
        makeNode({ isCurrent: true, networkFlakyWarn: true, claudeStatus: "cf_403" }),
        false
      )
    ).toBe(true);
    expect(
      isCurrentLockedNodeUnavailable(
        makeNode({ isCurrent: true, networkFlakyWarn: true, claudeStatus: "blocked" }),
        false
      )
    ).toBe(true);

    // 隔离区高断连 vs 持续离线自愈提示文案区分
    const highDropTip = buildScoreBreakdownTip(
      makeNode({ blocked: true, score: 35, recommendation: "持续高断连不可用" }),
      "ISP 住宅",
      "已阻断隔离",
      true
    );
    expect(highDropTip).toContain("连续 3 次探测成功先降权为「偶发波动」");
    expect(highDropTip).toContain("连续 6 次成功完全回归健康");
    expect(highDropTip).toContain("24 小时后自动衰减");

    const offlineTip = buildScoreBreakdownTip(
      makeNode({ blocked: true, score: 30, recommendation: "持续离线不可用" }),
      "ISP 住宅",
      "已阻断隔离",
      true
    );
    expect(offlineTip).toContain("任意 1 次探测恢复即清零退出隔离区");
    expect(offlineTip).toContain("30 分钟无新离线自动过期");
    expect(offlineTip).not.toContain("连续 6 次成功");
  });

  it("断链分级颜色（不严重标黄 / 严重标红）、AGY 跨区分流出口属性与五维安全评分明细渲染正确", () => {
    const flakyWarnNode = makeNode({
      name: "[A]US PrivateNET 01",
      regionCode: "US",
      isCurrent: true,
      dropRatePct: 8.3,
      dropSeverity: "warn",
      score: 96,
      recommendation: "偶发波动",
      scoreDetail: "出口固定/分流 32.0/32 · IP纯净 23.0/23 · 平台准入 20.0/20 · 断连稳定 12.0/15 · 延迟抖动 9.2/10",
      agyCountryCode: "US",
    });
    const twSplitNode = makeNode({
      name: "[A]TW PrivateNET 01",
      regionCode: "TW",
      isCurrent: false,
      multiIpPool: true,
      ipv6LeakRisk: true,
      ipv6LeakDetail: "常规出口 TW 与 Claude 实际出口(US) 不一致",
      agyCountryCode: "SG",
      dropRatePct: 0.0,
      dropSeverity: "ok",
      score: 77,
      recommendation: "合规动态池",
    });
    const severeNode = makeNode({
      name: "[A]US BadDrop",
      regionCode: "US",
      blocked: true,
      dropRatePct: 33.3,
      dropSeverity: "bad",
      score: 35,
      recommendation: "高断连不可用",
    });
    renderQualityTab([flakyWarnNode, twSplitNode, severeNode], "usable", "[A]US PrivateNET 01");
    expect(screen.getByText("8.3%")).toHaveStyle({ color: "var(--warning-fg)" });
    expect(screen.getByText("直出一致 (US)")).toBeInTheDocument();
    expect(screen.getByText("Claude→US · AGY→SG")).toBeInTheDocument();

    // P1-B 负例回归：AGY 跨区分流节点不得混入「固定单 IP」筛选
    expect(isVerifiedFixedSingleIpNode(flakyWarnNode)).toBe(true);
    expect(isVerifiedFixedSingleIpNode(makeNode({ ...flakyWarnNode, agyCountryCode: "SG" }))).toBe(false);

    const tip5d = buildScoreBreakdownTip(flakyWarnNode, "ISP 住宅", "固定单 IP", false);
    expect(tip5d).toContain("五维安全质量评分：96 分");
    expect(tip5d).toContain("出口固定/分流 32.0/32");

    // P3-8：固定单 IP 筛选 Tab 悬停提示包含 AGY 出口一致说明
    expect(screen.getByTestId("tab-nodes-fixed")).toHaveAttribute(
      "title",
      expect.stringContaining("常规出口、Claude 与 AGY 出口直出一致且 24h 0 漂移的节点")
    );
  });

  it("OPT-P2-14 & OPT-P1-6：agySplitCrossRegion 优先采纳、紧凑限区组合文案与矮视口 HoverTooltip 夹紧", () => {
    // 1. agySplitCrossRegion: true 即使 agyCountryCode 与 regionCode 相同也优先判定为跨区分流
    const forcedSplitNode = makeNode({
      name: "US-Forced-Split",
      regionCode: "US",
      agyCountryCode: "US",
      agySplitCrossRegion: true,
    });
    expect(resolveAgySplitInfo(forcedSplitNode).isSplit).toBe(true);
    expect(isVerifiedFixedSingleIpNode(forcedSplitNode)).toBe(false);

    // 显式 false 覆盖国码差异
    const forcedNoSplitNode = makeNode({
      name: "US-Forced-NoSplit",
      regionCode: "US",
      agyCountryCode: "SG",
      agySplitCrossRegion: false,
    });
    expect(resolveAgySplitInfo(forcedNoSplitNode).isSplit).toBe(false);

    // 2. 限区组合态文案紧凑，完整解释保留在 Tooltip 中
    const multiIpHkAttr = resolveNodeExitAttribute(
      makeNode({
        regionCode: "SG",
        multiIpPool: true,
        multiIpSampleCount: 3,
        agyCountryCode: "HK",
        agySplitCrossRegion: true,
      }),
      false
    );
    expect(multiIpHkAttr.sub).toBe("多IP · AGY→HK(限)");
    expect(multiIpHkAttr.tip).toContain("AGY(Google) 识别出口：HK（禁区/受限）");

    const claudeAndAgyHkAttr = resolveNodeExitAttribute(
      makeNode({
        regionCode: "TW",
        ipv6LeakRisk: true,
        ipv6LeakDetail: "常规出口 TW 与 Claude 实际出口(US) 不一致",
        agyCountryCode: "HK",
        agySplitCrossRegion: true,
      }),
      false
    );
    expect(claudeAndAgyHkAttr.sub).toBe("C→US · A→HK(限)");
    expect(claudeAndAgyHkAttr.tip).toContain("AGY(Google) 识别出口：HK（禁区/受限）");

    // 3. 矮视口下 HoverTooltip 无 overflowY: auto 且 top 夹紧在 [8, innerHeight - 8]
    const origInnerHeight = window.innerHeight;
    Object.defineProperty(window, "innerHeight", { value: 240, configurable: true });
    try {
      const inferNode = makeNode({ name: "US-Tip-Clamp", isCurrent: true, agyInferRestricted: true, agyAuthStatus: "infer_restricted" });
      renderQualityTab([inferNode], "usable", "US-Tip-Clamp");
      const chip = screen.getByText("AGY 推理限区");
      vi.spyOn(chip, "getBoundingClientRect").mockReturnValue({ top: 110, bottom: 130, left: 200, right: 280, width: 80, height: 20, x: 200, y: 110, toJSON: () => ({}) });
      fireEvent.mouseEnter(chip);
      const tipEl = screen.getByTestId("node-hover-tooltip");
      expect(tipEl.style.overflowY).not.toBe("auto");
      const topVal = Number.parseFloat(tipEl.style.top);
      expect(topVal).toBeGreaterThanOrEqual(8);
      expect(topVal).toBeLessThanOrEqual(232);
      expect(Number.parseFloat(tipEl.style.maxHeight)).toBeLessThanOrEqual(224);
      fireEvent.mouseLeave(chip);
    } finally {
      Object.defineProperty(window, "innerHeight", { value: origInnerHeight, configurable: true });
    }
  });

  it("P2-1/P2-2: 高抖动标红/标黄、延迟 >220ms 标黄、安全分优先排序、新权重提示与旧缓存文案", () => {
    // 1. sortNodesForDisplay 安全分优先于延迟
    const cur = makeNode({ name: "US-Cur", regionCode: "US", isCurrent: true, delayMs: 260, score: 70 });
    const highScoreSlow = makeNode({ name: "US-HighScore-Slow", regionCode: "US", delayMs: 210, score: 95 });
    const lowScoreFast = makeNode({ name: "US-LowScore-Fast", regionCode: "US", delayMs: 90, score: 72 });
    const sameScoreFaster = makeNode({ name: "US-Tie-Fast", regionCode: "US", delayMs: 120, score: 95 });
    const otherHigh = makeNode({ name: "JP-High", regionCode: "JP", delayMs: 60, score: 99 });
    const sorted = sortNodesForDisplay([otherHigh, lowScoreFast, highScoreSlow, sameScoreFaster, cur], cur, cur.name);
    expect(sorted.map((x) => x.name)).toEqual(["US-Cur", "US-Tie-Fast", "US-HighScore-Slow", "US-LowScore-Fast", "JP-High"]);

    // 2. buildScoreBreakdownTip 新权重 28/28/18/14/12 且旧缓存不展示误导性 delta
    const newTip = buildScoreBreakdownTip(makeNode({ score: 88, scoreDetail: "出口 28/28 · IP 28/28" }), "ISP 住宅", "固定单 IP", false);
    expect(newTip).toContain("出口固定/分流 28% · IP 纯净 28% · 平台准入 18% · 断连稳定 14% · 延迟抖动 12%");
    const legacyTip = buildScoreBreakdownTip(makeNode({ score: 84, baseScore: 70, ipDelta: 10, attrDelta: 4, scoreDetail: undefined }), "ISP 住宅", "固定单 IP", false);
    expect(legacyTip).toContain("旧缓存快照，请点测节点刷新五维明细");
    expect(legacyTip).not.toContain("网络/稳定参考");

    // 3. 高抖动 ±160ms 标红且 stabilityTip 提示已降权、±60ms 标黄、延迟 240ms 标黄
    const badJitterNode = makeNode({ name: "US-BadJitter", isCurrent: true, delayMs: 240, jitterMs: 160, score: 66, recommendation: "抖动偏高" });
    const warnJitterNode = makeNode({ name: "US-WarnJitter", isCurrent: false, delayMs: 180, jitterMs: 60, score: 85, recommendation: "稳定可用" });
    renderQualityTab([badJitterNode, warnJitterNode], "usable", "US-BadJitter");
    expect(screen.getByText("240 ms")).toHaveStyle({ color: "var(--warning-fg)" });
    expect(screen.getByText("180 ms")).toHaveStyle({ color: "var(--text-1)" });
    const badJitterEl = screen.getByText("抖动 ±160 ms");
    expect(badJitterEl).toHaveStyle({ color: "var(--bad-fg)" });
    expect(screen.getByText("抖动 ±60 ms")).toHaveStyle({ color: "var(--warning-fg)" });
    expect(screen.getByText("抖动偏高")).toHaveStyle({ color: "var(--warning-fg)" });
    fireEvent.mouseEnter(badJitterEl);
    expect(screen.getByTestId("node-hover-tooltip")).toHaveTextContent("延迟抖动偏高，已降权");
    fireEvent.mouseLeave(badJitterEl);

    // 4. verified_ok && !agyInferVerified（旧配额缓存）提示不与 AGY 推理✓混淆
    const legacyQuotaState = resolveAgyDisplayState(makeNode({ isCurrent: false, agyAuthStatus: "verified_ok", agyInferVerified: false }));
    expect(legacyQuotaState.label).toBe("AGY");
    expect(legacyQuotaState.tip).toContain("旧配额缓存");
    expect(legacyQuotaState.tip).toContain("不等同于「AGY 推理✓」");
  });
});

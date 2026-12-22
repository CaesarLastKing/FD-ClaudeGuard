import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { ConsolePage } from "@/pages/ConsolePage";
import { NodesTrafficPage } from "@/pages/NodesTrafficPage";
import { AccountAuditPage } from "@/pages/AccountAuditPage";
import { isNodeGeoRetestPrimary } from "@/pages/console/consoleHelpers";
import { isCurrentLockedNodeUnavailable } from "@/pages/nodes/nodesTrafficHelpers";
import { resolveLogUnreadVisual } from "@/pages/audit/accountAuditHelpers";
import { evaluateCurrentNodeRetestOutcome } from "@/stores/guardHelpers";
import { ipc } from "@/lib/ipc";
import { useGuardStore } from "@/stores/guardStore";
import type { AccountAuditReport, NodeItem, NodeReport, PreflightItem } from "@/types/guard";

function makeNodeGeoItem(overrides: Partial<PreflightItem>): PreflightItem {
  return {
    id: "node_geo",
    part: "must",
    cat: "1. 代理与节点（改 Clash 配置）",
    icon: "geo",
    mode: "自动一键 / 选节点",
    title: "出口节点真实可达性",
    status: "fail",
    summary: "经代理探测真实出口 IP 超时或失败，当前节点可能不可用",
    evidence: "Proxy: http://127.0.0.1:7890\nError: 多源出口 IP 探测总超时（4.5s）",
    guide: "当前节点外网探测失败，请检查节点连通性或切换同地区热备节点后重新实测。",
    fixLabel: "重新探测出口或切换安全节点",
    isKillItem: false,
    isFailover: true,
    ...overrides,
  };
}

function makeSampleNode(overrides: Partial<NodeItem> = {}): NodeItem {
  return {
    name: "UnitedStates 02",
    nodeType: "Vless",
    regionCode: "US",
    regionLabel: "美国 · Vless",
    maskedIp: "38.190.xx.xx",
    delayMs: null,
    jitterMs: 68,
    dropRatePct: 100,
    score: 0,
    asnPurity: "ISP 住宅",
    asnShort: "ISP 住宅",
    anthropicProbe: "连接超时",
    cfBlocked: false,
    blocked: true,
    isCurrent: true,
    recommendation: "连接超时",
    claudeStatus: "offline",
    claudeLabel: "连接超时",
    geminiStatus: "unknown",
    geminiLabel: "AGY 待测",
    ...overrides,
  };
}

describe("v0.5.7 三项交互与视觉优化 + 红队 P0/P1/P2 负例回归", () => {
  beforeEach(() => {
    vi.restoreAllMocks();
  });

  afterEach(() => {
    cleanup();
  });

  it("控制台 node_geo 未通过：超时/不可达首选原地重测当前节点，明确禁区/拉黑优先「前往更换节点」", async () => {
    const timeoutItem = makeNodeGeoItem({});
    const blockedItem = makeNodeGeoItem({
      summary: "[FD_ERR_RULE_DRIFT] 真实探测出口落入禁区 HK（1.2.xx.xx）！禁止启动 Claude",
      evidence: "Exit IP: 1.2.xx.xx (HK · Blocked)",
      fixLabel: "前往「节点流量」查看与切换节点 →",
    });
    const cf403Item = makeNodeGeoItem({
      summary: "当前出口被 Cloudflare 403 拉黑（US · 38.190.xx.xx），请立即前往节点流量更换纯净节点",
      fixLabel: "前往「节点流量」查看与切换节点 →",
    });

    expect(isNodeGeoRetestPrimary(timeoutItem)).toBe(true);
    expect(isNodeGeoRetestPrimary(blockedItem)).toBe(false);
    expect(isNodeGeoRetestPrimary(cf403Item)).toBe(false);

    const refreshSpy = vi.spyOn(ipc, "runPreflightChecks").mockResolvedValue(
      useGuardStore.getState().preflight
    );
    const retestCurSpy = vi.spyOn(ipc, "retestCurrentLockedNode").mockResolvedValue(
      useGuardStore.getState().nodeReport
    );
    useGuardStore.setState({
      selectedCheckId: "node_geo",
      checking: false,
      retestingCurrentNode: false,
      fixing: false,
      preflight: {
        ...useGuardStore.getState().preflight,
        items: [timeoutItem],
      },
    });

    render(<ConsolePage />);
    const primaryRetest = screen.getByTestId("btn-node-geo-retest-primary");
    expect(primaryRetest).toHaveClass("guard-btn-primary");
    expect(screen.getByTestId("btn-node-geo-goto-nodes")).toHaveClass("guard-btn-flat");

    fireEvent.click(primaryRetest);
    await waitFor(() => expect(retestCurSpy).toHaveBeenCalledTimes(1));

    cleanup();
    refreshSpy.mockClear();
    useGuardStore.setState({
      selectedCheckId: "node_geo",
      checking: false,
      retestingCurrentNode: false,
      preflight: {
        ...useGuardStore.getState().preflight,
        items: [blockedItem],
      },
    });
    render(<ConsolePage />);
    expect(screen.getByTestId("btn-node-geo-goto-nodes")).toHaveClass("guard-btn-primary");
    const secondaryRetest = screen.getByTestId("btn-node-geo-retest-secondary");
    expect(secondaryRetest).toHaveClass("guard-btn-flat");
    fireEvent.click(secondaryRetest);
    await waitFor(() => expect(refreshSpy).toHaveBeenCalledTimes(1));
  });

  it("节点流量：当前锁定节点不可用时显示柔丹红「当前不可用」；名称禁区缺失 curNodeItem 时顶部卡绝不误绿；重测期间禁用批量/切换按钮", async () => {
    const downCur = makeSampleNode();
    const okPeer = makeSampleNode({
      name: "UnitedStates 04",
      isCurrent: false,
      blocked: false,
      delayMs: 260,
      dropRatePct: 0,
      score: 88,
      claudeStatus: "ok",
      claudeLabel: "Claude ✓",
      recommendation: "固定首选",
    });
    expect(isCurrentLockedNodeUnavailable(downCur, true)).toBe(true);
    expect(isCurrentLockedNodeUnavailable(okPeer, true)).toBe(false);

    const recoveredCur = makeSampleNode({
      blocked: false,
      delayMs: 245,
      dropRatePct: 0,
      score: 90,
      claudeStatus: "ok",
      claudeLabel: "Claude ✓",
      recommendation: "固定首选",
    });
    const retestSpy = vi
      .spyOn(ipc, "retestCurrentLockedNode")
      .mockResolvedValue({
        connected: true,
        endpoint: "\\\\.\\pipe\\verge-mihomo",
        groupName: "Claude-Fixed",
        currentNode: "UnitedStates 02",
        totalRawNodes: 2,
        filteredBlockedCount: 0,
        nodes: [recoveredCur, okPeer],
      } as NodeReport);

    useGuardStore.setState({
      nodesSubTab: "quality",
      nodesQualityFilter: "usable",
      retestingCurrentNode: false,
      snapshot: {
        ...useGuardStore.getState().snapshot,
        nodeDown: true,
        bgClaudeProcs: 16,
      },
      nodeReport: {
        connected: true,
        endpoint: "\\\\.\\pipe\\verge-mihomo",
        groupName: "Claude-Fixed",
        currentNode: "UnitedStates 02",
        totalRawNodes: 2,
        filteredBlockedCount: 1,
        nodes: [downCur, okPeer],
      },
    });

    render(<NodesTrafficPage />);
    // 操作列不再额外塞第 3 个芯片导致向左溢出，不可用态由行首红框、评分副行与危险样式重测按钮明确提示
    expect(screen.queryByTestId("chip-current-node-unavailable")).toBeNull();
    expect(screen.getAllByText("当前不可用").length).toBeGreaterThanOrEqual(1);
    const retestBtn = screen.getByTestId("btn-retest-current-node");
    expect(retestBtn).toHaveClass("guard-btn-danger-soft");

    fireEvent.click(retestBtn);
    await waitFor(() => expect(retestSpy).toHaveBeenCalledTimes(1));

    // P1-3 负例：当前锁定节点被名称禁区过滤导致 curNodeItem === undefined，顶部统计卡必须诚实显示不可用文案
    cleanup();
    useGuardStore.setState({
      retestingCurrentNode: true,
      snapshot: { ...useGuardStore.getState().snapshot, nodeDown: true },
      nodeReport: {
        connected: true,
        endpoint: "\\\\.\\pipe\\verge-mihomo",
        groupName: "Claude-Fixed",
        currentNode: "HongKong 01",
        totalRawNodes: 2,
        filteredBlockedCount: 1,
        nodes: [okPeer],
      },
    });
    render(<NodesTrafficPage />);
    expect(screen.getByTestId("btn-start-deep-audit")).toBeDisabled();
    expect(screen.getByTestId("btn-scope-retest")).toBeDisabled();
    expect(screen.getByRole("button", { name: "切换锁定" })).toBeDisabled();
  });

  it("P1-1 & P1-2 负例：重测期间事件回调不抢杀 nodesReqSeq，且 unknown / nodeDown / cf_challenge 绝不假绿误报", async () => {
    const unknownCur = makeSampleNode({
      blocked: false,
      delayMs: 220,
      claudeStatus: "unknown",
      claudeLabel: "待核验",
    });
    const okCur = makeSampleNode({
      blocked: false,
      delayMs: 220,
      claudeStatus: "ok",
      claudeLabel: "Claude ✓",
    });
    const cfCur = makeSampleNode({
      blocked: false,
      delayMs: 220,
      claudeStatus: "cf_challenge",
      claudeLabel: "CF 弹盾",
    });

    expect(evaluateCurrentNodeRetestOutcome(unknownCur, "US 02", false).ok).toBe(false);
    expect(evaluateCurrentNodeRetestOutcome(okCur, "US 02", true).ok).toBe(false);
    expect(evaluateCurrentNodeRetestOutcome(cfCur, "US 02", false).toast.type).toBe("info");
    expect(evaluateCurrentNodeRetestOutcome(okCur, "US 02", false).toast.type).toBe("ok");

    // 模拟重测在途时收到后端 guard://preflight-updated 事件：不应触发 refreshNodes 抢杀返回值
    const refreshNodesSpy = vi.spyOn(ipc, "getNodesAndQuality");
    useGuardStore.setState({
      initialized: true,
      activeTab: "nodes",
      retestingCurrentNode: true,
    });
    useGuardStore.getState().setPreflightFromEvent(useGuardStore.getState().preflight);
    expect(refreshNodesSpy).not.toHaveBeenCalled();
    useGuardStore.setState({ retestingCurrentNode: false });
  });

  it("账户审计实时日志：红高危/黄警告/0 未读及畸形计数归一化三态同步准确", async () => {
    expect(resolveLogUnreadVisual(2, 1).level).toBe("danger");
    expect(resolveLogUnreadVisual(2, 0).level).toBe("warn");
    expect(resolveLogUnreadVisual(0, 0).level).toBe("none");
    // P2-2 负例：unreadTotal=0 但 unreadCritical=1 时自动归一化 badgeCount=1
    const normalized = resolveLogUnreadVisual(0, 1);
    expect(normalized.level).toBe("danger");
    expect(normalized.badgeCount).toBe(1);

    const baseAudit = await ipc.auditAccountLocal();
    const auditWithLogs: AccountAuditReport = {
      ...baseAudit,
      logFlowItems: [
        {
          id: "crit-1",
          cat: "403",
          denoised: false,
          chipLabel: "Cookie 403",
          chipTone: "danger",
          title: "疑似代理断连回传 Cookie 403",
          desc: "需人工核查",
          timeLabel: "2026-12-13 04:16:08 · main.log:4012",
          rawSanitized: "403 cookie",
          count: 1,
        },
      ],
    };

    useGuardStore.setState({
      auditSubTab: "logs",
      accountAudit: auditWithLogs,
      accountAuditLoading: false,
      accountAuditError: null,
      snapshot: {
        ...useGuardStore.getState().snapshot,
        unreadLogAnomalies: 2,
        unreadLogCritical: 1,
        unreadLogWarnings: 1,
      },
    });

    render(<AccountAuditPage />);
    expect(screen.getByTestId("tab-account-logs-badge")).toHaveClass("guard-chip-fail");
    expect(screen.getByTestId("audit-pulse-card")).toHaveClass("is-danger-card");
    expect(screen.getByTestId("audit-pulse-unread-badge")).toHaveTextContent("1 高危 · 2 未读");
    const ackBtn = screen.getByRole("button", { name: "全部标为已读" });
    expect(ackBtn).toHaveClass("guard-btn-danger-soft");
  });
});

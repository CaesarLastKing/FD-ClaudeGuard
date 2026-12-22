import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { DEFAULT_CONFIG, FALLBACK_SNAPSHOT, FALLBACK_PREFLIGHT, ipc } from "@/lib/ipc";
import { ConsolePage } from "@/pages/ConsolePage";
import { NodesTrafficPage } from "@/pages/NodesTrafficPage";
import { useGuardStore } from "@/stores/guardStore";
import type { ClaudeConn, NodeItem } from "@/types/guard";

describe("ND-05 未收录新域收编/拦截 & ND-06 正交 7 列出口属性与控制台风险自主确认", () => {
  beforeEach(() => {
    vi.restoreAllMocks();
    useGuardStore.setState({
      config: {
        ...DEFAULT_CONFIG,
        customClaudeDomains: [],
        customRejectDomains: [],
        ackedExitAdvisoryNodes: [],
      },
      snapshot: { ...FALLBACK_SNAPSHOT, clashOnline: true, bgClaudeProcs: 2 },
      nodesSubTab: "traffic",
      nodesQualityFilter: "usable",
      nodeReport: {
        connected: true,
        endpoint: "pipe",
        groupName: "Claude-Fixed",
        currentNode: "🇺🇸美国1|原生住宅",
        totalRawNodes: 3,
        filteredBlockedCount: 0,
        nodes: [],
      },
      toasts: [],
      ackedFlowIds: [],
      initialized: true,
    });
  });

  it("ND-05：未收录新域行内展示「+ 锁入专用组」「× 加入拦截」，支持完整增删闭环且不影响正常行", async () => {
    let curConns: ClaudeConn[] = [
      {
        id: "c-new",
        anomaly: false,
        process: "Claude.exe",
        host: "new-agent-relay.anthropic-labs.dev:443",
        rule: "ProcessName",
        chain: "Claude-Fixed → 🇺🇸美国1|原生住宅",
        action: "进程兜底放行",
        time: "10:00:00",
        bytesLabel: "24.8 KB",
        domainCategory: "unknown_new",
        purposeLabel: "未收录新域",
        purposeDetail: "Claude 进程访问的新外部域名，已由进程规则兜底走 Claude-Fixed",
        isUnlistedDomain: true,
        clientSurface: "desktop",
        clientSurfaceLabel: "客户端",
      },
      {
        id: "c-known",
        anomaly: false,
        process: "Claude.exe",
        host: "api.anthropic.com:443",
        rule: "DomainSuffix",
        chain: "Claude-Fixed → 🇺🇸美国1|原生住宅",
        action: "正常放行",
        time: "09:58:00",
        bytesLabel: "1.20 MB",
        domainCategory: "core_api",
        purposeLabel: "核心 API",
        purposeDetail: "Anthropic 官方模型推理核心接口",
        isUnlistedDomain: false,
        clientSurface: "desktop",
        clientSurfaceLabel: "客户端",
      },
    ];

    vi.spyOn(ipc, "getLiveConnections").mockImplementation(async () => curConns);
    const manageSpy = vi.spyOn(ipc, "manageCustomClaudeDomain").mockImplementation(async (dom, act) => {
      const cfg = useGuardStore.getState().config;
      const claude = (cfg.customClaudeDomains ?? []).filter((d) => d !== dom);
      const rej = (cfg.customRejectDomains ?? []).filter((d) => d !== dom);
      if (act === "claude_fixed") {
        claude.push(dom);
        curConns = curConns.map((c) =>
          c.id === "c-new"
            ? { ...c, isUnlistedDomain: false, purposeLabel: "已收编业务" }
            : c
        );
      } else if (act === "reject") {
        rej.push(dom);
      }
      return {
        domain: dom,
        action: act,
        message: `操作 ${act} 成功`,
        config: {
          ...cfg,
          customClaudeDomains: claude,
          customRejectDomains: rej,
        },
      };
    });

    render(<NodesTrafficPage />);

    // 1. 仅未收录新域行显示两个微动作胶囊，正常核心 API 行不显示
    const lockBtn = await screen.findByTestId("btn-lock-domain-c-new");
    expect(lockBtn).toHaveTextContent("+ 锁入专用组");
    expect(screen.getByTestId("btn-reject-domain-c-new")).toHaveTextContent("× 加入拦截");
    expect(screen.queryByTestId("btn-lock-domain-c-known")).toBeNull();
    expect(screen.queryByTestId("btn-toggle-custom-domains")).toBeNull();

    // 2. 点击「+ 锁入专用组」触发 IPC 同步、收编连接并展示顶部「已收编域 1」
    fireEvent.click(lockBtn);
    await waitFor(() => {
      expect(manageSpy).toHaveBeenCalledWith(
        "new-agent-relay.anthropic-labs.dev",
        "claude_fixed"
      );
    });
    const toggleBtn = await screen.findByTestId("btn-toggle-custom-domains");
    expect(toggleBtn).toHaveTextContent("已收编域");
    expect(toggleBtn).toHaveTextContent("1");
    expect(screen.queryByTestId("btn-lock-domain-c-new")).toBeNull();

    // 3. 展开「已收编域」并点击 × 移出，完整闭环恢复默认状态
    fireEvent.click(toggleBtn);
    const drawer = await screen.findByTestId("custom-domains-drawer");
    expect(drawer).toHaveTextContent("new-agent-relay.anthropic-labs.dev");
    const rmBtn = screen.getByTestId("btn-rm-custom-domain-new-agent-relay.anthropic-labs.dev");
    fireEvent.click(rmBtn);
    await waitFor(() => {
      expect(manageSpy).toHaveBeenCalledWith("new-agent-relay.anthropic-labs.dev", "remove");
    });
    await waitFor(() => {
      expect(screen.queryByTestId("btn-toggle-custom-domains")).toBeNull();
    });
  });

  it("ND-06 & SCORE-02：正交 7 列在专属「出口属性」列展示固定单 IP / 动态解锁池 / 动态轮询池，且「固定单 IP」胶囊精准筛选", async () => {
    const nodes: NodeItem[] = [
      {
        name: "🇺🇸美国1|原生住宅",
        regionCode: "US",
        regionLabel: "美国 · VLESS",
        nodeType: "VLESS",
        maskedIp: "64.176.xx.xx",
        delayMs: 141,
        jitterMs: 6,
        dropRatePct: 0,
        blocked: false,
        isCurrent: true,
        score: 96,
        baseScore: 86,
        ipDelta: 5,
        attrDelta: 3,
        platDelta: 2,
        recommendation: "固定首选",
        asnShort: "ISP 住宅",
        riskLevel: "isp",
        riskDetail: "无代理标记",
        claudeStatus: "ok",
        geminiStatus: "ok",
        agyCountryCode: "US",
        multiIpPool: false,
        multiIpSampleCount: 1,
        exitTraceSuccessCount: 3,
        ipv6LeakRisk: false,
        ipv6LeakDetail: "",
      },
      {
        name: "🇺🇸美国2|洛杉矶多线",
        regionCode: "US",
        regionLabel: "美国 · Trojan",
        nodeType: "Trojan",
        maskedIp: "104.28.xx.xx",
        delayMs: 156,
        jitterMs: 11,
        dropRatePct: 0,
        blocked: false,
        isCurrent: false,
        score: 84,
        baseScore: 90,
        ipDelta: 0,
        attrDelta: -6,
        platDelta: 0,
        recommendation: "同区动态池",
        asnShort: "常规机房",
        riskLevel: "hosting",
        riskDetail: "0 滥用记录",
        claudeStatus: "ok",
        geminiStatus: "ok",
        multiIpPool: true,
        multiIpSampleCount: 3,
        ipv6LeakRisk: false,
        ipv6LeakDetail: "",
      },
      {
        name: "🇺🇸美国3|流媒体AI",
        regionCode: "US",
        regionLabel: "美国 · VLESS",
        nodeType: "VLESS",
        maskedIp: "140.235.xx.xx",
        delayMs: 142,
        jitterMs: 7,
        dropRatePct: 0,
        blocked: false,
        isCurrent: false,
        score: 82,
        baseScore: 91,
        ipDelta: 0,
        attrDelta: -9,
        platDelta: 0,
        recommendation: "合规动态池",
        asnShort: "常规机房",
        riskLevel: "hosting",
        riskDetail: "0 滥用记录",
        claudeStatus: "ok",
        geminiStatus: "ok",
        multiIpPool: true,
        multiIpSampleCount: 3,
        ipv6LeakRisk: true,
        ipv6LeakDetail: "Claude 出口(TW) 与常规出口(US) 跨区分流",
      },
    ];

    useGuardStore.setState({
      nodesSubTab: "quality",
      nodeReport: {
        connected: true,
        endpoint: "pipe",
        groupName: "Claude-Fixed",
        currentNode: "🇺🇸美国1|原生住宅",
        totalRawNodes: 3,
        filteredBlockedCount: 0,
        nodes,
      },
    });

    render(<NodesTrafficPage />);
    const evalTable = screen.getByTestId("nodes-eval-table");

    // 7 列表头包含「IP 类型」「出口属性」「网络质量」
    expect(within(evalTable).getByText("IP 类型")).toBeInTheDocument();
    expect(within(evalTable).getByText("出口属性")).toBeInTheDocument();
    expect(within(evalTable).getByText("网络质量")).toBeInTheDocument();

    // 专属「出口属性」列准确展示三种拓扑，不污染第 3 列与第 5 列
    expect(within(evalTable).getByText("直出一致 (US)")).toBeInTheDocument();
    expect(within(evalTable).getByText("动态轮询池")).toBeInTheDocument();
    expect(within(evalTable).getByText("同区多 IP (3 个)")).toBeInTheDocument();
    expect(within(evalTable).getByText("动态解锁池")).toBeInTheDocument();
    expect(within(evalTable).getByText("Claude 分流 → TW")).toBeInTheDocument();
    expect(within(evalTable).getByText("抖动 ±11 ms")).toBeInTheDocument();
    expect(within(evalTable).queryByText("远程 IPv6 逃逸")).toBeNull();

    // 点击「固定单 IP」筛选胶囊应精确过滤掉动态轮询池与跨区动态解锁池，仅保留直出固定单 IP 节点
    const fixedTab = screen.getByTestId("tab-nodes-fixed");
    expect(fixedTab).toHaveTextContent("固定单 IP");
    expect(fixedTab).toHaveTextContent("1");
    fireEvent.click(fixedTab);

    expect(within(evalTable).getByText(/原生住宅/)).toBeInTheDocument();
    expect(within(evalTable).queryByText(/洛杉矶多线/)).toBeNull();
    expect(within(evalTable).queryByText(/流媒体AI/)).toBeNull();
  });

  it("DRIFT-02b：控制台 opt_exit_geo 展示「风险提示」与差异化跳转文案，并支持「已知悉风险，继续使用当前节点」确认闭环", async () => {
    const updateCfgSpy = vi.spyOn(ipc, "updateConfig").mockImplementation(async (patch) => ({
      ...useGuardStore.getState().config,
      ...patch,
    }));
    const refreshSpy = vi.spyOn(ipc, "runPreflightChecks").mockResolvedValue(FALLBACK_PREFLIGHT);

    const items = FALLBACK_PREFLIGHT.items.map((it) =>
      it.id === "opt_exit_geo"
        ? {
            ...it,
            status: "warn" as const,
            summary: "常规出口 US（140.235.xx.xx）与 Claude 实际出口 TW 不一致（机场动态解锁池）",
            evidence:
              "真实出口地址: US · 140.235.xx.xx（常规机房）\nClaude 实际出口: TW · 动态解锁池（跨区分流）\n24h 落地稳定性: 按连接动态轮换（无本机泄漏）\n网页端登录入口: 无 CF 弹盾 (OK)",
            guide:
              "机场在服务端将 Claude 分流至 TW 合规出口（无本机泄漏风险）。你可以确认继续使用当前节点，或前往更换出口属地一致的节点。",
            fixLabel: "前往「节点流量」更换属地一致节点 →",
          }
        : { ...it, status: "ok" as const }
    );

    useGuardStore.setState({
      activeTab: "console",
      selectedCheckId: "opt_exit_geo",
      preflight: { ...FALLBACK_PREFLIGHT, items },
      snapshot: {
        ...FALLBACK_SNAPSHOT,
        healthLevel: "ok",
        statusLabel: "守护正常",
        clashOnline: true,
        currentNode: "🇺🇸美国1|流媒体AI",
        mustPassed: 12,
        mustTotal: 12,
      },
    });

    render(<ConsolePage />);

    // 保持标准「风险提示」标签（绝不显示“待确认”），保留差异化跳转按钮文案
    expect(screen.getAllByText("风险提示").length).toBeGreaterThan(0);
    expect(screen.queryByText("待确认")).toBeNull();
    expect(screen.getByTestId("btn-opt-exit-goto-nodes")).toHaveTextContent(
      "前往「节点流量」更换属地一致节点 →"
    );

    // 点击「已知悉风险，继续使用当前节点」将当前节点写入 ackedExitAdvisoryNodes 并触发预检刷新
    const ackBtn = screen.getByTestId("btn-ack-current-exit-node");
    expect(ackBtn).toHaveTextContent("已知悉风险，继续使用当前节点");
    fireEvent.click(ackBtn);

    await waitFor(() => {
      expect(updateCfgSpy).toHaveBeenCalledWith({
        ackedExitAdvisoryNodes: ["🇺🇸美国1|流媒体AI"],
      });
      expect(refreshSpy).toHaveBeenCalled();
    });
  });
});


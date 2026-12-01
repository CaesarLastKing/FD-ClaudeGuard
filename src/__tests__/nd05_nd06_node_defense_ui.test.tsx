import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { DEFAULT_CONFIG, FALLBACK_SNAPSHOT, ipc } from "@/lib/ipc";
import { NodesTrafficPage } from "@/pages/NodesTrafficPage";
import { useGuardStore } from "@/stores/guardStore";
import type { ClaudeConn, NodeItem } from "@/types/guard";

describe("ND-05 未收录新域一键收编/拦截 & ND-06 节点动态池/远程 IPv6 逃逸渲染", () => {
  beforeEach(() => {
    vi.restoreAllMocks();
    useGuardStore.setState({
      config: {
        ...DEFAULT_CONFIG,
        customClaudeDomains: [],
        customRejectDomains: [],
      },
      snapshot: { ...FALLBACK_SNAPSHOT, clashOnline: true, bgClaudeProcs: 2 },
      nodesSubTab: "traffic",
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

  it("ND-06：节点质量页准确高亮「动态池 (3 IP)」与「远程 IPv6 逃逸」，健康节点保持静默", async () => {
    const nodes: NodeItem[] = [
      {
        name: "🇺🇸美国1|原生住宅",
        regionCode: "US",
        regionLabel: "美国 · VLESS",
        nodeType: "VLESS",
        delayMs: 141,
        jitterMs: 6,
        dropRatePct: 0,
        blocked: false,
        isCurrent: true,
        score: 96,
        recommendation: "推荐主节点",
        asnShort: "ISP 住宅",
        riskLevel: "isp",
        riskDetail: "无代理标记",
        claudeStatus: "ok",
        geminiStatus: "ok",
        multiIpPool: false,
        multiIpSampleCount: 1,
        ipv6LeakRisk: false,
        ipv6LeakDetail: "",
      },
      {
        name: "🇺🇸美国2|洛杉矶多线",
        regionCode: "US",
        regionLabel: "美国 · Trojan",
        nodeType: "Trojan",
        delayMs: 156,
        jitterMs: 11,
        dropRatePct: 0,
        blocked: false,
        isCurrent: false,
        score: 72,
        recommendation: "动态轮询池 · 慎选",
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
        name: "🇯🇵日本1|东京双栈",
        regionCode: "JP",
        regionLabel: "日本 · VLESS",
        nodeType: "VLESS",
        delayMs: 78,
        jitterMs: 5,
        dropRatePct: 0,
        blocked: false,
        isCurrent: false,
        score: 64,
        recommendation: "远程 IPv6 风险",
        asnShort: "常规机房",
        riskLevel: "hosting",
        riskDetail: "0 滥用记录",
        claudeStatus: "ok",
        geminiStatus: "ok",
        multiIpPool: false,
        multiIpSampleCount: 1,
        ipv6LeakRisk: true,
        ipv6LeakDetail: "远程 IPv6 出口落入禁区 HK",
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
    expect(screen.getByText("抖动 ±11 ms · 动态池 (3 IP)")).toBeInTheDocument();
    expect(screen.getByText("动态轮询池 · 慎选")).toBeInTheDocument();
    expect(screen.getByText("远程 IPv6 逃逸")).toBeInTheDocument();
    expect(screen.getByText("远程 IPv6 风险")).toBeInTheDocument();
    // 健康节点保持静默 0 漂移
    expect(screen.getByText("抖动 ±6 ms · 0 漂移")).toBeInTheDocument();
  });
});

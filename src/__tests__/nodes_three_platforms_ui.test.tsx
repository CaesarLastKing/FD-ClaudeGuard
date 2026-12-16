import { fireEvent, render, screen } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { ipc } from "@/lib/ipc";
import { NodesTrafficPage } from "@/pages/NodesTrafficPage";
import { useGuardStore } from "@/stores/guardStore";
import type { ClaudeConn, NodeItem } from "@/types/guard";

function makeNode(overrides: Partial<NodeItem>): NodeItem {
  return {
    name: "[A]US PrivateNET 01",
    regionCode: "US",
    regionLabel: "美国 · AnyTLS",
    nodeType: "AnyTLS",
    delayMs: 148,
    jitterMs: 5,
    dropRatePct: 0,
    blocked: false,
    isCurrent: false,
    score: 96,
    recommendation: "固定首选",
    asnPurity: "ISP 住宅",
    asnShort: "ISP 住宅",
    anthropicProbe: "可达",
    cfBlocked: false,
    claudeStatus: "ok",
    claudeLabel: "Claude ✓",
    geminiStatus: "ok",
    geminiLabel: "AGY ✓",
    gptStatus: "ok",
    gptLabel: "GPT ✓",
    gptProbeDetail: "api.openai.com 返回 401，chatgpt.com 无拦截",
    dualAiOk: true,
    driftCount24h: 0,
    riskLevel: "isp",
    riskDetail: "无代理标记",
    webCfChallenge: false,
    maskedIp: "64.178.xx.xx",
    ...overrides,
  };
}

describe("v0.5.18 节点质量三平台展示、移除当前锁定胶囊与实时连接三平台区分", () => {
  beforeEach(() => {
    vi.restoreAllMocks();
    useGuardStore.setState({
      nodesSubTab: "quality",
      nodesQualityFilter: "usable",
      switchingNodeName: null,
      retestingCurrentNode: false,
      verifyingAgyNode: false,
      fixing: false,
      ackedFlowIds: [],
      deepAudit: {
        running: false,
        phase: "idle",
        currentIndex: 0,
        total: 0,
        currentNode: "",
        originalNode: "",
        currentNodeVerified: false,
        message: "",
      },
      snapshot: {
        ...useGuardStore.getState().snapshot,
        nodeDown: false,
        bgClaudeProcs: 0,
        bgClaudeOrcaProcs: 0,
        clashOnline: true,
      },
      nodeReport: {
        connected: true,
        endpoint: "pipe://mihomo",
        groupName: "Claude-Fixed",
        currentNode: "[A]US PrivateNET 01",
        totalRawNodes: 2,
        filteredBlockedCount: 0,
        nodes: [
          makeNode({
            name: "[A]US PrivateNET 01",
            isCurrent: true,
            geminiStatus: "ok",
            agyAuthStatus: "",
            gptStatus: "ok",
            gptLabel: "GPT ✓",
          }),
          makeNode({
            name: "[A]US PrivateNET 02",
            isCurrent: false,
            gptStatus: "blocked",
            gptLabel: "GPT 拉黑",
            gptProbeDetail: "chatgpt.com 返回 VPN 封禁（Unable to load site）",
          }),
        ],
      },
    });
  });

  it("节点质量行：AGY 匿名可达用灰勾、GPT 畅通直接用绿勾类 plat-ok，且当前行不渲染冗余「当前锁定」胶囊", () => {
    render(<NodesTrafficPage />);
    const table = screen.getByTestId("nodes-eval-table");

    // 当前锁定行只保留测节点与验 AGY 按钮，彻底去掉冗余「当前锁定」绿胶囊
    expect(screen.getByTestId("btn-retest-current-node")).toBeInTheDocument();
    expect(screen.getByTestId("btn-verify-agy-current")).toBeInTheDocument();
    expect(table.textContent).not.toContain("当前锁定");

    // AGY 匿名可达保持特殊灰勾；GPT 畅通直接使用 .plat-ok（绿勾灰字）
    const agyReachable = screen.getAllByTestId("agy-status-reachable")[0];
    expect(agyReachable).toHaveClass("plat-gray-check");
    const gptOk = screen.getByTestId("gpt-status-ok");
    expect(gptOk).toHaveClass("plat-ok");
    expect(gptOk).toHaveTextContent("GPT");

    // GPT 拉黑节点展示拉黑芯片并悬停显示 VPN 封禁明细
    const gptBlocked = screen.getByTestId("gpt-status-blocked");
    expect(gptBlocked).toHaveTextContent("GPT 拉黑");
    fireEvent.mouseEnter(gptBlocked);
    expect(screen.getByTestId("node-hover-tooltip")).toHaveTextContent("Unable to load site");
    fireEvent.mouseLeave(gptBlocked);
  });

  it("实时连接页：收录并清晰区分 Claude / Gemini / GPT 三平台连接且支持一键平台筛选", async () => {
    const sampleConns: ClaudeConn[] = [
      {
        id: "c-claude",
        anomaly: false,
        process: "claude.exe",
        host: "api.anthropic.com:443",
        rule: "DomainSuffix",
        chain: "Claude-Fixed → [A]US PrivateNET 01",
        action: "正常放行",
        time: "12:00:01",
        startedAtMs: Date.now() - 10_000,
        bytesLabel: "1.2 MB",
        domainKind: "core",
        purposeLabel: "API 对话引擎",
        purposeDetail: "Claude Code 模型推理接口",
        clientSurface: "cli",
        clientSurfaceLabel: "独立 CLI",
        aiPlatform: "claude",
      },
      {
        id: "c-gemini",
        anomaly: false,
        process: "Antigravity.exe",
        host: "daily-cloudcode-pa.googleapis.com:443",
        rule: "DomainSuffix",
        chain: "Claude-Fixed → [A]US PrivateNET 01",
        action: "正常放行",
        time: "12:00:02",
        startedAtMs: Date.now() - 8_000,
        bytesLabel: "860 KB",
        domainKind: "core",
        purposeLabel: "AGY CloudCode 引擎",
        purposeDetail: "Google Antigravity 核心模型通道",
        clientSurface: "desktop",
        clientSurfaceLabel: "桌面端",
        aiPlatform: "gemini",
      },
      {
        id: "c-gpt",
        anomaly: false,
        process: "codex.exe",
        host: "api.openai.com:443",
        rule: "DomainSuffix",
        chain: "Claude-Fixed → [A]US PrivateNET 01",
        action: "正常放行",
        time: "12:00:03",
        startedAtMs: Date.now() - 5_000,
        bytesLabel: "540 KB",
        domainKind: "core",
        purposeLabel: "OpenAI / Codex API",
        purposeDetail: "Codex CLI 模型推理通道",
        clientSurface: "cli",
        clientSurfaceLabel: "Codex CLI",
        aiPlatform: "gpt",
      },
    ];
    vi.spyOn(ipc, "getLiveConnections").mockResolvedValue(sampleConns);
    useGuardStore.setState({ nodesSubTab: "traffic" });

    render(<NodesTrafficPage />);
    expect(await screen.findByTestId("conn-platform-c-claude")).toHaveTextContent("Claude");
    expect(screen.getByTestId("conn-platform-c-gemini")).toHaveTextContent("Gemini");
    expect(screen.getByTestId("conn-platform-c-gpt")).toHaveTextContent("GPT");
    expect(screen.getByTestId("flow-surface-breakdown")).toHaveTextContent(
      "Claude 1 · Gemini 1 · GPT 1"
    );

    // 切至仅看 GPT
    fireEvent.click(screen.getByTestId("btn-filter-plat-gpt"));
    expect(screen.getByTestId("conn-platform-c-gpt")).toBeInTheDocument();
    expect(screen.queryByTestId("conn-platform-c-claude")).not.toBeInTheDocument();
    expect(screen.queryByTestId("conn-platform-c-gemini")).not.toBeInTheDocument();

    // 切至仅看 Gemini
    fireEvent.click(screen.getByTestId("btn-filter-plat-gemini"));
    expect(screen.getByTestId("conn-platform-c-gemini")).toBeInTheDocument();
    expect(screen.queryByTestId("conn-platform-c-gpt")).not.toBeInTheDocument();

    // 切回全部平台
    fireEvent.click(screen.getByTestId("btn-filter-plat-all"));
    expect(screen.getByTestId("conn-platform-c-claude")).toBeInTheDocument();
    expect(screen.getByTestId("conn-platform-c-gemini")).toBeInTheDocument();
    expect(screen.getByTestId("conn-platform-c-gpt")).toBeInTheDocument();
  });
});

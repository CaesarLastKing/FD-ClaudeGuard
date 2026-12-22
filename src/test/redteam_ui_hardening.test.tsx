import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { HoverTooltip, useHoverTooltip } from "@/components/HoverTooltip";
import { HudCard } from "@/components/HudCard";
import { ToastStack } from "@/components/ToastStack";
import { DEFAULT_CONFIG, FALLBACK_SNAPSHOT } from "@/lib/ipc";
import {
  MAX_LIST_ITEMS,
  normalizeGuardSnapshot,
  normalizeLiveConns,
  normalizeNodeReport,
  normalizePreflightReport,
  stripBidiControls,
} from "@/lib/ipcSanitize";
import { formatCleanNodeName } from "@/lib/protocol";
import { ConsolePage } from "@/pages/ConsolePage";
import { isAutoFixableByOneClick, isNodeGeoRetestPrimary, stripFlagEmoji } from "@/pages/console/consoleHelpers";
import { resolveAgyDisplayState } from "@/pages/nodes/agyStatusHelpers";
import { resolveConnAiPlatform, resolveGptDisplayState } from "@/pages/nodes/gptStatusHelpers";
import { LiveConnRow } from "@/pages/nodes/LiveConnRow";
import { NodeQualityRow, type NodeQualityRowProps } from "@/pages/nodes/NodeQualityRow";
import { resolveNodeRowViewModel } from "@/pages/nodes/nodeRowViewModel";
import {
  formatChainSummary,
  isConnRejected,
  isSameRegionNode,
  isVerifiedFixedSingleIpNode,
  resolveConnClientSurface,
  resolveNodeExitAttribute,
  sortNodesForDisplay,
} from "@/pages/nodes/nodesTrafficHelpers";
import { NodesTrafficPage } from "@/pages/NodesTrafficPage";
import { useGuardStore } from "@/stores/guardStore";
import type { ClaudeConn, NodeItem, PreflightItem } from "@/types/guard";

function makeBaseNode(overrides: Partial<NodeItem> = {}): NodeItem {
  return {
    name: "US-LA-Static-01", regionCode: "US", nodeType: "Shadowsocks",
    delayMs: 88, jitterMs: 6, dropRatePct: 0.4, score: 92, isCurrent: true,
    blocked: false, cfBlocked: false, claudeStatus: "ok", recommendation: "推荐主力",
    ...overrides,
  } as NodeItem;
}

function makePreflightItem(overrides: Partial<PreflightItem> = {}): PreflightItem {
  return {
    id: "node_tun", part: "must", cat: "", icon: "", mode: "", title: "", status: "fail",
    summary: "", evidence: "", guide: "", fixLabel: null, isKillItem: false, isFailover: false,
    ...overrides,
  };
}

function renderNodeRow(node: NodeItem, overrides: Partial<NodeQualityRowProps> = {}) {
  return render(
    <NodeQualityRow
      node={node} curNodeItem={node} currentNodeName={node.name} nodeDown={false}
      switchingNodeName={null} retestingCurrentNode={false} deepAuditRunning={false}
      deepAuditCurrentNode="" fixing={false} showTip={vi.fn()} hideTip={vi.fn()}
      onRetestCurrent={vi.fn()} onRequestSwitch={vi.fn()}
      {...overrides}
    />
  );
}

const INITIAL_NODE_REPORT = useGuardStore.getState().nodeReport;

beforeEach(() => {
  useGuardStore.setState({
    config: { ...DEFAULT_CONFIG },
    snapshot: { ...FALLBACK_SNAPSHOT },
    nodeReport: { ...INITIAL_NODE_REPORT },
    nodesSubTab: "quality",
    nodesQualityFilter: "usable",
    toasts: [],
  });
});

afterEach(() => {
  cleanup();
});

describe("红队前端防白屏、Bidi 欺骗清洗与窄幅排版回归测试", () => {
  it("RT-P1-12: formatCleanNodeName 清洗 Bidi 控制符、不可见格式符及换行制表符", () => {
    // RLO (\u202E) 与双向隔离符 (\u2066-\u2069) / LRM / RLM / ALM (\u061C)
    expect(formatCleanNodeName("\u202EHK-SU-01\u202C")).toBe("HK-SU-01");
    expect(formatCleanNodeName("\u061C\u200E\u200F\u2066US-Static\u2069")).toBe("US-Static");
    // Bidi 藏匿前导国旗 Emoji 时也能正确剥离
    expect(formatCleanNodeName("\u202E🇺🇸JP-Tokyo-01")).toBe("JP-Tokyo-01");
    // 换行与制表符折叠为空格并 trim，防多行视觉伪造
    expect(formatCleanNodeName("US-Node\r\n\tFake-HK\n\t01")).toBe("US-Node Fake-HK 01");
    // 其他零宽/软连字符/BOM/C0 控制符被清除
    expect(formatCleanNodeName("\uFEFF\u200B\u00ADUS\u0007-02\u200D")).toBe("US-02");
    // 仅含控制符时绝不回退原始脏字符串
    expect(formatCleanNodeName("\u202E\r\n\t\u200B")).toBe("");
    // 仅含国旗时保留安全国旗文本，不崩溃
    expect(formatCleanNodeName("🇺🇸")).toBe("🇺🇸");
    // 脏非字符串输入安全返回空字符串
    expect(formatCleanNodeName(undefined as unknown as string)).toBe("");
  });

  it("RT-P1-11: NodeQualityRow 遇到 dropRatePct 为 null/undefined/NaN 等脏快照不崩溃", () => {
    const dirtyValues = [null, undefined, Number.NaN, Number.POSITIVE_INFINITY] as unknown as number[];
    for (const badDrop of dirtyValues) {
      cleanup();
      const dirtyNode = makeBaseNode({
        name: "\u202E🇺🇸US-Dirty-Node",
        dropRatePct: badDrop,
        delayMs: undefined as unknown as number | null,
        jitterMs: Number.NaN,
        score: Number.NaN,
        driftCount24h: undefined,
      });
      renderNodeRow(dirtyNode);
      expect(screen.getByText("0.0%")).toBeInTheDocument();
      expect(screen.getByText("超时")).toBeInTheDocument();
      expect(screen.getByText("US-Dirty-Node")).toBeInTheDocument();
      // title 属性同样已清洗，不残留 RLO 控制符
      expect(screen.getByText("US-Dirty-Node").getAttribute("title")).toBe("US-Dirty-Node");
    }
  });

  it("P2 #16: 当前节点同时处于推理限区态时操作列精简为「清限区」并具完整 title 与 rowGap", () => {
    const node = makeBaseNode({
      isCurrent: true,
      agyInferRestricted: true,
      agyAuthStatus: "infer_restricted",
    });
    renderNodeRow(node, { onVerifyAgyCurrent: vi.fn(), onClearAgyInfer: vi.fn() });

    const clearBtn = screen.getByTestId("btn-clear-agy-infer");
    expect(clearBtn).toHaveTextContent("清限区");
    expect(clearBtn).toHaveAttribute(
      "title",
      "清除该节点及出口 IP 的 AGY 推理 400 限区标记，清除后自动刷新列表"
    );
    expect(clearBtn.parentElement?.style.rowGap).toBe("4px");
  });

  it("RT-P1-11: nodesTrafficHelpers 对空 chain/action/nodes 等脏字段安全兜底", () => {
    expect(isConnRejected({ chain: undefined, action: undefined } as unknown as ClaudeConn)).toBe(false);
    expect(isConnRejected({ chain: null, action: null } as unknown as ClaudeConn)).toBe(false);
    expect(isConnRejected({ chain: "REJECT", action: "" } as unknown as ClaudeConn)).toBe(true);
    expect(isConnRejected({ chain: "", action: "已拦截" } as unknown as ClaudeConn)).toBe(true);

    const chainSummary = formatChainSummary(
      { chain: undefined, anomaly: false } as unknown as ClaudeConn,
      "Claude-Fixed",
      false
    );
    expect(chainSummary.main).toBe("DIRECT");

    const surface = resolveConnClientSurface({ process: undefined } as unknown as ClaudeConn);
    expect(surface.cleanProcess).toBe("系统连接");

    expect(
      sortNodesForDisplay(undefined as unknown as NodeItem[], undefined, undefined as unknown as string)
    ).toEqual([]);
    expect(isSameRegionNode(undefined, undefined as unknown as string, undefined, undefined as unknown as string)).toBe(
      false
    );
  });

  it("RT-P1-11: NodesTrafficPage 在脏 nodeReport（nodes/currentNode 缺失）下不白屏", () => {
    useGuardStore.setState({
      nodeReport: { ...INITIAL_NODE_REPORT, nodes: undefined as unknown as NodeItem[], currentNode: undefined as unknown as string },
    });
    render(<NodesTrafficPage />);
    expect(screen.getByTestId("nodes-usable-count")).toHaveTextContent("0");
  });

  it("P2 #15: ToastStack 与 HoverTooltip 具备 overflowWrap: anywhere 防止超长无空格节点名撑破布局", () => {
    const longTitle = `T${"A".repeat(220)}`;
    const longTip = `H${"B".repeat(220)}`;
    useGuardStore.setState({
      toasts: [{ id: "t-long", title: longTitle, body: `节点 ${longTitle} 异常`, type: "info" }],
    });
    render(
      <>
        <ToastStack />
        <HoverTooltip tip={{ text: longTip, x: 200, y: 200, placeBelow: true, maxHeight: 160 }} testId="long-hover-tip" />
      </>
    );

    expect(screen.getByText(longTitle).style.overflowWrap).toBe("anywhere");
    expect(screen.getByText(`节点 ${longTitle} 异常`).style.overflowWrap).toBe("anywhere");
    expect(screen.getByTestId("long-hover-tip").style.overflowWrap).toBe("anywhere");
  });

  it("红队复审 P1-2/P1-3: 实时连接链路清洗 Bidi 且脏快照非字符串字段不触发白屏", () => {
    const chain = formatChainSummary(
      {
        id: "c-bidi", host: "api.anthropic.com", process: "claude.exe",
        chain: "Claude-Fixed → US-01\u202E-KH\r\nFAKE", rule: "DOMAIN-SUFFIX,anthropic.com",
        bytesLabel: "1 KB", action: "已放行", time: "12:00:00", anomaly: false,
      },
      "Claude-Fixed",
      false
    );
    expect(chain.main).toBe("US-01-KH FAKE");
    expect(chain.main).not.toMatch(/[\u202E\r\n]/);

    const dirtyNonStrNode = makeBaseNode({
      name: 12345 as unknown as string,
      regionCode: {} as unknown as string,
      regionLabel: 999 as unknown as string,
      asnPurity: { bad: true } as unknown as string,
      maskedIp: [] as unknown as string,
      ipv6LeakRisk: true,
      ipv6LeakDetail: 42 as unknown as string,
      recommendation: { x: 1 } as unknown as string,
      claudeLabel: 123 as unknown as string,
      asnShort: {} as unknown as string,
    });
    expect(() =>
      renderNodeRow(dirtyNonStrNode, { curNodeItem: undefined, currentNodeName: "" })
    ).not.toThrow();
  });

  it("R2-P1-12/13 & P2 #14: ipcSanitize 归一化全类型脏载荷并严格保留节点主键原字符", () => {
    const rawNodeName = "🇺🇸 US-LA-Static [01]";
    const snap = normalizeGuardSnapshot({
      healthLevel: "broken",
      statusLabel: 123,
      currentNode: rawNodeName,
      latencyMs: Number.NaN,
      latencyLabel: { bad: 1 },
      clashPort: Number.POSITIVE_INFINITY,
      triggeredPlaybookIds: "not-an-array",
      hudEvents: [{ message: 999, time: null, level: "weird" }, "bad-entry"],
    });
    expect(snap.healthLevel).toBe("warn");
    expect(snap.statusLabel).toBe("");
    expect(snap.currentNode).toBe(rawNodeName);
    expect(snap.latencyMs).toBeNull();
    expect(snap.latencyLabel).toBe("");
    expect(snap.clashPort).toBe(0);
    expect(snap.triggeredPlaybookIds).toEqual([]);
    expect(snap.hudEvents).toHaveLength(1);
    expect(snap.hudEvents[0].message).toBe("");

    const nodeRep = normalizeNodeReport({
      connected: 1,
      currentNode: rawNodeName,
      totalRawNodes: Number.NaN,
      nodes: [
        {
          name: rawNodeName,
          regionCode: 42,
          delayMs: Number.POSITIVE_INFINITY,
          jitterMs: Number.NaN,
          dropRatePct: Number.NaN,
          score: Number.NEGATIVE_INFINITY,
          gptStatus: { x: 1 },
        },
        null,
      ],
    });
    expect(nodeRep.currentNode).toBe(rawNodeName);
    expect(nodeRep.nodes).toHaveLength(1);
    expect(nodeRep.nodes[0].name).toBe(rawNodeName);
    expect(nodeRep.nodes[0].regionCode).toBe("");
    expect(nodeRep.nodes[0].delayMs).toBeNull();
    expect(nodeRep.nodes[0].dropRatePct).toBe(0);
    expect(nodeRep.nodes[0].gptStatus).toBe("");

    const pfRep = normalizePreflightReport({
      checkedAt: 100,
      items: [{ id: "node_geo", status: "fail", summary: 123, evidence: { a: 1 }, fixLabel: 99 }],
    });
    expect(pfRep.checkedAt).toBe("");
    expect(pfRep.items[0].summary).toBe("");
    expect(pfRep.items[0].evidence).toBe("");
    expect(pfRep.items[0].fixLabel).toBeNull();

    const conns = normalizeLiveConns([
      { id: 1, host: { bad: 1 }, process: null, chain: 123, bytesLabel: undefined, endedAtMs: Number.NaN },
      "bad",
    ]);
    expect(conns).toHaveLength(1);
    expect(conns[0].host).toBe("");
    expect(conns[0].endedAtMs).toBeNull();
    expect(normalizeLiveConns("not-array")).toEqual([]);
  });

  it("R2-P1-12/13: gptStatusHelpers / agyStatusHelpers / LiveConnRow / HudCard / ConsolePage / stripFlagEmoji 抗脏字段与 Bidi 欺骗", () => {
    // 1. gptStatusHelpers 非字符串脏字段不崩溃
    const gptState = resolveGptDisplayState(
      makeBaseNode({
        gptStatus: 123 as unknown as string,
        gptLabel: {} as unknown as string,
        gptProbeDetail: [] as unknown as string,
      })
    );
    expect(gptState.testId).toBe("gpt-status-unknown");
    expect(
      resolveConnAiPlatform({
        host: { bad: true },
        process: 999,
      } as unknown as ClaudeConn)
    ).toBe("claude");

    // 2. agyStatusHelpers Tooltip 中节点名与出口链路清洗 Bidi 控制符
    const agyState = resolveAgyDisplayState(
      makeBaseNode({
        name: "\u202E🇺🇸JP-Bidi-01\u202C",
        agyAuthStatus: "verified_ok",
        agyAuthExitChain: "Claude-Fixed → \u202EHK-Fake\r\nInject",
        agyInferVerified: true,
      })
    );
    expect(agyState.tip).toContain("JP-Bidi-01");
    expect(agyState.tip).not.toMatch(/[\u202E\u202C\r]/);

    // 3. LiveConnRow 清洗 Bidi 且非字符串脏字段不崩溃
    const showTip = vi.fn();
    expect(() =>
      render(
        <LiveConnRow
          c={{
            id: "conn-bidi-1", anomaly: false, host: "\u202Eapi.anthropic.com\u202C",
            process: "claude.exe", rule: "DOMAIN-SUFFIX,anthropic.com", chain: "Claude-Fixed → US-01",
            action: "已放行", time: "12:00:00", bytesLabel: 123 as unknown as string,
            purposeLabel: { x: 1 } as unknown as string, purposeDetail: [] as unknown as string,
          }}
          nowMs={Date.now()} groupName="Claude-Fixed" acked={false} closingConnId={null}
          mutatingDomain={null} onCloseConn={vi.fn()} onCustomDomainAction={vi.fn()}
          showTip={showTip} hideTip={vi.fn()}
        />
      )
    ).not.toThrow();
    expect(screen.getByText("api.anthropic.com")).toBeInTheDocument();

    // 4. stripFlagEmoji 同步剥离国旗 Emoji 与 Unicode Bidi/不可见控制符，同时保留普通换行
    expect(stripFlagEmoji("\u202E🇺🇸US-01\u202C\n\u200B第二行\u2066安全\u2069")).toBe("US-01\n第二行安全");
    expect(stripFlagEmoji(123 as unknown as string)).toBe("");

    // 5. consoleHelpers 脏字段不崩溃
    expect(
      isAutoFixableByOneClick(
        makePreflightItem({ id: "node_tun", summary: 123 as unknown as string, evidence: {} as unknown as string })
      )
    ).toBe(true);
    expect(
      isNodeGeoRetestPrimary(
        makePreflightItem({ id: "node_geo", mode: 99 as unknown as string, summary: null as unknown as string, evidence: undefined as unknown as string })
      )
    ).toBe(true);

    // 6. HudCard 在 latencyLabel 为脏非字符串时正常渲染不白屏
    cleanup();
    expect(() =>
      render(
        <HudCard
          initialConfig={{ ...DEFAULT_CONFIG, hudFolded: true }}
          initialSnapshot={{ ...FALLBACK_SNAPSHOT, clashOnline: true, latencyLabel: { bad: true } as unknown as string }}
        />
      )
    ).not.toThrow();

    // 7. ConsolePage 在脏 preflight item 与脏 snapshot.currentNode 下正常渲染不白屏
    cleanup();
    useGuardStore.setState({
      snapshot: { ...FALLBACK_SNAPSHOT, clashOnline: true, currentNode: 12345 as unknown as string },
      preflight: {
        checkedAt: "12:00:00",
        stage: "ready",
        items: [
          makePreflightItem({
            id: "opt_exit_geo", part: "opt", cat: "1. 代理与节点（改 Clash 配置）", icon: "globe",
            mode: "已实测", title: "出口合规", status: "warn",
            summary: 999 as unknown as string, evidence: { bad: 1 } as unknown as string,
            fixLabel: {} as unknown as string,
          }),
        ],
      },
    });
    expect(() => render(<ConsolePage />)).not.toThrow();
  });

  it("P1-D6: HoverTooltip 在右边界悬停时按真实宽度夹紧，绝不右溢且无 translate(-50%) 偏移", () => {
    const origW = window.innerWidth;
    const origH = window.innerHeight;
    Object.defineProperty(window, "innerWidth", { value: 900, configurable: true });
    Object.defineProperty(window, "innerHeight", { value: 600, configurable: true });
    const origGetRect = HTMLElement.prototype.getBoundingClientRect;
    HTMLElement.prototype.getBoundingClientRect = function () {
      if (this.getAttribute("data-testid") === "right-edge-tip") {
        return { top: 0, bottom: 96, left: 0, right: 300, width: 300, height: 96, x: 0, y: 0, toJSON: () => ({}) };
      }
      return { top: 120, bottom: 140, left: 840, right: 892, width: 52, height: 20, x: 840, y: 120, toJSON: () => ({}) };
    };
    function Demo() {
      const { tip, showTip, hideTip } = useHoverTooltip();
      return (
        <>
          <button type="button" data-testid="right-btn" onMouseEnter={(e) => showTip(e, "右侧长提示文案")} onMouseLeave={hideTip}>
            右侧按钮
          </button>
          <HoverTooltip tip={tip} testId="right-edge-tip" />
        </>
      );
    }
    try {
      render(<Demo />);
      fireEvent.mouseEnter(screen.getByTestId("right-btn"));
      const tipEl = screen.getByTestId("right-edge-tip");
      const leftVal = Number.parseFloat(tipEl.style.left);
      expect(leftVal).toBeGreaterThanOrEqual(8);
      expect(leftVal + 300).toBeLessThanOrEqual(900 - 8);
      expect(tipEl.style.transform).toBe("");
    } finally {
      HTMLElement.prototype.getBoundingClientRect = origGetRect;
      Object.defineProperty(window, "innerWidth", { value: origW, configurable: true });
      Object.defineProperty(window, "innerHeight", { value: origH, configurable: true });
    }
  });

  it("P2-1/P2-3/P2-4: ipcSanitize 过滤原型污染键、截断超长数组、剥离展示字段 Bidi 且保留原始节点主键", () => {
    expect(stripBidiControls("\u202Eabc\u0007\u008F\u2066def\u2069\nline2")).toBe("abcdef\nline2");
    const rawKeyName = "\u202E🇺🇸 US-Key-[01]\u202C";
    const pollutedPayload = JSON.parse(
      `{"__proto__":{"polluted":true},"constructor":"bad","prototype":"bad","currentNode":${JSON.stringify(
        rawKeyName
      )},"selectedNode":${JSON.stringify(rawKeyName)},"checks":[1,2,3],"nodes":[]}`
    ) as Record<string, unknown>;
    pollutedPayload.checks = Array.from({ length: MAX_LIST_ITEMS + 25 }, (_, i) => i);
    pollutedPayload.nodes = Array.from({ length: MAX_LIST_ITEMS + 10 }, (_, i) => ({
      name: i === 0 ? rawKeyName : `US-${i}`,
      asnShort: "\u202EISP 住宅\u0007",
      riskDetail: "\u20660 滥用\u2069",
      recommendation: "\u202E推荐主力",
      claudeProbeDetail: "ok\u001B",
      gptProbeDetail: "ok\u200E",
      agyAuthDetail: "ok\u200F",
      ipv6LeakDetail: "clean\u0090",
      regionLabel: "美国\u202E · VLESS",
      __proto__: { evil: 1 },
      constructor: "evil",
    }));

    const rep = normalizeNodeReport(pollutedPayload) as unknown as Record<string, unknown>;
    expect(Object.prototype.hasOwnProperty.call(rep, "__proto__")).toBe(false);
    expect(Object.prototype.hasOwnProperty.call(rep, "constructor")).toBe(false);
    expect(Object.prototype.hasOwnProperty.call(rep, "prototype")).toBe(false);
    expect(({} as { polluted?: boolean }).polluted).toBeUndefined();
    expect(rep.currentNode).toBe(rawKeyName);
    expect(rep.selectedNode).toBe(rawKeyName);
    expect((rep.checks as unknown[]).length).toBe(MAX_LIST_ITEMS);
    const nodes = rep.nodes as NodeItem[];
    expect(nodes).toHaveLength(MAX_LIST_ITEMS);
    // 主键 name 绝对保持原始字符，非主键展示字段剥离 Bidi 与 C0/C1 控制符
    expect(nodes[0].name).toBe(rawKeyName);
    expect(nodes[0].asnShort).toBe("ISP 住宅");
    expect(nodes[0].riskDetail).toBe("0 滥用");
    expect(nodes[0].recommendation).toBe("推荐主力");
    expect(nodes[0].claudeProbeDetail).toBe("ok");
    expect(nodes[0].gptProbeDetail).toBe("ok");
    expect(nodes[0].agyAuthDetail).toBe("ok");
    expect(nodes[0].ipv6LeakDetail).toBe("clean");
    expect(nodes[0].regionLabel).toBe("美国 · VLESS");

    const bigSnap = normalizeGuardSnapshot({
      currentNode: rawKeyName,
      hudEvents: Array.from({ length: MAX_LIST_ITEMS + 5 }, (_, i) => ({
        message: `\u202Eevt-${i}`,
        time: "12:00:00",
        level: "ok",
      })),
    });
    expect(bigSnap.currentNode).toBe(rawKeyName);
    expect(bigSnap.hudEvents).toHaveLength(MAX_LIST_ITEMS);
    expect(bigSnap.hudEvents[0].message).toBe("evt-0");

    const bigPf = normalizePreflightReport({
      items: Array.from({ length: MAX_LIST_ITEMS + 3 }, (_, i) => ({
        id: `pf-${i}`,
        title: `\u202E标题-${i}`,
      })),
    });
    expect(bigPf.items).toHaveLength(MAX_LIST_ITEMS);
    expect(bigPf.items[0].title).toBe("标题-0");

    const bigConns = normalizeLiveConns(
      Array.from({ length: MAX_LIST_ITEMS + 7 }, (_, i) => ({ id: `c-${i}`, host: "\u202Eapi.anthropic.com" }))
    );
    expect(bigConns).toHaveLength(MAX_LIST_ITEMS);
    expect(bigConns[0].host).toBe("api.anthropic.com");
  });

  it("QA-P1-1: 固定单 IP 5 行放行矩阵与出口证据不足/AGY 未知诚实展示", () => {
    const base = {
      name: "US-QA-01", regionCode: "US", nodeType: "VLESS", delayMs: 120, jitterMs: 5,
      dropRatePct: 0, blocked: false, cfBlocked: false, isCurrent: false, score: 90,
      recommendation: "固定首选", claudeStatus: "ok", riskLevel: "isp",
      driftCount24h: 0, ipv6LeakRisk: false, webCfChallenge: false,
    };
    const norm = (extra: Record<string, unknown>) =>
      normalizeNodeReport({ nodes: [{ ...base, ...extra }] }).nodes[0];

    // 1) 0 IP + AGY 空 → false；2) 1 IP + AGY 空 → false；3) AGY JP 跨区 → false；4) 2 IP 动态池 → false；5) 齐全 → true
    const c1 = norm({ multiIpSampleCount: 0, agyCountryCode: "", multiIpPool: false });
    expect(isVerifiedFixedSingleIpNode(c1)).toBe(false);
    expect(resolveNodeExitAttribute(c1, false).title).toBe("出口待复核");
    expect(resolveNodeExitAttribute(c1, false).tip).not.toContain("100% 恒定");

    const c2 = norm({ multiIpSampleCount: 1, exitTraceSuccessCount: 3, agyCountryCode: "", multiIpPool: false });
    expect(isVerifiedFixedSingleIpNode(c2)).toBe(false);
    expect(resolveNodeExitAttribute(c2, false).title).toBe("单 IP · AGY 未知");

    const c3 = norm({ multiIpSampleCount: 1, exitTraceSuccessCount: 3, agyCountryCode: "JP", multiIpPool: false });
    expect(isVerifiedFixedSingleIpNode(c3)).toBe(false);
    expect(resolveNodeExitAttribute(c3, false).title).toBe("AGY 跨区分流");

    const c4 = norm({ multiIpSampleCount: 2, exitTraceSuccessCount: 3, agyCountryCode: "US", multiIpPool: true });
    expect(isVerifiedFixedSingleIpNode(c4)).toBe(false);
    expect(resolveNodeExitAttribute(c4, false).title).toBe("动态轮询池");

    const c5 = norm({ multiIpSampleCount: 1, exitTraceSuccessCount: 3, agyCountryCode: "US", multiIpPool: false });
    expect(isVerifiedFixedSingleIpNode(c5)).toBe(true);
    expect(resolveNodeExitAttribute(c5, false)).toMatchObject({ title: "固定单 IP", sub: "直出一致 (US)" });

    // 部分成功（1/3）或后端 exitIntegrityVerified=false 同样拦截
    const partial = norm({ multiIpSampleCount: 1, exitTraceSuccessCount: 1, agyCountryCode: "US", multiIpPool: false });
    expect(isVerifiedFixedSingleIpNode(partial)).toBe(false);
    expect(resolveNodeExitAttribute(partial, false).sub).toBe("采样 1/3 次");
    expect(isVerifiedFixedSingleIpNode(norm({ multiIpSampleCount: 1, exitTraceSuccessCount: 3, exitIntegrityVerified: false, agyCountryCode: "US", multiIpPool: false }))).toBe(false);
  });

  it("QA-P1-2: 零/单样本稳定性诚实展示（不造假 ±4 ms、不假超时、不夸大 24h，保留真实 0ms 与 0.0%）", () => {
    const zeroNode = normalizeNodeReport({
      nodes: [{ name: "US-Zero", claudeStatus: "unknown", claudeLabel: "待核验", jitterMs: 4, dropRatePct: 0, driftCount24h: 0, delayMs: null, stabilitySampleCount: 0, jitterSampleCount: 0, jitterSource: "none" }],
    }).nodes[0];
    const r0 = renderNodeRow(zeroNode, { curNodeItem: undefined, currentNodeName: "" });
    expect(r0.container.textContent).not.toContain("超时");
    expect(r0.container.textContent).not.toContain("抖动 ±4 ms");
    expect(r0.container.textContent).not.toContain("0.0%");
    const vm0 = resolveNodeRowViewModel(zeroNode, undefined, "", false);
    expect(vm0.delayDisplayText).toBe("待测");
    expect(vm0.dropDisplayText).toBe("待测");
    expect(vm0.jitterDisplayText).toBe("待测");
    expect(vm0.stabilityTip).toContain("尚无实测延迟样本");
    cleanup();

    const oneNode = makeBaseNode({ name: "US-One", isCurrent: false, delayMs: 112, jitterMs: 4, dropRatePct: 0, stabilitySampleCount: 1, jitterSampleCount: 1, jitterSource: "probe" });
    renderNodeRow(oneNode, { curNodeItem: undefined, currentNodeName: "" });
    expect(screen.getByText("112 ms")).toBeInTheDocument();
    expect(screen.getByText("0.0%")).toBeInTheDocument();
    expect(screen.getByText("单次采样")).toBeInTheDocument();
    const vm1 = resolveNodeRowViewModel(oneNode, undefined, "", false);
    expect(vm1.stabilityTip).toContain("仅完成 1 次延迟采样");
    cleanup();

    // 真实 2+ 轮零抖动与零断连完整保留，且按来源展示、不夸大 24h 稳定
    const realZeroJitter = makeBaseNode({ name: "US-Stable", isCurrent: false, delayMs: 95, jitterMs: 0, dropRatePct: 0, stabilitySampleCount: 3, jitterSampleCount: 3, jitterSource: "mihomo" });
    renderNodeRow(realZeroJitter, { curNodeItem: undefined, currentNodeName: "" });
    expect(screen.getByText("0.0%")).toBeInTheDocument();
    expect(screen.getByText("抖动 ±0 ms")).toBeInTheDocument();
    const vm2 = resolveNodeRowViewModel(realZeroJitter, undefined, "", false);
    expect(vm2.stabilityTip).toContain("基于 3 轮Mihomo 历史，延迟抖动 ±0 ms");
    expect(vm2.stabilityTip).toContain("当前观测期内未见 IP 漂移");
    expect(vm2.stabilityTip).not.toContain("最近 24 小时网络传输稳定");
  });

  it("QA-P1-3: 缺字段 / 非法状态 / offline 无文案绝不假绿，明确 ok 对照正常通过", () => {
    const bare = normalizeNodeReport({ nodes: [{ name: "qa-node" }] }).nodes[0];
    expect(bare.claudeStatus).toBe("unknown");
    expect(bare.claudeLabel).toBe("待核验");
    expect(bare.riskLevel).toBe("unknown");

    const rBare = renderNodeRow(bare, { curNodeItem: undefined, currentNodeName: "" });
    expect(rBare.container.querySelector(".plat-ok")).toBeNull();
    expect(rBare.container.textContent).not.toContain("Claude ✓");
    expect(rBare.container.textContent).not.toContain("固定单 IP");
    expect(rBare.container.textContent).not.toContain("可用");
    cleanup();

    const offlineNoLabel = normalizeNodeReport({
      nodes: [{ name: "qa-offline", claudeStatus: "offline" }],
    }).nodes[0];
    expect(offlineNoLabel.claudeLabel).toBe("Claude 超时");
    const rOff = renderNodeRow(offlineNoLabel, { curNodeItem: undefined, currentNodeName: "" });
    expect(rOff.container.querySelector(".plat-ok")).toBeNull();
    expect(rOff.container.textContent).not.toContain("Claude ✓");
    expect(screen.getByText("Claude 超时")).toHaveClass("guard-chip-fail");
    expect(screen.getByText("超时")).toBeInTheDocument();
    cleanup();

    // 非法/空串类型强制归一为 unknown，绝不回退 ok
    const badTypes = normalizeNodeReport({
      nodes: [{ name: "qa-bad", claudeStatus: "SUPER_OK", claudeLabel: "", riskLevel: 999 }],
    }).nodes[0];
    expect(badTypes.claudeStatus).toBe("unknown");
    expect(badTypes.claudeLabel).toBe("待核验");
    expect(badTypes.riskLevel).toBe("unknown");

    // 明确 ok 对照通过
    const okNode = normalizeNodeReport({
      nodes: [{ name: "qa-ok", regionCode: "US", claudeStatus: "ok", riskLevel: "isp", agyCountryCode: "US", multiIpSampleCount: 1, exitTraceSuccessCount: 3, delayMs: 80 }],
    }).nodes[0];
    expect(okNode.claudeLabel).toBe("Claude ✓");
    const rOk = renderNodeRow(okNode, { curNodeItem: undefined, currentNodeName: "" });
    expect(rOk.container.querySelector(".plat-ok")).not.toBeNull();
    expect(rOk.container.textContent).toContain("固定单 IP");
    expect(rOk.container.textContent).toContain("可用");
  });
});

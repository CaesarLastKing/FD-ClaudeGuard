import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { DEFAULT_CONFIG, FALLBACK_PREFLIGHT, FALLBACK_SNAPSHOT } from "@/lib/ipc";
import { ConsolePage } from "@/pages/ConsolePage";
import { useGuardStore } from "@/stores/guardStore";
import type { CheckPart, CheckStatus, GuardSnapshot, PreflightItem, PreflightReport } from "@/types/guard";

function makeMustItem(id: string, status: CheckStatus = "ok", part: CheckPart = "must"): PreflightItem {
  return {
    id,
    part,
    cat: "环境",
    icon: "shield",
    mode: "auto",
    title: `检查项 ${id}`,
    status,
    summary: status === "ok" ? "已通过" : "未通过",
    evidence: "",
    guide: "",
    fixLabel: status === "ok" ? null : "修复",
    isKillItem: false,
    isFailover: false,
  };
}

function makeMustItems(count: number, overrideAt?: Record<number, CheckStatus>): PreflightItem[] {
  return Array.from({ length: count }, (_, idx) =>
    makeMustItem(`must_${idx + 1}`, overrideAt?.[idx] ?? "ok", "must")
  );
}

function makeReport(items: PreflightItem[]): PreflightReport {
  return {
    ...FALLBACK_PREFLIGHT,
    items,
  };
}

function makeSnapshot(patch: Partial<GuardSnapshot>): GuardSnapshot {
  return {
    ...FALLBACK_SNAPSHOT,
    killSwitchActive: false,
    nodeDown: false,
    nodeDriftWarn: false,
    bgClaudeProcs: 0,
    ...patch,
  };
}

const origRefreshPreflight = useGuardStore.getState().refreshPreflight;

describe("v0.5.5 M-04 ConsolePage 门禁接线与状态胶囊离线 UI 回归", () => {
  let refreshSpy: ReturnType<typeof vi.fn>;

  beforeEach(() => {
    refreshSpy = vi.fn().mockResolvedValue(undefined);
    useGuardStore.setState({
      activeTab: "console",
      nodesSubTab: "quality",
      selectedCheckId: "must_1",
      checking: false,
      fixing: false,
      launching: false,
      exitingClaude: false,
      ackedLogIds: [],
      toasts: [],
      riskModal: null,
      cleanModal: null,
      config: { ...DEFAULT_CONFIG },
      refreshPreflight: refreshSpy,
    });
  });

  afterEach(() => {
    cleanup();
    useGuardStore.setState({ refreshPreflight: origRefreshPreflight });
    vi.restoreAllMocks();
  });

  it("状态 1：必检空集合（rev=0 或 rev=1）→ 显示「待同步实测」，点击触发 refreshPreflight，禁用主按钮", () => {
    for (const rev of [0, 1]) {
      refreshSpy.mockClear();
      useGuardStore.setState({
        preflight: makeReport([]),
        snapshot: makeSnapshot({ rev, mustPassed: 0, mustTotal: 0 }),
      });

      const { unmount } = render(<ConsolePage />);
      const pill = screen.getByTestId("console-guard-status-pill");
      expect(pill).toHaveTextContent("待同步实测");
      expect(pill).not.toHaveTextContent("守护正常");

      fireEvent.click(pill);
      expect(refreshSpy).toHaveBeenCalledTimes(1);

      expect(screen.queryByTestId("btn-safe-launch-claude")).not.toBeInTheDocument();
      const disabledBtn = screen.getByRole("button", { name: /待同步 · 请重新实测/ });
      expect(disabledBtn).toBeDisabled();
      unmount();
    }
  });

  it("状态 2：重复必检 ID（12 条均为 ok 但第 2 条与第 1 条重复）→ 显示「待同步实测」，主按钮禁用", () => {
    const items = makeMustItems(12);
    items[1] = { ...items[1], id: items[0].id };
    useGuardStore.setState({
      preflight: makeReport(items),
      snapshot: makeSnapshot({ rev: 5, mustPassed: 12, mustTotal: 12 }),
    });

    render(<ConsolePage />);
    const pill = screen.getByTestId("console-guard-status-pill");
    expect(pill).toHaveTextContent("待同步实测");
    expect(pill).not.toHaveTextContent("守护正常");

    fireEvent.click(pill);
    expect(refreshSpy).toHaveBeenCalledTimes(1);

    expect(screen.queryByTestId("btn-safe-launch-claude")).not.toBeInTheDocument();
    expect(screen.getByRole("button", { name: /待同步 · 请重新实测/ })).toBeDisabled();
  });

  it("状态 3：明细 12 项无重复全 ok，但 snapshot 为 rev=5, mustPassed=11, mustTotal=12 → 显示「待同步实测」，主按钮禁用", () => {
    useGuardStore.setState({
      preflight: makeReport(makeMustItems(12)),
      snapshot: makeSnapshot({ rev: 5, mustPassed: 11, mustTotal: 12 }),
    });

    render(<ConsolePage />);
    const pill = screen.getByTestId("console-guard-status-pill");
    expect(pill).toHaveTextContent("待同步实测");
    expect(pill).not.toHaveTextContent("守护正常");

    expect(screen.queryByTestId("btn-safe-launch-claude")).not.toBeInTheDocument();
    expect(screen.getByRole("button", { name: /待同步 · 请重新实测/ })).toBeDisabled();
  });

  it("状态 4：明细缺项（11 项无重复全 ok），snapshot 为 rev=5, mustPassed=12, mustTotal=12 → 显示「待同步实测」，主按钮禁用", () => {
    useGuardStore.setState({
      preflight: makeReport(makeMustItems(11)),
      snapshot: makeSnapshot({ rev: 5, mustPassed: 12, mustTotal: 12 }),
    });

    render(<ConsolePage />);
    const pill = screen.getByTestId("console-guard-status-pill");
    expect(pill).toHaveTextContent("待同步实测");
    expect(pill).not.toHaveTextContent("守护正常");

    expect(screen.queryByTestId("btn-safe-launch-claude")).not.toBeInTheDocument();
    expect(screen.getByRole("button", { name: /待同步 · 请重新实测/ })).toBeDisabled();
  });

  it("状态 5：重测对齐后（12 项无重复全 ok，rev=6, 12/12）→ 显示「守护正常」，btn-safe-launch-claude 可点击", () => {
    useGuardStore.setState({
      preflight: makeReport(makeMustItems(12)),
      snapshot: makeSnapshot({ rev: 6, mustPassed: 12, mustTotal: 12 }),
    });

    render(<ConsolePage />);
    const pill = screen.getByTestId("console-guard-status-pill");
    expect(pill).toHaveTextContent("守护正常");

    const launchBtn = screen.getByTestId("btn-safe-launch-claude");
    expect(launchBtn).toBeEnabled();
  });

  it("状态 6：后端正常增减必检项（13 项 rev=2 全绿）与冷启动（11 项 rev=0 全绿）→ 均显示「守护正常」且可点击启动", () => {
    useGuardStore.setState({
      preflight: makeReport(makeMustItems(13)),
      snapshot: makeSnapshot({ rev: 2, mustPassed: 13, mustTotal: 13 }),
    });

    const { unmount } = render(<ConsolePage />);
    expect(screen.getByTestId("console-guard-status-pill")).toHaveTextContent("守护正常");
    expect(screen.getByTestId("btn-safe-launch-claude")).toBeEnabled();
    unmount();

    useGuardStore.setState({
      preflight: makeReport(makeMustItems(11)),
      snapshot: makeSnapshot({ rev: 0, mustPassed: 11, mustTotal: 11 }),
    });

    render(<ConsolePage />);
    expect(screen.getByTestId("console-guard-status-pill")).toHaveTextContent("守护正常");
    expect(screen.getByTestId("btn-safe-launch-claude")).toBeEnabled();
  });
});

import { act, cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { DEFAULT_CONFIG, FALLBACK_SNAPSHOT, ipc } from "@/lib/ipc";
import { AccountAuditPage } from "@/pages/AccountAuditPage";
import { LogAnalysisPage } from "@/pages/LogAnalysisPage";
import { useGuardStore } from "@/stores/guardStore";
import type { AccountAuditReport, GuardSnapshot } from "@/types/guard";

async function makeNonEmptyLogReport(): Promise<AccountAuditReport> {
  const base = await ipc.auditAccountLocal();
  return {
    ...base,
    logFlowItems:
      base.logFlowItems.length > 0
        ? base.logFlowItems
        : [
            {
              id: "lf-warn-1",
              cat: "net",
              denoised: false,
              chipLabel: "代理断连",
              chipTone: "warn",
              title: "瞬时重连",
              desc: "连接断开后已重连",
              timeLabel: "12:00:00",
              rawSanitized: "warn line",
              count: 1,
            },
          ],
  };
}

describe("M-02 日志自动已读隔离高危与前置空态门禁", () => {
  beforeEach(() => {
    vi.restoreAllMocks();
    useGuardStore.setState({
      activeTab: "audit",
      auditSubTab: "logs",
      accountAudit: null,
      accountAuditLoading: false,
      accountAuditError: null,
      ackedLogIds: [],
      ackedFlowIds: [],
      config: { ...DEFAULT_CONFIG },
      snapshot: {
        ...FALLBACK_SNAPSHOT,
        rev: 10,
        unreadLogAnomalies: 2,
        unreadLogCritical: 0,
        unreadLogWarnings: 2,
      },
      toasts: [],
      initialized: true,
    });
  });

  afterEach(() => {
    cleanup();
  });

  it("① report=null / loading / auditError / logFlowItems=[] 时零自动已读 IPC", async () => {
    const validReport = await makeNonEmptyLogReport();
    const emptyReport = { ...validReport, logFlowItems: [] };
    vi.spyOn(ipc, "auditAccountLocal").mockImplementation(
      () => new Promise(() => {}) // 保持悬停，测试 report=null & loading 态
    );
    const ackAllSpy = vi.spyOn(ipc, "ackAllLogEvents").mockResolvedValue(FALLBACK_SNAPSHOT);

    // 1) report = null
    const { rerender } = render(<AccountAuditPage />);
    await act(async () => {
      await Promise.resolve();
    });
    expect(ackAllSpy).not.toHaveBeenCalled();

    // 2) report 存在但 loading = true
    act(() => {
      useGuardStore.setState({ accountAudit: validReport, accountAuditLoading: true });
    });
    rerender(<AccountAuditPage />);
    expect(ackAllSpy).not.toHaveBeenCalled();

    // 3) loading = false 但 auditError != null
    act(() => {
      useGuardStore.setState({
        accountAudit: validReport,
        accountAuditLoading: false,
        accountAuditError: "磁盘读取失败",
      });
    });
    rerender(<AccountAuditPage />);
    expect(ackAllSpy).not.toHaveBeenCalled();

    // 4) 无错误但 logFlowItems = []
    act(() => {
      useGuardStore.setState({
        accountAudit: emptyReport,
        accountAuditLoading: false,
        accountAuditError: null,
      });
    });
    rerender(<AccountAuditPage />);
    expect(ackAllSpy).not.toHaveBeenCalled();
  });

  it("②③④ 自动确认传 excludeCritical=true，在途新增 critical 保持未读=1，乐观阶段不把 critical 闪成 0，手动按钮全量清零", async () => {
    const validReport = await makeNonEmptyLogReport();
    let resolveAck!: (snap: GuardSnapshot) => void;
    const ackAllSpy = vi.spyOn(ipc, "ackAllLogEvents").mockImplementation(
      () =>
        new Promise<GuardSnapshot>((res) => {
          resolveAck = res;
        })
    );

    useGuardStore.setState({
      accountAudit: validReport,
      accountAuditLoading: false,
      accountAuditError: null,
      snapshot: {
        ...FALLBACK_SNAPSHOT,
        rev: 10,
        unreadLogAnomalies: 2,
        unreadLogCritical: 0,
        unreadLogWarnings: 2,
      },
    });

    render(<AccountAuditPage />);

    await waitFor(() => {
      expect(ackAllSpy).toHaveBeenCalledWith(true);
    });

    // 乐观阶段：warnings 已置 0
    expect(useGuardStore.getState().snapshot.unreadLogWarnings).toBe(0);

    // 验证 ④：直接对含 critical=1, warnings=2 的状态调用 ackAllLogIds(..., true) 时，乐观阶段 critical 绝不闪成 0
    let pOptimistic!: Promise<boolean>;
    act(() => {
      useGuardStore.setState({
        snapshot: {
          ...FALLBACK_SNAPSHOT,
          rev: 11,
          unreadLogAnomalies: 3,
          unreadLogCritical: 1,
          unreadLogWarnings: 2,
        },
      });
      pOptimistic = useGuardStore.getState().ackAllLogIds(["lf-warn-1"], true);
    });
    expect(useGuardStore.getState().snapshot.unreadLogCritical).toBe(1);
    expect(useGuardStore.getState().snapshot.unreadLogWarnings).toBe(0);
    expect(useGuardStore.getState().snapshot.unreadLogAnomalies).toBe(1);

    // ② 模拟 IPC 在途期间后端新到达 1 条 critical，返回最新权威快照 rev=12 (unreadLogCritical=1)
    await act(async () => {
      resolveAck({
        ...FALLBACK_SNAPSHOT,
        rev: 12,
        unreadLogAnomalies: 1,
        unreadLogCritical: 1,
        unreadLogWarnings: 0,
      });
      await pOptimistic;
    });
    expect(useGuardStore.getState().snapshot.unreadLogCritical).toBe(1);
    expect(useGuardStore.getState().snapshot.unreadLogAnomalies).toBe(1);

    // ③ 手动点击「全部标为已读」按钮：传 excludeCritical=false 全量清空
    ackAllSpy.mockResolvedValueOnce({
      ...FALLBACK_SNAPSHOT,
      rev: 13,
      unreadLogAnomalies: 0,
      unreadLogCritical: 0,
      unreadLogWarnings: 0,
    });
    fireEvent.click(screen.getByRole("button", { name: "全部标为已读" }));
    await waitFor(() => {
      expect(ackAllSpy).toHaveBeenLastCalledWith(false);
    });
    expect(useGuardStore.getState().snapshot.unreadLogCritical).toBe(0);
    expect(useGuardStore.getState().snapshot.unreadLogAnomalies).toBe(0);
  });

  it("⑤ ipc.ackLogEvents 与 ipc.ackAllLogEvents 写盘失败时准确回滚乐观状态且不误清高危计数", async () => {
    // 1) 单条/批量 ackLogIds 失败：回滚 ackedLogIds 至旧值并弹 danger Toast
    vi.spyOn(ipc, "ackLogEvents").mockRejectedValueOnce(new Error("config write failed"));
    act(() => {
      useGuardStore.setState({ ackedLogIds: ["existing-1"] });
    });
    let okSingle = false;
    await act(async () => {
      okSingle = await useGuardStore.getState().ackLogIds(["new-2", "new-3"]);
    });
    expect(okSingle).toBe(false);
    expect(useGuardStore.getState().ackedLogIds).toEqual(["existing-1"]);
    expect(useGuardStore.getState().toasts.some((t) => t.title === "同步已读游标失败")).toBe(true);

    // 2) 全量 ackAllLogIds(excludeCritical=false) 失败：回滚 ackedLogIds 与全部未读计数，绝不误清高危计数
    vi.spyOn(ipc, "ackAllLogEvents").mockRejectedValueOnce(new Error("disk read-only"));
    act(() => {
      useGuardStore.setState({
        ackedLogIds: ["existing-1"],
        snapshot: {
          ...FALLBACK_SNAPSHOT,
          rev: 20,
          unreadLogAnomalies: 4,
          unreadLogCritical: 2,
          unreadLogWarnings: 2,
        },
      });
    });
    let okAll = false;
    await act(async () => {
      okAll = await useGuardStore.getState().ackAllLogIds(["w-1", "c-1"], false);
    });
    expect(okAll).toBe(false);
    expect(useGuardStore.getState().ackedLogIds).toEqual(["existing-1"]);
    expect(useGuardStore.getState().snapshot.unreadLogAnomalies).toBe(4);
    expect(useGuardStore.getState().snapshot.unreadLogCritical).toBe(2);
    expect(useGuardStore.getState().snapshot.unreadLogWarnings).toBe(2);

    // 3) 自动确认 ackAllLogIds(excludeCritical=true) 失败：恢复 warnings/anomalies 且保持 critical=2 不变，并精准回滚乐观合并的 w-1
    vi.spyOn(ipc, "ackAllLogEvents").mockRejectedValueOnce(new Error("disk busy"));
    let okAuto = false;
    await act(async () => {
      okAuto = await useGuardStore.getState().ackAllLogIds(["w-1"], true);
    });
    expect(okAuto).toBe(false);
    expect(useGuardStore.getState().ackedLogIds).toEqual(["existing-1"]);
    expect(useGuardStore.getState().snapshot.unreadLogCritical).toBe(2);
    expect(useGuardStore.getState().snapshot.unreadLogWarnings).toBe(2);
    expect(useGuardStore.getState().snapshot.unreadLogAnomalies).toBe(4);
  });

  it("⑥ BUG-06 并发 ackLogIds / ackAllFlowIds：先发 A 再发 B，B 先成功 A 后失败时精确保留 B、精准移除 A", async () => {
    // 1) ackLogIds 并发乱序：B 先成功，A 后失败
    let rejectLogA!: (err: Error) => void;
    let resolveLogB!: (snap: GuardSnapshot) => void;
    vi.spyOn(ipc, "ackLogEvents")
      .mockImplementationOnce(
        () =>
          new Promise<GuardSnapshot>((_, rej) => {
            rejectLogA = rej;
          })
      )
      .mockImplementationOnce(
        () =>
          new Promise<GuardSnapshot>((res) => {
            resolveLogB = res;
          })
      );

    useGuardStore.setState({
      ackedLogIds: ["existing-log"],
      snapshot: { ...FALLBACK_SNAPSHOT, rev: 30, unreadLogAnomalies: 2 },
    });

    const pLogA = useGuardStore.getState().ackLogIds(["log-a", "log-shared"]);
    const pLogB = useGuardStore.getState().ackLogIds(["log-b", "log-shared"]);
    expect(useGuardStore.getState().ackedLogIds).toEqual([
      "existing-log",
      "log-a",
      "log-shared",
      "log-b",
    ]);

    resolveLogB({ ...FALLBACK_SNAPSHOT, rev: 31, unreadLogAnomalies: 1 });
    expect(await pLogB).toBe(true);
    expect(useGuardStore.getState().snapshot.rev).toBe(31);

    rejectLogA(new Error("log A write failed"));
    expect(await pLogA).toBe(false);
    expect(useGuardStore.getState().ackedLogIds).toEqual([
      "existing-log",
      "log-shared",
      "log-b",
    ]);
    expect(useGuardStore.getState().ackedLogIds).not.toContain("log-a");
    expect(useGuardStore.getState().snapshot.rev).toBe(31);

    // 2) ackAllFlowIds 并发乱序：先发 A 再发 B，B 先成功 A 后失败
    let rejectFlowA!: (err: Error) => void;
    let resolveFlowB!: (snap: GuardSnapshot) => void;
    vi.spyOn(ipc, "ackFlowAnomalies")
      .mockImplementationOnce(
        () =>
          new Promise<GuardSnapshot>((_, rej) => {
            rejectFlowA = rej;
          })
      )
      .mockImplementationOnce(
        () =>
          new Promise<GuardSnapshot>((res) => {
            resolveFlowB = res;
          })
      );

    useGuardStore.setState({
      ackedFlowIds: ["flow-existing"],
      snapshot: { ...FALLBACK_SNAPSHOT, rev: 40 },
    });

    const pFlowA = useGuardStore.getState().ackAllFlowIds(["flow-a"]);
    const pFlowB = useGuardStore.getState().ackAllFlowIds(["flow-b"]);
    expect(useGuardStore.getState().ackedFlowIds).toEqual([
      "flow-existing",
      "flow-a",
      "flow-b",
    ]);

    resolveFlowB({ ...FALLBACK_SNAPSHOT, rev: 41 });
    expect(await pFlowB).toBe(true);
    expect(useGuardStore.getState().snapshot.rev).toBe(41);

    rejectFlowA(new Error("flow A failed"));
    expect(await pFlowA).toBe(false);
    expect(useGuardStore.getState().ackedFlowIds).toEqual(["flow-existing", "flow-b"]);
    expect(useGuardStore.getState().ackedFlowIds).not.toContain("flow-a");
    expect(useGuardStore.getState().snapshot.rev).toBe(41);
  });

  it("⑦ BUG-06 ackAllLogIds(nonCritIds, true) 乐观合并并在失败时精准回滚；audit-sample-* 外部已读同步刷新 LogAnalysisPage", async () => {
    // 1) excludeCritical=true 乐观阶段立即合并 nonCritIds，成功保留
    let resolveAck!: (snap: GuardSnapshot) => void;
    vi.spyOn(ipc, "ackAllLogEvents").mockImplementationOnce(
      () =>
        new Promise<GuardSnapshot>((res) => {
          resolveAck = res;
        })
    );

    useGuardStore.setState({
      ackedLogIds: ["existing-1"],
      snapshot: {
        ...FALLBACK_SNAPSHOT,
        rev: 50,
        unreadLogAnomalies: 2,
        unreadLogCritical: 1,
        unreadLogWarnings: 1,
      },
    });

    const pOk = useGuardStore
      .getState()
      .ackAllLogIds(["audit-sample-disconnect-main.log", "log-warn-1"], true);
    expect(useGuardStore.getState().ackedLogIds).toEqual([
      "existing-1",
      "audit-sample-disconnect-main.log",
      "log-warn-1",
    ]);
    expect(useGuardStore.getState().snapshot.unreadLogCritical).toBe(1);
    expect(useGuardStore.getState().snapshot.unreadLogWarnings).toBe(0);

    resolveAck({
      ...FALLBACK_SNAPSHOT,
      rev: 51,
      unreadLogAnomalies: 1,
      unreadLogCritical: 1,
      unreadLogWarnings: 0,
    });
    expect(await pOk).toBe(true);
    expect(useGuardStore.getState().ackedLogIds).toContain("audit-sample-disconnect-main.log");

    // 2) 失败时精准回滚本次新增，保留既有 ID
    vi.spyOn(ipc, "ackAllLogEvents").mockRejectedValueOnce(new Error("write err"));
    vi.spyOn(ipc, "getSnapshot").mockResolvedValueOnce({
      ...FALLBACK_SNAPSHOT,
      rev: 51,
      unreadLogAnomalies: 1,
      unreadLogCritical: 1,
      unreadLogWarnings: 0,
    });
    expect(await useGuardStore.getState().ackAllLogIds(["log-warn-2"], true)).toBe(false);
    expect(useGuardStore.getState().ackedLogIds).not.toContain("log-warn-2");
    expect(useGuardStore.getState().ackedLogIds).toContain("existing-1");

    // 3) LogAnalysisPage 渲染 log-* 未读事件，外部用 audit-sample-* 推进已读并清零快照后，页面自动重扫对齐已读态
    const warnEvent = {
      id: "log-main.log-0001",
      time: "12:00:00",
      file: "main.log",
      line: 12,
      tag: "网络断连",
      level: "warn" as const,
      title: "代理长连接断开",
      cause: "瞬时波动",
      context: "ETIMEDOUT",
      ruleId: null,
      anomaly: true,
      acked: false,
    };
    const getLogSpy = vi
      .spyOn(ipc, "getLogAnalysis")
      .mockResolvedValueOnce({
        events: [warnEvent],
        stats: {
          totalAnomalies: 1,
          regionOrRateCount: 0,
          disconnectCount: 1,
          telemetryOrDeviceCount: 0,
          watchingFiles: ["main.log"],
        },
      })
      .mockResolvedValueOnce({
        events: [{ ...warnEvent, acked: true }],
        stats: {
          totalAnomalies: 1,
          regionOrRateCount: 0,
          disconnectCount: 1,
          telemetryOrDeviceCount: 0,
          watchingFiles: ["main.log"],
        },
      });
    vi.spyOn(ipc, "ackAllLogEvents").mockResolvedValueOnce({
      ...FALLBACK_SNAPSHOT,
      rev: 61,
      unreadLogAnomalies: 0,
      unreadLogCritical: 0,
      unreadLogWarnings: 0,
    });

    useGuardStore.setState({
      ackedLogIds: [],
      snapshot: {
        ...FALLBACK_SNAPSHOT,
        rev: 60,
        unreadLogAnomalies: 1,
        unreadLogCritical: 0,
        unreadLogWarnings: 1,
      },
    });

    render(<LogAnalysisPage />);
    expect(await screen.findByText("代理长连接断开")).toBeInTheDocument();
    expect(screen.getByTestId("log-stat-unread")).toHaveTextContent("风险 1");

    await act(async () => {
      await useGuardStore
        .getState()
        .ackAllLogIds(["audit-sample-disconnect-main.log"], true);
    });

    await waitFor(() => {
      expect(getLogSpy).toHaveBeenCalledTimes(2);
      expect(screen.getByTestId("log-stat-unread")).toHaveTextContent("已清零");
    });
  });
});

import { act, cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { DEFAULT_CONFIG, FALLBACK_SNAPSHOT, ipc } from "@/lib/ipc";
import { AccountAuditPage } from "@/pages/AccountAuditPage";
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

    // 3) 自动确认 ackAllLogIds(excludeCritical=true) 失败：恢复 warnings/anomalies 且保持 critical=2 不变
    vi.spyOn(ipc, "ackAllLogEvents").mockRejectedValueOnce(new Error("disk busy"));
    let okAuto = false;
    await act(async () => {
      okAuto = await useGuardStore.getState().ackAllLogIds(["w-1"], true);
    });
    expect(okAuto).toBe(false);
    expect(useGuardStore.getState().snapshot.unreadLogCritical).toBe(2);
    expect(useGuardStore.getState().snapshot.unreadLogWarnings).toBe(2);
    expect(useGuardStore.getState().snapshot.unreadLogAnomalies).toBe(4);
  });
});

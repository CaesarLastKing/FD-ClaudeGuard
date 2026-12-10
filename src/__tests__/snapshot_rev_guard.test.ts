import { beforeEach, describe, expect, it, vi } from "vitest";
import { DEFAULT_CONFIG, FALLBACK_SNAPSHOT, ipc } from "@/lib/ipc";
import { useGuardStore } from "@/stores/guardStore";
import { resolveNextSnapshotByRev, shouldApplySnapshotByRev } from "@/stores/snapshotRev";

describe("GuardSnapshot 单调 rev 防倒灌守卫", () => {
  beforeEach(() => {
    vi.restoreAllMocks();
    useGuardStore.setState({
      config: { ...DEFAULT_CONFIG },
      snapshot: { ...FALLBACK_SNAPSHOT, rev: 0 },
      initialized: true,
    });
  });

  it("rev 单调递增时正常更新，收到乱序旧 rev 或 rev=0 时严格丢弃", () => {
    const rev5 = {
      ...FALLBACK_SNAPSHOT,
      rev: 5,
      killSwitchActive: true,
      healthLevel: "danger" as const,
      statusLabel: "已自动熔断",
    };
    const staleRev3 = {
      ...FALLBACK_SNAPSHOT,
      rev: 3,
      killSwitchActive: false,
      healthLevel: "ok" as const,
      statusLabel: "守护正常",
    };
    const staleRev0 = {
      ...FALLBACK_SNAPSHOT,
      rev: 0,
      killSwitchActive: false,
      statusLabel: "陈旧默认快照",
    };
    const newerRev6 = {
      ...FALLBACK_SNAPSHOT,
      rev: 6,
      killSwitchActive: false,
      healthLevel: "ok" as const,
      statusLabel: "守护正常",
    };

    useGuardStore.getState().setSnapshot(rev5);
    expect(useGuardStore.getState().snapshot.rev).toBe(5);
    expect(useGuardStore.getState().snapshot.killSwitchActive).toBe(true);

    // 乱序到达的旧事件 rev=3 与无版本号 rev=0 均必须丢弃，不得冲掉熔断态
    useGuardStore.getState().setSnapshot(staleRev3);
    expect(useGuardStore.getState().snapshot.rev).toBe(5);
    expect(useGuardStore.getState().snapshot.killSwitchActive).toBe(true);

    useGuardStore.getState().setSnapshot(staleRev0);
    expect(useGuardStore.getState().snapshot.rev).toBe(5);
    expect(useGuardStore.getState().snapshot.killSwitchActive).toBe(true);

    // 更高版本号 rev=6 正常生效
    useGuardStore.getState().setSnapshot(newerRev6);
    expect(useGuardStore.getState().snapshot.rev).toBe(6);
    expect(useGuardStore.getState().snapshot.killSwitchActive).toBe(false);

    expect(shouldApplySnapshotByRev(rev5, staleRev3)).toBe(false);
    expect(resolveNextSnapshotByRev(rev5, staleRev3)).toBe(rev5);
  });

  it("滞后 getSnapshot() 响应携带旧 rev 时，不得倒灌覆盖已收到的更高 rev 熔断事件", async () => {
    const deferred: { resolve: ((snap: typeof FALLBACK_SNAPSHOT) => void) | null } = {
      resolve: null,
    };
    vi.spyOn(ipc, "getSnapshot").mockImplementation(
      () =>
        new Promise((resolve) => {
          deferred.resolve = resolve;
        })
    );
    vi.spyOn(ipc, "runPreflightChecks").mockResolvedValue({
      checkedAt: "12:00:00",
      stage: "READY",
      items: [],
    });
    vi.spyOn(ipc, "getNodesAndQuality").mockResolvedValue({
      connected: true,
      endpoint: "pipe",
      groupName: "Claude-Fixed",
      currentNode: "JP-01",
      totalRawNodes: 1,
      filteredBlockedCount: 0,
      nodes: [],
    });

    const pullPromise = useGuardStore.getState().refreshPreflight(false);
    // 等待拉取请求发出后，模拟熔断事件（rev=10）先到达
    await Promise.resolve();
    await Promise.resolve();
    useGuardStore.getState().setSnapshot({
      ...FALLBACK_SNAPSHOT,
      rev: 10,
      killSwitchActive: true,
      healthLevel: "danger",
      statusLabel: "已自动熔断",
    });

    // 稍后慢吞吞返回的旧 getSnapshot()（rev=8，killSwitchActive=false）必须被丢弃
    deferred.resolve?.({
      ...FALLBACK_SNAPSHOT,
      rev: 8,
      killSwitchActive: false,
      healthLevel: "ok",
      statusLabel: "守护正常",
    });
    await pullPromise;

    const finalSnap = useGuardStore.getState().snapshot;
    expect(finalSnap.rev).toBe(10);
    expect(finalSnap.killSwitchActive).toBe(true);
    expect(finalSnap.statusLabel).toBe("已自动熔断");
  });
});

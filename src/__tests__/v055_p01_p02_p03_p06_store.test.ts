import { beforeEach, describe, expect, it, vi } from "vitest";
import {
  DEFAULT_CONFIG,
  FALLBACK_PREFLIGHT,
  FALLBACK_SNAPSHOT,
  FALLBACK_STARTUP_AUDIT,
  ipc,
} from "@/lib/ipc";
import { EMPTY_NODES, IDLE_DEEP_AUDIT } from "@/stores/guardHelpers";
import { useGuardStore } from "@/stores/guardStore";
import type { AppUpdateInfo, GuardSnapshot } from "@/types/guard";

function resetStoreForTest() {
  useGuardStore.setState({
    config: { ...DEFAULT_CONFIG },
    snapshot: { ...FALLBACK_SNAPSHOT, rev: 0 },
    preflight: { ...FALLBACK_PREFLIGHT },
    startupAudit: { ...FALLBACK_STARTUP_AUDIT },
    nodeReport: { ...EMPTY_NODES },
    deepAudit: { ...IDLE_DEEP_AUDIT },
    checking: false,
    fixing: false,
    fixingItemId: null,
    switchingNodeName: null,
    selectedCheckId: "node_proxy",
    accountAudit: null,
    accountAuditLoading: false,
    accountAuditError: null,
    ackedLogIds: [],
    toasts: [],
    updateInfo: null,
    updateChecking: false,
    updateInstalling: false,
    updateError: null,
    initialized: false,
  });
}

describe("批次 3 核心 Store 状态机加固 (P-01 / P-02 / P-03 / P-06)", () => {
  beforeEach(() => {
    vi.restoreAllMocks();
    resetStoreForTest();
  });

  it("P-01：主操作成功但附属节点/启动项刷新失败时，保留主操作结果与最后有效面板值，不误报主操作失败；自动复测未过不误报需手动操作", async () => {
    const fixedSnap: GuardSnapshot = {
      ...FALLBACK_SNAPSHOT,
      rev: 3,
      mustPassed: 12,
      mustTotal: 12,
    };
    const fixSpy = vi.spyOn(ipc, "fixPreflightItem").mockResolvedValue({
      itemId: "sys_env",
      success: true,
      requiresManualStep: false,
      message: "已清理冲突代理变量。",
      report: { ...FALLBACK_PREFLIGHT, stage: "fixed-ok" },
      snapshot: fixedSnap,
    });
    vi.spyOn(ipc, "auditStartupItems").mockResolvedValue({
      entries: [{ app: "Clash", enabled: true, riskLevel: "ok", detail: "ok" }],
      claudeAutostartRisk: false,
    });
    vi.spyOn(ipc, "getNodesAndQuality").mockRejectedValue(new Error("Mihomo 管道瞬时繁忙"));

    await useGuardStore.getState().fixPreflightItem("sys_env");

    // 主操作仅调用 1 次，且主操作报告/快照必须落库，fixing 已释放
    expect(fixSpy).toHaveBeenCalledTimes(1);
    expect(useGuardStore.getState().fixing).toBe(false);
    expect(useGuardStore.getState().preflight.stage).toBe("fixed-ok");
    expect(useGuardStore.getState().snapshot.rev).toBe(3);
    expect(useGuardStore.getState().startupAudit.entries.length).toBe(1);

    const toast1 = useGuardStore.getState().toasts.at(-1);
    expect(toast1?.title).toBe("已自动修复并实测通过");
    expect(toast1?.body).toContain("节点面板暂未刷新");

    // 单项自动修复后复测未通过且无需手动操作 -> 绝不提示「需要你手动完成操作」
    fixSpy.mockResolvedValueOnce({
      itemId: "node_dns",
      success: false,
      requiresManualStep: false,
      message: "Fake-IP 解析仍超时。",
      report: { ...FALLBACK_PREFLIGHT, stage: "recheck-failed" },
      snapshot: { ...fixedSnap, rev: 4, mustPassed: 11 },
    });
    await useGuardStore.getState().fixPreflightItem("node_dns");
    const toast2 = useGuardStore.getState().toasts.at(-1);
    expect(toast2?.title).toBe("自动修复后复测仍未通过");
    expect(toast2?.title).not.toContain("手动");

    // 一键修复与切换节点同样隔离附属刷新抛错
    vi.spyOn(ipc, "oneClickFixAll").mockResolvedValueOnce({
      fixedIds: ["sys_env"],
      skippedManualId: null,
      summary: "已自动修复 1 项。",
      report: { ...FALLBACK_PREFLIGHT, stage: "batch-ok" },
      snapshot: { ...fixedSnap, rev: 5 },
    });
    await useGuardStore.getState().oneClickFixAll();
    expect(useGuardStore.getState().preflight.stage).toBe("batch-ok");
    expect(useGuardStore.getState().toasts.at(-1)?.title).toBe("全部必须项已处理完毕");

    vi.spyOn(ipc, "switchLockedNode").mockResolvedValueOnce({
      switched: true,
      nodeName: "US-02",
      message: "已切换至 US-02。",
      report: { ...FALLBACK_PREFLIGHT, stage: "switched-ok" },
      snapshot: { ...fixedSnap, rev: 6, currentNode: "US-02" },
    });
    vi.spyOn(ipc, "auditAccountLocal").mockResolvedValue({} as never);
    await useGuardStore.getState().switchNode("US-02");
    expect(useGuardStore.getState().snapshot.currentNode).toBe("US-02");
    expect(useGuardStore.getState().toasts.at(-1)?.title).toBe("已切换锁定节点");
  });

  it("P-02：bootstrap 单项节点读取失败不丢失已保存浅色主题与开关；getConfig 失败标记 configLoaded=false 且不覆盖预设主题；等待期间事件与手动选择不被旧响应覆盖", async () => {
    document.documentElement.setAttribute("data-theme", "light");

    // 场景 A：已保存浅色主题与关闭工具诊断，仅节点读取失败 -> 真实配置与快照正常生效
    vi.spyOn(ipc, "getConfig").mockResolvedValueOnce({
      ...DEFAULT_CONFIG,
      theme: "light",
      telemetryToolDiagEnabled: false,
      ackedLogIds: ["ack-saved-1"],
    });
    vi.spyOn(ipc, "runPreflightChecks").mockResolvedValueOnce(FALLBACK_PREFLIGHT);
    vi.spyOn(ipc, "auditStartupItems").mockResolvedValueOnce(FALLBACK_STARTUP_AUDIT);
    vi.spyOn(ipc, "getNodesAndQuality").mockRejectedValueOnce(new Error("pipe offline"));
    vi.spyOn(ipc, "getDeepAuditStatus").mockResolvedValueOnce(IDLE_DEEP_AUDIT);
    vi.spyOn(ipc, "auditAccountLocal").mockResolvedValueOnce(null as never);
    vi.spyOn(ipc, "getSnapshot").mockResolvedValueOnce({
      ...FALLBACK_SNAPSHOT,
      rev: 2,
      mustPassed: 10,
      mustTotal: 12,
    });

    await useGuardStore.getState().bootstrap();

    expect(useGuardStore.getState().initialized).toBe(true);
    expect(useGuardStore.getState().config.theme).toBe("light");
    expect(useGuardStore.getState().config.telemetryToolDiagEnabled).toBe(false);
    expect(useGuardStore.getState().snapshot.rev).toBe(2);
    expect(document.documentElement.getAttribute("data-theme")).toBe("light");

    // 场景 B：getConfig 自身失败 -> configLoaded === false，不把 DOM 主题强刷回默认 dark，并提示失败
    resetStoreForTest();
    document.documentElement.setAttribute("data-theme", "light");
    const updateCfgSpy = vi.spyOn(ipc, "updateConfig");
    vi.spyOn(ipc, "getConfig").mockRejectedValueOnce(new Error("config.json locked"));
    vi.spyOn(ipc, "runPreflightChecks").mockResolvedValueOnce(FALLBACK_PREFLIGHT);
    vi.spyOn(ipc, "auditStartupItems").mockResolvedValueOnce(FALLBACK_STARTUP_AUDIT);
    vi.spyOn(ipc, "getNodesAndQuality").mockResolvedValueOnce(EMPTY_NODES);
    vi.spyOn(ipc, "getDeepAuditStatus").mockResolvedValueOnce(IDLE_DEEP_AUDIT);
    vi.spyOn(ipc, "auditAccountLocal").mockResolvedValueOnce(null as never);
    vi.spyOn(ipc, "getSnapshot").mockResolvedValueOnce({ ...FALLBACK_SNAPSHOT, rev: 3 });

    await useGuardStore.getState().bootstrap();

    expect((useGuardStore.getState() as unknown as { configLoaded: boolean }).configLoaded).toBe(false);
    expect(document.documentElement.getAttribute("data-theme")).toBe("light");
    expect(updateCfgSpy).not.toHaveBeenCalled();

    // 场景 C：bootstrap 等待期间收到新配置事件且用户手动切换了选中检查项 -> 旧响应返回不得覆盖
    resetStoreForTest();
    let resolveCfg!: (c: typeof DEFAULT_CONFIG) => void;
    vi.spyOn(ipc, "getConfig").mockImplementationOnce(
      () =>
        new Promise((res) => {
          resolveCfg = res;
        })
    );
    vi.spyOn(ipc, "runPreflightChecks").mockResolvedValueOnce(FALLBACK_PREFLIGHT);
    vi.spyOn(ipc, "auditStartupItems").mockResolvedValueOnce(FALLBACK_STARTUP_AUDIT);
    vi.spyOn(ipc, "getNodesAndQuality").mockResolvedValueOnce(EMPTY_NODES);
    vi.spyOn(ipc, "getDeepAuditStatus").mockResolvedValueOnce(IDLE_DEEP_AUDIT);
    vi.spyOn(ipc, "auditAccountLocal").mockResolvedValueOnce(null as never);
    vi.spyOn(ipc, "getSnapshot").mockResolvedValueOnce({ ...FALLBACK_SNAPSHOT, rev: 4 });

    const bootPromise = useGuardStore.getState().bootstrap();
    useGuardStore.getState().setConfigFromEvent({
      ...DEFAULT_CONFIG,
      theme: "light",
      ackedLogIds: ["event-new-ack"],
    });
    useGuardStore.getState().setSelectedCheckId("sys_location");
    resolveCfg({ ...DEFAULT_CONFIG, theme: "dark", ackedLogIds: [] });
    await bootPromise;

    expect(useGuardStore.getState().config.theme).toBe("light");
    expect(useGuardStore.getState().ackedLogIds).toEqual(["event-new-ack"]);
    expect(useGuardStore.getState().selectedCheckId).toBe("sys_location");
  });

  it("P-03：旧 rev=7 (12/12) 响应晚于当前 rev=8 (11/12) 返回时，Toast 与页面统一展示 11/12；0/0 不报全通过；静默刷新不弹 Toast", async () => {
    useGuardStore.setState({
      snapshot: {
        ...FALLBACK_SNAPSHOT,
        rev: 8,
        mustPassed: 11,
        mustTotal: 12,
        optPassed: 6,
        optTotal: 7,
      },
      toasts: [],
    });

    vi.spyOn(ipc, "runPreflightChecks").mockResolvedValue(FALLBACK_PREFLIGHT);
    vi.spyOn(ipc, "auditStartupItems").mockResolvedValue(FALLBACK_STARTUP_AUDIT);
    vi.spyOn(ipc, "getNodesAndQuality").mockResolvedValue(EMPTY_NODES);
    vi.spyOn(ipc, "getSnapshot").mockResolvedValueOnce({
      ...FALLBACK_SNAPSHOT,
      rev: 7,
      mustPassed: 12,
      mustTotal: 12,
      optPassed: 7,
      optTotal: 7,
    });

    await useGuardStore.getState().refreshPreflight(false);

    expect(useGuardStore.getState().snapshot.rev).toBe(8);
    expect(useGuardStore.getState().snapshot.mustPassed).toBe(11);
    const toast = useGuardStore.getState().toasts.at(-1);
    expect(toast?.body).toContain("11/12");
    expect(toast?.type).not.toBe("ok");

    // 静默刷新不冒普通成功通知
    useGuardStore.setState({ toasts: [] });
    vi.spyOn(ipc, "getSnapshot").mockResolvedValueOnce({
      ...FALLBACK_SNAPSHOT,
      rev: 9,
      mustPassed: 12,
      mustTotal: 12,
    });
    await useGuardStore.getState().refreshPreflight(true);
    expect(useGuardStore.getState().toasts.length).toBe(0);

    // 尚未取得有效计数 0/0 时不报全通过
    useGuardStore.setState({
      snapshot: { ...FALLBACK_SNAPSHOT, rev: 0, mustPassed: 0, mustTotal: 0 },
      toasts: [],
    });
    vi.spyOn(ipc, "getSnapshot").mockResolvedValueOnce({
      ...FALLBACK_SNAPSHOT,
      rev: 0,
      mustPassed: 0,
      mustTotal: 0,
    });
    await useGuardStore.getState().refreshPreflight(false);
    const zeroToast = useGuardStore.getState().toasts.at(-1);
    expect(zeroToast?.type).not.toBe("ok");
    expect(zeroToast?.title).toContain("待同步");
  });

  it("P-06：实时新版本通知先到达后，晚到的旧缓存不得将其覆盖；无需更新返回结构化 up_to_date 时不弹「更新包校验通过」", async () => {
    let resolveCache!: (info: AppUpdateInfo | null) => void;
    vi.spyOn(ipc, "getCachedAppUpdate").mockImplementationOnce(
      () =>
        new Promise((res) => {
          resolveCache = res;
        })
    );

    const hydratePromise = useGuardStore.getState().hydrateCachedUpdateInfo();

    // 实时新版本事件先到
    const liveNewUpdate: AppUpdateInfo = {
      currentVersion: "0.5.4",
      available: true,
      latestVersion: "0.5.5",
      publishedAt: "2026-12-13T00:00:00Z",
      notes: "[重要] 安全更新",
      viaProxy: true,
      message: "发现新版本 v0.5.5",
    };
    useGuardStore.getState().setUpdateInfo(liveNewUpdate);

    // 旧本地缓存（无更新 0.5.4）后到 -> 不得覆盖实时新通知
    resolveCache({
      currentVersion: "0.5.4",
      available: false,
      latestVersion: "0.5.4",
      publishedAt: null,
      notes: null,
      viaProxy: false,
      message: "当前已是最新版本",
    });
    await hydratePromise;

    expect(useGuardStore.getState().updateInfo?.available).toBe(true);
    expect(useGuardStore.getState().updateInfo?.latestVersion).toBe("0.5.5");

    // 后端返回无需更新结构化结果 -> 使用中性标题，不弹「更新包校验通过」，并同步清除旧 available/notes
    vi.spyOn(ipc, "installAppUpdate").mockResolvedValueOnce({
      status: "up_to_date",
      message: "当前已是最新版本 v0.5.5，无需更新。",
    });
    await useGuardStore.getState().installAppUpdate();
    const upToDateToast = useGuardStore.getState().toasts.at(-1);
    expect(upToDateToast?.title).not.toBe("更新包校验通过");
    expect(upToDateToast?.title).toBe("当前已是最新版本");
    expect(upToDateToast?.type).toBe("info");
    expect(useGuardStore.getState().updateInfo?.available).toBe(false);
    expect(useGuardStore.getState().updateInfo?.notes).toBeNull();
  });

  it("D1 & D2：在线更新绑定目标版本号、target_changed 自动刷新说明、up_to_date 同步清空旧红点、网络抛错保留重试态", async () => {
    // ① 预置当前 0.5.8 / 可更新 0.5.9，点击安装透传 expectedVersion: "0.5.9"
    const presetInfo: AppUpdateInfo = {
      currentVersion: "0.5.8",
      available: true,
      latestVersion: "0.5.9",
      publishedAt: "2026-12-12T00:00:00Z",
      notes: "v0.5.9 旧版说明",
      viaProxy: true,
      message: "发现新版本 v0.5.9",
    };
    useGuardStore.getState().setUpdateInfo(presetInfo);

    // ② 模拟远端已变为 0.5.10 返回 target_changed -> 拦截盲装并自动刷新 latestVersion 与新 notes
    const refreshed0510: AppUpdateInfo = {
      currentVersion: "0.5.8",
      available: true,
      latestVersion: "0.5.10",
      publishedAt: "2026-12-13T08:00:00Z",
      notes: "v0.5.10 紧急安全加固说明",
      viaProxy: true,
      message: "发现新版本 v0.5.10（已启用 Ed25519 签名校验）。",
    };
    const installSpy = vi.spyOn(ipc, "installAppUpdate").mockResolvedValueOnce({
      status: "target_changed",
      version: "0.5.10",
      message:
        "检测到远端最新版本已变更为 v0.5.10（原界面为 v0.5.9），已刷新更新说明，请确认后再次点击安装。",
      refreshedUpdate: refreshed0510,
    });

    await useGuardStore.getState().installAppUpdate();

    expect(installSpy).toHaveBeenCalledTimes(1);
    expect(installSpy).toHaveBeenLastCalledWith("0.5.9");
    expect(useGuardStore.getState().updateInfo?.available).toBe(true);
    expect(useGuardStore.getState().updateInfo?.latestVersion).toBe("0.5.10");
    expect(useGuardStore.getState().updateInfo?.notes).toBe("v0.5.10 紧急安全加固说明");
    const targetChangedToast = useGuardStore.getState().toasts.at(-1);
    expect(targetChangedToast?.title).toBe("发现更新版本已变更");
    expect(targetChangedToast?.body).toContain("v0.5.10");

    // ④ 模拟网络下载抛错时 -> 保留 updateInfo.available === true 与新版说明不误清除，允许继续重试
    installSpy.mockRejectedValueOnce(new Error("下载超时：连接本机代理重置"));
    await useGuardStore.getState().installAppUpdate();

    expect(installSpy).toHaveBeenLastCalledWith("0.5.10");
    expect(useGuardStore.getState().updateInstalling).toBe(false);
    expect(useGuardStore.getState().updateError).toContain("下载超时");
    expect(useGuardStore.getState().updateInfo?.available).toBe(true);
    expect(useGuardStore.getState().updateInfo?.latestVersion).toBe("0.5.10");
    expect(useGuardStore.getState().updateInfo?.notes).toBe("v0.5.10 紧急安全加固说明");

    // ③ 模拟返回 up_to_date 时 -> updateInfo.available 立即变为 false 且旧 notes 清空
    installSpy.mockResolvedValueOnce({
      status: "up_to_date",
      version: "0.5.10",
      message: "当前已是最新版本 v0.5.10，无需更新。",
      refreshedUpdate: {
        currentVersion: "0.5.10",
        available: false,
        latestVersion: "0.5.10",
        publishedAt: null,
        notes: null,
        viaProxy: true,
        message: "当前已是最新版本 v0.5.10。",
      },
    });
    await useGuardStore.getState().installAppUpdate();

    expect(useGuardStore.getState().updateInfo?.available).toBe(false);
    expect(useGuardStore.getState().updateInfo?.notes).toBeNull();
    expect(useGuardStore.getState().updateInfo?.publishedAt).toBeNull();
    expect(useGuardStore.getState().updateInfo?.latestVersion).toBe("0.5.10");
  });
});

import { act, fireEvent, render, screen } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { WindowChrome } from "@/components/WindowChrome";
import { SettingsModal } from "@/components/SettingsModal";
import { ipc } from "@/lib/ipc";
import { useGuardStore } from "@/stores/guardStore";
import type { AppUpdateInfo } from "@/types/guard";

describe("v0.3.8 顶栏极简更新微标、消除副标题双悬浮与取消静默更新 Toast 回归", () => {
  beforeEach(() => {
    vi.restoreAllMocks();
    useGuardStore.setState({
      toasts: [],
      updateInfo: null,
      updateChecking: false,
      updateInstalling: false,
      updateError: null,
      activeTab: "console",
    });
  });

  it("Fuck Dario 副标题去掉原生 title 防双悬浮，仅保留自定义气泡弹窗；大/重要更新亮顶栏微标且常规小修补静默降噪", () => {
    // 1. 常规小修订版（0.3.7 -> 0.3.8 无重要标记）：顶栏静默不打扰
    useGuardStore.setState({
      updateInfo: {
        currentVersion: "0.3.7",
        available: true,
        latestVersion: "0.3.8",
        publishedAt: "2026-11-27",
        notes: "常规细节修补",
        viaProxy: true,
        message: "发现新版本 v0.3.8",
      },
    });
    const { unmount: unmountMinor } = render(<WindowChrome />);
    expect(screen.queryByTestId("topbar-new-version-badge")).not.toBeInTheDocument();
    unmountMinor();

    // 2. 次/主版本升级（0.3.7 -> 0.4.0）：顶栏点亮 ✨ 新版本发布 ！！（999px 胶囊样式）
    useGuardStore.setState({
      updateInfo: {
        currentVersion: "0.3.7",
        available: true,
        latestVersion: "0.4.0",
        publishedAt: "2026-11-27",
        notes: "智能更新调度与 UI v3.0 升级",
        viaProxy: true,
        message: "发现新版本 v0.4.0",
      },
    });

    const { unmount: unmountNewVer } = render(<WindowChrome />);

    const sub = screen.getByTestId("brand-subtitle");
    expect(sub).not.toHaveAttribute("title");
    fireEvent.mouseEnter(sub);
    expect(screen.getByTestId("brand-subtitle-tooltip")).toHaveTextContent(
      "Claude is awesome, but fuck Dario!"
    );
    fireEvent.mouseLeave(sub);
    expect(screen.queryByTestId("brand-subtitle-tooltip")).not.toBeInTheDocument();

    const badge = screen.getByTestId("topbar-new-version-badge");
    expect(badge).toHaveTextContent("✨ 新版本发布 ！！");
    expect(badge.style.borderRadius).toBe("999px");
    expect(badge).not.toHaveAttribute("title");
    fireEvent.mouseEnter(badge);
    expect(screen.getByTestId("topbar-new-version-tooltip")).toHaveTextContent("v0.4.0");
    fireEvent.click(badge);
    expect(useGuardStore.getState().settingsModalOpen).toBe(true);
    expect(useGuardStore.getState().settingsModalTab).toBe("update");
    unmountNewVer();

    // 3. 重要/安全更新：顶栏点亮 🛡️ 安全更新发布 ！！（999px 胶囊样式）
    useGuardStore.setState({
      updateInfo: {
        currentVersion: "0.5.16",
        available: true,
        latestVersion: "0.5.17",
        publishedAt: "2026-12-14",
        notes: "### [重要][安全] 防封与隐私加固",
        viaProxy: true,
        message: "发现重要安全更新 v0.5.17",
      },
    });
    render(<WindowChrome />);
    const secBadge = screen.getByTestId("topbar-new-version-badge");
    expect(secBadge).toHaveTextContent("🛡️ 安全更新发布 ！！");
    expect(secBadge.style.borderRadius).toBe("999px");
  });

  it("静默检查发现新版本绝不再弹出 Toast，仅更新全局状态；读缓存与打开更新页不重复刷接口", async () => {
    const cachedInfo = {
      currentVersion: "0.3.7",
      available: true,
      latestVersion: "0.3.8",
      publishedAt: "2026-11-27",
      notes: "智能更新调度",
      viaProxy: true,
      message: "发现新版本 v0.3.8",
    };
    const cachedSpy = vi.spyOn(ipc, "getCachedAppUpdate").mockResolvedValue(cachedInfo);
    const checkSpy = vi.spyOn(ipc, "checkAppUpdate").mockResolvedValue(cachedInfo);

    // 1. 静默检查发现新版 -> force=false 且 0 个 Toast 弹窗
    await act(async () => {
      await useGuardStore.getState().checkForAppUpdate(true);
    });
    expect(checkSpy).toHaveBeenCalledWith(false);
    expect(useGuardStore.getState().updateInfo?.available).toBe(true);
    expect(useGuardStore.getState().toasts.length).toBe(0);

    // 2. 启动期零网络读缓存后打开 SettingsModal（已有 updateInfo）-> 不重复触发网络 checkAppUpdate
    checkSpy.mockClear();
    useGuardStore.setState({ updateInfo: null, settingsModalOpen: true, settingsModalTab: "update" });
    await act(async () => {
      await useGuardStore.getState().hydrateCachedUpdateInfo();
    });
    render(<SettingsModal />);
    expect(cachedSpy).toHaveBeenCalledTimes(1);
    expect(checkSpy).not.toHaveBeenCalled();

    // 3. 手动点击检查更新 -> force=true 强制穿透刷新
    await act(async () => {
      await useGuardStore.getState().checkForAppUpdate(false);
    });
    expect(checkSpy).toHaveBeenCalledWith(true);
  });

  it("BUG-06：静默检查更新在途时，手动点击检查更新不提前返回旧值，必触发强制检查并弹 Toast，且手动连点复用在途 Promise", async () => {
    const staleSilentInfo: AppUpdateInfo = {
      currentVersion: "0.5.14",
      available: false,
      latestVersion: "0.5.14",
      publishedAt: "2026-12-10",
      notes: "",
      viaProxy: true,
      message: "缓存认为当前已是最新版本",
    };
    const freshManualInfo: AppUpdateInfo = {
      currentVersion: "0.5.14",
      available: true,
      latestVersion: "0.5.17",
      publishedAt: "2026-12-14",
      notes: "关键修复",
      viaProxy: true,
      message: "发现新版本 v0.5.17",
    };

    let resolveSilent!: (info: AppUpdateInfo) => void;
    let resolveManual!: (info: AppUpdateInfo) => void;
    const checkSpy = vi
      .spyOn(ipc, "checkAppUpdate")
      .mockImplementationOnce(
        () =>
          new Promise<AppUpdateInfo>((res) => {
            resolveSilent = res;
          })
      )
      .mockImplementationOnce(
        () =>
          new Promise<AppUpdateInfo>((res) => {
            resolveManual = res;
          })
      );

    // 1. 先发起后台静默检查（保持在途，updateChecking === true）
    const pSilent = useGuardStore.getState().checkForAppUpdate(true);
    expect(useGuardStore.getState().updateChecking).toBe(true);
    expect(checkSpy).toHaveBeenNthCalledWith(1, false);

    // 2. 静默检查仍在途时，用户手动点击检查更新 -> 必须发起 force=true，而不是返回 null
    const pManual1 = useGuardStore.getState().checkForAppUpdate(false);
    // 3. 手动检查在途期间再次手动点击 -> 复用在途 Promise，不重复触发第 3 次 IPC
    const pManual2 = useGuardStore.getState().checkForAppUpdate(false);
    expect(checkSpy).toHaveBeenCalledTimes(2);
    expect(checkSpy).toHaveBeenNthCalledWith(2, true);

    // 4. 手动检查先返回 -> 立即更新 updateInfo 并弹出非静默 Toast
    resolveManual(freshManualInfo);
    const [res1, res2] = await Promise.all([pManual1, pManual2]);
    expect(res1?.latestVersion).toBe("0.5.17");
    expect(res2?.latestVersion).toBe("0.5.17");
    expect(useGuardStore.getState().updateInfo?.latestVersion).toBe("0.5.17");
    expect(useGuardStore.getState().updateChecking).toBe(false);
    expect(useGuardStore.getState().toasts.some((t) => t.title === "发现新版本 v0.5.17")).toBe(true);

    // 5. 滞后返回的旧静默检查结果绝不覆盖手动检查的新版本信息
    resolveSilent(staleSilentInfo);
    await pSilent;
    expect(useGuardStore.getState().updateInfo?.latestVersion).toBe("0.5.17");

    // 6. 静默检查在途时手动点击但网络失败 -> 必须弹 danger Toast 并写入 updateError
    let resolveSilent2!: (info: AppUpdateInfo) => void;
    checkSpy
      .mockImplementationOnce(
        () =>
          new Promise<AppUpdateInfo>((res) => {
            resolveSilent2 = res;
          })
      )
      .mockRejectedValueOnce(new Error("timeout"));

    const pSilent2 = useGuardStore.getState().checkForAppUpdate(true);
    const manualFail = await useGuardStore.getState().checkForAppUpdate(false);
    expect(manualFail).toBeNull();
    expect(useGuardStore.getState().updateError).toContain("timeout");
    expect(useGuardStore.getState().toasts.some((t) => t.title === "检查更新失败")).toBe(true);
    resolveSilent2(staleSilentInfo);
    await pSilent2;
  });

  it("P2-3：在途 checkForAppUpdate(true) 未返回时触发 installAppUpdate() 完成 up_to_date，旧检查晚到返回 available:true 绝不覆盖安装后状态", async () => {
    const initialInfo: AppUpdateInfo = {
      currentVersion: "0.5.14",
      available: true,
      latestVersion: "0.5.17",
      publishedAt: "2026-12-14",
      notes: "待安装版本",
      viaProxy: true,
      message: "发现新版本 v0.5.17",
    };
    const lateStaleCheckInfo: AppUpdateInfo = {
      currentVersion: "0.5.14",
      available: true,
      latestVersion: "0.5.17",
      publishedAt: "2026-12-14",
      notes: "旧在途静默检查晚到结果",
      viaProxy: true,
      message: "旧检查晚到：发现新版本 v0.5.17",
    };

    useGuardStore.setState({ updateInfo: initialInfo });

    let resolveLateCheck!: (info: AppUpdateInfo) => void;
    vi.spyOn(ipc, "checkAppUpdate").mockImplementationOnce(
      () =>
        new Promise<AppUpdateInfo>((res) => {
          resolveLateCheck = res;
        })
    );
    const installSpy = vi.spyOn(ipc, "installAppUpdate").mockResolvedValueOnce({
      status: "up_to_date",
      version: "0.5.17",
      message: "当前已是最新版本 v0.5.17",
    });

    // 1. 静默检查在途尚未 resolve
    const pCheck = useGuardStore.getState().checkForAppUpdate(true);
    expect(useGuardStore.getState().updateChecking).toBe(true);

    // 2. 此时触发 installAppUpdate() 并完成 up_to_date -> 推进代际并清 updateChecking
    await useGuardStore.getState().installAppUpdate();
    expect(installSpy).toHaveBeenCalledWith("0.5.17");
    expect(useGuardStore.getState().updateChecking).toBe(false);
    expect(useGuardStore.getState().updateInstalling).toBe(false);
    expect(useGuardStore.getState().updateInfo?.available).toBe(false);
    expect(useGuardStore.getState().updateInfo?.latestVersion).toBe("0.5.17");
    expect(useGuardStore.getState().updateInfo?.message).toBe("当前已是最新版本 v0.5.17");

    // 3. 旧在途检查晚到返回 available: true -> 因代际已推进，绝不覆盖安装后状态
    resolveLateCheck(lateStaleCheckInfo);
    await pCheck;
    expect(useGuardStore.getState().updateInfo?.available).toBe(false);
    expect(useGuardStore.getState().updateInfo?.latestVersion).toBe("0.5.17");
    expect(useGuardStore.getState().updateInfo?.message).toBe("当前已是最新版本 v0.5.17");
    expect(useGuardStore.getState().updateChecking).toBe(false);
  });
});

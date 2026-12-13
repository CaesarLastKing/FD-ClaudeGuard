import { afterEach, describe, expect, it, vi } from "vitest";
import { resolveKillSwitchToastCopy } from "@/components/settings/securityPolicies";
import { DEFAULT_CONFIG, FALLBACK_SNAPSHOT } from "@/lib/ipc";
import {
  EMPTY_NODES,
  IDLE_DEEP_AUDIT,
  appendSideRefreshNote,
  applyThemeToDom,
  buildConfigUpdatedToast,
  buildFixItemToast,
  buildInstallUpdateToast,
  buildRefreshPreflightToast,
  formatSideRefreshNote,
  type InstallUpdateOutcome,
} from "@/stores/guardHelpers";

describe("guardHelpers 基础常量与纯 DOM/配置辅助", () => {
  afterEach(() => {
    vi.restoreAllMocks();
    document.documentElement.removeAttribute("data-theme");
    window.localStorage.clear();
  });

  it("IDLE_DEEP_AUDIT 与 EMPTY_NODES 保持冷启动默认结构", () => {
    expect(IDLE_DEEP_AUDIT).toEqual({
      running: false,
      phase: "idle",
      currentIndex: 0,
      total: 0,
      currentNode: "",
      originalNode: "",
      currentNodeVerified: false,
      message: "",
    });
    expect(EMPTY_NODES).toEqual({
      connected: false,
      endpoint: "待探测",
      groupName: "Claude-Fixed",
      currentNode: "未连接",
      totalRawNodes: 0,
      filteredBlockedCount: 0,
      nodes: [],
    });
  });

  it("applyThemeToDom 同步 data-theme 与 localStorage，并在存储异常时静默降级", () => {
    applyThemeToDom("light");
    expect(document.documentElement.getAttribute("data-theme")).toBe("light");
    expect(window.localStorage.getItem("fd-guard-theme")).toBe("light");

    const setItemSpy = vi
      .spyOn(Storage.prototype, "setItem")
      .mockImplementation(() => {
        throw new Error("QuotaExceededError");
      });
    expect(() => applyThemeToDom("dark")).not.toThrow();
    expect(document.documentElement.getAttribute("data-theme")).toBe("dark");
    expect(setItemSpy).toHaveBeenCalledWith("fd-guard-theme", "dark");
  });

  it("buildConfigUpdatedToast 按后端真实落盘值生成提示标题、正文与级别", () => {
    const enabledBootHud = buildConfigUpdatedToast(
      { bootHudOnly: true },
      { ...DEFAULT_CONFIG, bootHudOnly: true },
      "开机仅显示悬浮窗"
    );
    expect(enabledBootHud).toEqual({
      title: "开机仅显示悬浮窗已开启",
      body: "下次开机将只显示桌面悬浮状态卡，不弹出主控制台。",
      type: "ok",
    });

    const mutedNotify = buildConfigUpdatedToast(
      { notifyEnabled: false },
      { ...DEFAULT_CONFIG, notifyEnabled: false },
      "普通告警提示"
    );
    expect(mutedNotify).toEqual({
      title: "普通告警提示已关闭",
      body: "已静音普通预警；熔断与防裸奔等危急警报仍保持强制提醒。",
      type: "info",
    });

    // 若后端实际落盘仍为 false，即使 patch 请求为 true 也应以 updated 为准
    const rejectedEnable = buildConfigUpdatedToast(
      { bootStart: true },
      { ...DEFAULT_CONFIG, bootStart: false },
      "开机自启"
    );
    expect(rejectedEnable).toEqual({
      title: "开机自启已关闭",
      body: "配置策略已实时保存。",
      type: "info",
    });

    const nonBoolUpdate = buildConfigUpdatedToast(
      { theme: "light" },
      { ...DEFAULT_CONFIG, theme: "light" },
      "界面主题"
    );
    expect(nonBoolUpdate).toEqual({
      title: "界面主题已更新",
      body: "配置策略已实时保存。",
      type: "ok",
    });
  });
});

describe("P-01 附属刷新附注与单项修复三态提示", () => {
  it("formatSideRefreshNote 与 appendSideRefreshNote 覆盖全部失败组合", () => {
    expect(formatSideRefreshNote({})).toBe("");
    expect(formatSideRefreshNote({ startupFailed: false, nodesFailed: false })).toBe("");
    expect(formatSideRefreshNote({ startupFailed: true })).toBe(
      "（注：启动项面板暂未刷新，已保留上次结果）"
    );
    expect(formatSideRefreshNote({ nodesFailed: true })).toBe(
      "（注：节点面板暂未刷新，已保留上次结果）"
    );
    expect(formatSideRefreshNote({ startupFailed: true, nodesFailed: true })).toBe(
      "（注：启动项与节点面板暂未刷新，已保留上次结果）"
    );

    expect(appendSideRefreshNote("已清理遥测。", {})).toBe("已清理遥测。");
    expect(appendSideRefreshNote("已清理遥测。", { nodesFailed: true })).toBe(
      "已清理遥测。（注：节点面板暂未刷新，已保留上次结果）"
    );
  });

  it("buildFixItemToast 严格区分自动通过、需要手动操作、自动修复复测未通过三态", () => {
    // ① 自动修复成功且无需手动步骤
    expect(
      buildFixItemToast({
        success: true,
        requiresManualStep: false,
        message: "已自动重建规则并验证通过。",
      })
    ).toEqual({
      title: "已自动修复并实测通过",
      body: "已自动重建规则并验证通过。",
      type: "ok",
    });

    // ② 需要手动完成操作（含 success=false 与 success=true 兜底）
    expect(
      buildFixItemToast(
        {
          success: false,
          requiresManualStep: true,
          message: "请在系统设置中开启开关。",
        },
        { startupFailed: true }
      )
    ).toEqual({
      title: "需要你手动完成操作",
      body: "请在系统设置中开启开关。（注：启动项面板暂未刷新，已保留上次结果）",
      type: "info",
    });
    expect(
      buildFixItemToast({
        success: true,
        requiresManualStep: true,
        message: "已引导打开设置页，请手动确认。",
      })
    ).toEqual({
      title: "需要你手动完成操作",
      body: "已引导打开设置页，请手动确认。",
      type: "info",
    });

    // ④ 复测虽通过但自动写入明确失败（actionOk === false）：绝不假归功为绿色成功
    expect(
      buildFixItemToast({
        success: true,
        requiresManualStep: false,
        actionOk: false,
        message: "自动写入 Fake-IP 规则失败，但复测当前 DNS 已通过。",
      })
    ).toEqual({
      title: "当前项实测已通过（自动写入未生效）",
      body: "自动写入 Fake-IP 规则失败，但复测当前 DNS 已通过。",
      type: "info",
    });

    // ⑤ 自动修复后复测仍未通过（绝不误报“需要你手动完成操作”）
    expect(
      buildFixItemToast(
        {
          success: false,
          requiresManualStep: false,
          message: "TUN 规则已重写，但探针复测仍超时。",
        },
        { startupFailed: true, nodesFailed: true }
      )
    ).toEqual({
      title: "自动修复后复测仍未通过",
      body: "TUN 规则已重写，但探针复测仍超时。（注：启动项与节点面板暂未刷新，已保留上次结果）",
      type: "danger",
    });
  });
});

describe("P-03 刷新预检 Toast 与采纳快照对齐", () => {
  it("当 mustTotal <= 0（尚未取得有效必检计数）时绝不报全通过", () => {
    const zeroSnap = {
      ...FALLBACK_SNAPSHOT,
      mustPassed: 0,
      mustTotal: 0,
      optPassed: 0,
      optTotal: 0,
    };
    const toast = buildRefreshPreflightToast(zeroSnap);
    expect(toast).toEqual({
      title: "预检结果待同步",
      body: "尚未取得有效必检计数，请稍后重新实测。",
      type: "info",
    });
    expect(toast.type).not.toBe("ok");
  });

  it("当 mustTotal > 0 时按采纳快照的真实通过数返回 ok 或 info", () => {
    const partialSnap = {
      ...FALLBACK_SNAPSHOT,
      mustPassed: 6,
      mustTotal: 8,
      optPassed: 2,
      optTotal: 4,
    };
    expect(buildRefreshPreflightToast(partialSnap)).toEqual({
      title: "已重跑全部真实探针",
      body: "必须项通过 6/8，建议项通过 2/4，15 分钟自动巡检已重置。",
      type: "info",
    });

    const fullSnap = {
      ...FALLBACK_SNAPSHOT,
      mustPassed: 8,
      mustTotal: 8,
      optPassed: 3,
      optTotal: 4,
    };
    expect(buildRefreshPreflightToast(fullSnap)).toEqual({
      title: "已重跑全部真实探针",
      body: "必须项通过 8/8，建议项通过 3/4，15 分钟自动巡检已重置。",
      type: "ok",
    });
  });
});

describe("P-06 更新安装结果提示（结构化标志优先，兼容旧字符串不猜文案）", () => {
  it("结构化 up_to_date 返回中性提示与 info 级别", () => {
    const outcome: InstallUpdateOutcome = {
      status: "up_to_date",
      message: "当前 v0.5.5 已是最新版本。",
      version: "0.5.5",
    };
    expect(buildInstallUpdateToast(outcome)).toEqual({
      title: "当前已是最新版本",
      body: "当前 v0.5.5 已是最新版本。",
      type: "info",
    });
  });

  it("结构化 handed_off 返回校验通过提示与 ok 级别", () => {
    const outcome: InstallUpdateOutcome = {
      status: "handed_off",
      message: "安装程序已启动，请按向导完成升级。",
      version: "0.5.6",
    };
    expect(buildInstallUpdateToast(outcome)).toEqual({
      title: "更新包校验通过",
      body: "安装程序已启动，请按向导完成升级。",
      type: "ok",
    });
  });

  it("兼容旧 string 返回值时不靠猜中文文案，统一走中性标题与 info 级别", () => {
    expect(buildInstallUpdateToast("校验通过，即将重启安装")).toEqual({
      title: "更新检查与安装结果",
      body: "校验通过，即将重启安装",
      type: "info",
    });
    expect(buildInstallUpdateToast("Already up to date")).toEqual({
      title: "更新检查与安装结果",
      body: "Already up to date",
      type: "info",
    });
  });

  it("M-01 resolveKillSwitchToastCopy 在证据未知或 firewallApplied 缺失时走中性分支且不误报", () => {
    expect(
      resolveKillSwitchToastCopy(
        {
          active: true,
          ruleName: "FD_BlockOut",
          targetExe: null,
          firewallApplied: false,
          firewallEvidenceKnown: false,
          claudeConnectionsClosed: 0,
          killedProcesses: 1,
          telemetryClearedBytes: 0,
          reason: "",
          updatedAt: "",
        },
        "event"
      )
    ).toEqual({
      title: "紧急熔断保护已生效",
      body: "紧急熔断保护已生效（已掐断 0 条连接、强杀 1 个进程）。",
      type: "danger",
    });

    expect(
      resolveKillSwitchToastCopy(
        {
          active: true,
          ruleName: "FD_BlockOut",
          targetExe: null,
          firewallApplied: null as unknown as boolean,
          claudeConnectionsClosed: 2,
          killedProcesses: 1,
          telemetryClearedBytes: 0,
          reason: "正在同步防火墙状态",
          updatedAt: "",
        },
        "manual"
      )
    ).toEqual({
      title: "紧急熔断保护已生效",
      body: "正在同步防火墙状态",
      type: "danger",
    });
  });
});

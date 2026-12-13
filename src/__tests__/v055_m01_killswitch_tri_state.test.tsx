import { act, cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { App } from "@/App";
import { SettingsModal } from "@/components/SettingsModal";
import { DEFAULT_CONFIG, FALLBACK_PREFLIGHT, FALLBACK_SNAPSHOT, ipc } from "@/lib/ipc";
import { ConsolePage } from "@/pages/ConsolePage";
import { useGuardStore } from "@/stores/guardStore";
import type { KillSwitchState } from "@/types/guard";

function makeFullPassPreflight() {
  return {
    ...FALLBACK_PREFLIGHT,
    items: FALLBACK_PREFLIGHT.items.map((x) =>
      x.part === "must" ? { ...x, status: "ok" as const } : x
    ),
  };
}

describe("M-01 紧急熔断防火墙生效证据三态透传", () => {
  beforeEach(() => {
    vi.restoreAllMocks();
    useGuardStore.setState({
      activeTab: "console",
      settingsModalOpen: true,
      settingsModalTab: "policy",
      preflight: makeFullPassPreflight(),
      snapshot: {
        ...FALLBACK_SNAPSHOT,
        mustPassed: 12,
        mustTotal: 12,
        killSwitchActive: false,
        killSwitchFirewallApplied: null,
      },
      config: { ...DEFAULT_CONFIG },
      toasts: [],
      riskModal: null,
      initialized: true,
    });
  });

  afterEach(() => {
    cleanup();
  });

  it("手动触发返回 {active: false} 时，提示「熔断执行中，请稍候」，绝不弹「已激活 4 层」", async () => {
    vi.spyOn(ipc, "triggerKillswitch").mockResolvedValue({
      active: false,
      ruleName: "FDClaudeGuard_KillSwitch_BlockOut",
      targetExe: null,
      firewallApplied: false,
      claudeConnectionsClosed: 0,
      killedProcesses: 0,
      telemetryClearedBytes: 0,
      reason: "",
      updatedAt: "12:00:00",
    });

    render(<SettingsModal />);
    await act(async () => {
      fireEvent.click(screen.getByTestId("btn-settings-killswitch"));
    });

    const toasts = useGuardStore.getState().toasts;
    expect(toasts.length).toBe(1);
    expect(toasts[0]?.title).toContain("熔断执行中，请稍候");
    expect(toasts[0]?.title).not.toContain("已激活");
    expect(toasts[0]?.title).not.toContain("4 层");
  });

  it("手动触发返回 {active: true, firewallApplied: false} 时，显示「紧急熔断降级生效（防火墙未写入）」且不含「4 层」或「封锁全部出站」", async () => {
    vi.spyOn(ipc, "triggerKillswitch").mockResolvedValue({
      active: true,
      ruleName: "FDClaudeGuard_KillSwitch_BlockOut",
      targetExe: null,
      firewallApplied: false,
      claudeConnectionsClosed: 2,
      killedProcesses: 1,
      telemetryClearedBytes: 128,
      reason: "手动触发（fw=false）",
      updatedAt: "12:00:01",
    });

    render(<SettingsModal />);
    await act(async () => {
      fireEvent.click(screen.getByTestId("btn-settings-killswitch"));
    });

    const toast = useGuardStore.getState().toasts[0];
    expect(toast?.title).toBe("紧急熔断降级生效（防火墙未写入）");
    expect(toast?.body).toMatch(/管理员权限|防火墙/);
    expect(`${toast?.title} ${toast?.body}`).not.toContain("4 层");
    expect(`${toast?.title} ${toast?.body}`).not.toContain("封锁全部出站");
  });

  it("四组状态在 SettingsModal、ConsolePage 与全局事件 Toast 一致，fw 不为 true 时绝不出现「4 层」或「封锁全部出站」", async () => {
    let ksListener: ((ks: KillSwitchState) => void) | null = null;
    vi.spyOn(ipc, "listenKillswitch").mockImplementation(async (cb) => {
      ksListener = cb;
      return () => {};
    });
    vi.spyOn(useGuardStore.getState(), "bootstrap").mockResolvedValue(undefined);

    // 1) { active: true, fw: false } 降级态
    useGuardStore.setState({
      snapshot: {
        ...FALLBACK_SNAPSHOT,
        mustPassed: 12,
        mustTotal: 12,
        killSwitchActive: true,
        killSwitchFirewallApplied: false,
      },
      toasts: [],
    });

    const { unmount: unmountConsole1 } = render(<ConsolePage />);
    const pillDegraded = screen.getByTestId("console-guard-status-pill");
    expect(pillDegraded.textContent).toContain("紧急熔断降级生效");
    expect(pillDegraded.getAttribute("title") || "").toMatch(/防火墙未写入/);
    expect(pillDegraded.getAttribute("title") || "").not.toContain("4 层");
    expect(pillDegraded.getAttribute("title") || "").not.toContain("封锁全部出站");

    // 打开控制台解除熔断弹窗检查当前保护描述
    fireEvent.click(screen.getByTestId("btn-console-release-killswitch"));
    const modalRowDegraded = useGuardStore.getState().riskModal?.rows[0]?.value || "";
    expect(modalRowDegraded).toContain("防火墙未写入");
    expect(modalRowDegraded).not.toContain("锁死 Claude 全部出站");
    expect(modalRowDegraded).not.toContain("封锁全部出站");
    unmountConsole1();

    const { unmount: unmountSettings1 } = render(<SettingsModal />);
    const settingsCard1 = screen.getByTestId("btn-settings-killswitch").closest(".guard-card");
    const settingsSec1 = settingsCard1?.parentElement?.textContent || "";
    expect(settingsSec1).toContain("紧急熔断降级生效");
    expect(settingsSec1).toContain("防火墙未写入");
    expect(settingsSec1).not.toContain("防火墙已封锁");
    unmountSettings1();

    // 2) { active: true, fw: null } 中性恢复态
    useGuardStore.setState({
      snapshot: {
        ...FALLBACK_SNAPSHOT,
        mustPassed: 12,
        mustTotal: 12,
        killSwitchActive: true,
        killSwitchFirewallApplied: null,
      },
      riskModal: null,
    });
    const { unmount: unmountConsole2 } = render(<ConsolePage />);
    const pillNeutral = screen.getByTestId("console-guard-status-pill");
    expect(pillNeutral.textContent).toBe("熔断中");
    expect(pillNeutral.getAttribute("title") || "").not.toContain("封锁全部出站");
    expect(pillNeutral.getAttribute("title") || "").not.toContain("降级");
    unmountConsole2();

    const { unmount: unmountSettings2 } = render(<SettingsModal />);
    const settingsCard2 = screen.getByTestId("btn-settings-killswitch").closest(".guard-card");
    const settingsSec2 = settingsCard2?.parentElement?.textContent || "";
    expect(settingsSec2).toContain("熔断中");
    expect(settingsSec2).not.toContain("防火墙已封锁");
    expect(settingsSec2).not.toContain("降级");
    unmountSettings2();

    // 3) { active: true, fw: true } 完整 4 层封锁态 + App 全局事件监听三态验证
    useGuardStore.setState({
      settingsModalOpen: false,
      snapshot: {
        ...FALLBACK_SNAPSHOT,
        mustPassed: 12,
        mustTotal: 12,
        killSwitchActive: true,
        killSwitchFirewallApplied: true,
      },
      toasts: [],
    });
    render(<App />);
    expect(screen.getByTestId("console-guard-status-pill").textContent).toContain("已自动熔断");

    expect(ksListener).not.toBeNull();
    act(() => {
      ksListener!({
        active: true,
        ruleName: "FDClaudeGuard_KillSwitch_BlockOut",
        targetExe: null,
        firewallApplied: false,
        claudeConnectionsClosed: 1,
        killedProcesses: 1,
        telemetryClearedBytes: 0,
        reason: "代理失守",
        updatedAt: "12:01:00",
      });
    });
    const evToastDegraded = useGuardStore.getState().toasts.at(-1);
    expect(evToastDegraded?.title).toBe("紧急熔断降级生效（防火墙未写入）");
    expect(`${evToastDegraded?.title} ${evToastDegraded?.body}`).not.toContain("4 层");

    act(() => {
      ksListener!({
        active: true,
        ruleName: "FDClaudeGuard_KillSwitch_BlockOut",
        targetExe: null,
        firewallApplied: true,
        claudeConnectionsClosed: 3,
        killedProcesses: 2,
        telemetryClearedBytes: 64,
        reason: "代理失守",
        updatedAt: "12:01:05",
      });
    });
    const evToastFull = useGuardStore.getState().toasts.at(-1);
    expect(evToastFull?.title).toContain("4 层");
  });
});

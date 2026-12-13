import { describe, expect, it } from "vitest";
import { FALLBACK_SNAPSHOT } from "@/lib/ipc";
import { evaluateConsolePreflightGate } from "@/lib/preflightGate";
import type { CheckPart, CheckStatus, GuardSnapshot, PreflightItem, PreflightReport } from "@/types/guard";

function makeItem(
  id: string,
  status: CheckStatus = "ok",
  part: CheckPart = "must"
): PreflightItem {
  return {
    id,
    part,
    cat: "环境",
    icon: "shield",
    mode: "auto",
    title: `检查项 ${id}`,
    status,
    summary: status === "ok" ? "通过" : "异常",
    evidence: "",
    guide: "",
    fixLabel: status === "ok" ? null : "修复",
    isKillItem: false,
    isFailover: false,
  };
}

function makeMustItems(count: number, overrideAt?: Record<number, CheckStatus>): PreflightItem[] {
  return Array.from({ length: count }, (_, idx) =>
    makeItem(`must_${idx + 1}`, overrideAt?.[idx] ?? "ok", "must")
  );
}

function makeReport(items: PreflightItem[]): PreflightReport {
  return {
    checkedAt: "12:00:00",
    stage: "READY",
    items,
  };
}

function makeSnapshot(patch: Partial<GuardSnapshot>): GuardSnapshot {
  return {
    ...FALLBACK_SNAPSHOT,
    killSwitchActive: false,
    nodeDown: false,
    nodeDriftWarn: false,
    ...patch,
  };
}

describe("M-04 控制台预检纯函数门禁 evaluateConsolePreflightGate", () => {
  it("场景 1：必检数据为空（0/0 或 12/12 快照或仅有可选项）→ blocked=true, needsSync=true，绝不判为守护正常", () => {
    const emptyReport = makeReport([]);
    const resZero = evaluateConsolePreflightGate(
      emptyReport,
      makeSnapshot({ rev: 0, mustPassed: 0, mustTotal: 0 })
    );
    expect(resZero.mustAll).toHaveLength(0);
    expect(resZero.isConsistent).toBe(false);
    expect(resZero.needsSync).toBe(true);
    expect(resZero.blocked).toBe(true);
    expect(resZero.canLaunch).toBe(false);
    expect(resZero.statusKind).toBe("needs_sync");
    expect(resZero.statusLabel).toBe("待同步实测");

    const resWithRev = evaluateConsolePreflightGate(
      emptyReport,
      makeSnapshot({ rev: 5, mustPassed: 12, mustTotal: 12 })
    );
    expect(resWithRev.isConsistent).toBe(false);
    expect(resWithRev.needsSync).toBe(true);
    expect(resWithRev.blocked).toBe(true);
    expect(resWithRev.canLaunch).toBe(false);
    expect(resWithRev.statusKind).toBe("needs_sync");

    const optOnlyReport = makeReport([makeItem("opt_1", "ok", "opt"), makeItem("opt_2", "ok", "opt")]);
    const resOptOnly = evaluateConsolePreflightGate(
      optOnlyReport,
      makeSnapshot({ rev: 5, mustPassed: 12, mustTotal: 12 })
    );
    expect(resOptOnly.mustAll).toHaveLength(0);
    expect(resOptOnly.isConsistent).toBe(false);
    expect(resOptOnly.needsSync).toBe(true);
    expect(resOptOnly.blocked).toBe(true);
    expect(resOptOnly.canLaunch).toBe(false);
  });

  it("场景 2：必检含重复 ID 或空 ID → blocked=true, needsSync=true, isConsistent=false", () => {
    const dupReport = makeReport([
      makeItem("node_proxy", "ok"),
      makeItem("node_proxy", "ok"),
    ]);
    const resDup = evaluateConsolePreflightGate(
      dupReport,
      makeSnapshot({ rev: 3, mustPassed: 2, mustTotal: 2 })
    );
    expect(resDup.mustAll).toHaveLength(2);
    expect(resDup.mustPending).toBe(0);
    expect(resDup.isConsistent).toBe(false);
    expect(resDup.needsSync).toBe(true);
    expect(resDup.blocked).toBe(true);
    expect(resDup.canLaunch).toBe(false);
    expect(resDup.statusKind).toBe("needs_sync");

    const blankIdReport = makeReport([makeItem("  ", "ok"), makeItem("dns_ok", "ok")]);
    const resBlank = evaluateConsolePreflightGate(
      blankIdReport,
      makeSnapshot({ rev: 3, mustPassed: 2, mustTotal: 2 })
    );
    expect(resBlank.isConsistent).toBe(false);
    expect(resBlank.needsSync).toBe(true);
    expect(resBlank.blocked).toBe(true);
    expect(resBlank.canLaunch).toBe(false);
  });

  it("场景 3：明细 12 项全 ok，但 snapshot 为 rev=5, mustPassed=11, mustTotal=12 → blocked=true, needsSync=true", () => {
    const report = makeReport(makeMustItems(12));
    const snapshot = makeSnapshot({ rev: 5, mustPassed: 11, mustTotal: 12 });
    const res = evaluateConsolePreflightGate(report, snapshot);

    expect(res.mustAll).toHaveLength(12);
    expect(res.mustOk).toBe(12);
    expect(res.mustPending).toBe(0);
    expect(res.isConsistent).toBe(false);
    expect(res.needsSync).toBe(true);
    expect(res.blocked).toBe(true);
    expect(res.canLaunch).toBe(false);
    expect(res.statusKind).toBe("needs_sync");
    expect(res.statusLabel).toBe("待同步实测");
  });

  it("场景 4：明细少一项（11 项全 ok），snapshot 为 rev=5, 12/12 或 11/12 → blocked=true, needsSync=true", () => {
    const report = makeReport(makeMustItems(11));

    const res12 = evaluateConsolePreflightGate(
      report,
      makeSnapshot({ rev: 5, mustPassed: 12, mustTotal: 12 })
    );
    expect(res12.isConsistent).toBe(false);
    expect(res12.needsSync).toBe(true);
    expect(res12.blocked).toBe(true);
    expect(res12.canLaunch).toBe(false);
    expect(res12.statusKind).toBe("needs_sync");

    const res11of12 = evaluateConsolePreflightGate(
      report,
      makeSnapshot({ rev: 5, mustPassed: 11, mustTotal: 12 })
    );
    expect(res11of12.isConsistent).toBe(false);
    expect(res11of12.needsSync).toBe(true);
    expect(res11of12.blocked).toBe(true);
    expect(res11of12.canLaunch).toBe(false);
    expect(res11of12.statusKind).toBe("needs_sync");
  });

  it("场景 5：重测对齐后（12 项无重复全 ok，rev=6, 12/12, 无熔断无节点宕机）→ blocked=false, needsSync=false", () => {
    const report = makeReport([...makeMustItems(12), makeItem("opt_1", "warn", "opt")]);
    const snapshot = makeSnapshot({ rev: 6, mustPassed: 12, mustTotal: 12 });
    const res = evaluateConsolePreflightGate(report, snapshot);

    expect(res.mustAll).toHaveLength(12);
    expect(res.mustOk).toBe(12);
    expect(res.mustPending).toBe(0);
    expect(res.hardFailCount).toBe(0);
    expect(res.warnCount).toBe(0);
    expect(res.isConsistent).toBe(true);
    expect(res.needsSync).toBe(false);
    expect(res.blocked).toBe(false);
    expect(res.canLaunch).toBe(true);
    expect(res.statusKind).toBe("ok");
    expect(res.statusLabel).toBe("守护正常");
  });

  it("场景 6：后端未来协议正常增减必检项（如 13 项无重复全 ok，rev=2, 13/13）→ blocked=false, needsSync=false", () => {
    const report = makeReport(makeMustItems(13));
    const snapshot = makeSnapshot({ rev: 2, mustPassed: 13, mustTotal: 13 });
    const res = evaluateConsolePreflightGate(report, snapshot);

    expect(res.mustAll).toHaveLength(13);
    expect(res.mustOk).toBe(13);
    expect(res.mustPending).toBe(0);
    expect(res.isConsistent).toBe(true);
    expect(res.needsSync).toBe(false);
    expect(res.blocked).toBe(false);
    expect(res.canLaunch).toBe(true);
    expect(res.statusKind).toBe("ok");
  });

  it("场景 7：常规有未通过项（12 项中 1 项 fail，rev=3, 11/12）→ blocked=true, needsSync=false, mustPending=1", () => {
    const report = makeReport(makeMustItems(12, { 2: "fail" }));
    const snapshot = makeSnapshot({ rev: 3, mustPassed: 11, mustTotal: 12 });
    const res = evaluateConsolePreflightGate(report, snapshot);

    expect(res.mustAll).toHaveLength(12);
    expect(res.mustOk).toBe(11);
    expect(res.mustPending).toBe(1);
    expect(res.hardFailCount).toBe(1);
    expect(res.warnCount).toBe(0);
    expect(res.isConsistent).toBe(true);
    expect(res.needsSync).toBe(false);
    expect(res.blocked).toBe(true);
    expect(res.canLaunch).toBe(false);
    expect(res.statusKind).toBe("pending_items");
    expect(res.statusLabel).toBe("1 项待办");
  });

  it("补充边界：存在待办且结构异常时标明 isConsistent=false 且严格拦截；熔断/节点宕机必拦截", () => {
    const mismatchWithWarn = makeReport(makeMustItems(11, { 0: "warn" }));
    const resMismatch = evaluateConsolePreflightGate(
      mismatchWithWarn,
      makeSnapshot({ rev: 5, mustPassed: 11, mustTotal: 12 })
    );
    expect(resMismatch.mustPending).toBe(1);
    expect(resMismatch.warnCount).toBe(1);
    expect(resMismatch.isConsistent).toBe(false);
    expect(resMismatch.needsSync).toBe(false);
    expect(resMismatch.blocked).toBe(true);
    expect(resMismatch.canLaunch).toBe(false);
    expect(resMismatch.statusKind).toBe("pending_items");

    const okReport = makeReport(makeMustItems(12));
    const resKill = evaluateConsolePreflightGate(
      okReport,
      makeSnapshot({ rev: 6, mustPassed: 12, mustTotal: 12, killSwitchActive: true })
    );
    expect(resKill.isConsistent).toBe(true);
    expect(resKill.needsSync).toBe(false);
    expect(resKill.blocked).toBe(true);
    expect(resKill.canLaunch).toBe(false);
    expect(resKill.statusKind).toBe("kill_switch");

    const resNodeDown = evaluateConsolePreflightGate(
      okReport,
      makeSnapshot({ rev: 6, mustPassed: 12, mustTotal: 12, nodeDown: true })
    );
    expect(resNodeDown.blocked).toBe(true);
    expect(resNodeDown.canLaunch).toBe(false);
    expect(resNodeDown.statusKind).toBe("node_down");
  });
});

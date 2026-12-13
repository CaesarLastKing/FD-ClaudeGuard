import type { GuardSnapshot, PreflightItem, PreflightReport } from "@/types/guard";

/** 控制台守护状态胶囊语义枚举 */
export type ConsoleGateStatusKind =
  | "kill_switch"
  | "node_down"
  | "pending_items"
  | "needs_sync"
  | "node_drift"
  | "ok";

/** 控制台预检门禁评估结果 */
export interface ConsolePreflightGate {
  mustAll: PreflightItem[];
  mustOk: number;
  mustPending: number;
  hardFailCount: number;
  warnCount: number;
  isConsistent: boolean;
  needsSync: boolean;
  blocked: boolean;
  canLaunch: boolean;
  statusKind: ConsoleGateStatusKind;
  statusLabel: string;
}

/** 校验必检条目集合与后端快照之间的数据结构及计数自洽性 */
function checkMustSetConsistency(
  mustAll: PreflightItem[],
  mustPending: number,
  snapshot: GuardSnapshot
): boolean {
  if (mustAll.length === 0) return false;

  const uniqueIds = new Set<string>();
  for (const item of mustAll) {
    const trimmedId = item.id.trim();
    if (!trimmedId) return false;
    uniqueIds.add(trimmedId);
  }
  if (uniqueIds.size !== mustAll.length) return false;

  // 后端已提交有效快照 rev 时，校验明细总数及全绿时的快照通过数对齐
  if (typeof snapshot.rev === "number" && snapshot.rev > 0) {
    if (snapshot.mustTotal <= 0 || mustAll.length !== snapshot.mustTotal) {
      return false;
    }
    if (mustPending === 0 && snapshot.mustPassed !== snapshot.mustTotal) {
      return false;
    }
  }
  return true;
}

/** 推导控制台守护状态胶囊的语义类型与文案 */
function resolveGateStatus(
  snapshot: GuardSnapshot,
  mustPending: number,
  needsSync: boolean
): { statusKind: ConsoleGateStatusKind; statusLabel: string } {
  if (snapshot.killSwitchActive) {
    return { statusKind: "kill_switch", statusLabel: "已自动熔断" };
  }
  if (snapshot.nodeDown) {
    return { statusKind: "node_down", statusLabel: "节点不可用" };
  }
  if (mustPending > 0) {
    return { statusKind: "pending_items", statusLabel: `${mustPending} 项待办` };
  }
  if (needsSync) {
    return { statusKind: "needs_sync", statusLabel: "待同步实测" };
  }
  if (snapshot.nodeDriftWarn) {
    return { statusKind: "node_drift", statusLabel: "出口漂移预警" };
  }
  return { statusKind: "ok", statusLabel: "守护正常" };
}

/**
 * 评估控制台预检门禁状态（纯函数，不硬编码必检条目总数）
 * @param preflight 前端预检明细报告
 * @param snapshot 后端当前守护状态快照
 * @returns 门禁拦截结论、自洽标识、待同步标识与状态语义
 */
export function evaluateConsolePreflightGate(
  preflight: PreflightReport,
  snapshot: GuardSnapshot
): ConsolePreflightGate {
  const mustAll = preflight.items.filter((x) => x.part === "must");
  const mustOk = mustAll.filter((x) => x.status === "ok").length;
  const mustPending = mustAll.length - mustOk;
  const hardFailCount = mustAll.filter((x) => x.status === "fail").length;
  const warnCount = mustAll.filter((x) => x.status === "warn").length;

  const isConsistent = checkMustSetConsistency(mustAll, mustPending, snapshot);
  // 明细全通过但数据不自洽时进入待同步态；任一异常或待办均强制拦截启动
  const needsSync = !isConsistent && mustPending === 0;
  const blocked =
    mustPending > 0 || !isConsistent || snapshot.killSwitchActive || snapshot.nodeDown;
  const canLaunch = !blocked;
  const { statusKind, statusLabel } = resolveGateStatus(snapshot, mustPending, needsSync);

  return {
    mustAll,
    mustOk,
    mustPending,
    hardFailCount,
    warnCount,
    isConsistent,
    needsSync,
    blocked,
    canLaunch,
    statusKind,
    statusLabel,
  };
}

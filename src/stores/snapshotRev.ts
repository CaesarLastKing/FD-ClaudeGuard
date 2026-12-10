import type { GuardSnapshot } from "@/types/guard";

/**
 * 基于后端单调递增版本号 `GuardSnapshot.rev` 的防倒灌判定：
 * - 当当前已应用快照具有正数 `rev`（`curRev > 0`），且新到达快照的 `rev < curRev` 时，
 *   判定为乱序旧事件或滞后 `getSnapshot()` 响应，严格丢弃（返回 false）；
 * - 当 `incomingRev >= curRev`（含冷启动未分配 `rev` 的 `0 === 0` 兼容态与过渡期未迁移写入点的同 `rev` 更新）时允许应用。
 */
export function shouldApplySnapshotByRev(
  current: GuardSnapshot,
  incoming: GuardSnapshot
): boolean {
  const curRev = typeof current.rev === "number" && Number.isFinite(current.rev) ? current.rev : 0;
  const inRev = typeof incoming.rev === "number" && Number.isFinite(incoming.rev) ? incoming.rev : 0;
  if (curRev > 0 && inRev < curRev) {
    return false;
  }
  return true;
}

/** 根据单调 `rev` 返回应保留的快照（旧事件丢弃并原样保留 `current`） */
export function resolveNextSnapshotByRev(
  current: GuardSnapshot,
  incoming: GuardSnapshot
): GuardSnapshot {
  return shouldApplySnapshotByRev(current, incoming) ? incoming : current;
}

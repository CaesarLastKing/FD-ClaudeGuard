import type { GuardSnapshot } from "@/types/guard";

/**
 * 并发已读状态乐观追踪器（单一原语，同时服务日志已读与流量已读）。
 *
 * 当并发发起请求 A(["a"]) 与请求 B(["b"])，B 先成功而 A 后失败时，
 * 精准保留 B 并精准移除 A，避免整表回滚或因 seq 过期漏回滚导致的脏数据。
 */
export interface AckBeginResult {
  seq: number;
  uniq: string[];
  nextAckedIds: string[];
}

export class AckConcurrencyTracker {
  private nextSeq = 0;
  private readonly inFlightAdds = new Map<number, Set<string>>();
  private readonly confirmedIds = new Set<string>();

  /** 读取当前最新请求代际序号（供 bootstrap 判断初始化期间是否发生过已读操作） */
  getSeq(): number {
    return this.nextSeq;
  }

  /** 发起一次乐观已读请求，返回分配的序号、去重 ID 列表与合并后的乐观数组 */
  begin(ids: string[], currentAckedIds: string[]): AckBeginResult {
    const uniq = Array.from(new Set(ids.filter(Boolean)));
    const currentSet = new Set(currentAckedIds);
    if (this.inFlightAdds.size === 0) {
      this.confirmedIds.clear();
    } else {
      for (const id of this.confirmedIds) {
        if (!currentSet.has(id)) this.confirmedIds.delete(id);
      }
    }
    const otherInFlight = this.collectInFlightUnion();
    const tracked = new Set<string>();
    for (const id of uniq) {
      if (!currentSet.has(id) || otherInFlight.has(id)) tracked.add(id);
    }
    const seq = ++this.nextSeq;
    this.inFlightAdds.set(seq, tracked);
    const nextAckedIds =
      uniq.length === 0 ? currentAckedIds : Array.from(new Set([...currentAckedIds, ...uniq]));
    return { seq, uniq, nextAckedIds };
  }

  /** 请求成功：确认本次追踪 ID 并释放在途槽位 */
  confirm(seq: number): void {
    const tracked = this.inFlightAdds.get(seq);
    this.inFlightAdds.delete(seq);
    if (tracked && this.inFlightAdds.size > 0) {
      for (const id of tracked) this.confirmedIds.add(id);
    } else if (this.inFlightAdds.size === 0) {
      this.confirmedIds.clear();
    }
  }

  /** 请求失败：精准只移除本次新增、且未在其他请求中确认、且不在其他在途请求中的 ID */
  rollback(seq: number, currentAckedIds: string[]): string[] {
    const tracked = this.inFlightAdds.get(seq);
    this.inFlightAdds.delete(seq);
    if (!tracked || tracked.size === 0) {
      if (this.inFlightAdds.size === 0) this.confirmedIds.clear();
      return currentAckedIds;
    }
    const stillInFlight = this.collectInFlightUnion();
    const toRemove = new Set<string>();
    for (const id of tracked) {
      if (!this.confirmedIds.has(id) && !stillInFlight.has(id)) toRemove.add(id);
    }
    if (this.inFlightAdds.size === 0) this.confirmedIds.clear();
    return toRemove.size === 0 ? currentAckedIds : currentAckedIds.filter((id) => !toRemove.has(id));
  }

  private collectInFlightUnion(): Set<string> {
    const union = new Set<string>();
    for (const set of this.inFlightAdds.values()) {
      for (const id of set) union.add(id);
    }
    return union;
  }
}

/** 计算 ackAllLogIds 乐观阶段的未读计数快照（excludeCritical=true 时绝不误清高危计数） */
export function applyOptimisticAckAllSnapshot(
  snap: GuardSnapshot,
  excludeCritical: boolean
): GuardSnapshot {
  if (excludeCritical) {
    const keepCrit = snap.unreadLogCritical ?? 0;
    return { ...snap, unreadLogWarnings: 0, unreadLogAnomalies: keepCrit };
  }
  return { ...snap, unreadLogAnomalies: 0, unreadLogCritical: 0, unreadLogWarnings: 0 };
}

/** 失败且 rev 未推进时，恢复 ackAllLogIds 修改前的未读计数 */
export function restoreAckAllSnapshotIfSameRev(
  current: GuardSnapshot,
  prev: GuardSnapshot,
  prevRev: number
): GuardSnapshot {
  if ((current.rev ?? 0) !== prevRev) return current;
  return {
    ...current,
    unreadLogAnomalies: prev.unreadLogAnomalies,
    unreadLogCritical: prev.unreadLogCritical,
    unreadLogWarnings: prev.unreadLogWarnings,
  };
}

/**
 * 更新检查在途协调器：
 * - 手动检查在途时复用同一 Promise 防重复点击；
 * - 静默检查在途时若用户手动触发，允许穿透发起 force=true 刷新并接管代际序号，
 *   确保旧静默响应晚到时不覆盖新结果，且不误清 loading 态。
 */
export class UpdateCheckCoordinator<T> {
  private inFlight: Promise<T | null> | null = null;
  private inFlightSilent = false;
  private seq = 0;

  /** 推进代际序号并清空在途引用（如开始安装更新时，阻止旧检查结果晚到回写覆盖） */
  invalidate(): void {
    this.seq += 1;
    this.inFlight = null;
    this.inFlightSilent = false;
  }

  run(
    silent: boolean,
    isExternalChecking: boolean,
    fallback: () => T | null,
    execute: (isLatest: () => boolean) => Promise<T | null>,
    onSettledLatest: () => void
  ): Promise<T | null> {
    if (this.inFlight) {
      if (!this.inFlightSilent || silent) return this.inFlight;
    } else if (silent && isExternalChecking) {
      return Promise.resolve(fallback());
    }
    const curSeq = ++this.seq;
    const isLatest = () => curSeq === this.seq;
    const promise = execute(isLatest).finally(() => {
      if (curSeq === this.seq) {
        this.inFlight = null;
        this.inFlightSilent = false;
        onSettledLatest();
      }
    });
    this.inFlight = promise;
    this.inFlightSilent = silent;
    return promise;
  }
}

/**
 * Toast 自动关闭定时器注册表：支持手动关闭或挤压淘汰时及时 clearTimeout，彻底避免定时器泄漏。
 */
export class ToastTimerRegistry {
  private readonly timers = new Map<string, ReturnType<typeof setTimeout>>();

  clear(id: string): void {
    const tm = this.timers.get(id);
    if (tm) {
      clearTimeout(tm);
      this.timers.delete(id);
    }
  }

  clearMany(ids: readonly string[]): void {
    for (const id of ids) this.clear(id);
  }

  schedule(id: string, durationMs: number, onExpire: () => void): void {
    this.clear(id);
    const timer = setTimeout(() => {
      this.timers.delete(id);
      onExpire();
    }, durationMs);
    this.timers.set(id, timer);
  }
}

import type { GuardSnapshot, RiskModalState } from "@/types/guard";

export interface ClaudeProcBreakdownInfo {
  total: number;
  orcaCli: number;
  desktop: number;
  standaloneCli: number;
  hasOrca: boolean;
  /** 如 "Orca ×1 · 桌面 ×1" 或 "1 进程运行中" */
  compactSummary: string;
}

/** 构造 Orca 场景下清退 Claude 进程并开启防复活盯防的护航确认弹窗载荷 */
export function buildOrcaKillHoldModal(
  info: ClaudeProcBreakdownInfo,
  holdSecs: number,
  onConfirm: () => Promise<void> | void
): Omit<RiskModalState, "open"> {
  return {
    tone: "warn",
    badge: "清退与防复活",
    title: `清退 Claude 进程并开启 ${holdSecs}s 防复活盯防？`,
    subtitle: "检测到 Orca 托管的 Claude CLI 正在运行，仅精准终止 Claude 子进程",
    rows: [
      { label: "受影响进程", value: info.compactSummary },
      { label: "Orca 主窗口", value: "保留运行（不影响 Orca 及其他模型会话）", tone: "ok" },
      { label: "防竞态提醒", value: "切换节点恢复绿灯前，请暂停在 Orca Claude 标签页发送消息" },
    ],
    primaryLabel: `确认清退并盯防 ${holdSecs}s`,
    onPrimary: onConfirm,
  };
}

/** 计算侧栏 Claude 进程状态卡的标题提示与副行文案（抽离以保持 Sidebar 体积低于基线） */
export function resolveSidebarProcCopy(params: {
  holdActive: boolean;
  ksLinkedHold: boolean;
  holdBlocked: number;
  bgClaudeProcs: number;
  hasOrca: boolean;
}): { title: string; subtitle: string } {
  const { holdActive, ksLinkedHold, holdBlocked, bgClaudeProcs, hasOrca } = params;
  if (holdActive) {
    const title = ksLinkedHold
      ? holdBlocked > 0
        ? `防火墙已封锁 · 已拦截 ${holdBlocked} 次复活`
        : "随防火墙熔断联动 · 250ms 防复活"
      : holdBlocked > 0
      ? `已拦截 ${holdBlocked} 次 Claude 非安全启动`
      : "250ms 防复活盯防中";
    const subtitle =
      holdBlocked > 0
        ? `防复活生效中 · 已拦截 ${holdBlocked} 次`
        : ksLinkedHold
        ? "随防火墙熔断联动护航中"
        : "250ms 防复活盯防中";
    return { title, subtitle };
  }
  if (bgClaudeProcs > 0) {
    return hasOrca
      ? {
          title: "清退仅终止 Claude 子进程，不关闭 Orca 主窗口",
          subtitle: "清退仅终止 Claude，不关闭 Orca",
        }
      : {
          title: "运行中 · 切代理前建议清退并盯防",
          subtitle: "运行中 · 切代理前建议清退",
        };
  }
  return { title: "已彻底退出，可安全操作", subtitle: "已彻底退出，可安全操作" };
}

/** 从 GuardSnapshot 提取存活 Claude 进程的宿主拆分摘要（无 Orca 时零 Orca 字样） */
export function resolveClaudeProcBreakdown(snapshot: GuardSnapshot): ClaudeProcBreakdownInfo {
  const total = snapshot.bgClaudeProcs ?? 0;
  const orcaCli = snapshot.bgClaudeOrcaProcs ?? 0;
  const desktop = snapshot.bgClaudeDesktopProcs ?? 0;
  const standaloneCli = snapshot.bgClaudeCliProcs ?? 0;
  const hasOrca = orcaCli > 0;
  const parts: string[] = [];
  if (orcaCli > 0) parts.push(`Orca ×${orcaCli}`);
  if (desktop > 0) parts.push(`桌面 ×${desktop}`);
  if (standaloneCli > 0) parts.push(`CLI ×${standaloneCli}`);
  const compactSummary =
    parts.length > 0 ? parts.join(" · ") : `${total} 进程运行中`;
  return { total, orcaCli, desktop, standaloneCli, hasOrca, compactSummary };
}

/** 构造 Claude 进程清退/归零时的宿主拆分计数补丁（afterCount <= 0 或旧分项之和超过新总数时同步清零各宿主计数，防止残留矛盾旧值） */
export function buildClaudeProcCountsPatch(
  latest: GuardSnapshot,
  afterCount: number
): Pick<
  GuardSnapshot,
  "bgClaudeProcs" | "bgClaudeOrcaProcs" | "bgClaudeDesktopProcs" | "bgClaudeCliProcs"
> {
  const prevSum =
    (latest.bgClaudeOrcaProcs ?? 0) +
    (latest.bgClaudeDesktopProcs ?? 0) +
    (latest.bgClaudeCliProcs ?? 0);
  const shouldZeroBreakdown = afterCount <= 0 || prevSum > afterCount;
  return {
    bgClaudeProcs: afterCount,
    bgClaudeOrcaProcs: shouldZeroBreakdown ? 0 : latest.bgClaudeOrcaProcs,
    bgClaudeDesktopProcs: shouldZeroBreakdown ? 0 : latest.bgClaudeDesktopProcs,
    bgClaudeCliProcs: shouldZeroBreakdown ? 0 : latest.bgClaudeCliProcs,
  };
}

/** 侧栏 Claude 进程宿主来源微徽标行（仅在有拆分数据时展示，无 Orca 时绝不出现 Orca 字样） */
export function ClaudeProcHostChips({ snapshot }: { snapshot: GuardSnapshot }) {
  const info = resolveClaudeProcBreakdown(snapshot);
  if (info.total <= 0) return null;
  if (info.orcaCli === 0 && info.desktop === 0 && info.standaloneCli === 0) return null;

  return (
    <div
      data-testid="sidebar-proc-host-chips"
      style={{ display: "flex", flexWrap: "wrap", gap: 4, marginTop: 1 }}
    >
      {info.orcaCli > 0 && (
        <span
          className="conn-surface-tag is-orca"
          title="由 Orca 托管运行的官方 Claude CLI；清退仅终止 Claude 子进程，不会关闭 Orca 主窗口与其他会话。"
        >
          Orca CLI ×{info.orcaCli}
        </span>
      )}
      {info.desktop > 0 && (
        <span
          className="conn-surface-tag"
          title="Claude Desktop 官方桌面客户端进程"
        >
          桌面端 ×{info.desktop}
        </span>
      )}
      {info.standaloneCli > 0 && (
        <span
          className="conn-surface-tag is-cli"
          title="独立终端 / IDE 中运行的 Claude Code CLI 进程"
        >
          独立 CLI ×{info.standaloneCli}
        </span>
      )}
    </div>
  );
}

import { Users } from "lucide-react";
import { formatHistoryTimestamp, type AuditGroupView, type MetricAction } from "@/pages/audit/accountAuditHelpers";
import type {
  AccountAuditReport, AccountHygieneState, LocalAccountAudit, LocalAccountTopology, TopologyEvidenceSummary,
} from "@/types/guard";

export interface BuildHygieneAuditGroupParams {
  report: AccountAuditReport;
  busyKey: string | null;
  isViewingHistory: boolean;
  onOpenCleanModal: () => void;
  onCleanCliWithBackup: () => void;
  onFocusCloudVerify: () => void;
  onOpenLogs?: () => void;
}
export interface HygieneEvidenceDisplay { text: string; hasWarn: boolean; hasHighlightBox: boolean; }
interface HygieneVisualDecision {
  status: "ok" | "warn" | "danger"; statusText: string;
  desktopCls: "ok" | "warn" | "danger"; desktopBoxState: "" | "is-warn" | "is-danger";
  desktopValue: string; desktopBtn: MetricAction;
  defaultSummary: string; defaultAdvice: string;
  allowReverify: boolean; footerAction?: AuditGroupView["footerAction"];
}

const fmtCount = (v: number | null | undefined): string =>
  typeof v === "number" && Number.isFinite(v) ? String(v) : "未知";

/** 存在已通过云端核验的本地 Portal 历史记录且无待复核组织时，返回顶部卡片统一副文案 */
export function formatClearedPortalSubtext(report: AccountAuditReport): string | null {
  const ev = report.topology?.evidenceSummary;
  if (
    ev &&
    ev.clearedPortalOrgs.length > 0 &&
    ev.pendingPortalOrgs.length === 0 &&
    !ev.unattributedPortalPending &&
    ev.riskKind !== "portal_pending"
  ) {
    const hits = ev.portalRawHits > 0 ? ev.portalRawHits : report.local.desktop.portalVerifyHits;
    return `本地历史命中 ${hits} 次（云端核验已通过）`;
  }
  return null;
}

/** 按来源与消解态格式化身份验证（Portal）分项文案 */
export function formatPortalEvidenceText(
  ev: TopologyEvidenceSummary | null | undefined,
  rawPortalHits: number | null | undefined,
): string {
  const rawCount = ev ? ev.portalRawHits : rawPortalHits;
  if (typeof rawCount !== "number" || !Number.isFinite(rawCount)) return "未知";
  if (!ev) return rawCount > 0 ? `${rawCount}（状态未知）` : String(rawCount);

  const pending = ev.pendingPortalOrgs.length;
  const cleared = ev.clearedPortalOrgs.length;
  const latestStr =
    typeof ev.portalLatestAtMs === "number" && Number.isFinite(ev.portalLatestAtMs) && ev.portalLatestAtMs > 0
      ? formatHistoryTimestamp(ev.portalLatestAtMs)
      : "";
  const hasPending =
    pending > 0 || Boolean(ev.unattributedPortalPending) || Boolean(ev.cloudPortalHold) || ev.riskKind === "portal_pending";
  if (hasPending) {
    const t = latestStr ? ` · ${latestStr}` : "";
    const cloudTag = ev.cloudPortalHold ? " · 云端挂起" : "";
    if (cleared > 0) {
      return pending > 0
        ? `${rawCount}（待复核 ${pending} · 已通过 ${cleared}${cloudTag}${t}）`
        : `${rawCount}（待复核 · 已通过 ${cleared}${cloudTag}${t}）`;
    }
    if (rawCount === 0) {
      return ev.cloudPortalHold
        ? `云端挂起（待完成验证${t}）`
        : `待复核${latestStr ? `（${latestStr}）` : ""}`;
    }
    return `${rawCount}（待复核${cloudTag}${t}）`;
  }
  return cleared > 0 ? `${rawCount}（已通过）` : String(rawCount);
}

/** 组装「分项风险证据」只读摘要行，按来源拆分各项证据计数 */
export function formatHygieneEvidenceLine(
  local: LocalAccountAudit,
  topo: LocalAccountTopology | undefined,
  orphanCount: number,
  effectiveRiskKind: string,
): HygieneEvidenceDisplay {
  const ev = topo?.evidenceSummary ?? null;
  const cross404 = fmtCount(ev ? ev.crossOrg404Hits : local.desktop.crossOrg404Hits);
  const logBan = fmtCount(ev ? ev.logBanHits : local.desktop.accountBannedHits);
  const portalText = formatPortalEvidenceText(ev, local.desktop.portalVerifyHits);
  const latchedCount = ev ? ev.latchedExactBanOrgs.length + (ev.unscopedLatchedBan ? 1 : 0) : null;
  const latchedText = latchedCount !== null ? String(latchedCount) : "未知";
  const envResidue = Boolean(ev?.unattributedBanResidue);
  const weakClues =
    ev && typeof ev.weakPersonaClueHits === "number"
      ? ev.weakPersonaClueHits
      : typeof local.desktop.weakPersonaClueHits === "number"
      ? local.desktop.weakPersonaClueHits
      : 0;

  const parts = [`跨组织 404 ${cross404}`, `日志封禁 ${logBan}`, `身份验证 ${portalText}`, `历史封禁缓存 ${latchedText}`];
  if (ev?.cloudConfirmedBan) parts.push("云端实锤封禁 1");
  if (envResidue) parts.push("环境残留 1");
  if (weakClues > 0) parts.push(`弱线索 ${weakClues}`);
  if (orphanCount > 0) parts.push(`${orphanCount} 个旧会话目录`);

  const hasActiveRisk =
    effectiveRiskKind === "confirmed_ban_or_race" ||
    effectiveRiskKind === "portal_pending" ||
    effectiveRiskKind === "env_ban_residue" ||
    Boolean(ev && (ev.crossOrg404Hits > 0 || ev.logBanHits > 0 || ev.latchedExactBanOrgs.length > 0 || ev.unscopedLatchedBan || ev.cloudConfirmedBan || ev.cloudPortalHold || ev.pendingPortalOrgs.length > 0 || ev.unattributedPortalPending || ev.unattributedBanResidue));

  return { text: parts.join(" · "), hasWarn: hasActiveRisk || orphanCount > 0, hasHighlightBox: hasActiveRisk };
}

/** 根据有效证据 riskKind 与 hygieneState 解析徽章、色调、桌面端文案与精准操作引导 */
function resolveHygieneVisualState(args: {
  hygieneState: AccountHygieneState; effectiveRiskKind: string; ev: TopologyEvidenceSummary | null;
  desktopEmpty: boolean; desktopLabel: string; cliLabel: string; orphanCount: number;
  isViewingHistory: boolean; onOpenCleanModal: () => void; onFocusCloudVerify: () => void; onOpenLogs?: () => void;
}): HygieneVisualDecision {
  const { hygieneState, effectiveRiskKind, ev, desktopEmpty, desktopLabel, cliLabel, orphanCount } = args;
  const emptyText =
    orphanCount > 0 ? `已清空登录态（Claude-Data 尚留 ${orphanCount} 个旧会话目录）` : "已清空（无登录态与组织残留）";

  if (effectiveRiskKind === "confirmed_ban_or_race") {
    return {
      status: "danger", statusText: "高危污染", desktopCls: "danger", desktopBoxState: "is-danger",
      desktopValue: desktopEmpty ? emptyText : desktopLabel,
      desktopBtn: { label: "分项清理（桌面+CLI可选）→", primary: true, onClick: args.onOpenCleanModal },
      defaultSummary: `检出实锤封禁或跨组织竞态风险（桌面端：${desktopLabel} · CLI：${cliLabel}），建议分项备份清理。`,
      defaultAdvice: "打开「分项清理」可按桌面端与 CLI 分别勾选并先自动备份再清除污染残留；清理前可结合分项证据核对来源。",
      allowReverify: !args.isViewingHistory && Boolean(ev && (ev.pendingPortalOrgs.length > 0 || ev.unattributedPortalPending)),
    };
  }
  if (effectiveRiskKind === "portal_pending") {
    const isCloudOnlyHold = Boolean(ev?.cloudPortalHold && ev.portalRawHits === 0);
    return {
      status: "warn", statusText: "待身份复核", desktopCls: "warn", desktopBoxState: "is-warn",
      desktopValue: desktopEmpty
        ? emptyText
        : isCloudOnlyHold
        ? `${desktopLabel}（云端核验触发 Portal 挂起，本地日志无拦截）`
        : `${desktopLabel}（存在待复核身份验证，建议先核验云端）`,
      desktopBtn: args.isViewingHistory
        ? { label: "打开分项清理清单 →", primary: false, onClick: args.onOpenCleanModal }
        : { label: "复核云端状态（核验 sk）→", primary: true, onClick: args.onFocusCloudVerify },
      defaultSummary: isCloudOnlyHold
        ? `云端核验触发 Portal 挂起（桌面端：${desktopLabel}，本地日志无拦截），请完成官方验证后再复核云端。`
        : `本机存在待复核的身份验证记录（桌面端：${desktopLabel}），请先复核云端状态，勿盲目清理双端。`,
      defaultAdvice: isCloudOnlyHold
        ? "云端核验触发 Portal 挂起不等于实锤封禁：请先完成官方身份验证后再点击「复核云端状态」；若确认弃用旧号，再打开分项清理清单。"
        : "身份验证待复核不等于实锤封禁：请先点击「复核云端状态」通过 sk 确认最新云端结论；若确认弃用旧号，再打开分项清理清单。",
      allowReverify: false,
      footerAction: args.isViewingHistory ? undefined : { label: "打开分项清理清单 →", onClick: args.onOpenCleanModal },
    };
  }
  if (effectiveRiskKind === "env_ban_residue") {
    return {
      status: "warn", statusText: "环境残留提醒", desktopCls: "warn", desktopBoxState: "is-warn",
      desktopValue: desktopEmpty ? emptyText : `${desktopLabel}（检出无归属环境残留，未归属当前号）`,
      desktopBtn: { label: "查看/分项清理残留 →", primary: false, onClick: args.onOpenCleanModal },
      defaultSummary: `本机检出无归属环境封禁残留，未将当前号（${desktopLabel}）判定为封禁号，建议排查日志与缓存来源。`,
      defaultAdvice: "无归属封禁残留可能来自历史旧日志或旧缓存，请先核查日志与缓存来源，或对当前号做一次云端核验刷新状态后再决定是否清理。",
      allowReverify: !args.isViewingHistory,
      footerAction: args.onOpenLogs ? { label: "查看本地日志来源 →", onClick: args.onOpenLogs } : undefined,
    };
  }

  const isCrossMix = hygieneState === "cross_surface_mix";
  const isCliStale = hygieneState === "single_surface_stale_or_polluted";
  const statusText = isCrossMix ? "跨端混登" : isCliStale ? "CLI 残留预警"
    : hygieneState === "clean_empty" ? "双端已空" : hygieneState === "clean_synced_single" ? "双端一致" : "单端纯净";
  return {
    status: isCrossMix || isCliStale ? "warn" : "ok", statusText,
    desktopCls: isCrossMix ? "warn" : "ok", desktopBoxState: isCrossMix ? "is-warn" : "",
    desktopValue: desktopEmpty ? emptyText : isCrossMix ? desktopLabel : `${desktopLabel}（单端纯净）`,
    desktopBtn: { label: isCrossMix ? "分项清理（桌面+CLI可选）→" : "打开分项清理清单 →", primary: isCrossMix, onClick: args.onOpenCleanModal },
    defaultSummary: isCrossMix || isCliStale
      ? `桌面端 [${desktopLabel}] 与 CLI [${cliLabel}] 存在账号差异或残留。`
      : `本机单端纯净（桌面端：${desktopLabel} · CLI：${cliLabel}）。`,
    defaultAdvice: "打开「分项清理」默认同时勾选桌面端与 CLI 登录态并展示各自脱敏账号，取消勾选即可保留指定端；只要存在 CLI 旧号/备份，随时可点击右侧按钮一键先备份再彻底清除。",
    allowReverify: false,
  };
}

/** 组装账户审计第 4 项「单号与设备纯净（g-mix）」分组视图 */
export function buildHygieneAuditGroup(params: BuildHygieneAuditGroupParams): AuditGroupView {
  const { report: cur, busyKey, isViewingHistory, onOpenCleanModal, onCleanCliWithBackup, onFocusCloudVerify, onOpenLogs } = params;
  const local = cur.local;
  const cliOrg = local.claudeJson.orgUuidPrefix8;
  const desktopOrgs = local.desktop.orgIdPrefixes;
  const detectedList = cur.detectedAccounts ?? [];
  const lookupOrg = (org: string) =>
    detectedList.find((d) => d.orgPrefix8.toLowerCase() === org.toLowerCase())?.displayLabel ?? `org ${org}`;

  const topo = cur.topology;
  const ev = topo?.evidenceSummary ?? null;
  const hygieneState: AccountHygieneState = topo?.hygieneState ?? (
    local.desktop.accountBannedHits > 0 || local.desktop.crossOrg404Hits > 0 ? "high_risk_ban_contamination"
      : local.crossClientOrgMismatch || desktopOrgs.length > 1 ? "cross_surface_mix"
      : desktopOrgs.length === 0 && !cliOrg ? "clean_empty"
      : desktopOrgs.length > 0 && cliOrg ? "clean_synced_single" : "single_surface_clean"
  );
  const effectiveRiskKind = ev?.riskKind ?? (
    hygieneState === "high_risk_ban_contamination" ? "confirmed_ban_or_race"
      : hygieneState === "cross_surface_mix" || hygieneState === "single_surface_stale_or_polluted" ? "mix_or_stale" : "none"
  );

  const cliLabel = topo?.cliAccount ?? (cliOrg ? lookupOrg(cliOrg) : "未登录");
  const desktopLabel =
    topo && topo.desktopAccounts.length > 0
      ? topo.desktopAccounts.join(" / ")
      : desktopOrgs.length > 0
      ? desktopOrgs.map(lookupOrg).join(" / ")
      : "桌面端已清空（无登录态）";
  const orphanCount = topo?.sessionDirOrphans.length ?? local.desktop.sessionDirOrgPrefixes?.length ?? 0;
  const evidenceLine = formatHygieneEvidenceLine(local, topo, orphanCount, effectiveRiskKind);
  const visual = resolveHygieneVisualState({
    hygieneState, effectiveRiskKind, ev, desktopEmpty: desktopOrgs.length === 0,
    desktopLabel, cliLabel, orphanCount, isViewingHistory, onOpenCleanModal, onFocusCloudVerify, onOpenLogs,
  });

  const backupSummary =
    local.hygiene.backupAccounts.length > 0
      ? local.hygiene.backupAccounts
          .map((b) => `${b.backupCount} 份备份：${b.emailMasked ?? b.orgPrefix}${b.planLabel ? ` (${b.planLabel})` : ""}`)
          .join(" · ")
      : "0 份历史旧备份";
  const cliHasCleanupTarget =
    topo?.hasCliCleanupTarget ??
    (local.hygiene.backupFileCount > 0 || local.credentials.exists || Boolean(cliOrg) || Boolean(local.claudeJson.cachedUsage));
  const cliReasonsText = topo && topo.cliStaleReasons.length > 0 ? `（${topo.cliStaleReasons.join("；")}）` : "";
  const isCrossMix = hygieneState === "cross_surface_mix";
  const isCliStale = hygieneState === "single_surface_stale_or_polluted";
  const hasCliWarn =
    isCliStale || isCrossMix || (local.crossClientOrgMismatch && hygieneState !== "clean_synced_single") || (topo?.cliStaleReasons.length ?? 0) > 0 || local.hygiene.backupAccounts.length > 1;

  return {
    part: "tool", id: "g-mix", icon: <Users size={15} strokeWidth={1.45} />,
    prefix: "官方红线", prefixCls: "redline", title: "单号与设备纯净",
    status: visual.status, statusText: visual.statusText, summary: topo?.headline ?? visual.defaultSummary,
    readonlyMetrics: [
      { k: "本机设备指纹（换号前后对照）", v: `machineID ${local.claudeJson.machineIdPrefix8 ?? "—"} · userID ${local.claudeJson.userIdPrefix8 ?? "—"}` },
      { k: "分项风险证据（按来源拆分）", v: evidenceLine.text, cls: evidenceLine.hasWarn ? "warn" : "", boxState: evidenceLine.hasHighlightBox ? "is-warn" : "" },
    ],
    cols: 2,
    metrics: [
      { k: "桌面端登录态（Cookies / 日志）", v: visual.desktopValue, cls: visual.desktopCls, boxState: visual.desktopBoxState, btn: visual.desktopBtn },
      {
        k: "CLI 账号态、失效凭据与历史备份",
        v: cliHasCleanupTarget ? `${cliLabel}${cliReasonsText} · ${backupSummary}` : "CLI 已彻底清空（0 登录态 · 0 历史备份）",
        cls: hasCliWarn ? "warn" : "ok", boxState: hasCliWarn ? "is-warn" : "",
        btn: cliHasCleanupTarget
          ? {
              label: busyKey === "clean_cli" ? "备份清理中..." : isCliStale || ev?.actionHint === "clean_cli" ? "立即清理 CLI 残留与备份" : "清理 CLI 凭据与备份",
              primary: isCliStale || ev?.actionHint === "clean_cli" || local.hygiene.backupAccounts.length > 1,
              disabled: false, busy: busyKey === "clean_cli", onClick: onCleanCliWithBackup,
            }
          : { label: "CLI 已纯净", primary: false, disabled: true },
      },
    ],
    advice: topo?.detail ?? visual.defaultAdvice,
    allowReverify: visual.allowReverify,
    footerAction: visual.footerAction,
  };
}

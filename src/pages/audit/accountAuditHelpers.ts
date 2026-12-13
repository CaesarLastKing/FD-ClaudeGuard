import type { ReactNode } from "react";
import { resolveAgeHours } from "@/lib/protocol";
import type { AccountAuditReport } from "@/types/guard";

export function formatHistoryTimestamp(ms: number): string {
  if (!ms || Number.isNaN(ms)) return "未知时间";
  const d = new Date(ms);
  const pad = (n: number) => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(
    d.getHours()
  )}:${pad(d.getMinutes())}`;
}

export function isKycPendingOrBlocked(status?: string | null): boolean {
  if (!status) return false;
  const s = status.trim().toLowerCase();
  if (!s) return false;
  return s !== "verified" && s !== "approved" && s !== "not_required";
}

export function formatKycPendingDetail(status: string): string {
  const s = status.trim().toLowerCase();
  if (s === "expired") {
    return "实名验证已过期（待重新完成 KYC · 未通过前属高敏态）";
  }
  if (s === "failed" || s === "declined" || s === "rejected") {
    return `实名验证未通过 (${status}) · 风险偏高，请核实官方提示`;
  }
  return `待完成 Persona 实名验证 (${status}) · 未通过前属高敏态`;
}

export function extractSkFromInput(raw: string): string | null {
  if (!raw) return null;
  const m = raw.match(/sk-ant-sid[0-9a-zA-Z_-]{16,}/);
  return m ? m[0] : null;
}

export interface MetricAction {
  label: string;
  primary?: boolean;
  disabled?: boolean;
  busy?: boolean;
  onClick?: () => void;
}

export interface MetricCell {
  k: string;
  v: string;
  cls: "ok" | "warn" | "danger";
  boxState?: "" | "is-warn" | "is-danger";
  /** 工具无法自动检测时贴克制中性灰「无法自动检测」标签 */
  manual?: boolean;
  btn?: MetricAction;
}

export interface ReadonlyCell {
  k: string;
  v: string;
  cls?: "" | "warn";
  boxState?: "" | "is-warn";
}

export interface AuditGroupView {
  part: "user" | "tool";
  id: string;
  icon: ReactNode;
  prefix: string;
  prefixCls: "redline" | "warn-exp" | "privacy-low";
  title: string;
  status: "ok" | "pending" | "warn" | "danger";
  statusText: string;
  summary: string;
  isSkPanel?: boolean;
  readonlyMetrics?: ReadonlyCell[];
  cols?: 1 | 2 | 3;
  metrics?: MetricCell[];
  advice?: string;
  allowReverify?: boolean;
  /** 展开区右下角简洁跳转按钮（如「查看宝典详解 →」「前往控制台 →」） */
  footerAction?: {
    label: string;
    testId?: string;
    onClick: () => void;
  };
}

export function formatBytesReadable(bytes: number): string {
  if (bytes >= 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
  if (bytes >= 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${bytes} B`;
}

export function scoreColorCss(colorToken: string): { pillCls: string; barColor: string } {
  switch (colorToken) {
    case "red":
      return { pillCls: "s-crit", barColor: "var(--bad-dot)" };
    case "orange":
      return { pillCls: "s-mid", barColor: "var(--warning-dot)" };
    case "amber":
      return { pillCls: "s-watch", barColor: "var(--warning-dot)" };
    default:
      return { pillCls: "s-safe", barColor: "var(--ok-dot)" };
  }
}

/** 唯一前端单号隔离回退真源：严格对齐后端 `allow_cli_ages` 白名单（含无 UUID 封号 bound_org 回退） */
export function canFallbackCliAges(r: AccountAuditReport): boolean {
  const src = r.primarySource;
  if (src !== "cli" && src !== "cli_stale" && src !== "cli_and_desktop") {
    return false;
  }
  if (!r.cloudVerified) return true;
  const cliOrg = r.local.claudeJson.orgUuidPrefix8?.trim().toLowerCase();
  const cloudOrg = (r.cloudSnapshot?.orgIdPrefix8 ?? r.orgIdPrefix8)?.trim().toLowerCase();
  return Boolean(cliOrg && cloudOrg && cliOrg === cloudOrg);
}

/**
 * 实时视图挂机时钟推进（R2-FE-P1-2 严格主源锁定）：
 * - 当后端聚合字段 `explicitHours != null` 时，**只基于后端真源做线性时钟推进**，绝不用次级 `iso` 反向覆写后端聚合值（守住 `inferred_sub_pair` 覆盖与 `cli > cloud` 锁源）；
 * - 仅当 `explicitHours == null`（兼容旧历史快照）时，才回退解析 `iso`。
 */
export function resolveLiveAgeHours(
  explicitHours: number | null | undefined,
  iso: string | null | undefined,
  auditedAtMs: number,
  nowMs: number,
  isHistory: boolean,
): number | null {
  if (typeof explicitHours === "number" && Number.isFinite(explicitHours) && explicitHours >= 0) {
    const base = Math.floor(explicitHours);
    if (!isHistory && auditedAtMs > 0 && nowMs > auditedAtMs) {
      const extraHours = Math.floor((nowMs - auditedAtMs) / 3_600_000);
      return base + Math.max(0, extraHours);
    }
    return base;
  }
  return resolveAgeHours(null, iso, nowMs);
}

export function clampPct(pct: number | null | undefined): number {
  if (typeof pct !== "number" || !Number.isFinite(pct)) return 0;
  return Math.max(0, Math.min(100, pct));
}

/** PROBE-01 + R2-P1-14 + Zone-B P1-2：纯 sessionKey 原样传递；若粘贴了 Copy as cURL，保留 Sec-Ch-Ua* RFC 8941 结构化双引号并以单引号安全包裹最小白名单头与伴生 Cookie 传入 IPC */
export function buildMinimalProbePayload(raw: string, sk: string): string {
  const trimmed = raw.trim();
  if (!/curl\s|-H\s|--header|-b\s|--cookie/i.test(trimmed)) {
    return sk;
  }
  const norm = trimmed
    .replace(/\^\\"/g, '\\"')
    .replace(/\^"/g, '\\"')
    .replace(/\^%/g, "%")
    .replace(/\^&/g, "&");
  const safeHeaders: string[] = [];
  const rawCookies: string[] = [];
  const headerRe = /(?:-H|--header)\s+(?:'([^'\r\n]+)'|"((?:\\.|[^"\\\r\n])+)")/gi;
  let hm: RegExpExecArray | null;
  while ((hm = headerRe.exec(norm)) !== null) {
    const rawLine = (hm[1] ?? hm[2] ?? "").replace(/\\"/g, '"');
    const idx = rawLine.indexOf(":");
    if (idx <= 0) continue;
    const k = rawLine.slice(0, idx).trim().toLowerCase();
    const v = rawLine
      .slice(idx + 1)
      .trim()
      .replace(/[\r\n']/g, "");
    if (!v) continue;
    if (
      k === "user-agent" ||
      k === "sec-ch-ua" ||
      k === "sec-ch-ua-mobile" ||
      k === "sec-ch-ua-platform" ||
      k === "accept-language"
    ) {
      safeHeaders.push(`-H '${k}: ${v.slice(0, 240)}'`);
    } else if (k === "cookie") {
      rawCookies.push(v);
    }
  }
  const cookieRe = /(?:-b|--cookie)\s+(?:'([^'\r\n]+)'|"((?:\\.|[^"\\\r\n])+)")/gi;
  let cm: RegExpExecArray | null;
  while ((cm = cookieRe.exec(norm)) !== null) {
    const cStr = cm[1] ?? cm[2] ?? "";
    if (cStr) rawCookies.push(cStr);
  }
  const allowedCookies = new Set([
    "cf_clearance",
    "__cf_bm",
    "_cfuvid",
    "anthropic-device-id",
    "ant-did",
    "lastactiveorg",
    "activitysessionid",
  ]);
  const keptCookies: string[] = [`sessionKey=${sk}`];
  for (const blob of rawCookies) {
    for (const part of blob.split(";")) {
      const eq = part.indexOf("=");
      if (eq <= 0) continue;
      const ck = part.slice(0, eq).trim();
      const cv = part.slice(eq + 1).trim();
      if (cv && cv.length <= 2048 && !/[\r\n"';\\]/.test(cv) && allowedCookies.has(ck.toLowerCase())) {
        keptCookies.push(`${ck}=${cv}`);
      }
    }
  }
  if (safeHeaders.length === 0 && keptCookies.length <= 1) {
    return sk;
  }
  return `curl "https://claude.ai/api/organizations" ${safeHeaders.join(" ")} -b "${keptCookies.join("; ")}"`;
}

export interface LogUnreadVisual {
  level: "danger" | "warn" | "none";
  badgeCount: number;
  dotClass: string;
  chipClass: string;
  segHintClass: string;
  cardToneClass: string;
  ackBtnClass: string;
  leftBadgeText: string;
  leftCtaText: string;
  leftCtaColor: string;
}

/**
 * 统一解析「账户审计 → 实时日志」三处入口（顶部日志 Tab、左下日志监控卡、列表全部标为已读按钮）的黄/红/静默三态视觉语义
 */
export function resolveLogUnreadVisual(
  unreadTotal: number,
  unreadCritical: number
): LogUnreadVisual {
  const safeCritical = Math.max(0, Number.isFinite(unreadCritical) ? unreadCritical : 0);
  const safeTotal = Math.max(0, Number.isFinite(unreadTotal) ? unreadTotal : 0, safeCritical);
  if (safeCritical > 0) {
    return {
      level: "danger",
      badgeCount: safeTotal,
      dotClass: "guard-dot danger",
      chipClass: "guard-chip guard-chip-fail",
      segHintClass: "has-danger-hint",
      cardToneClass: "is-danger-card",
      ackBtnClass: "guard-btn guard-btn-danger-soft guard-btn-sm tabular",
      leftBadgeText:
        safeTotal > safeCritical
          ? `${safeCritical} 高危 · ${safeTotal} 未读`
          : `${safeCritical} 高危未读`,
      leftCtaText: "查看高危日志并清除标记 →",
      leftCtaColor: "var(--bad-fg)",
    };
  }
  if (safeTotal > 0) {
    return {
      level: "warn",
      badgeCount: safeTotal,
      dotClass: "guard-dot warn",
      chipClass: "guard-chip guard-chip-warn",
      segHintClass: "has-warn-hint",
      cardToneClass: "is-warn-card",
      ackBtnClass: "guard-btn guard-btn-warn-soft guard-btn-sm tabular",
      leftBadgeText: `${safeTotal} 未读`,
      leftCtaText: "查看预警日志并清除标记 →",
      leftCtaColor: "var(--warning-fg)",
    };
  }
  return {
    level: "none",
    badgeCount: 0,
    dotClass: "guard-dot",
    chipClass: "guard-chip guard-chip-neutral",
    segHintClass: "",
    cardToneClass: "",
    ackBtnClass: "guard-btn guard-btn-flat guard-btn-sm tabular",
    leftBadgeText: "0 未读",
    leftCtaText: "进入日志流 →",
    leftCtaColor: "var(--primary)",
  };
}

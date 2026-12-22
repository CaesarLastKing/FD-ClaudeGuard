import { asSafeStr } from "@/lib/protocol";
import type { NodeItem } from "@/types/guard";

const AGY_BLOCKED_CC_SET = new Set(["CN", "HK", "MO", "RU", "BY", "KP", "IR", "SY", "CU"]);

function extractSplitTargetCc(detail?: string): string {
  const raw = asSafeStr(detail).trim();
  if (!raw) return "";
  const m =
    raw.match(/出口\(([A-Z]{2})\)/) ||
    raw.match(/IPv6\(([A-Z]{2})\)/) ||
    raw.match(/禁区\s*([A-Z]{2})/);
  return m?.[1] || "";
}

/** 解析 AGY 跨区分流与限区状态（优先信任后端结构化 agySplitCrossRegion，旧快照回退国码比对） */
export function resolveAgySplitInfo(n: NodeItem): { agyCc: string; isSplit: boolean; isBlocked: boolean } {
  const agyCc = asSafeStr(n.agyCountryCode).trim().toUpperCase();
  const regCc = asSafeStr(n.regionCode).trim().toUpperCase();
  const validAgy = /^[A-Z]{2}$/.test(agyCc) && agyCc !== "GL";
  const validReg = /^[A-Z]{2}$/.test(regCc) && regCc !== "GL";
  const isSplit =
    typeof n.agySplitCrossRegion === "boolean"
      ? n.agySplitCrossRegion
      : validAgy && validReg && agyCc !== regCc;
  return { agyCc: validAgy ? agyCc : "", isSplit, isBlocked: validAgy && AGY_BLOCKED_CC_SET.has(agyCc) };
}

/**
 * 严格判定节点是否具备完整正向出口证据且属于「固定单 IP」：
 * 1) 后端 exitIntegrityVerified 不可为 false；
 * 2) claudeStatus === "ok"，非隔离/拉黑/弹盾/多 IP 池/跨区/漂移，riskLevel 为已知合规 isp/hosting；
 * 3) 具备正向 AGY 国家证据（agyCc 非空且未跨区、未限区）；
 * 4) 具备正向单 IP 采样证据（multiIpSampleCount === 1，且显式传入 exitTraceSuccessCount 时必须 >= 3）。
 */
export function isVerifiedFixedSingleIpNode(n: NodeItem): boolean {
  if (n.exitIntegrityVerified === false) return false;
  if (n.blocked || n.cfBlocked) return false;
  if (n.claudeStatus !== "ok") return false;
  if (n.recommendation === "待深度核验" || n.claudeLabel === "待核验") return false;
  if (n.multiIpPool || n.ipv6LeakRisk || n.webCfChallenge) return false;
  if ((n.driftCount24h ?? 0) > 0) return false;
  const r = asSafeStr(n.riskLevel).trim().toLowerCase();
  if (r !== "isp" && r !== "hosting") return false;
  const agySplit = resolveAgySplitInfo(n);
  if (!agySplit.agyCc || agySplit.isSplit || agySplit.isBlocked) return false;
  const distinctIpCount =
    typeof n.multiIpSampleCount === "number" && Number.isFinite(n.multiIpSampleCount)
      ? n.multiIpSampleCount
      : 0;
  if (distinctIpCount !== 1) return false;
  if (
    n.exitTraceSuccessCount !== undefined &&
    (!Number.isFinite(n.exitTraceSuccessCount) || n.exitTraceSuccessCount < 3)
  ) {
    return false;
  }
  return true;
}

export const isVerifiedPureFixedNode = isVerifiedFixedSingleIpNode;

/** 正交第 4 列「出口属性」解析器：严格以正向证据区分已验证固定单 IP、单 IP(AGY 未知)、出口待复核与待深度核验 */
export function resolveNodeExitAttribute(
  n: NodeItem,
  isQ: boolean
): { title: string; sub: string; titleColor: string; subColor: string; tip: string } {
  const multiIpPool = Boolean(n.multiIpPool);
  const multiIpCount = n.multiIpSampleCount && n.multiIpSampleCount >= 2 ? n.multiIpSampleCount : 2;
  const ipv6LeakRisk = Boolean(n.ipv6LeakRisk);
  const detail = asSafeStr(n.ipv6LeakDetail).trim();
  const targetCc = extractSplitTargetCc(detail);
  const driftCount = n.driftCount24h ?? 0;
  const agySplit = resolveAgySplitInfo(n);
  const agyCcLabel = agySplit.agyCc || "异区";
  const agyTag = agySplit.isSplit
    ? `AGY 分流 → ${agyCcLabel}${agySplit.isBlocked ? "(限区)" : ""}`
    : agySplit.isBlocked
    ? `AGY → ${agyCcLabel}(限区)`
    : "";
  const agyTipLine =
    agySplit.agyCc || agySplit.isSplit
      ? `\nAGY(Google) 识别出口：${agyCcLabel}${agySplit.isBlocked ? "（禁区/受限）" : agySplit.isSplit ? "（与常规出口跨区分流）" : "（与常规出口一致）"}`
      : "";

  if (isQ) {
    if (ipv6LeakRisk && detail.includes("禁区")) {
      return {
        title: "分流落入禁区",
        sub: targetCc ? `Claude 出口 → ${targetCc}` : "已隔离",
        titleColor: "var(--bad-fg)",
        subColor: "var(--bad-fg)",
        tip: `${detail}${agyTipLine}\n说明：虽然常规出口看似在海外，但访问 Claude 时实际出口落入禁区国家，已自动归入隔离区。`,
      };
    }
    return {
      title: "已阻断隔离",
      sub: n.recommendation || "不可切换",
      titleColor: "var(--text-2)",
      subColor: "var(--text-3)",
      tip: `该节点因禁区落地、CF 403 拉黑、高危共享代理或离线超时已被隔离保护。${agyTipLine}`,
    };
  }

  const formatClaudeAgyCombo = (): string =>
    agySplit.isBlocked
      ? `${targetCc ? `C→${targetCc}` : "C跨区"} · A→${agyCcLabel}(限)`
      : `${targetCc ? `Claude→${targetCc}` : "C跨区"} · AGY→${agyCcLabel}`;

  if (multiIpPool && ipv6LeakRisk) {
    const claudeSub = targetCc ? `Claude→${targetCc}` : `跨区多 IP (${multiIpCount} 个)`;
    const sub = agyTag ? formatClaudeAgyCombo() : targetCc ? `Claude 分流 → ${targetCc}` : claudeSub;
    return {
      title: "动态解锁池",
      sub,
      titleColor: "var(--text-1)",
      subColor: agySplit.isBlocked ? "var(--bad-fg)" : "var(--text-3)",
      tip: `机场服务端已将 Claude 流量分流至 ${targetCc || "海外"} 合规解锁池（独立采样命中 ${multiIpCount} 个出口 IP）。${agyTipLine}\n安全性：无本机真实 IP 泄漏风险；如需出口长期恒定不轮换，可筛选「固定单 IP」节点。`,
    };
  }

  if (multiIpPool) {
    return {
      title: "动态轮询池",
      sub: agyTag ? `多IP · AGY→${agyCcLabel}${agySplit.isBlocked ? "(限)" : ""}` : `同区多 IP (${multiIpCount} 个)`,
      titleColor: "var(--text-1)",
      subColor: agySplit.isBlocked ? "var(--bad-fg)" : "var(--text-3)",
      tip: `3 次独立连接采样命中 ${multiIpCount} 个同地区不同出口 IP，属于机场负载均衡池。${agyTipLine}\n安全性：无本机真实 IP 泄漏风险；如需严格单 IP 恒定可筛选「固定单 IP」节点。`,
    };
  }

  if (ipv6LeakRisk) {
    return {
      title: "跨区分流",
      sub: agyTag ? formatClaudeAgyCombo() : targetCc ? `Claude 出口 → ${targetCc}` : "与常规出口不同区",
      titleColor: "var(--text-1)",
      subColor: agySplit.isBlocked ? "var(--bad-fg)" : "var(--text-3)",
      tip: `${detail || "Claude 实际出口与常规出口属地不一致"}${agyTipLine}\n安全性：出口固定且位于海外支持区，无本机真实 IP 泄漏风险。`,
    };
  }

  if (agySplit.isSplit || agySplit.isBlocked) {
    return {
      title: agySplit.isBlocked ? "AGY 落入限区" : "AGY 跨区分流",
      sub: agyTag,
      titleColor: agySplit.isBlocked ? "var(--bad-fg)" : "var(--warning-fg)",
      subColor: agySplit.isBlocked ? "var(--bad-fg)" : "var(--warning-fg)",
      tip: `常规与 Claude 出口在 ${n.regionCode || "海外"}，但机场服务端将 Google/AGY 识别为 ${agyCcLabel}。${agyTipLine}\n提示：若用于 AGY 对话，建议点击「验 AGY」实测最小推理是否触发 400。`,
    };
  }

  const r = asSafeStr(n.riskLevel).trim().toLowerCase();
  const claudeStatus = asSafeStr(n.claudeStatus).trim();
  const unverified =
    claudeStatus !== "ok" ||
    n.recommendation === "待深度核验" ||
    n.claudeLabel === "待核验" ||
    (r !== "isp" && r !== "hosting");

  if (unverified) {
    return {
      title: "待深度核验",
      sub: "点击重测核验",
      titleColor: "var(--text-2)",
      subColor: "var(--text-3)",
      tip: "尚未执行 3 次独立连接单 IP 恒定度与 Claude / AGY 实际出口核验；点击重测即可完成核验。",
    };
  }

  if (driftCount > 0) {
    return {
      title: "近期漂移",
      sub: `24h 切换 ${driftCount} 次`,
      titleColor: "var(--warning-fg)",
      subColor: "var(--warning-fg)",
      tip: `最近 24 小时检测到该节点落地 IP 切换 ${driftCount} 次，建议留意稳定性或切换至固定单 IP 节点。${agyTipLine}`,
    };
  }

  const distinctIpCount =
    typeof n.multiIpSampleCount === "number" && Number.isFinite(n.multiIpSampleCount)
      ? n.multiIpSampleCount
      : 0;
  const traceSuccess =
    typeof n.exitTraceSuccessCount === "number" && Number.isFinite(n.exitTraceSuccessCount)
      ? Math.max(0, Math.floor(n.exitTraceSuccessCount))
      : undefined;
  const traceInsufficient =
    distinctIpCount === 0 ||
    (traceSuccess !== undefined && traceSuccess < 3) ||
    n.exitIntegrityVerified === false;

  if (traceInsufficient) {
    const sub =
      traceSuccess !== undefined && traceSuccess > 0 ? `采样 ${traceSuccess}/3 次` : "采样证据不足";
    const sampleDesc =
      traceSuccess !== undefined
        ? `实际仅完成 ${traceSuccess}/3 次有效 Claude 出口采样`
        : distinctIpCount === 0
        ? "未获取到有效 Claude 出口 IP 采样记录"
        : "出口完整性校验未通过";
    const agyUnknownNote = agySplit.agyCc ? "" : "，且 AGY 归属国未知";
    return {
      title: "出口待复核",
      sub,
      titleColor: "var(--warning-fg)",
      subColor: "var(--text-3)",
      tip: `${sampleDesc}${agyUnknownNote}，暂不判定为固定单 IP；请点击重测补齐 3 次独立采样与 AGY 归属核验。${agyTipLine}`,
    };
  }

  if (!agySplit.agyCc) {
    return {
      title: "单 IP · AGY 未知",
      sub: "AGY 归属待测",
      titleColor: "var(--text-2)",
      subColor: "var(--text-3)",
      tip: "Claude 出口独立采样未见多 IP 轮换，但 AGY (Google) 归属国未知，暂不计入已验证固定单 IP；点击重测补齐 AGY 归属探测。",
    };
  }

  return {
    title: "固定单 IP",
    sub: `直出一致 (${agySplit.agyCc})`,
    titleColor: "var(--text-1)",
    subColor: "var(--text-3)",
    tip: `3 次独立连接采样出口 IP 100% 恒定，且常规出口、Claude 与 AGY 均同国直出一致、24h 0 漂移。${agyTipLine}`,
  };
}

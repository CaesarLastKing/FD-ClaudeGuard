import { extractRegionCode, isSameRegionSwitch } from "@/lib/protocol";
import type { ClaudeConn, NodeItem } from "@/types/guard";

export type NodeFilterTab = "usable" | "fixed" | "same" | "quarantine";
export type FlowFilterTab = "all" | "orca" | "client" | "cli" | "web" | "anomaly" | "rejected" | "unlisted";
export type ClientSurfaceKind = "desktop" | "orca" | "cli" | "web" | "unknown";

const BROWSER_PROC_RE =
  /^(chrome|msedge|firefox|brave|opera|arc|vivaldi|chromium|zen|waterfox|floorp|thorium|centbrowser|360chrome|360se|qqbrowser|yandex|safari)(\.exe)?$/i;
const CLI_PROC_RE =
  /^(node|bun|deno|claude-code|pwsh|powershell|wt|cmd|code|cursor|windsurf)(\.exe)?$/i;
const ORCA_PROC_RE = /^(orca|orca-sidecar|orca-ide|orca-dev)(\.exe)?$/i;

/** 判断单条连接属于核心域（Claude/OAuth/KYC/已收编）还是附属工具域（GitHub 等进程兜底或遥测） */
export function resolveConnDomainKind(c: ClaudeConn): "core" | "aux" {
  if (c.domainKind === "core" || c.domainKind === "aux") {
    return c.domainKind;
  }
  if (
    c.isUnlistedDomain ||
    c.domainCategory === "telemetry" ||
    c.domainCategory === "unknown_new" ||
    c.domainCategory === "local_ip"
  ) {
    return "aux";
  }
  return "core";
}

/** 格式化已结束短连接的相对结束时间（如「刚刚结束」/「2m 前结束」） */
export function formatEndedAgo(endedAtMs: number, nowMs: number): string {
  const diffSec = Math.max(0, Math.floor((nowMs - endedAtMs) / 1000));
  if (diffSec < 60) return `${Math.max(1, diffSec)}s 前结束`;
  const mins = Math.floor(diffSec / 60);
  return `${mins}m 前结束`;
}

/** 解析单条实时连接的端来源分类（优先使用后端结构化字段，缺失时按进程名兜底） */
export function resolveConnClientSurface(c: ClaudeConn): {
  kind: ClientSurfaceKind;
  label: string;
  cleanProcess: string;
  tipDesc: string;
} {
  const rawProc = (c.process || "").trim();
  const cleanProcess = rawProc.replace(/\s*\(网页端\)\s*$/u, "").trim() || "系统连接";

  let kind: ClientSurfaceKind = "unknown";
  if (
    c.clientSurface === "desktop" ||
    c.clientSurface === "orca" ||
    c.clientSurface === "cli" ||
    c.clientSurface === "web" ||
    c.clientSurface === "unknown"
  ) {
    kind = c.clientSurface;
  } else if (ORCA_PROC_RE.test(cleanProcess)) {
    kind = "orca";
  } else if (rawProc.includes("网页端") || BROWSER_PROC_RE.test(cleanProcess)) {
    kind = "web";
  } else if (CLI_PROC_RE.test(cleanProcess)) {
    kind = "cli";
  } else if (/claude|chrome-native-host/i.test(cleanProcess)) {
    kind = "desktop";
  }

  const label =
    c.clientSurfaceLabel && c.clientSurfaceLabel.trim()
      ? c.clientSurfaceLabel.trim()
      : kind === "orca"
      ? ORCA_PROC_RE.test(cleanProcess)
        ? "Orca"
        : "Orca CLI"
      : kind === "desktop"
      ? "桌面端"
      : kind === "cli"
      ? "独立 CLI"
      : kind === "web"
      ? "网页端"
      : "未识别";

  const tipDesc =
    kind === "orca"
      ? `Orca 协作端（${cleanProcess}）`
      : kind === "desktop"
      ? `桌面客户端（${cleanProcess}）`
      : kind === "cli"
      ? `独立 CLI / 终端（${cleanProcess}）`
      : kind === "web"
      ? `浏览器网页端（${cleanProcess}）`
      : `未识别来源（短连接或 TUN 未上报进程名：${cleanProcess}）`;

  return { kind, label, cleanProcess, tipDesc };
}

/** 大白话状态悬停解释（0ms 浮现，让普通用户一秒看懂拉黑/弹盾/落地禁区/AGY 限区/超时原因） */
export function getClaudeBadgeTip(status: string, label: string, detail?: string): string {
  const detailSuffix = detail && detail.trim() ? `\n实测明细：${detail.trim()}` : "";
  if (status === "cf_403" || label.includes("拉黑")) {
    return `拉黑：该节点出口 IP 已被 Cloudflare 403 或 Anthropic 封禁，无法访问 Claude，已隔离禁用。${detailSuffix}`;
  }
  if (status === "cf_challenge" || label.includes("弹盾")) {
    return `弹盾：API 勉强能通，但 claude.ai 网页登录触发 Cloudflare 人机拦截盾；桌面端/网页端易反复弹验证并提高风控，仅标风险不禁用，不推荐作主力。${detailSuffix}`;
  }
  if (status === "blocked" || label.includes("禁区")) {
    return `落地禁区：节点名称虽看似合规，但实测真实出口 IP 落入 HK / MO / CN / RU 等 Anthropic 禁区黑名单（常见于广播 IP 或香港落地伪装线路），严禁使用 Claude。${detailSuffix}`;
  }
  if (status === "offline" || label.includes("超时")) {
    return `Claude 超时：节点在 Clash 中基础网络可能正常，但访问 api.anthropic.com 连续 2 次超时或连接被重置；仅短缓存 5 分钟，可点右上「重测超时类」批量复核。${detailSuffix}`;
  }
  if (status === "ok") {
    return `Anthropic API 与 claude.ai 网页登录均实测畅通，无 Cloudflare 拦截盾。${detailSuffix}`;
  }
  return "尚未完成真实代理深度核验（我们绝不造假绿灯）；后台会自动逐个慢速核验，也可点右上角「深度核验全部」或按分类重测立即实测。";
}

/** 获取 Gemini / AGY 地区准入状态悬停说明 */
export function getGeminiBadgeTip(status: string, label: string): string {
  if (
    status === "cn_redirect" ||
    status === "restricted" ||
    status === "limited" ||
    label.includes("限区") ||
    label.includes("送中")
  ) {
    return "AGY 限区（标记风险 · 不禁用）：Google 将该节点出口识别为中国香港或受限地区（如跳转 google.com.hk / 返回地区不支持），说明该 IP 在 Google 侧存在地区混杂或误判为受限区风险，Antigravity (AGY) 不可用；但实测 Claude 畅通，故仅标记风险、允许继续用于 Claude。";
  }
  if (status === "ok") {
    return "Google Antigravity (AGY) 地区准入附带参考探针实测放行可用。";
  }
  if (label.includes("离线")) {
    return "节点基础网络超时离线，无法探测 AGY 服务。";
  }
  return "尚未完成 Antigravity (AGY) 附带参考实测；逐个深度核验后将自动记录结果。";
}

/** 获取节点 IP 风险类型悬停说明 */
export function getNodeTypeTip(riskLevel: string, asnShort: string): string {
  if (riskLevel === "abuser" || asnShort.includes("滥用") || asnShort.includes("拉黑")) {
    return "高危滥用：该出口 IP 命中公开滥用/黑名单情报库，极易触发 Claude 封号或 403，控制台将阻断启动。";
  }
  if (riskLevel === "proxy" || asnShort.includes("共享代理")) {
    return "共享代理：该出口 IP 被标记为公共 VPN / 多人共享代理段，控制台将阻断启动，强烈建议避开。";
  }
  if (riskLevel === "isp" || asnShort.includes("ISP")) {
    return "ISP 住宅：经 IP 情报核验为原生住宅宽带或静态 ISP 线路，无代理黑名单标记，防封最稳。";
  }
  if (riskLevel === "hosting" || asnShort.includes("机房")) {
    return "常规机房：云服务商机房段（0 滥用记录、非公共 VPN），控制台允许通过，建议配合稳定不漂移使用。";
  }
  if (asnShort.includes("禁区")) {
    return "落地禁区：实测该节点真实出口国家落入 Anthropic 禁区黑名单（例如挂台湾名实际落地香港 HK），严禁使用。";
  }
  return "尚未对该节点执行真实出口 IP 核验；核验结果将永久缓存 72 小时（超时节点仅缓存 5 分钟，发生漂移会自动失效重测）。";
}

/** 隐藏常规 HTTPS 默认 :443 端口，保留非 443 端口 */
export function formatDisplayHost(rawHost: string): string {
  if (!rawHost) return "";
  return rawHost.endsWith(":443") ? rawHost.slice(0, -4) : rawHost;
}

/** 将 Mihomo 原始 rule 字段精炼为去重后的中文规则名 + 简短类型码（彻底去除与左侧主机重复的域名后缀） */
export function formatRuleSummary(
  rawRule: string,
  isRejected: boolean,
  isAnomaly: boolean
): { label: string; code: string; tip: string } {
  const trimmed = (rawRule || "Match").trim();
  const baseType = trimmed.split(/[(\s,]/)[0] || trimmed;
  const upper = baseType.toUpperCase();

  let label = "分流规则";
  if (isRejected) {
    label = "防回传拦截";
  } else if (upper === "MATCH") {
    label = isAnomaly ? "兜底直连" : "兜底规则";
  } else if (upper.includes("PROCESS")) {
    label = "进程兜底";
  } else if (upper === "DOMAINSUFFIX" || upper === "DOMAIN-SUFFIX") {
    label = "域名规则";
  } else if (upper === "DOMAINKEYWORD" || upper === "DOMAIN-KEYWORD") {
    label = "关键词规则";
  } else if (upper === "DOMAIN") {
    label = "精确域名";
  } else if (upper.includes("IPCIDR") || upper.includes("IP-CIDR")) {
    label = "IP 网段";
  } else if (upper.includes("RULESET") || upper.includes("RULE-SET")) {
    label = "规则集";
  }

  return {
    label,
    code: baseType,
    tip: `原始命中规则：${trimmed}`,
  };
}

/** 解析出口链路：正常经 Claude-Fixed 放行默认隐藏组名前缀只显示落地节点；仅异常或阻断展示完整状态 */
export function formatChainSummary(
  conn: ClaudeConn,
  groupName: string,
  isRejected: boolean
): { main: string; sub: string; tone: "ok" | "bad" | "muted"; tip: string } {
  const parts = (conn.chain || "")
    .split("→")
    .map((s) => s.trim())
    .filter(Boolean);
  const lastNode = parts[parts.length - 1] || conn.chain || "DIRECT";

  if (conn.anomaly) {
    return {
      main: lastNode,
      sub: `脱出 ${groupName}`,
      tone: "bad",
      tip: `完整链路：${conn.chain}\n该连接未走锁定策略组 ${groupName}，存在暴露真实 IP 或串区风险。`,
    };
  }
  if (isRejected) {
    return {
      main: lastNode,
      sub: "防回传已阻断",
      tone: "muted",
      tip: `完整链路：${conn.chain}\n已由防回传规则自动静默拦截，不影响正常对话。`,
    };
  }
  const withoutGroup = parts.filter((p) => p !== groupName);
  const cleanExit = withoutGroup[withoutGroup.length - 1] || lastNode;
  return {
    main: cleanExit,
    sub: "",
    tone: "ok",
    tip: `完整链路：${conn.chain}\n常规连接已默认隐藏策略组前缀 ${groupName}。`,
  };
}

/** 基于 startedAtMs 实时格式化持续时长；阻断态显「已阻断」；缺时间戳优雅回退 c.time */
export function formatConnDuration(conn: ClaudeConn, nowMs: number, isRejected: boolean): string {
  if (isRejected) return "已阻断";
  if (
    typeof conn.startedAtMs === "number" &&
    Number.isFinite(conn.startedAtMs) &&
    conn.startedAtMs > 0
  ) {
    const secs = Math.max(0, Math.floor((nowMs - conn.startedAtMs) / 1000));
    if (secs < 60) return `${secs}s`;
    const mins = Math.floor(secs / 60);
    const remS = secs % 60;
    if (mins < 60) return `${mins}m ${String(remS).padStart(2, "0")}s`;
    const hours = Math.floor(mins / 60);
    const remM = mins % 60;
    if (hours >= 24) {
      const days = Math.floor(hours / 24);
      const remH = hours % 24;
      return `${days} 天 ${remH}h`;
    }
    return `${hours}h ${String(remM).padStart(2, "0")}m`;
  }
  return conn.time || "--:--:--";
}

/** 判断实时连接是否已被防回传规则拦截（REJECT） */
export function isConnRejected(c: ClaudeConn): boolean {
  return c.chain.toUpperCase().includes("REJECT") || c.action.includes("已拦截");
}

/** 统一同区热备判定真源（严格排除 "GL" 未知地区，确保列表筛选、行内标签与切换弹窗三处 100% 一致） */
export function isSameRegionNode(
  curItem: NodeItem | undefined,
  curName: string,
  targetItem: NodeItem | undefined,
  targetName: string
): boolean {
  const fromCode = (curItem?.regionCode || extractRegionCode(curName) || "GL").toUpperCase();
  const toCode = (targetItem?.regionCode || extractRegionCode(targetName) || "GL").toUpperCase();
  if (fromCode !== "GL" && toCode !== "GL") {
    return fromCode === toCode;
  }
  return isSameRegionSwitch(curName, targetName);
}

/** 节点列表统一排序：当前锁定置顶 → 同区优先 → 速度（延迟低优先）→ 综合评分（高优先）→ 名称 */
export function sortNodesForDisplay(
  nodes: NodeItem[],
  curItem: NodeItem | undefined,
  curName: string
): NodeItem[] {
  const effectiveDelay = (n: NodeItem): number =>
    n.delayMs !== null && n.delayMs > 0 ? n.delayMs : Number.POSITIVE_INFINITY;
  return [...nodes].sort((a, b) => {
    if (a.isCurrent !== b.isCurrent) return a.isCurrent ? -1 : 1;
    const sameA = isSameRegionNode(curItem, curName, a, a.name);
    const sameB = isSameRegionNode(curItem, curName, b, b.name);
    if (sameA !== sameB) return sameA ? -1 : 1;
    const dA = effectiveDelay(a);
    const dB = effectiveDelay(b);
    if (dA !== dB) return dA < dB ? -1 : 1;
    if (b.score !== a.score) return b.score - a.score;
    return a.name.localeCompare(b.name);
  });
}

/** 严格判定节点是否已通过 v3 深度核验且属于「固定单 IP」（无禁区、无拉黑、无多 IP 动态轮询池、无跨区分流、24h 0 漂移、真实 ASN 已核验） */
export function isVerifiedFixedSingleIpNode(n: NodeItem): boolean {
  if (n.blocked || n.cfBlocked) return false;
  if (n.claudeStatus !== "ok") return false;
  if (n.recommendation === "待深度核验" || n.claudeLabel === "待核验") return false;
  if (n.multiIpPool || n.ipv6LeakRisk || n.webCfChallenge) return false;
  if ((n.driftCount24h ?? 0) > 0) return false;
  const r = (n.riskLevel ?? "").toLowerCase();
  const short = n.asnShort ?? "";
  if (
    r === "unknown" ||
    r === "proxy" ||
    r === "abuser" ||
    r === "blocked" ||
    (!r && (short.includes("待验") || short.includes("标称原生")))
  ) {
    return false;
  }
  return true;
}

export const isVerifiedPureFixedNode = isVerifiedFixedSingleIpNode;

/**
 * 判断当前锁定节点是否处于不可用状态（含守护快照 nodeDown、禁区/CF 403 阻断、Claude 离线超时或无延迟响应）
 */
export function isCurrentLockedNodeUnavailable(n: NodeItem, nodeDown: boolean): boolean {
  if (!n.isCurrent) return false;
  return Boolean(
    nodeDown ||
      n.blocked ||
      n.cfBlocked ||
      n.claudeStatus === "offline" ||
      n.claudeStatus === "cf_403" ||
      n.claudeStatus === "blocked" ||
      n.delayMs === null
  );
}

function extractSplitTargetCc(detail?: string): string {
  const raw = (detail || "").trim();
  if (!raw) return "";
  const m =
    raw.match(/出口\(([A-Z]{2})\)/) ||
    raw.match(/IPv6\(([A-Z]{2})\)/) ||
    raw.match(/禁区\s*([A-Z]{2})/);
  return m?.[1] || "";
}

/** 正交第 4 列「出口属性」解析器：将单连接 IP 恒定度、服务端跨区分流与 24h 漂移统一收敛至专属列 */
export function resolveNodeExitAttribute(
  n: NodeItem,
  isQ: boolean
): {
  title: string;
  sub: string;
  titleColor: string;
  subColor: string;
  tip: string;
} {
  const multiIpPool = Boolean(n.multiIpPool);
  const multiIpCount = n.multiIpSampleCount && n.multiIpSampleCount >= 2 ? n.multiIpSampleCount : 2;
  const ipv6LeakRisk = Boolean(n.ipv6LeakRisk);
  const detail = (n.ipv6LeakDetail || "").trim();
  const targetCc = extractSplitTargetCc(detail);
  const driftCount = n.driftCount24h ?? 0;

  if (isQ) {
    if (ipv6LeakRisk && detail.includes("禁区")) {
      return {
        title: "分流落入禁区",
        sub: targetCc ? `Claude 出口 → ${targetCc}` : "已隔离",
        titleColor: "var(--bad-fg)",
        subColor: "var(--bad-fg)",
        tip: `${detail}\n说明：虽然常规出口看似在海外，但访问 Claude 时实际出口落入禁区国家，已自动归入隔离区。`,
      };
    }
    return {
      title: "已阻断隔离",
      sub: n.recommendation || "不可切换",
      titleColor: "var(--text-2)",
      subColor: "var(--text-3)",
      tip: "该节点因禁区落地、CF 403 拉黑、高危共享代理或离线超时已被隔离保护。",
    };
  }

  if (multiIpPool && ipv6LeakRisk) {
    return {
      title: "动态解锁池",
      sub: targetCc ? `Claude 分流 → ${targetCc}` : `跨区多 IP (${multiIpCount} 个)`,
      titleColor: "var(--text-1)",
      subColor: "var(--text-3)",
      tip: `机场服务端已将 Claude 流量分流至 ${targetCc || "海外"} 合规解锁池（独立采样命中 ${multiIpCount} 个出口 IP）。\n安全性：均为海外合规支持区，无本机真实 IP 泄漏风险；如需出口 IP 长期恒定不轮换，可筛选「固定单 IP」节点。`,
    };
  }

  if (multiIpPool) {
    return {
      title: "动态轮询池",
      sub: `同区多 IP (${multiIpCount} 个)`,
      titleColor: "var(--text-1)",
      subColor: "var(--text-3)",
      tip: `3 次独立连接采样命中 ${multiIpCount} 个同地区不同出口 IP，属于机场负载均衡池。\n安全性：属地一致且无本机真实 IP 泄漏风险；如需严格单 IP 恒定可筛选「固定单 IP」节点。`,
    };
  }

  if (ipv6LeakRisk) {
    return {
      title: "跨区分流",
      sub: targetCc ? `Claude 出口 → ${targetCc}` : "与常规出口不同区",
      titleColor: "var(--text-1)",
      subColor: "var(--text-3)",
      tip: `${detail || "Claude 实际出口与常规出口属地不一致"}\n安全性：出口固定且位于海外支持区，无本机真实 IP 泄漏风险；如需常规出口与 Claude 出口同国一致，可筛选「固定单 IP」节点。`,
    };
  }

  const r = (n.riskLevel ?? "").toLowerCase();
  const unverified =
    n.claudeStatus === "unknown" ||
    n.recommendation === "待深度核验" ||
    n.claudeLabel === "待核验" ||
    r === "unknown" ||
    (!r && (n.asnShort ?? "").includes("待验"));

  if (unverified) {
    return {
      title: "待深度核验",
      sub: "点击重测核验",
      titleColor: "var(--text-2)",
      subColor: "var(--text-3)",
      tip: "尚未执行 3 次独立连接单 IP 恒定度与 Claude 实际出口核验；点击重测即可完成核验。",
    };
  }

  if (driftCount > 0) {
    return {
      title: "近期漂移",
      sub: `24h 切换 ${driftCount} 次`,
      titleColor: "var(--warning-fg)",
      subColor: "var(--warning-fg)",
      tip: `最近 24 小时检测到该节点落地 IP 切换 ${driftCount} 次，建议留意稳定性或切换至固定单 IP 节点。`,
    };
  }

  return {
    title: "固定单 IP",
    sub: "直出一致",
    titleColor: "var(--text-1)",
    subColor: "var(--text-3)",
    tip: "3 次独立连接采样出口 IP 100% 恒定，且常规出口与 Claude 实际出口同国直出一致、24h 0 漂移。",
  };
}

function fmtSignedDelta(v: number): string {
  return v > 0 ? `+${v}` : `${v}`;
}

/** 构造四维安全质量评分悬停明细文案 */
export function buildScoreBreakdownTip(
  n: NodeItem,
  asnShort: string,
  exitAttrTitle: string,
  isQ: boolean
): string {
  if (isQ) {
    return `安全隔离封顶：${n.score} 分（${n.recommendation || "不可用"}）\n说明：命中禁区、CF 403 拉黑、高危代理或离线断连的节点均强制压至低分并移入隔离区。`;
  }
  if (typeof n.baseScore === "number") {
    const ipD = n.ipDelta ?? 0;
    const attrD = n.attrDelta ?? 0;
    const platD = n.platDelta ?? 0;
    return [
      `四维安全质量评分：${n.score} 分（${n.recommendation || "可用"}）`,
      `1. 网络传输基础分：${n.baseScore} 分（延迟 / 抖动 / 断连率）`,
      `2. IP 类型修正：${fmtSignedDelta(ipD)} 分（${asnShort}）`,
      `3. 出口属性修正：${fmtSignedDelta(attrD)} 分（${exitAttrTitle}）`,
      `4. 平台与弹盾修正：${fmtSignedDelta(platD)} 分`,
      "说明：合规动态池无本机 IP 泄漏风险，仅在出口稳定性维度适度微扣分。",
    ].join("\n");
  }
  return `综合安全质量评分：${n.score} 分（${n.recommendation || "可用"}）\n由网络传输质量、IP 类型、出口属性与平台可达性四维综合计算。`;
}

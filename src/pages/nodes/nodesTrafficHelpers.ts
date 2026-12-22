import { asSafeStr, extractRegionCode, formatCleanNodeName, isSameRegionSwitch } from "@/lib/protocol";
import type { ClaudeConn, NodeItem } from "@/types/guard";

export {
  isVerifiedFixedSingleIpNode,
  isVerifiedPureFixedNode,
  resolveAgySplitInfo,
  resolveNodeExitAttribute,
} from "@/pages/nodes/exitAttributeHelpers";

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
  const rawProc = asSafeStr(c?.process).trim();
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
    asSafeStr(c?.clientSurfaceLabel).trim() ||
    (kind === "orca"
      ? ORCA_PROC_RE.test(cleanProcess)
        ? "Orca"
        : "Orca CLI"
      : kind === "desktop"
      ? "桌面端"
      : kind === "cli"
      ? "独立 CLI"
      : kind === "web"
      ? "网页端"
      : "未识别");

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
  const s = asSafeStr(status); const l = asSafeStr(label);
  const d = asSafeStr(detail).trim();
  const detailSuffix = d ? `\n实测明细：${d}` : "";
  if (s === "cf_403" || l.includes("拉黑")) {
    return `拉黑：该节点出口 IP 已被 Cloudflare 403 或 Anthropic 封禁，无法访问 Claude，已隔离禁用。${detailSuffix}`;
  }
  if (s === "cf_challenge" || l.includes("弹盾")) {
    return `弹盾：API 勉强能通，但 claude.ai 网页登录触发 Cloudflare 人机拦截盾；桌面端/网页端易反复弹验证并提高风控，仅标风险不禁用，不推荐作主力。${detailSuffix}`;
  }
  if (s === "blocked" || l.includes("禁区")) {
    return `落地禁区：节点名称虽看似合规，但实测真实出口 IP 落入 HK / MO / CN / RU 等 Anthropic 禁区黑名单（常见于广播 IP 或香港落地伪装线路），严禁使用 Claude。${detailSuffix}`;
  }
  if (s === "offline" || l.includes("超时")) {
    return `Claude 超时：节点在 Clash 中基础网络可能正常，但访问 api.anthropic.com 超时或连接被重置；单次超时仅软降权留在可用区（超时待复测），连续多轮超时才移入隔离区，可点「重测超时类」批量复核。${detailSuffix}`;
  }
  if (s === "ok") {
    return `Anthropic API 与 claude.ai 网页登录均实测畅通，无 Cloudflare 拦截盾。${detailSuffix}`;
  }
  return "尚未完成真实代理深度核验（我们绝不造假绿灯）；后台会自动逐个慢速核验，也可点右上角「深度核验全部」或按分类重测立即实测。";
}

/** 获取 Gemini / AGY 地区准入状态悬停说明 */
export function getGeminiBadgeTip(status: string, label: string): string {
  const s = asSafeStr(status); const l = asSafeStr(label);
  if (
    s === "cn_redirect" ||
    s === "restricted" ||
    s === "limited" ||
    l.includes("限区") ||
    l.includes("送中")
  ) {
    return "AGY 限区（标记风险 · 不禁用）：Google 将该节点出口识别为中国香港或受限地区（如跳转 google.com.hk / 返回地区不支持），说明该 IP 在 Google 侧存在地区混杂或误判为受限区风险，Antigravity (AGY) 不可用；但实测 Claude 畅通，故仅标记风险、允许继续用于 Claude。";
  }
  if (s === "ok") {
    return "仅匿名网络可达（未验 AGY 推理准入；机场分流或机房 IP 仍可能报 400，锁定为当前节点后请点右侧「验 AGY」实测）。";
  }
  if (l.includes("离线")) {
    return "节点基础网络超时离线，无法探测 AGY 服务。";
  }
  return "尚未完成 Antigravity (AGY) 附带参考实测；逐个深度核验后将自动记录结果。";
}

/** 获取节点 IP 风险类型悬停说明 */
export function getNodeTypeTip(riskLevel: string, asnShort: string): string {
  const r = asSafeStr(riskLevel); const a = asSafeStr(asnShort);
  if (r === "abuser" || a.includes("滥用") || a.includes("拉黑")) {
    return "高危滥用：该出口 IP 命中公开滥用/黑名单情报库，极易触发 Claude 封号或 403，控制台将阻断启动。";
  }
  if (r === "proxy" || a.includes("共享代理")) {
    return "共享代理：该出口 IP 被标记为公共 VPN / 多人共享代理段，控制台将阻断启动，强烈建议避开。";
  }
  if (r === "isp" || a.includes("ISP")) {
    return "ISP 住宅：经 IP 情报核验为原生住宅宽带或静态 ISP 线路，无代理黑名单标记，防封最稳。";
  }
  if (r === "hosting" || a.includes("机房")) {
    return "常规机房：云服务商机房段（0 滥用记录、非公共 VPN），控制台允许通过，建议配合稳定不漂移使用。";
  }
  if (a.includes("禁区")) {
    return "落地禁区：实测该节点真实出口国家落入 Anthropic 禁区黑名单（例如挂台湾名实际落地香港 HK），严禁使用。";
  }
  return "尚未对该节点执行真实出口 IP 核验；核验结果将永久缓存 72 小时（超时节点仅缓存 5 分钟，发生漂移会自动失效重测）。";
}

/** 隐藏常规 HTTPS 默认 :443 端口，保留非 443 端口 */
export function formatDisplayHost(rawHost: string): string {
  const s = asSafeStr(rawHost);
  return s.endsWith(":443") ? s.slice(0, -4) : s;
}

/** 将 Mihomo 原始 rule 字段精炼为去重后的中文规则名 + 简短类型码（彻底去除与左侧主机重复的域名后缀） */
export function formatRuleSummary(
  rawRule: string,
  isRejected: boolean,
  isAnomaly: boolean
): { label: string; code: string; tip: string } {
  const trimmed = (asSafeStr(rawRule) || "Match").trim();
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
  const chain = asSafeStr(conn?.chain);
  const parts = chain.split("→").map((s) => formatCleanNodeName(s)).filter(Boolean);
  const lastNode = parts[parts.length - 1] || formatCleanNodeName(chain) || "DIRECT";
  const cleanChain = parts.join(" → ") || lastNode;

  if (conn?.anomaly) {
    return {
      main: lastNode,
      sub: `脱出 ${groupName}`,
      tone: "bad",
      tip: `完整链路：${cleanChain}\n该连接未走锁定策略组 ${groupName}，存在暴露真实 IP 或串区风险。`,
    };
  }
  if (isRejected) {
    return {
      main: lastNode,
      sub: "防回传已阻断",
      tone: "muted",
      tip: `完整链路：${cleanChain || "REJECT"}\n已由防回传规则自动静默拦截，不影响正常对话。`,
    };
  }
  const withoutGroup = parts.filter((p) => p !== groupName);
  const cleanExit = withoutGroup[withoutGroup.length - 1] || lastNode;
  return {
    main: cleanExit,
    sub: "",
    tone: "ok",
    tip: `完整链路：${cleanChain || cleanExit}\n常规连接已默认隐藏策略组前缀 ${groupName}。`,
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
  return asSafeStr(c?.chain).toUpperCase().includes("REJECT") || asSafeStr(c?.action).includes("已拦截");
}

/** 统一同区热备判定真源（严格排除 "GL" 未知地区，确保列表筛选、行内标签与切换弹窗三处 100% 一致） */
export function isSameRegionNode(
  curItem: NodeItem | undefined,
  curName: string,
  targetItem: NodeItem | undefined,
  targetName: string
): boolean {
  const fromCode = (asSafeStr(curItem?.regionCode) || extractRegionCode(curName) || "GL").toUpperCase();
  const toCode = (asSafeStr(targetItem?.regionCode) || extractRegionCode(targetName) || "GL").toUpperCase();
  if (fromCode !== "GL" && toCode !== "GL") {
    return fromCode === toCode;
  }
  return isSameRegionSwitch(curName ?? "", targetName ?? "");
}

/** 节点列表统一排序：当前锁定置顶 → 同区优先 → 综合评分（高优先）→ 速度（延迟低优先）→ 名称 */
export function sortNodesForDisplay(
  nodes: NodeItem[],
  curItem: NodeItem | undefined,
  curName: string
): NodeItem[] {
  const list = Array.isArray(nodes) ? nodes : [];
  const effectiveDelay = (n: NodeItem): number =>
    typeof n.delayMs === "number" && Number.isFinite(n.delayMs) && n.delayMs > 0
      ? n.delayMs
      : Number.POSITIVE_INFINITY;
  return [...list].sort((a, b) => {
    if (a.isCurrent !== b.isCurrent) return a.isCurrent ? -1 : 1;
    const sameA = isSameRegionNode(curItem, curName, a, a.name);
    const sameB = isSameRegionNode(curItem, curName, b, b.name);
    if (sameA !== sameB) return sameA ? -1 : 1;
    const sA = Number.isFinite(a.score) ? a.score : 0;
    const sB = Number.isFinite(b.score) ? b.score : 0;
    if (sB !== sA) return sB - sA;
    const dA = effectiveDelay(a);
    const dB = effectiveDelay(b);
    if (dA !== dB) return dA < dB ? -1 : 1;
    return asSafeStr(a.name).localeCompare(asSafeStr(b.name));
  });
}

/**
 * 判断当前锁定节点是否处于不可用状态（含守护快照 nodeDown、禁区/CF 403 阻断、Claude 离线超时或无延迟响应；
 * 仅命中单次超时/波动软降权 networkFlakyWarn 且未断网/未隔离时返回 false，走软警告不涂红框）
 */
export function isCurrentLockedNodeUnavailable(n: NodeItem, nodeDown: boolean): boolean {
  if (!n.isCurrent) return false;
  if (
    !nodeDown &&
    !n.blocked &&
    !n.cfBlocked &&
    n.claudeStatus !== "cf_403" &&
    n.claudeStatus !== "blocked" &&
    Boolean(n.networkFlakyWarn)
  ) {
    return false;
  }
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

export interface SwitchTargetRiskPatch {
  tone: "ok" | "warn" | "danger";
  extraRows: Array<{ label: string; value: string; tone?: "normal" | "danger" | "ok" }>;
}

/** 构造切点弹窗针对目标节点波动/超时/AGY 推理限区的风险降级与说明行 */
export function buildSwitchTargetRiskPatch(
  targetItem: NodeItem | undefined,
  baseTone: "ok" | "warn" | "danger"
): SwitchTargetRiskPatch {
  if (!targetItem) {
    return { tone: baseTone, extraRows: [] };
  }
  const reasons: string[] = [];
  const isTimeoutRisk =
    targetItem.claudeStatus === "offline" || targetItem.recommendation === "超时待复测";
  const isFlakyRisk =
    Boolean(targetItem.networkFlakyWarn) || asSafeStr(targetItem.recommendation).startsWith("偶发波动");
  if (isTimeoutRisk) {
    reasons.push("目标节点最近探测触发超时（超时待复测），切入后建议重测确认 Claude 连通性");
  } else if (isFlakyRisk) {
    reasons.push("目标节点近期存在偶发网络波动，切入后建议留意连接稳定性");
  }
  if (targetItem.agyInferRestricted || targetItem.agyAuthStatus === "infer_restricted") {
    const ipTag = asSafeStr(targetItem.maskedIp).trim() || asSafeStr(targetItem.agyAuthExitIp).trim();
    reasons.push(
      `目标节点${ipTag ? `（出口 ${ipTag}）` : ""}曾触发 AGY 运行时推理 400 限区（仅建议用于 Claude，不建议用于 AGY 对话）`
    );
  }
  if (reasons.length === 0) {
    return { tone: baseTone, extraRows: [] };
  }
  return {
    tone: baseTone === "ok" ? "warn" : baseTone,
    extraRows: [{ label: "目标风险", value: reasons.join("；"), tone: "danger" }],
  };
}

/** 构造五维安全优先质量评分悬停明细文案 */
export function buildScoreBreakdownTip(
  n: NodeItem,
  asnShort: string,
  exitAttrTitle: string,
  isQ: boolean
): string {
  const rec = asSafeStr(n.recommendation);
  const fallbackRec = n.claudeStatus === "ok" ? "可用" : "待核验";
  if (isQ) {
    const isHighDrop = rec.includes("高断连");
    const isOfflineOrTimeout = rec.includes("离线") || rec.includes("超时");
    const kindTitle = isHighDrop
      ? "高断连异常隔离"
      : isOfflineOrTimeout
      ? "持续离线隔离"
      : "安全隔离封顶";
    const kindDesc = isHighDrop
      ? "高断连隔离：连续 3 次探测成功先降权为「偶发波动」移出隔离区观察，连续 6 次成功完全回归健康（历史失败样本 24 小时后自动衰减）。"
      : isOfflineOrTimeout
      ? "持续离线隔离：任意 1 次探测恢复即清零退出隔离区，或 30 分钟无新离线自动过期。"
      : "安全红线隔离：命中禁区、CF 403 拉黑或高危共享代理的节点强制压至低分并移入隔离区。";
    return `${kindTitle}：${n.score} 分（${rec || "不可用"}）\n说明：${kindDesc}`;
  }
  const sd = asSafeStr(n.scoreDetail).trim();
  const weightLine =
    "权重：出口固定/分流 28% · IP 纯净 28% · 平台准入 18% · 断连稳定 14% · 延迟抖动 12%。";
  if (sd) {
    const softNote = n.networkFlakyWarn
      ? "提示：当前仅不严重偶发波动（标黄）或超时待复测，留在可用区，不会误入安全隔离区。"
      : weightLine;
    return [
      `五维安全质量评分：${n.score} 分（${rec || fallbackRec}）`,
      sd,
      `IP 类型：${asnShort} · 出口属性：${exitAttrTitle}`,
      softNote,
    ].join("\n");
  }
  return [
    `综合安全质量评分：${n.score} 分（${rec || fallbackRec}）`,
    "旧缓存快照，请点测节点刷新五维明细。",
    weightLine,
  ].join("\n");
}

import { asSafeStr, formatCleanNodeName } from "@/lib/protocol";
import type { PreflightItem } from "@/types/guard";

export interface EvidenceKvRow {
  k: string;
  v: string;
  tone?: "bad" | "warn" | "ok";
}

/** 剥离国旗 Emoji、Unicode Bidi 双向控制符与不可见格式控制符（保留普通换行），保持控制台摘要整洁安全 */
export function stripFlagEmoji(text: string): string {
  return asSafeStr(text)
    .replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F-\u009F\u00AD\u061C\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFEFF]/g, "")
    .replace(/[\u{1F1E6}-\u{1F1FF}]{2}\s*/gu, "");
}

/** 判断探针 KV 值是否属于长路径 / 命名管道 / 长技术字符串，需采用上下两行左对齐展示以避免右列拥挤 */
export function isStackedKvValue(k: string, v: string): { stacked: boolean; mono: boolean } {
  const isPathLike =
    /\\\\|\\pipe\\|https?:\/\/|HKCU\\|HKLM\\|~\/|\/[a-z0-9._-]+\//i.test(v) ||
    /通信管道|配置文件|代理地址|命名管道/.test(k);
  const isLong = v.length >= 22 || (isPathLike && v.length >= 14);
  return { stacked: isLong, mono: isPathLike };
}

/** 底层探针英文键名静态中文映射表（置于模块顶层以保持映射函数简洁） */
export const EVIDENCE_KEY_ZH_MAP: Record<string, string> = {
  Endpoint: "通信管道", Kernel: "代理内核", "Mihomo GET /proxies": "代理组接口",
  "Mihomo tun.enable": "虚拟网卡开关", "Mihomo dns.enhanced-mode": "内核 DNS 解析模式",
  "TUN 接管开关": "虚拟网卡接管", "Wintun Adapter": "虚拟网卡状态", "Wintun / Mihomo Adapter": "虚拟网卡状态",
  "Clash Verge Service": "代理系统服务", "Clash 系统服务": "代理系统服务",
  "Real DNS Probe (claude.ai)": "主站 DNS 解析", "Claude 真实 DNS": "主站 DNS 解析",
  "Fake-IP (198.18.0.0/15)": "虚拟 DNS 网段", "Proxy Exit GeoIP & Anthropic Stateless Probe": "出口属地与连通",
  "Windows ms_tcpip6 & External IPv6 Probe": "网卡 IPv6 探针", "Windows IPv6": "网卡 IPv6 绑定",
  "物理网卡 ms_tcpip6": "物理网卡 IPv6", "注册表 Tcpip6 DisabledComponents": "系统 IPv6 注册表",
  "CLI Proxy ENV & WinINET ProxyServer": "环境变量与系统代理",
  "Windows Location ConsentStore & lfsvc Service": "定位权限与服务状态", "Windows Location": "Windows 定位服务",
  "Local Contamination Scan": "本地污染残留扫描", "Bound Primary orgId & Cross-orgId Scan": "绑定主号与跨号扫描",
  "ANTHROPIC_BASE_URL / API_URL": "官方接口校验", ANTHROPIC_BASE_URL: "官方接口校验",
  "官方 API 地址校验": "官方接口校验", "settings.json ANTHROPIC_BASE_URL / API_URL": "配置文件接口",
  "System ENV (HKCU/HKLM) API Endpoints": "系统环境变量接口",
  "CLI Env (HTTP/HTTPS/ALL_PROXY & NO_PROXY)": "终端代理变量", "CLI 代理环境变量": "终端代理变量",
  WinINET: "系统代理设置", "系统代理 (WinINET)": "系统代理设置", File: "配置文件",
  "Claude Code CLI Installed": "命令行客户端", "Claude Code CLI": "命令行客户端",
  "Telemetry Cache (~/.claude/telemetry)": "遥测待传缓存",
  CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC: "关闭非必要后台流量", DISABLE_TELEMETRY: "关闭遥测统计",
  DISABLE_ERROR_REPORTING: "关闭错误堆栈上报", DISABLE_BUG_COMMAND: "关闭诊断反馈",
  "关闭 /bug 上报": "关闭诊断反馈", "Read-only Startup Audit": "开机自启项审计",
  "FD Claude Guard": "本守护启动器", "Clash Verge Rev": "代理客户端自启", "Claude Desktop": "桌面端自启",
  "NTP Drift Probe": "时钟同步探针", "NTP Server": "对时服务器", "NTP 对时服务器": "对时服务器",
  "UTC Drift": "时钟偏差", "UTC 时钟偏差": "时钟偏差", "SNTP Probe Error": "对时探测错误",
  "Elevated Helper Task": "免弹窗守护任务", "Rule Prefix": "防火墙规则前缀",
  "Rule Probe (FDClaudeGuard_KillSwitch_*)": "防火墙读写实测",
  "Browser WebRtcIPHandling Policy": "浏览器防泄露策略", "WebRTC Policy": "浏览器防泄露策略",
  "Google Chrome (已安装)": "谷歌浏览器策略", "Microsoft Edge (已安装)": "微软浏览器策略",
  "System Timezone vs Exit Region": "系统时区与出口比对",
  "Exit Geo Compliance & 24h Drift": "出口合规与稳定性",
  "Browser Proxy Extensions Audit": "浏览器代理插件审计", "Scanned Browser Profiles": "已扫描浏览器配置",
  "Proxy / VPN Extensions Found": "检出代理插件数", "Detected Proxy Extensions": "检出的代理插件",
  "Scanned Log Files": "已扫描日志文件", "Scanned Claude Log Files": "已扫描日志文件",
  "Confirmed Ban / Region Contamination Hits": "封号/禁区污染命中",
  "KYC / Permission-Pending (len=164) Notice": "实名与权限提示",
  "Topology Hygiene State": "多端拓扑卫生状态", "Desktop Accounts": "桌面端账号",
  "CLI (~/.claude.json)": "终端登录态", "Bound Primary Account": "已绑定主号",
  "Primary Candidate Label": "主号候选标识", "Observed Unique orgIds": "观测到账号组织",
  "Observed Unique accountIds": "关联账户数", "Cross-orgId Race Hits": "跨号并发冲突数",
  "CLI Stale / Cross-Polluted Reasons": "终端失效/跨号原因",
  "Claude-Data Session Dir Orphans": "残留会话目录",
  "Restricted / Portal-Verify Accounts": "受限/待核验账号",
  "Latest Cross-Account Sample": "最近跨号样本",
  "Clash Mode": "代理路由模式", "Claude-Fixed": "固定策略组", Group: "锁定策略组",
  "Node Safe": "节点安全基线", "Claude Rules": "核心分流规则", "Matched Claude Rules": "核心分流规则",
  "Claude 命中规则": "核心分流规则", "Core/KYC": "认证与服务分流", "核心与 KYC 分流": "认证与服务分流",
  "Exit Probe": "出口实时探针", "Telemetry REJECT": "遥测拦截规则",
  "CF Shield & Stripe": "人机盾与支付分流", "CF 盾与 Stripe 分流": "人机盾与支付分流",
  "Cross-Group": "跨组冲突检查", "Cross-Group CF/Stripe Advisory": "跨组冲突提示",
  Processes: "进程兜底规则", "find-process-mode": "进程识别模式",
  ipv6: "内核网络 IPv6", "Mihomo ipv6": "内核网络 IPv6", "内核 IPv6 开关": "内核网络 IPv6",
  "dns.ipv6": "域名解析 IPv6", "DNS IPv6 开关": "域名解析 IPv6",
  "Reference Active Node": "当前活跃参考节点", "Probe Status": "探针状态",
  Proxy: "本地代理地址", Source: "探测来源", Latency: "实测延迟", "Exit IP": "真实出口地址",
  "ASN / Org": "归属运营商", "归属运营商 / ASN": "归属运营商",
  "Anthropic API (api.anthropic.com)": "官方接口连通", "Anthropic API 连通": "官方接口连通",
  "Target Locked Node": "目标锁定节点", "Deep Audit Running": "后台核验进度",
  "Current Probing": "当前探测节点", "Local Logs": "本地日志审计", Timezone: "系统时区",
  "24h Landing IP Drift": "24h 落地稳定性", "24h 落地 IP 漂移": "24h 落地稳定性",
  "Bound Account Geo vs Exit": "属地与出口比对", "账号属地与出口比对": "属地与出口比对",
  "Claude Web (claude.ai/login)": "网页端登录入口", Error: "错误详情",
};

/** 将底层探针全部英文键名 100% 映射为自然易读的中文标签（覆盖 19 项预检与 Rust 真实探针） */
export function formatEvidenceKeyZh(rawKey: string): string {
  const k = asSafeStr(rawKey).trim().replace(/^\d+\.\s+/, "");
  if (EVIDENCE_KEY_ZH_MAP[k]) return EVIDENCE_KEY_ZH_MAP[k];
  if (/^Port\s+\d+/i.test(k)) return k.replace(/^Port\s+/i, "代理端口 ");
  if (/^Conflict Ports/i.test(k)) return "冲突端口";
  if (/^Observed(?: Unique)? orgIds/i.test(k)) return k.replace(/^Observed(?: Unique)? orgIds/i, "关联组织数");
  if (/^Observed(?: Unique)? accountIds/i.test(k)) return k.replace(/^Observed(?: Unique)? accountIds/i, "关联账户数");
  if (/^Single-Account KYC\/Auth Notice/i.test(k)) return "单号认证说明";
  if (/^外网 IPv6 连通探针/.test(k)) return "外网 IPv6 连通";
  if (/^Mihomo GET /i.test(k)) return "代理组接口";
  if (/^设备级定位/.test(k)) return "设备级定位权限";
  if (/^当前用户定位/.test(k)) return "当前用户定位权限";
  if (/^桌面应用定位/.test(k)) return "桌面应用定位权限";
  if (/^地理定位服务/.test(k)) return "地理定位服务 (lfsvc)";
  if (k === "状态") return "服务运行状态";
  return k;
}

/** 底层探针常见英文值静态中文映射表 */
const EVIDENCE_VAL_ZH_MAP: Record<string, string> = {
  "Not Installed": "未安装", Inactive: "未激活", "Default Official": "官方默认",
  Yes: "已安装", "No (Auto-Exempt)": "未安装（自动豁免）", Missing: "未配置", "Not Set": "未写入",
  "Blocked / Unreachable (OK)": "已阻断 / 不可达（安全）", "REACHABLE (LEAK!)": "可直连（存在泄漏）",
  "All Physical Adapters Disabled (OK)": "全部物理网卡已禁用", SingleSurfaceClean: "单端纯净（安全）",
  "未登录 [status=empty]": "未登录", "Running (clash_verge_service)": "运行中（系统服务）",
  "MATCHED (OK)": "已命中（安全）", "Safe (合规范围)": "合规安全", Writable: "可读写（就绪）",
  Online: "在线", normal: "标准模式", "0 (Clean)": "0 命中（安全）", "0 files (0 B)": "无待传缓存",
  "WebRtcIPHandling = disable_non_proxied_udp": "已禁用非代理直连",
  "HKLM / HKCU\\Software\\Policies\\{Google\\Chrome, Microsoft\\Edge}": "系统 / 用户策略注册表",
  true: "已开启", false: "已关闭", None: "无",
};

/** 将常见底层英文探针值转为温和简洁中文（查看原始探针代码时仍保留 100% 原文） */
export function formatEvidenceValueZh(rawVal: string): string {
  const v = asSafeStr(rawVal).trim();
  if (EVIDENCE_VAL_ZH_MAP[v]) return EVIDENCE_VAL_ZH_MAP[v];
  if (/^\\\\\.\\pipe\\verge-mihomo/i.test(v)) return "Mihomo 命名管道（在线）";
  if (/^Named Pipe\s+/i.test(v)) return v.replace(/^Named Pipe\s+/i, "命名管道 ");
  if (/^Online\s*\((.+)\)$/i.test(v)) return v.replace(/^Online\s*\((.+)\)$/i, "在线 ($1)");
  if (/^Offline\b/i.test(v)) return v.replace(/^Offline\b/i, "离线");
  if (/^Exempt\s*\((.+)\)$/i.test(v)) return v.replace(/^Exempt\s*\((.+)\)$/i, "已豁免 ($1)");
  if (/^Enabled on:\s*/i.test(v)) return v.replace(/^Enabled on:\s*/i, "仍启用：");
  if (/^Stable \(24h 内未漂移\) \(count=0\)$/i.test(v)) return "稳定未漂移（0 次）";
  if (/^"?1"?\s*\(已开启降噪\)$/.test(v)) return "已开启降噪";
  if (/^\d+\/\d+\s+OK$/i.test(v)) return v.replace(/\s+OK$/i, " 已覆盖（安全）");
  if (/^\d+\/\d+\s+同源\s+OK$/i.test(v)) return v.replace(/\s+OK$/i, "（安全）");
  if (/REJECT 已拦截 \(OK\)$/i.test(v)) return v.replace(/REJECT 已拦截 \(OK\)$/, "已拦截（安全）");
  return formatCleanNodeName(v)
    .replace(/\s*\(手动固定单节点=true\)/g, "（手动固定）")
    .replace(/\s*\[status=[^\]]+\]/gi, "")
    .replace(/\s*\(count=(\d+)\)/gi, "（$1 次）")
    .replace(/→\s*(?:[\u{1F1E6}-\u{1F1FF}]{2}\s*)+/gu, "→ ");
}

export function splitEvidencePair(part: string): [string, string] | null {
  // 1. 优先按 ": " 或 "：" 拆分，防止将 IPv6 (2606:4700::1111) 或 len=164 拆断
  const colonSpace = part.match(/^([^：]{1,72}?)(?::\s+|：\s*)(.+)$/);
  if (colonSpace) return [colonSpace[1].trim(), colonSpace[2].trim()];
  // 2. 次选不包含括号内参数的 Key=Value 或紧凑 Key:Value
  const eqMatch = part.match(/^([^:=：\s()]{1,64})\s*=\s*(.+)$/);
  if (eqMatch) return [eqMatch[1].trim(), eqMatch[2].trim()];
  const fallback = part.match(/^([^:=：]{1,64}?)\s*[:=：]\s*(.+)$/);
  if (fallback) return [fallback[1].trim(), fallback[2].trim()];
  return null;
}

/** 判断预检项是否支持由一键修复按钮自动修复 */
export function isAutoFixableByOneClick(item: PreflightItem): boolean {
  const summary = asSafeStr(item.summary);
  const evidence = asSafeStr(item.evidence);
  switch (item.id) {
    case "node_group":
    case "node_dns":
    case "sys_env":
    case "claude_endpoint":
    case "claude_tel":
      return true;
    case "node_proxy":
      return !summary.includes("占用");
    case "node_tun":
      return !summary.includes("未安装") && !evidence.includes("Not Installed");
    case "node_geo":
      return item.status === "warn";
    case "sys_ipv6":
    case "sys_location":
    case "claude_ban":
    case "claude_acct":
      return false;
    default:
      return false;
  }
}

/**
 * 安全可降级的实测证据键值解析器：
 * 支持单行及多行 Key: Value / Key=Value 解析，直接以中文结构化指标行清晰展示；
 * 仅对无法解析的纯堆栈/长代码串降级由折叠代码框承载。
 */
export function parseEvidenceKv(evidence: string): EvidenceKvRow[] | null {
  const safeEvidence = asSafeStr(evidence);
  if (!safeEvidence) return null;
  const rawParts = safeEvidence.split(/\r?\n|\s+\|\s+/).map((s) => s.trim()).filter(Boolean);
  if (rawParts.length < 1) return null;

  const rows: EvidenceKvRow[] = [];
  for (const part of rawParts) {
    if (/^说明[:：]/.test(part)) continue;
    const pair = splitEvidencePair(part);
    if (!pair) return null;
    const [rawK, rawV] = pair;
    if (!rawK || !rawV || /^https?$/i.test(rawK) || /^[A-Za-z]:\\/i.test(rawK) || /^[A-Za-z]$/.test(rawK)) {
      return null;
    }
    const k = formatEvidenceKeyZh(rawK);
    const isLocationPermKey = /定位权限/.test(k);
    const isLocationSvcKey = /地理定位服务|服务运行状态/.test(k);
    let v = formatEvidenceValueZh(rawV);
    if (isLocationPermKey) {
      if (/^deny$/i.test(rawV.trim())) v = "已禁止（安全）";
      else if (/^allow$/i.test(rawV.trim())) v = "已允许（存在定位暴露风险）";
    } else if (isLocationSvcKey) {
      if (/disabled/i.test(rawV) || /已禁用/.test(rawV)) v = "已禁用（安全）";
      else if (/stopped/i.test(rawV) || /已停止/.test(rawV)) v = "已停止（安全）";
    }
    // 单号卫生锁中「主号候选标识」若与「已绑定主号」完全重复，跳过冗余行
    if (k === "主号候选标识" && rows.some((prev) => prev.k === "已绑定主号" && prev.v === v)) {
      continue;
    }

    const isSafeText =
      /^(ok|pass|true|enabled|online|clean|0\s*(?:项|条|个)?[^。\n]*冲突|0\s*(?:命中|项|命中（干净）|\(clean\))|已通过|正常|在线|无泄漏|官方默认|管理员直写就绪|未登录|未登录（环境纯净）|已确认继续使用当前号|已核实放行（本次会话）|无)$/i.test(
        v
      ) ||
      /\(OK\)|（安全）|（就绪）|已阻断|无直连豁免|原生直连|已开启降噪|已豁免|已禁用非代理|全部物理网卡已禁用|稳定未漂移|直出一致|已确认静默|已拦截/i.test(
        `${rawV} ${v}`
      );
    const isSoftNotice =
      /非封号|不阻断启动|待确认当前号|仍为上次污染节点|存在旧凭据或会话残留|动态解锁池|动态轮询池|跨区分流|跨洲错配|按连接动态轮换|触发 CF 人机盾|warn|drift|待实测|待探测|待审计|待实查|待检测|待核对|待扫描|警告/i.test(
        `${rawV} ${v}`
      );

    let tone: EvidenceKvRow["tone"];
    if (isSafeText) {
      tone = "ok";
    } else if (isSoftNotice) {
      tone = "warn";
    } else if (
      /fail|error|leak|deny|offline|not installed|inactive|missing|requires admin|portal_verification|persona_kyc_verification|实锤|清记录 \+ 换节点|异常|失败|未通过|离线|未安装|未激活|未配置|泄漏|检出多账号遗留|需更换当前节点|已失效|交叉残留/i.test(
        `${rawV} ${v}`
      ) ||
      (/冲突/i.test(`${rawV} ${v}`) && !/0\s*(?:项|条|个)?[^。\n]*冲突/i.test(`${rawV} ${v}`))
    ) {
      tone = "bad";
    }
    rows.push({ k, v, tone });
  }
  return rows.length >= 1 ? rows : null;
}

export const MUST_CATEGORIES = [
  "1. 代理与节点（改 Clash 配置）",
  "2. Windows 系统环境（改系统）",
  "3. Claude 本机卫生（改 Claude）",
] as const;

export interface ConfirmedConsoleAccount {
  displayName: string;
  surfacePlan?: string;
}

/**
 * 从已通过（ok）的「单号卫生锁」项中提取当前已确认沿用的本地账号信息；
 * 若本机为 0 号纯净未登录态，返回 null，绝不误显换号提醒条。
 */
export function extractConfirmedConsoleAccount(item?: PreflightItem): ConfirmedConsoleAccount | null {
  if (!item || item.id !== "claude_acct" || item.status !== "ok") return null;
  const ev = asSafeStr(item.evidence);
  const curLine = ev.match(/^当前号:\s*(.+)$/m)?.[1]?.trim();
  const surfaceLine = ev.match(/^登录端:\s*(.+)$/m)?.[1]?.trim();
  const summaryMatch = asSafeStr(item.summary).match(/已确认继续使用当前号[（(](.+?)[）)]/)?.[1]?.trim();
  const displayName =
    curLine && curLine !== "未登录"
      ? curLine
      : summaryMatch && summaryMatch !== "未登录"
      ? summaryMatch
      : "";
  if (!displayName) return null;
  return {
    displayName,
    surfacePlan: surfaceLine && surfaceLine !== "未登录" ? surfaceLine : undefined,
  };
}

export interface ConsoleStatusPillModel {
  dotClass: string;
  label: string;
  color: string;
  cursor: "pointer" | "default";
  title: string;
  onClick?: () => void;
}

/** 推导控制台顶栏本机守护状态胶囊展示模型 */
export function buildConsoleGuardStatusPill(opts: {
  killSwitchActive: boolean;
  ksPillLabel: string;
  ksPillTitle: string;
  nodeDown: boolean;
  mustFail: number;
  needsSync: boolean;
  nodeDriftWarn: boolean;
  mustTotalCount: number;
  onOpenPolicy: () => void;
  onJumpNodesQuality: () => void;
  onFocusFirstFail: () => void;
  onSyncPreflight: () => void;
}): ConsoleStatusPillModel {
  if (opts.killSwitchActive) {
    return {
      dotClass: "guard-dot danger",
      label: opts.ksPillLabel,
      color: "var(--bad-fg)",
      cursor: "pointer",
      title: opts.ksPillTitle,
      onClick: opts.onOpenPolicy,
    };
  }
  if (opts.nodeDown) {
    return {
      dotClass: "guard-dot danger",
      label: "节点不可用",
      color: "var(--bad-fg)",
      cursor: "pointer",
      title: "当前锁定节点不可用，点击前往节点流量质量页手动更换",
      onClick: opts.onJumpNodesQuality,
    };
  }
  if (opts.mustFail > 0) {
    return {
      dotClass: "guard-dot warn",
      label: `${opts.mustFail} 项待办`,
      color: "var(--warning-fg)",
      cursor: "pointer",
      title: `当前有 ${opts.mustFail} 项必须体检未通过，点击定位首个待办项`,
      onClick: opts.onFocusFirstFail,
    };
  }
  if (opts.needsSync) {
    return {
      dotClass: "guard-dot warn",
      label: "待同步实测",
      color: "var(--warning-fg)",
      cursor: "pointer",
      title: "必检明细与最新守护快照尚未对齐，点击重新实测同步",
      onClick: opts.onSyncPreflight,
    };
  }
  if (opts.nodeDriftWarn) {
    return {
      dotClass: "guard-dot warn",
      label: "出口漂移预警",
      color: "var(--warning-fg)",
      cursor: "pointer",
      title: "检测到代理落地出口 IP 发生静默漂移，点击前往节点页核查并切回固定静态节点",
      onClick: opts.onJumpNodesQuality,
    };
  }
  return {
    dotClass: "guard-dot",
    label: "守护正常",
    color: "var(--text-1)",
    cursor: "default",
    title: `${opts.mustTotalCount} 项必须项均已实测通过，与悬浮窗守护状态一致`,
  };
}

/**
 * 判断控制台「出口节点真实可达性 (node_geo)」未通过时是否应将「重新实测当前节点」置为首选主按钮：
 * - 超时 / 探测失败 / 无法连通 Anthropic API 等瞬时波动场景：返回 true（首选原地重测）
 * - 明确落入禁区 / CF 403 拉黑 / 高危 IP / 代理离线 / 策略组未锁死 / 深度核验中：返回 false（优先引导更换节点或修复前置项）
 */
export function isNodeGeoRetestPrimary(item: PreflightItem): boolean {
  if (item.id !== "node_geo" || item.status !== "fail") return false;
  const evidence = asSafeStr(item.evidence);
  const summary = asSafeStr(item.summary);
  if (asSafeStr(item.mode) === "深度核验中" || evidence.includes("Deep Audit Running")) return false;
  const hay = `${summary}\n${evidence}`;
  if (
    /本地代理未就绪|FD_ERR_PROXY_OFFLINE|策略组尚未锁死|落入禁区|FD_ERR_RULE_DRIFT|Cloudflare 403 拉黑|高危 IP 风险/i.test(
      hay
    )
  ) {
    return false;
  }
  return true;
}

/**
 * FD Claude Guard 前端内部协议常量（严格 100% 对齐 docs/standards/protocol-constants.md）
 * 严禁自行取整或改动下列常量，单测中全量断言覆盖。
 */

export const FD_ERRORS = {
  PROXY_OFFLINE: "FD_ERR_2152",
  RULE_DRIFT: "FD_ERR_3562",
  IPV6_LEAK: "FD_ERR_4649",
  KILL_SWITCH: "FD_ERR_5304",
  LOG_POLLUTE: "FD_ERR_6817",
  BACKUP_TX: "FD_ERR_7459",
} as const;

export const DIAG_MANIFEST_MAGIC = 0x12708f87;
export const DIAG_MANIFEST_MAGIC_HEX = "0x12708F87";
export const REDACT_PLACEHOLDER = "<REDACTED:2W>";

export const EVENT_DEDUP_WINDOW_MS = 60489;
export const LOCAL_HEARTBEAT_MS = 29121;
export const FULL_AUDIT_INTERVAL_MS = 904543;

export const NODE_SAFETY_SCORE_WEIGHTS = {
  EXIT_TOPOLOGY: 0.28,
  IP_PURITY: 0.28,
  PLATFORM_ACCESS: 0.18,
  DROP_STABILITY: 0.14,
  NET_QUALITY: 0.12,
  NET_LATENCY: 0.06,
  NET_JITTER: 0.06,
} as const;

export const JITTER_WARN_MS = 50;
export const JITTER_BAD_MS = 150;
export const DROP_WARN_MIN_PCT = 0.5;
export const DROP_SEVERE_PCT = 20.0;
export const DROP_HEALED_PENALTY_RETENTION = 0.6;
export const DROP_FLAKY_SCORE_CAP = 82.0;
export const DROP_PREFERRED_MAX_PCT = 10.0;

export const NODE_SCORE_BOUNDS = {
  NON_ISOLATED_MIN: 36,
  NON_ISOLATED_MAX: 100,
  ISOLATED_CAP: 35,
  ISOLATED_BLOCKED_CAP: 25,
  HOSTING_CAP: 86,
  DRIFT_ONCE_CAP: 86,
  SAME_REGION_POOL_CAP: 82,
  CROSS_REGION_POOL_CAP: 78,
  JITTER_WARN_CAP: 88,
  JITTER_BAD_CAP: 78,
  HIGH_HISTORICAL_DROP_CAP: 85,
  HIGH_FLAKY_DROP_CAP: 80,
} as const;

/**
 * 计算网络体验分（严格 100% 对齐 Rust `calculate_network_experience_score` 与 `docs/standards/protocol-constants.md`）
 */
export function calculateNetworkExperienceScore(
  latencyMs: number | null | undefined,
  jitterMs: number,
): [number, number] {
  let lat: number;
  if (typeof latencyMs !== "number" || !Number.isFinite(latencyMs)) {
    lat = 30.0;
  } else if (latencyMs <= 80) {
    lat = 100.0;
  } else if (latencyMs <= 150) {
    lat = 100.0 - ((latencyMs - 80) / 70.0) * 12.0;
  } else if (latencyMs <= 220) {
    lat = 88.0 - ((latencyMs - 150) / 70.0) * 18.0;
  } else if (latencyMs <= 300) {
    lat = 70.0 - ((latencyMs - 220) / 80.0) * 20.0;
  } else if (latencyMs <= 500) {
    lat = 50.0 - ((latencyMs - 300) / 200.0) * 25.0;
  } else {
    lat = 15.0;
  }
  const j = Number.isFinite(jitterMs) ? Math.max(jitterMs, 0.0) : 0.0;
  let jit: number;
  if (j <= 15.0) {
    jit = 100.0;
  } else if (j <= 50.0) {
    jit = 100.0 - ((j - 15.0) / 35.0) * 35.0;
  } else if (j <= 100.0) {
    jit = 65.0 - ((j - 50.0) / 50.0) * 35.0;
  } else if (j <= 150.0) {
    jit = 30.0 - ((j - 100.0) / 50.0) * 20.0;
  } else if (j <= 250.0) {
    jit = 10.0 - ((j - 150.0) / 100.0) * 10.0;
  } else {
    jit = 0.0;
  }
  return [lat, jit];
}

export const NODE_SCORE_WEIGHTS = {
  LATENCY: 0.37,
  JITTER: 0.25,
  DROP_RATE: 0.24,
  STABILITY: 0.14,
} as const;

export const LATENCY_WARN_MS = 133;
export const DROP_RATE_REDLINE = 7.8;

export const BRAND_SHIELD_SVG = {
  viewBox: "0 0 24 24",
  strokeWidth: 1.8,
  outlinePath: "M12 22.05s8-4 8-10.02V5.09l-8-3.09-8 3.09v7.06c0 6 8 10.02 8 10.02z",
  checkPath: "m9 12.05 2 2 4-4",
} as const;

export const APP_BRAND_SUBTITLE = "Fuck Dario！！！";

// 作者 X（Twitter）、项目开源仓库与 Clash Verge Rev 官方地址集中常量
export const OFFICIAL_AUTHOR_X_HANDLE = "@Caesar_LastKing";
export const OFFICIAL_AUTHOR_X_URL = "https://x.com/Caesar_LastKing";
export const OFFICIAL_GITHUB_REPO_URL = "https://github.com/CaesarLastKing/FD-ClaudeGuard";
export const OFFICIAL_GITHUB_RELEASES_URL = "https://github.com/CaesarLastKing/FD-ClaudeGuard/releases";
export const OFFICIAL_CLASH_VERGE_REPO_URL = "https://github.com/clash-verge-rev/clash-verge-rev";
export const OFFICIAL_CLASH_VERGE_RELEASES_URL =
  "https://github.com/clash-verge-rev/clash-verge-rev/releases/latest";
export const OFFICIAL_CLAUDE_WEBSITE_URL = "https://claude.ai";
export const OFFICIAL_CLAUDE_DOWNLOAD_URL = "https://claude.ai/download";
export const OFFICIAL_CLAUDE_MSSTORE_URL = "ms-windows-store://pdp/?ProductId=9P6K58THS811";
export const OFFICIAL_CLAUDE_MSSTORE_WEB_URL = "https://apps.microsoft.com/detail/9P6K58THS811";
export const OFFICIAL_ANTHROPIC_STATUS_URL = "https://status.anthropic.com";

/** 仅对字符串返回原值，非字符串（脏快照数字/对象/数组/null）安全回退空串，防前端 .includes/.split/.trim TypeError 白屏 */
export const asSafeStr = (v: unknown): string => (typeof v === "string" ? v : "");

/**
 * 精准提取节点所在地区代码（用于严格比对同区热备 vs 跨洲切换）
 */
export function extractRegionCode(nodeName: string): string {
  const s = typeof nodeName === "string" ? nodeName : "";
  if (/(香港|Hong\s*Kong|\bHK\b|🇭🇰)/i.test(s)) return "HK";
  if (/(澳门|澳門|Macau|\bMO\b|🇲🇴)/i.test(s)) return "MO";
  if (/(台湾|台灣|Taiwan|\bTW\b|🇹🇼)/i.test(s)) return "TW";
  if (/(美国|美國|洛杉矶|硅谷|西雅图|纽约|\bUS\b|🇺🇸)/i.test(s)) return "US";
  if (/(日本|东京|大阪|\bJP\b|🇯🇵)/i.test(s)) return "JP";
  if (/(新加坡|狮城|\bSG\b|🇸🇬)/i.test(s)) return "SG";
  if (/(澳大利亚|澳洲|悉尼|墨尔本|\bAU\b|🇦🇺)/i.test(s)) return "AU";
  if (/(英国|倫敦|伦敦|\bGB\b|\bUK\b|🇬🇧)/i.test(s)) return "GB";
  if (/(德国|法兰克福|\bDE\b|🇩🇪)/i.test(s)) return "DE";
  if (/(韩国|首尔|\bKR\b|🇰🇷)/i.test(s)) return "KR";
  if (/(加拿大|\bCA\b|🇨🇦)/i.test(s)) return "CA";
  if (/(法国|巴黎|\bFR\b|🇫🇷)/i.test(s)) return "FR";
  if (/(荷兰|\bNL\b|🇳🇱)/i.test(s)) return "NL";
  const prefix = s.match(/^([A-Z]{2})[-_\s]/);
  return prefix ? prefix[1] : "GL";
}

/** Unicode Bidi 双向控制符、不可见格式控制符与 C0/C1 控制符（不含已折叠的空白分隔符） */
const NODE_NAME_CONTROL_RE =
  /[\u0000-\u001F\u007F-\u009F\u00AD\u061C\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFEFF]/g;
/** 换行、制表与 Unicode 行/段分隔符 */
const NODE_NAME_BREAK_RE = /[\r\n\t\v\f\u0085\u2028\u2029]+/g;

/**
 * 清理节点名称中的 Bidi/不可见控制符、换行制表及开头前导国旗 Emoji
 * 防止恶意节点名通过 RLO/换行视觉伪造国家/地区，并修复 Windows 下国旗退化为灰色小字母问题
 */
export function formatCleanNodeName(rawName: string): string {
  const sanitized = (typeof rawName === "string" ? rawName : "")
    .replace(NODE_NAME_BREAK_RE, " ")
    .replace(NODE_NAME_CONTROL_RE, "")
    .replace(/ {2,}/g, " ")
    .trim();
  if (!sanitized) return "";
  const cleaned = sanitized.replace(/^(?:[\u{1F1E6}-\u{1F1FF}]{2}\s*)+/u, "").trim();
  return cleaned || sanitized;
}

/**
 * 严格比对当前节点与目标节点是否属于同一地区（修复 JP -> US 误判同区热备问题）
 */
export function isSameRegionSwitch(currentNode: string, targetNode: string): boolean {
  const cur = extractRegionCode(currentNode);
  const dst = extractRegionCode(targetNode);
  if (cur === "GL" || dst === "GL") return false;
  return cur === dst;
}

const REGION_ZH_MAP: Record<string, string> = {
  US: "美国",
  JP: "日本",
  SG: "新加坡",
  TW: "台湾",
  AU: "澳大利亚",
  GB: "英国",
  UK: "英国",
  DE: "德国",
  KR: "韩国",
  CA: "加拿大",
  FR: "法国",
  NL: "荷兰",
  HK: "香港",
  MO: "澳门",
  CH: "瑞士",
  SE: "瑞典",
  IE: "爱尔兰",
  IN: "印度",
  BR: "巴西",
};

/**
 * 将地区代码转为简洁中文出口归属（供悬浮窗与审计页统一复用）
 */
export function formatRegionGeoLabel(regionCode: string): string {
  const code = (regionCode || "").trim().toUpperCase();
  if (!code || code === "GL") return "待探测";
  return REGION_ZH_MAP[code] ?? code;
}

/** Claude 5h 滚动窗口最大允许超前时长（5 小时 + 15 分钟时钟误差宽限） */
export const FIVE_HOUR_RESET_MAX_MS = (5 * 60 + 15) * 60_000;
/** Claude 7d 滚动窗口最大允许超前时长（7 天 + 1 小时时钟误差宽限） */
export const SEVEN_DAY_RESET_MAX_MS = (7 * 24 + 1) * 3_600_000;

/**
 * 判断额度重置时间是否超出对应窗口的物理上界（例如 5h 窗口倒计时 > 5h15m 必为异常/污染数据）
 */
export function isQuotaResetOutOfBounds(
  iso?: string | null,
  maxWindowMs?: number,
  nowMs = Date.now(),
): boolean {
  if (!iso || maxWindowMs == null || !Number.isFinite(maxWindowMs)) return false;
  const ts = Date.parse(iso);
  if (!Number.isFinite(ts)) return false;
  return ts - nowMs > maxWindowMs;
}

/**
 * 将 ISO-8601 重置时间格式化为精简倒计时文案（如 "2h18m" / "4d后" 或 "2h 18m 后重置"）
 * 可选传入 maxWindowMs 执行物理窗口上界防呆（超界直接返回 null，拒绝展示违背常识的倒计时）
 */
export function formatResetCountdown(
  iso?: string | null,
  compact = true,
  maxWindowMs?: number,
  nowMs: number = Date.now(),
): string | null {
  if (!iso) return null;
  const ts = Date.parse(iso);
  if (!Number.isFinite(ts)) return null;
  const diffMs = ts - nowMs;
  if (maxWindowMs != null && Number.isFinite(maxWindowMs) && diffMs > maxWindowMs) {
    return null;
  }
  // P1-5：已过重置点 (diffMs <= 0) 诚实显示已重置待刷新，绝不永久挂「即将」假状态
  if (diffMs <= 0) return compact ? "待刷新" : "已过重置点，待刷新";
  if (diffMs <= 60_000) return compact ? "即将" : "即将重置";
  const totalMins = Math.floor(diffMs / 60_000);
  const days = Math.floor(totalMins / (60 * 24));
  const hours = Math.floor((totalMins % (60 * 24)) / 60);
  const mins = totalMins % 60;
  if (days >= 1) {
    if (compact) {
      return hours > 0 ? `${days}d${hours}h` : `${days}d后`;
    }
    return hours > 0 ? `${days} 天 ${hours}h 后重置` : `${days} 天后重置`;
  }
  if (hours >= 1) {
    if (compact) {
      return `${hours}h${mins > 0 ? `${mins}m` : ""}`;
    }
    return mins > 0 ? `${hours}h ${mins}m 后重置` : `${hours}h 后重置`;
  }
  return compact ? `${mins}m` : `${mins} 分钟后重置`;
}

/**
 * 统一解析精确已过小时数：优先采用后端聚合小时字段，缺失时回退按 ISO 时间戳推算（兼容旧历史快照）。
 */
export function resolveAgeHours(
  explicitHours?: number | null,
  iso?: string | null,
  nowMs: number = Date.now(),
): number | null {
  if (typeof explicitHours === "number" && Number.isFinite(explicitHours) && explicitHours >= 0) {
    return Math.floor(explicitHours);
  }
  if (iso && typeof iso === "string") {
    const ts = Date.parse(iso);
    if (Number.isFinite(ts)) {
      const diff = Math.max(0, nowMs - ts);
      return Math.floor(diff / 3_600_000);
    }
  }
  return null;
}

/**
 * 统一时长格式化原语（注册时长 / 订阅时长 / 本机使用时长 / KYC 复核时长）：
 * - 不足 1 小时：`不足 1h`；
 * - 1~23 小时：精确显示 `${hours}h`（如 `5h`、`23h`）；
 * - 满 1 天且小于 `showHoursBelowDays`（默认 7 天）：精确显示 `${days} 天 ${remHours}h`（如 `1 天 0h`、`2 天 6h`），避免模糊成笼统天数；
 * - 满 `showHoursBelowDays` 天：简洁显示 `${days} 天`（如 `96 天`）；
 * - 无小时精度仅剩旧缓存天数时：0 天回退为 `不足 1 天`，正数显示 `${days} 天`。
 */
export function formatDurationAge(
  totalHours?: number | null,
  fallbackDays?: number | null,
  options?: { showHoursBelowDays?: number },
): string | null {
  const rawBelow = options?.showHoursBelowDays;
  const showHoursBelowDays =
    typeof rawBelow === "number" && Number.isFinite(rawBelow) ? Math.max(0, Math.floor(rawBelow)) : 7;
  if (typeof totalHours === "number" && Number.isFinite(totalHours) && totalHours >= 0) {
    const h = Math.floor(totalHours);
    if (h < 1) return "不足 1h";
    if (h < 24) return `${h}h`;
    const days = Math.floor(h / 24);
    const remHours = h % 24;
    if (days < showHoursBelowDays) {
      return `${days} 天 ${remHours}h`;
    }
    return `${days} 天`;
  }
  if (typeof fallbackDays === "number" && Number.isFinite(fallbackDays) && fallbackDays >= 0) {
    const d = Math.floor(fallbackDays);
    if (d <= 0) return "不足 1 天";
    return `${d} 天`;
  }
  return null;
}

import { asSafeStr } from "@/lib/protocol";
import type { ClaudeConn, NodeItem } from "@/types/guard";

export type AiPlatformKind = "claude" | "gemini" | "gpt";
export type AiPlatformFilter = "all" | AiPlatformKind;

export interface GptDisplayState {
  kind: "ok" | "chip";
  label: string;
  chipTone?: "warn" | "fail" | "neutral";
  tip: string;
  testId: string;
}

/**
 * 解析节点 ChatGPT / Codex (GPT) 平台展示状态。
 * 约定：仅 AGY 区分灰勾/绿勾；GPT 畅通时直接使用绿色（`.plat-ok`）。
 */
export function resolveGptDisplayState(
  n: NodeItem,
  opts?: { isCurUnavailable?: boolean }
): GptDisplayState {
  const isCurUnavailable = Boolean(opts?.isCurUnavailable);
  const status = (asSafeStr(n.gptStatus) || "unknown").trim().toLowerCase();
  const rawLabel = asSafeStr(n.gptLabel).trim();
  const detail = asSafeStr(n.gptProbeDetail).trim();
  const detailSuffix = detail ? `\n实测明细：${detail}` : "";

  if (isCurUnavailable) {
    return {
      kind: "chip",
      label: "GPT 异常",
      chipTone: "fail",
      tip: `当前锁定节点不可用，暂无法确认 ChatGPT / Codex 连通性。${detailSuffix}`,
      testId: "gpt-status-unavailable",
    };
  }

  if (status === "ok") {
    return {
      kind: "ok",
      label: "GPT",
      tip: detail
        ? `ChatGPT / Codex 探测通过。${detailSuffix}`
        : "ChatGPT / Codex 实测畅通，无 VPN 封禁或 Cloudflare 拦截盾。",
      testId: "gpt-status-ok",
    };
  }

  if (status === "blocked" || rawLabel.includes("拉黑")) {
    return {
      kind: "chip",
      label: rawLabel || "GPT 拉黑",
      chipTone: "fail",
      tip: `ChatGPT 拉黑（仅标风险 · 不阻断 Claude）：该节点出口 IP 被 chatgpt.com 判为 VPN / 数据中心拦截（Unable to load site）或 403 拒绝访问。${detailSuffix}`,
      testId: "gpt-status-blocked",
    };
  }

  if (status === "restricted" || rawLabel.includes("限区")) {
    return {
      kind: "chip",
      label: rawLabel || "GPT 限区",
      chipTone: "warn",
      tip: `ChatGPT / Codex 限区（仅标风险 · 不阻断 Claude）：OpenAI 判定该出口地区不受支持（unsupported_country_region_territory）。${detailSuffix}`,
      testId: "gpt-status-restricted",
    };
  }

  if (status === "cf_challenge" || rawLabel.includes("弹盾")) {
    return {
      kind: "chip",
      label: rawLabel || "GPT 弹盾",
      chipTone: "warn",
      tip: `ChatGPT 弹盾（仅标风险 · 不阻断 Claude）：OpenAI API 可能可用，但 chatgpt.com 网页触发 Cloudflare 人机验证盾。${detailSuffix}`,
      testId: "gpt-status-challenge",
    };
  }

  if (status === "offline" || status === "timeout" || rawLabel.includes("超时") || rawLabel.includes("离线")) {
    return {
      kind: "chip",
      label: rawLabel || "GPT 超时",
      chipTone: "fail",
      tip: `ChatGPT / Codex 探测超时或网络异常（仅标风险 · 不阻断 Claude），可点击「测节点」重测。${detailSuffix}`,
      testId: "gpt-status-offline",
    };
  }

  return {
    kind: "chip",
    label: rawLabel || "GPT 待测",
    chipTone: "neutral",
    tip: `尚未完成 ChatGPT / Codex 无状态探测；点击「测节点」或「重新核验」即可实测。${detailSuffix}`,
    testId: "gpt-status-unknown",
  };
}

const GEMINI_HOST_RE =
  /(^|\.)(gemini\.google\.com|generativelanguage\.googleapis\.com|aistudio\.google\.com|ai\.google\.dev|ai\.dev|antigravity\.google|cloudcode-pa\.googleapis\.com|daily-cloudcode-pa\.googleapis\.com|daily-cloudcode-pa\.sandbox\.googleapis\.com|aicode\.googleapis\.com|businessaicode\.googleapis\.com|deepmind\.google|deepmind\.com|makersuite\.google\.com|alkalimakersuite-pa\.clients6\.google\.com)$/i;
const GPT_HOST_RE =
  /(^|\.)(openai\.com|chatgpt\.com|oaistatic\.com|oaiusercontent\.com|chat\.com|sora\.com)$/i;
const GEMINI_PROC_RE = /^(antigravity|agy|language_server|language_server_windows_x64)(\.exe)?$/i;
const GPT_PROC_RE = /^(chatgpt|codex)(\.exe)?$/i;

/** 解析单条实时连接归属的 AI 平台（优先采用后端结构化 `aiPlatform`，缺失时按域名与进程兜底） */
export function resolveConnAiPlatform(c: ClaudeConn): AiPlatformKind {
  if (c.aiPlatform === "claude" || c.aiPlatform === "gemini" || c.aiPlatform === "gpt") {
    return c.aiPlatform;
  }
  const hostOnly = asSafeStr(c.host).replace(/:\d+$/, "").trim().toLowerCase();
  if (GPT_HOST_RE.test(hostOnly)) return "gpt";
  if (GEMINI_HOST_RE.test(hostOnly)) return "gemini";
  const proc = asSafeStr(c.process).replace(/\s*\(网页端\)\s*$/u, "").trim();
  if (GPT_PROC_RE.test(proc)) return "gpt";
  if (GEMINI_PROC_RE.test(proc)) return "gemini";
  return "claude";
}

export function getAiPlatformLabel(platform: AiPlatformKind): string {
  if (platform === "gpt") return "GPT";
  if (platform === "gemini") return "Gemini";
  return "Claude";
}

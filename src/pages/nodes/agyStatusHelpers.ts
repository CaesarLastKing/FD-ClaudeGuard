import type { NodeItem, ToastMessage } from "@/types/guard";

export interface AgyDisplayState {
  kind: "verified_ok" | "reachable" | "chip";
  label: string;
  chipTone?: "ok" | "warn" | "fail" | "neutral";
  tip: string;
  testId: string;
}

export interface AgyVerifyToastOutcome {
  ok: boolean;
  title: string;
  body: string;
  type: ToastMessage["type"];
}

/** 格式化 AGY 真实登录验证的相对时间 */
export function formatRelativeVerifyTime(unixSec?: number, nowMs = Date.now()): string {
  if (!unixSec || !Number.isFinite(unixSec) || unixSec <= 0) {
    return "历史记录";
  }
  const diffSec = Math.max(0, Math.floor((nowMs - unixSec * 1000) / 1000));
  if (diffSec < 90) return "刚刚";
  if (diffSec < 3600) return `${Math.floor(diffSec / 60)}分前`;
  if (diffSec < 86400) return `${Math.floor(diffSec / 3600)}小时前`;
  return `${Math.floor(diffSec / 86400)}天前`;
}

/** 根据实测登录状态与匿名回退状态，解析节点 AGY 展示模型 */
export function resolveAgyDisplayState(
  n: NodeItem,
  nowMs = Date.now(),
  options?: { isCurUnavailable?: boolean }
): AgyDisplayState {
  const status = (n.agyAuthStatus ?? "").trim();
  const relTime = formatRelativeVerifyTime(n.agyAuthVerifiedAtUnix, nowMs);
  const chainText = n.agyAuthExitChain?.trim()
    ? `（出口链路：${n.agyAuthExitChain.trim()}）`
    : "";
  const detailText = n.agyAuthDetail?.trim() ? `\n详情：${n.agyAuthDetail.trim()}` : "";
  const ipChangedNote =
    n.maskedIp?.trim() &&
    n.agyAuthExitIp?.trim() &&
    n.maskedIp.trim() !== n.agyAuthExitIp.trim()
      ? `\n提示：当前出口 IP（${n.maskedIp.trim()}）与上次实测时（${n.agyAuthExitIp.trim()}）不同，建议重验。`
      : "";

  if (status === "verified_ok") {
    if (options?.isCurUnavailable) {
      return {
        kind: "chip",
        chipTone: "neutral",
        label: "AGY 历史通过",
        tip: `当前锁定节点不可用，以下为上次实测通过记录（${relTime}）${chainText}，恢复后请重验。${ipChangedNote}`,
        testId: "agy-status-chip",
      };
    }
    const baseTip = n.isCurrent
      ? `已通过真实登录验证（${relTime}）：本机 agy.exe 准入通过且 Mihomo 确认流量命中当前节点 ${n.name}${chainText}（与灰色打勾的区别：这是真实账号验证通过，确实可用）。`
      : `历史实测通过（${relTime}）：此前锁定该节点时真实登录准入通过${chainText}；切回锁定后可点右侧「验 AGY」复核。`;
    return {
      kind: "verified_ok",
      label: "AGY",
      tip: `${baseTip}${ipChangedNote}`,
      testId: "agy-status-verified",
    };
  }

  if (status === "verified_restricted") {
    const region = n.agyAuthRegion?.trim() || "";
    const label = region ? `AGY 限区 · ${region}` : "AGY 限区";
    const regionNote = region ? `（Google 识别地区：${region}）` : "";
    return {
      kind: "chip",
      chipTone: "fail",
      label,
      tip: `实测地区受限（${relTime}）：本机 AGY 登录请求返回地区受限${regionNote}，且 Mihomo 已确认命中 ${n.name}${chainText}。匿名重测不会覆盖此结论。${detailText}`,
      testId: "agy-status-chip",
    };
  }

  if (status === "unauthenticated") {
    return {
      kind: "chip",
      chipTone: "neutral",
      label: "AGY 未登录",
      tip: "本机 agy.exe 未登录或登录已失效。请先在终端运行 agy login 登录后，再点右侧「验 AGY」。",
      testId: "agy-status-chip",
    };
  }

  if (status === "exit_unconfirmed") {
    return {
      kind: "chip",
      chipTone: "warn",
      label: "AGY 出口未确认",
      tip: `未能通过 Mihomo 确认流量命中当前锁定节点 ${n.name}，未写入通过或限区结论。${detailText}`,
      testId: "agy-status-chip",
    };
  }

  if (status === "cli_missing") {
    return {
      kind: "chip",
      chipTone: "neutral",
      label: "AGY 未安装",
      tip: "未在本机检测到 agy.exe，仅影响真实登录验真，不影响节点测速。",
      testId: "agy-status-chip",
    };
  }

  if (status === "error") {
    return {
      kind: "chip",
      chipTone: "warn",
      label: "AGY 验真失败",
      tip: `本机 agy.exe 真实登录验真执行失败，请稍后重试。${detailText}`,
      testId: "agy-status-chip",
    };
  }

  return resolveFallbackAnonAgyState(n);
}

/** 无实测登录结论时，按匿名探测结果回退展示灰勾或状态胶囊 */
function resolveFallbackAnonAgyState(n: NodeItem): AgyDisplayState {
  const gs = n.geminiStatus ?? "unknown";
  const gl = n.geminiLabel ?? "";

  if (gs === "ok") {
    return {
      kind: "reachable",
      label: "AGY",
      tip: "仅匿名接口可达（未验证账号准入）：匿名检测未见送中/403，但未走本机 AGY 真实登录验证，不代表实际一定可用。锁定为当前节点后，可点击右侧「验 AGY」核验。",
      testId: "agy-status-reachable",
    };
  }

  if (
    gs === "cn_redirect" ||
    gs === "restricted" ||
    gs === "limited" ||
    gl.includes("限区") ||
    gl.includes("送中") ||
    gl === "Gemini ✗"
  ) {
    return {
      kind: "chip",
      chipTone: "warn",
      label: "AGY 限区",
      tip: "匿名检测限区（标记风险 · 不禁用）：访问 Google 触发送中跳转或 403/451，Antigravity (AGY) 不可用，直接标记限区且不消耗真实登录请求；不影响 Claude 正常使用。",
      testId: "agy-status-chip",
    };
  }

  if (gl.includes("离线") || gs === "offline") {
    return {
      kind: "chip",
      chipTone: "fail",
      label: "AGY 离线",
      tip: "匿名探测超时或连接被重置，当前无法连通 Google 服务接口。",
      testId: "agy-status-chip",
    };
  }

  return {
    kind: "chip",
    chipTone: "neutral",
    label: "AGY 待测",
    tip: "尚未完成探测或上次探测超时，可在节点行右侧点击「测节点」或「验 AGY」核验。",
    testId: "agy-status-chip",
  };
}

/** 根据当前锁定节点 AGY 验真结果构造 Toast 提示 */
export function buildAgyVerifyOutcomeToast(
  curNode: NodeItem | undefined,
  currentNodeName: string
): AgyVerifyToastOutcome {
  const nodeName = curNode?.name || currentNodeName || "当前锁定节点";
  const status = (curNode?.agyAuthStatus ?? "").trim();
  const detail = curNode?.agyAuthDetail?.trim() || "";
  const chain = curNode?.agyAuthExitChain?.trim()
    ? `（出口：${curNode.agyAuthExitChain.trim()}）`
    : "";

  if (status === "verified_ok") {
    return {
      ok: true,
      title: "AGY 真实登录验证通过",
      body: `「${nodeName}」已通过本机 agy.exe 准入且 Mihomo 确认出口${chain} → 绿勾 ✓ AGY`,
      type: "ok",
    };
  }

  if (status === "verified_restricted") {
    const region = curNode?.agyAuthRegion?.trim();
    const regionTag = region ? `（地区：${region}）` : "";
    return {
      ok: false,
      title: region ? `AGY 实测限区 · ${region}` : "AGY 实测地区受限",
      body: `「${nodeName}」真实登录返回地区受限${regionTag}，Mihomo 已确认命中该节点。${detail ? ` ${detail}` : ""}`,
      type: "danger",
    };
  }

  if (status === "unauthenticated") {
    return {
      ok: false,
      title: "本机 AGY 未登录",
      body: "本机 agy.exe 未登录或登录已失效，请先在终端运行 agy login 后再点「验 AGY」。",
      type: "info",
    };
  }

  if (status === "exit_unconfirmed") {
    return {
      ok: false,
      title: "AGY 出口未确认",
      body: `未能通过 Mihomo 确认「${nodeName}」命中 AGY 流量，未写入通过或限区结论。${detail ? ` 详情：${detail}` : ""}`,
      type: "info",
    };
  }

  if (status === "cli_missing") {
    return {
      ok: false,
      title: "未检测到本机 agy.exe",
      body: "未在本机找到 agy.exe，仅影响真实登录验真，不影响节点测速。",
      type: "info",
    };
  }

  if (status === "error") {
    return {
      ok: false,
      title: "AGY 验真失败",
      body: detail || `验证「${nodeName}」AGY 真实登录准入失败，请稍后重试。`,
      type: "danger",
    };
  }

  return {
    ok: false,
    title: "AGY 验真未返回结论",
    body: detail || `未能获取「${nodeName}」的 AGY 验真状态，请确认代理已连接后重试。`,
    type: "info",
  };
}

/** 判定启动完成时是否应静默发起一次当前锁定节点 AGY 验真（排除断网/禁区/离线/忙碌态，防止卡 25s 阻塞救灾） */
export function canAutoVerifyAgyOnBootstrap(
  report: { connected: boolean; currentNode: string; nodes: NodeItem[] },
  nodeDown: boolean,
  busy: boolean
): boolean {
  if (!report.connected || !report.currentNode || nodeDown || busy) return false;
  const cur = report.nodes.find((n) => n.isCurrent);
  if (!cur) return false;
  return (
    !cur.blocked &&
    !cur.cfBlocked &&
    typeof cur.delayMs === "number" &&
    cur.claudeStatus !== "offline" &&
    cur.claudeStatus !== "blocked" &&
    cur.claudeStatus !== "cf_403"
  );
}

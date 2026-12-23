import type {
  AppConfig,
  AppConfigPatch,
  AppUpdateInfo,
  BackupInfo,
  DeepAuditProgress,
  GuardSnapshot,
  KillHoldSnapshot,
  KillReport,
  KillSwitchState,
  NodeItem,
  NodeReport,
  ToastMessage,
} from "@/types/guard";

/** Toast 轻量构造载体，供 Store 统一入队展示 */
export interface GuardToastPayload {
  title: string;
  body: string;
  type: ToastMessage["type"];
}

/** 附属面板（启动项 / 节点列表）刷新失败状态 */
export interface SideRefreshOptions {
  startupFailed?: boolean;
  nodesFailed?: boolean;
}

/** P-06 / D1 / D2 更新检查与安装结果（结构化标志优先，保留旧 string 兼容） */
export type InstallUpdateOutcome =
  | string
  | {
      status: "up_to_date" | "handed_off" | "target_changed";
      message: string;
      version?: string;
      refreshedUpdate?: AppUpdateInfo | null;
    };

/** 深度节点体检空闲初始态 */
export const IDLE_DEEP_AUDIT: DeepAuditProgress = {
  running: false,
  phase: "idle",
  currentIndex: 0,
  total: 0,
  currentNode: "",
  originalNode: "",
  currentNodeVerified: false,
  message: "",
};

/** 节点面板冷启动空态 */
export const EMPTY_NODES: NodeReport = {
  connected: false,
  endpoint: "待探测",
  groupName: "Claude-Fixed",
  currentNode: "未连接",
  totalRawNodes: 0,
  filteredBlockedCount: 0,
  nodes: [],
};

/**
 * 将主题状态同步到根节点属性与本地存储。
 * 受限环境（如无痕模式禁用 localStorage）下静默忽略持久化异常，避免阻断 UI 渲染。
 */
export function applyThemeToDom(theme: "dark" | "light"): void {
  if (typeof document !== "undefined") {
    document.documentElement.setAttribute("data-theme", theme);
  }
  try {
    if (typeof window !== "undefined" && window.localStorage) {
      window.localStorage.setItem("fd-guard-theme", theme);
    }
  } catch {
    // 忽略无痕/受限环境下的 localStorage 异常
  }
}

/**
 * 基于前端补丁与后端真实落盘配置生成配置更新提示，确保提示与实际生效状态一致。
 */
export function buildConfigUpdatedToast(
  patch: AppConfigPatch,
  updated: AppConfig,
  toastLabel: string
): GuardToastPayload {
  const firstKey = Object.keys(patch)[0] as keyof AppConfig | undefined;
  const realVal = firstKey !== undefined ? updated[firstKey] : undefined;
  const isBool = typeof realVal === "boolean";
  const suffix = isBool ? (realVal ? "已开启" : "已关闭") : "已更新";
  const body =
    patch.bootHudOnly === true && updated.bootHudOnly
      ? "下次开机将只显示桌面悬浮状态卡，不弹出主控制台。"
      : patch.notifyEnabled === false && !updated.notifyEnabled
      ? "已静音普通预警；熔断与防裸奔等危急警报仍保持强制提醒。"
      : "配置策略已实时保存。";
  return {
    title: `${toastLabel}${suffix}`,
    body,
    type: realVal === false ? "info" : "ok",
  };
}

/**
 * 生成附属刷新失败附注；全部成功时返回空字符串。
 */
export function formatSideRefreshNote(opts: SideRefreshOptions): string {
  const startupFailed = Boolean(opts.startupFailed);
  const nodesFailed = Boolean(opts.nodesFailed);
  if (startupFailed && nodesFailed) {
    return "（注：启动项与节点面板暂未刷新，已保留上次结果）";
  }
  if (startupFailed) {
    return "（注：启动项面板暂未刷新，已保留上次结果）";
  }
  if (nodesFailed) {
    return "（注：节点面板暂未刷新，已保留上次结果）";
  }
  return "";
}

/**
 * 若附属刷新存在降级失败，将对应附注追加到基础提示正文末尾。
 */
export function appendSideRefreshNote(
  baseBody: string,
  opts: SideRefreshOptions = {}
): string {
  const note = formatSideRefreshNote(opts);
  return note ? `${baseBody}${note}` : baseBody;
}

/**
 * P-01：严格区分单项修复的三种终态（自动通过 / 需手动完成 / 自动复测仍未通过），
 * 并透传附属面板刷新降级附注。
 */
export function buildFixItemToast(
  res: {
    success: boolean;
    requiresManualStep: boolean;
    actionOk?: boolean | null;
    message: string;
  },
  sideOpts: SideRefreshOptions = {}
): GuardToastPayload {
  const body = appendSideRefreshNote(res.message, sideOpts);
  if (res.success && !res.requiresManualStep) {
    if (res.actionOk === false) {
      return {
        title: "当前项实测已通过（自动写入未生效）",
        body,
        type: "info",
      };
    }
    return {
      title: "已自动修复并实测通过",
      body,
      type: "ok",
    };
  }
  if (res.requiresManualStep) {
    return {
      title: "需要你手动完成操作",
      body,
      type: "info",
    };
  }
  return {
    title: "自动修复后复测仍未通过",
    body,
    type: "danger",
  };
}

/**
 * P-03：按实际采纳快照的必检计数构造刷新预检提示，防止 `0/0` 空快照误报全部通过。
 */
export function buildRefreshPreflightToast(
  acceptedSnapshot: GuardSnapshot
): GuardToastPayload {
  if (!Number.isFinite(acceptedSnapshot.mustTotal) || acceptedSnapshot.mustTotal <= 0) {
    return {
      title: "预检结果待同步",
      body: "尚未取得有效必检计数，请稍后重新实测。",
      type: "info",
    };
  }
  const allMustPassed = acceptedSnapshot.mustPassed === acceptedSnapshot.mustTotal;
  return {
    title: "已重跑全部真实探针",
    body: `必须项通过 ${acceptedSnapshot.mustPassed}/${acceptedSnapshot.mustTotal}，建议项通过 ${acceptedSnapshot.optPassed}/${acceptedSnapshot.optTotal}，15 分钟自动巡检已重置。`,
    type: allMustPassed ? "ok" : "info",
  };
}

/**
 * P-06：按结构化安装结果标志生成更新提示；兼容旧字符串返回值时不猜文案语义。
 */
export function buildInstallUpdateToast(
  outcome: InstallUpdateOutcome
): GuardToastPayload {
  if (typeof outcome === "string") {
    return {
      title: "更新检查与安装结果",
      body: outcome,
      type: "info",
    };
  }
  if (outcome.status === "handed_off") {
    return {
      title: "更新包校验通过",
      body: outcome.message,
      type: "ok",
    };
  }
  if (outcome.status === "target_changed") {
    return {
      title: "发现更新版本已变更",
      body: outcome.message,
      type: "info",
    };
  }
  return {
    title: "当前已是最新版本",
    body: outcome.message,
    type: "info",
  };
}

/**
 * D1 & D2：根据安装更新结果计算同步后的 `updateInfo`（无需变更时返回 `undefined`）。
 * - `up_to_date`：彻底清除旧 `available: true`、顶栏提示与旧 `notes` 残留；
 * - `target_changed`：远端目标版本已变更，刷新展示最新版本号与更新说明，等待用户确认后再次安装。
 */
export function resolveUpdateInfoAfterInstall(
  prevInfo: AppUpdateInfo | null,
  outcome: InstallUpdateOutcome
): AppUpdateInfo | null | undefined {
  if (typeof outcome === "string") {
    return undefined;
  }
  if (outcome.status === "up_to_date") {
    return (
      outcome.refreshedUpdate ??
      (prevInfo
        ? {
            ...prevInfo,
            available: false,
            latestVersion: outcome.version ?? prevInfo.currentVersion,
            publishedAt: null,
            notes: null,
            message: outcome.message,
          }
        : null)
    );
  }
  if (outcome.status === "target_changed" && outcome.refreshedUpdate) {
    return outcome.refreshedUpdate;
  }
  return undefined;
}

/**
 * 诚实白名单评估「当前锁定节点原地重测」结果（杜绝 unknown / snapshot.nodeDown / cf_challenge 假绿误报）
 */
export function evaluateCurrentNodeRetestOutcome(
  cur: NodeItem | undefined,
  fallbackNodeName: string,
  snapshotNodeDown: boolean
): { ok: boolean; toast: GuardToastPayload } {
  const nodeName = cur?.name || fallbackNodeName || "当前锁定节点";
  const basicUsable = Boolean(
    cur &&
      !cur.blocked &&
      !cur.cfBlocked &&
      cur.delayMs !== null &&
      !snapshotNodeDown
  );
  if (basicUsable && cur && cur.claudeStatus === "ok") {
    return {
      ok: true,
      toast: {
        title: "当前锁定节点原地重测通过",
        body: `${nodeName} 实测可达（${cur.delayMs} ms · 全程未切换代理组）。`,
        type: "ok",
      },
    };
  }
  if (basicUsable && cur && cur.claudeStatus === "cf_challenge") {
    return {
      ok: true,
      toast: {
        title: "当前节点可达但网页触发 CF 弹盾",
        body: `${nodeName} API 可达（${cur.delayMs} ms），但网页登录入口触发 Cloudflare 质询，如频繁弹盾建议更换同区纯净节点。`,
        type: "info",
      },
    };
  }
  const reason = snapshotNodeDown
    ? "控制台实测仍不可达"
    : !cur
    ? "未在合规列表检出当前节点"
    : cur.claudeStatus === "unknown"
    ? "尚未取得有效连通结论"
    : cur.claudeLabel || "连接超时";
  return {
    ok: false,
    toast: {
      title: "当前锁定节点仍不可用",
      body: `${nodeName} 原地复测未通过（${reason}），建议切换同区热备节点。`,
      type: "danger",
    },
  };
}

/**
 * E2：按后端返回的 KillHoldSnapshot 真实状态生成解除盯防锁提示，
 * 避免事务锁或熔断联动期间后端原样返回激活态时误报“已解除”。
 */
export function buildReleaseKillHoldToast(hs: KillHoldSnapshot): GuardToastPayload {
  if (hs.txLocked) {
    return {
      title: "事务保护中，暂不可解除盯防锁",
      body: "备份、还原或熔断事务正在执行，防复活盯防锁仍保持生效，请待操作完成后自动释放。",
      type: "info",
    };
  }
  if (hs.active) {
    const detail = hs.reason
      ? `当前盯防锁未能解除（${hs.reason}），仍保持 250ms 强杀盯防。`
      : `当前防复活盯防锁仍在生效${hs.remainingSecs > 0 ? `（剩余 ${hs.remainingSecs}s）` : ""}，请稍后重试。`;
    return {
      title: "防复活盯防锁仍在生效",
      body: detail,
      type: "info",
    };
  }
  return {
    title: "已解除防复活盯防锁",
    body: "已停止 250ms 强杀盯防，现在可按需安全启动 Claude。",
    type: "info",
  };
}

/**
 * E3：统一按强杀后残留进程数 `afterCount` 生成提示，严禁仍有残留时误报绿色成功。
 */
export function buildKillClaudeToast(
  rep: Pick<KillReport, "afterCount" | "message">,
  okTitle: string
): GuardToastPayload {
  const afterCount = rep.afterCount;
  if (typeof afterCount === "number" && Number.isFinite(afterCount) && afterCount === 0) {
    return {
      title: okTitle,
      body: rep.message,
      type: "ok",
    };
  }
  if (typeof afterCount === "number" && Number.isFinite(afterCount) && afterCount > 0) {
    return {
      title: `仍有 ${afterCount} 个 Claude 进程残留`,
      body:
        rep.message ||
        `强杀后仍检测到 ${afterCount} 个 Claude 进程运行中，请检查权限或手动关闭后重试。`,
      type: "danger",
    };
  }
  return {
    title: "强杀结果未能确认清零",
    body: rep.message || "未能确认后台 Claude 进程是否已全部退出，请刷新复核。",
    type: "danger",
  };
}

/**
 * E4：统一根据解除熔断返回的 KillSwitchState 构造提示（防 active 仍为 true 时假绿误报）。
 */
export function buildReleaseKillswitchToast(ks: KillSwitchState): GuardToastPayload {
  if (ks.active) {
    return {
      title: "防火墙熔断未能完全解除",
      body: ks.reason || "熔断保护仍处于激活状态，请检查管理员权限或防火墙规则后重试。",
      type: "danger",
    };
  }
  return {
    title: "已解除熔断与盯防锁",
    body: "防火墙阻断规则与事务盯防锁已同步释放，正在重跑真实探针复核。",
    type: "ok",
  };
}

/**
 * 域F跨域请求：构造清理成功提示正文，存在 `info.notice` 时将其附在原提示之后。
 */
export function buildCleanSuccessToastBody(
  info: Pick<BackupInfo, "fileName" | "sizeLabel" | "notice">,
  skipBackup: boolean
): string {
  const base = skipBackup
    ? "已按勾选项彻底洗净旧号登录态与设备指纹，未在磁盘保留凭据明文 ZIP 备份。"
    : `已归档至 ${info.fileName}（${info.sizeLabel}），未勾选项与受保护项（程序本体 / VM 镜像）保持 100% 完好。`;
  const notice = typeof info.notice === "string" ? info.notice.trim() : "";
  return notice ? `${base} ${notice}` : base;
}

/**
 * 构造切换锁定节点的结果提示（抽离纯逻辑保持 guardStore 精简）。
 */
export function buildSwitchNodeToast(params: {
  name: string;
  switched?: boolean;
  message: string;
  snapNode: string;
  reportVal: NodeReport | null;
  nodesFailed: boolean;
  configPersisted?: boolean;
  cleanupFailed?: boolean;
  warnings?: string[];
}): GuardToastPayload {
  const { name, switched, message, snapNode, reportVal, nodesFailed } = params;
  const reportNode = (reportVal?.currentNode ?? "").trim();
  const reportMatches =
    reportVal !== null &&
    (reportNode === name ||
      (Array.isArray(reportVal.nodes) && reportVal.nodes.some((n) => n.name === name && n.isCurrent)));
  const warnings = Array.isArray(params.warnings) ? params.warnings.filter(Boolean) : [];
  const hasWarn = params.configPersisted === false || params.cleanupFailed === true || warnings.length > 0;
  if (switched === false || (snapNode !== "" && snapNode !== name) || (reportVal !== null && !reportMatches)) {
    const detail = `期望锁定 ${name}，快照读回 ${snapNode || "空"}，节点列表读回 ${reportVal ? reportNode || "空" : "刷新失败"}${message ? `（${message}）` : ""}`;
    return { title: "切换未生效或读回不一致", body: detail, type: "danger" };
  }
  if (!snapNode && nodesFailed) {
    return {
      title: "切换结果待确认",
      body: message || `尚未读回 ${name} 的最新状态，请刷新确认。`,
      type: "info",
    };
  }
  if (hasWarn) {
    return {
      title: "节点已切换（存在部分告警）",
      body: appendSideRefreshNote(warnings.join("；") || message, { nodesFailed }),
      type: "info",
    };
  }
  return {
    title: "已切换锁定节点",
    body: appendSideRefreshNote(message, { nodesFailed }),
    type: "ok",
  };
}

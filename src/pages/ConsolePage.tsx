import { useEffect, useState } from "react";
import { Check, ChevronRight, Copy, ExternalLink, Loader2, Lock, Play, Power, RefreshCw, ShieldAlert, Trash2, User } from "lucide-react";
import { CheckIcon } from "@/components/CheckIcon";
import { ThinScrollArea } from "@/components/ThinScrollArea";
import { buildOrcaKillHoldModal, resolveClaudeProcBreakdown } from "@/components/ClaudeProcHostChips";
import { resolveKillSwitchUiCopy } from "@/components/settings/securityPolicies";
import { ipc, isTauriRuntime } from "@/lib/ipc";
import { evaluateConsolePreflightGate } from "@/lib/preflightGate";
import {
  asSafeStr,
  formatCleanNodeName,
  FULL_AUDIT_INTERVAL_MS,
  OFFICIAL_ANTHROPIC_STATUS_URL,
} from "@/lib/protocol";
import {
  buildConsoleGuardStatusPill,
  extractConfirmedConsoleAccount,
  formatEvidenceKeyZh,
  formatEvidenceValueZh,
  isAutoFixableByOneClick,
  isStackedKvValue,
  MUST_CATEGORIES,
  parseEvidenceKv,
  stripFlagEmoji,
  type EvidenceKvRow,
} from "@/pages/console/consoleHelpers";
import { NodeGeoFailActions } from "@/pages/console/NodeGeoFailActions";
import { useGuardStore } from "@/stores/guardStore";
import type { PreflightItem } from "@/types/guard";

export {
  formatEvidenceKeyZh,
  formatEvidenceValueZh,
  isAutoFixableByOneClick,
  isStackedKvValue,
  parseEvidenceKv,
  type EvidenceKvRow,
};

/**
 * 格式化控制台巡检状态倒计时文案，严格区分「复核执行中 / 倒计时等待 / 深检顺延 / 到达截止待触发」
 */
export function formatAuditCountdownLabel(params: {
  remainSec: number;
  refreshing: boolean;
  deepAuditRunning: boolean;
}): string {
  if (params.refreshing) return "复核中...";
  if (params.remainSec > 0) {
    const mm = String(Math.floor(params.remainSec / 60)).padStart(2, "0");
    const ss = String(params.remainSec % 60).padStart(2, "0");
    return `巡检 ${mm}:${ss}`;
  }
  if (params.deepAuditRunning) return "深检中已顺延";
  return "即将复核";
}

export function ConsolePage() {
  const preflight = useGuardStore((s) => s.preflight);
  const snapshot = useGuardStore((s) => s.snapshot);
  const checking = useGuardStore((s) => s.checking);
  const fixing = useGuardStore((s) => s.fixing);
  const fixingItemId = useGuardStore((s) => s.fixingItemId);
  const launching = useGuardStore((s) => s.launching);
  const exitingClaude = useGuardStore((s) => s.exitingClaude);
  const selectedId = useGuardStore((s) => s.selectedCheckId);
  const setSelectedId = useGuardStore((s) => s.setSelectedCheckId);
  const refreshPreflight = useGuardStore((s) => s.refreshPreflight);
  const retestingCurrentNode = useGuardStore((s) => s.retestingCurrentNode);
  const verifyingAgyNode = useGuardStore((s) => s.verifyingAgyNode);
  const retestCurrentLockedNode = useGuardStore((s) => s.retestCurrentLockedNode);
  const fixPreflightItem = useGuardStore((s) => s.fixPreflightItem);
  const oneClickFixAll = useGuardStore((s) => s.oneClickFixAll);
  const safeLaunchClaude = useGuardStore((s) => s.safeLaunchClaude);
  const safeExitClaude = useGuardStore((s) => s.safeExitClaude);
  const openRiskModal = useGuardStore((s) => s.openRiskModal);
  const openCleanModal = useGuardStore((s) => s.openCleanModal);
  const openSettingsModal = useGuardStore((s) => s.openSettingsModal);
  const networkRescueAlert = useGuardStore((s) => s.networkRescueAlert);
  const pushToast = useGuardStore((s) => s.pushToast);

  const [exportingDiag, setExportingDiag] = useState(false);
  const [releasingKs, setReleasingKs] = useState(false);
  const [resettingDrift, setResettingDrift] = useState(false);
  const [confirmingAcct, setConfirmingAcct] = useState(false);
  const [ackingBanWarn, setAckingBanWarn] = useState(false);
  const [ackingExitNode, setAckingExitNode] = useState(false);
  const [showRawEvidence, setShowRawEvidence] = useState(false);
  const [copiedEvidence, setCopiedEvidence] = useState(false);

  useEffect(() => {
    setShowRawEvidence(false);
    setCopiedEvidence(false);
  }, [selectedId]);
  const config = useGuardStore((s) => s.config);
  const updateConfig = useGuardStore((s) => s.updateConfig);
  const deepAudit = useGuardStore((s) => s.deepAudit);
  const cancelDeepNodeAudit = useGuardStore((s) => s.cancelDeepNodeAudit);
  const setActiveTab = useGuardStore((s) => s.setActiveTab);
  const setNodesSubTab = useGuardStore((s) => s.setNodesSubTab);
  const setNodesQualityFilter = useGuardStore((s) => s.setNodesQualityFilter);

  const [remainSec, setRemainSec] = useState<number>(() =>
    Math.max(1, Math.round((FULL_AUDIT_INTERVAL_MS * 2) / 1000))
  );

  useEffect(() => {
    const syncRemain = () => {
      const target = snapshot.nextFullAuditEpochMs;
      if (target > Date.now()) {
        setRemainSec(Math.max(1, Math.round((target - Date.now()) / 1000)));
      } else {
        setRemainSec(0);
      }
    };
    syncRemain();
    // 直接按 wall-clock 目标时间戳重算剩余秒数，避免电脑休眠或后台节流导致倒计时漂移
    const timer = window.setInterval(syncRemain, 1000);
    return () => window.clearInterval(timer);
  }, [snapshot.nextFullAuditEpochMs]);

  const auditCountdownLabel = formatAuditCountdownLabel({
    remainSec,
    refreshing: checking,
    deepAuditRunning: deepAudit.running,
  });

  const items = preflight.items;
  const gate = evaluateConsolePreflightGate(preflight, snapshot);
  const { mustAll, mustOk, mustPending, hardFailCount, warnCount, needsSync, blocked } = gate;
  const mustFail = mustPending;
  const autoFixableCount = mustAll.filter(
    (x) => x.status !== "ok" && isAutoFixableByOneClick(x)
  ).length;
  const optAll = items.filter((x) => x.part === "opt");
  const optOk = optAll.filter((x) => x.status === "ok").length;
  const acctItem = items.find((x) => x.id === "claude_acct");
  const confirmedAccount = extractConfirmedConsoleAccount(acctItem);
  const showConfirmedAccountStrip =
    snapshot.bgClaudeProcs === 0 &&
    !blocked &&
    !snapshot.killSwitchActive &&
    !snapshot.nodeDown &&
    confirmedAccount !== null;
  const ksUiCopy = resolveKillSwitchUiCopy(
    snapshot.killSwitchActive,
    snapshot.killSwitchFirewallApplied
  );
  const guardStatusPill = buildConsoleGuardStatusPill({
    killSwitchActive: snapshot.killSwitchActive,
    ksPillLabel: ksUiCopy.consolePillLabel,
    ksPillTitle: ksUiCopy.consolePillTitle,
    nodeDown: snapshot.nodeDown,
    mustFail,
    needsSync,
    nodeDriftWarn: Boolean(snapshot.nodeDriftWarn),
    mustTotalCount: mustAll.length,
    onOpenPolicy: () => useGuardStore.getState().openSettingsModal("policy"),
    onJumpNodesQuality: () => {
      setActiveTab("nodes");
      useGuardStore.getState().setNodesSubTab("quality");
    },
    onFocusFirstFail: () => {
      const firstFail = mustAll.find((x) => x.status !== "ok");
      if (firstFail) setSelectedId(firstFail.id);
    },
    onSyncPreflight: () => void refreshPreflight(),
  });

  const selectedItem = items.find((x) => x.id === selectedId) ?? items[0];
  const procBreakdown = resolveClaudeProcBreakdown(snapshot);
  const requestSafeExitClaude = () => {
    if (procBreakdown.hasOrca) {
      openRiskModal(
        buildOrcaKillHoldModal(procBreakdown, config.killHoldSeconds ?? 45, () => safeExitClaude())
      );
      return;
    }
    void safeExitClaude();
  };

  const handleExportDiag = async (itemId: string) => {
    setExportingDiag(true);
    try {
      const res = await ipc.exportAiDiagnosticBundle(itemId);
      let copiedOk = false;
      if (navigator.clipboard?.writeText) {
        copiedOk = await navigator.clipboard
          .writeText(res.promptMarkdown)
          .then(() => true)
          .catch(() => false);
      }
      pushToast(
        copiedOk
          ? "已导出脱敏诊断包并复制 AI 排障提示词"
          : "已导出脱敏诊断包（剪贴板复制失败，请从包内查看）",
        `保存路径：${res.zipPath}（含最近 7 天脱敏 JSONL 运行日志与 ai-review-prompt.md 复盘模板）`,
        "ok",
        {
          durationMs: 6500,
          action: {
            label: "打开所在文件夹",
            onClick: () =>
              void ipc
                .openFileFolder(res.zipPath)
                .catch((err) => pushToast("打开文件夹失败", String(err), "danger")),
          },
        }
      );
    } catch (err) {
      pushToast("导出诊断包失败", String(err), "danger");
    } finally {
      setExportingDiag(false);
    }
  };

  const handleConfirmCurrentAccount = async () => {
    if (confirmingAcct || checking || fixing) return;
    setConfirmingAcct(true);
    try {
      const nextReport = await ipc.confirmCurrentAccount();
      useGuardStore.getState().setPreflightFromEvent(nextReport);
      if (isTauriRuntime()) {
        const snap = await ipc.getSnapshot().catch(() => null);
        if (snap) useGuardStore.getState().setSnapshot(snap);
      } else {
        const mustItems = nextReport.items.filter((x) => x.part === "must");
        const okCount = mustItems.filter((x) => x.status === "ok").length;
        const curSnap = useGuardStore.getState().snapshot;
        useGuardStore.getState().setSnapshot({
          ...curSnap,
          mustPassed: okCount,
          mustTotal: mustItems.length,
        });
      }
      pushToast("已确认继续使用当前号", "单号卫生锁已放行，本机未检出其他账号混登。", "ok");
    } catch (err) {
      pushToast("确认当前号失败", String(err), "danger");
    } finally {
      setConfirmingAcct(false);
    }
  };

  const handleAckBanWarn = async (toastTitle: string) => {
    if (ackingBanWarn || checking || fixing) return;
    setAckingBanWarn(true);
    try {
      const nextReport = await ipc.acknowledgeBanWarnSession();
      useGuardStore.getState().setPreflightFromEvent(nextReport);
      if (isTauriRuntime()) {
        const snap = await ipc.getSnapshot().catch(() => null);
        if (snap) useGuardStore.getState().setSnapshot(snap);
      } else {
        const mustItems = nextReport.items.filter((x) => x.part === "must");
        const okCount = mustItems.filter((x) => x.status === "ok").length;
        const curSnap = useGuardStore.getState().snapshot;
        useGuardStore.getState().setSnapshot({
          ...curSnap,
          mustPassed: okCount,
          mustTotal: mustItems.length,
        });
      }
      pushToast(toastTitle, "当前会话已核实并放行本次风险提示。", "ok");
    } catch (err) {
      pushToast("确认放行失败", String(err), "danger");
    } finally {
      setAckingBanWarn(false);
    }
  };

  /**
   * 控制台必须项点击处理：
   * - claude_ban：弹出透明分项清理弹窗，或引导前往节点流量换节点
   * - claude_acct：单号 Warn 时确认当前号或清理；多号 Fail 时仅引导清理全部登录状态
   */
  const handleFixItemClick = (item: PreflightItem) => {
    if (item.id === "node_proxy" && !snapshot.clashInstalled && !snapshot.clashOnline) {
      useGuardStore.getState().openSettingsModal("update");
      pushToast(
        "尚未检测到 Clash Verge Rev",
        "已为你打开「版本更新 → 代理核心依赖」安装入口，请先下载安装后再启动。",
        "info"
      );
      return;
    }
    if (item.id === "node_geo" || item.id === "opt_exit_geo") {
      setActiveTab("nodes");
      setNodesSubTab("quality");
      if (item.fixLabel?.includes("切回同区")) {
        setNodesQualityFilter("same");
      } else if (asSafeStr(item.fixLabel).includes("固定单 IP")) {
        setNodesQualityFilter("fixed");
      } else {
        setNodesQualityFilter("usable");
      }
      return;
    }
    if (item.id === "claude_ban") {
      if (item.status === "warn" && asSafeStr(item.fixLabel).includes("节点流量")) {
        setActiveTab("nodes");
        setNodesSubTab("quality");
        return;
      }
      openCleanModal({
        sourceLabel: "来自控制台 · 本地封号与身份认证审查",
      });
      return;
    }

    if (item.id === "claude_acct") {
      if (
        item.status === "warn" &&
        (asSafeStr(item.fixLabel).includes("确认继续使用当前号") || asSafeStr(item.summary).includes("确认"))
      ) {
        void handleConfirmCurrentAccount();
        return;
      }
      openCleanModal({
        sourceLabel: "来自控制台 · 单号卫生锁（清理登录状态）",
      });
      return;
    }
    void fixPreflightItem(item.id);
  };

  const renderCheckRow = (it: PreflightItem) => {
    const isSelected = selectedId === it.id;
    const isFail = it.status === "fail";
    const isWarn = it.status === "warn";
    const boxCls = isFail
      ? "guard-icon-box is-fail"
      : isWarn
      ? "guard-icon-box is-warn"
      : "guard-icon-box";
    const chip = isFail ? (
      <span className="guard-chip guard-chip-fail" style={{ minWidth: 54 }}>
        未通过
      </span>
    ) : isWarn ? (
      <span className="guard-chip guard-chip-warn" style={{ minWidth: 54 }}>
        风险提示
      </span>
    ) : (
      <span className="guard-chip guard-chip-pass" style={{ minWidth: 54 }}>
        已通过
      </span>
    );

    return (
      <div
        key={it.id}
        role="button"
        tabIndex={0}
        className={`guard-row ${isSelected ? "selected" : ""}`}
        onClick={() => setSelectedId(it.id)}
        onKeyDown={(e) => {
          if (e.key === "Enter" || e.key === " ") {
            e.preventDefault();
            setSelectedId(it.id);
          }
        }}
      >
        <div style={{ display: "flex", alignItems: "center", gap: 12, minWidth: 0, flex: 1 }}>
          <div className={boxCls}>
            <CheckIcon name={it.icon} size={14.5} />
          </div>
          <div style={{ minWidth: 0, flex: 1 }}>
            <div
              style={{
                fontSize: 12.5,
                fontWeight: 400,
                color: isSelected ? "var(--text-strong)" : "var(--text-1)",
                lineHeight: 1.38,
                whiteSpace: "nowrap",
                overflow: "hidden",
                textOverflow: "ellipsis",
              }}
            >
              {it.title}
            </div>
            <div
              className="tabular"
              style={{
                fontSize: 11.5,
                color: "var(--text-2)",
                marginTop: 2,
                lineHeight: 1.45,
                whiteSpace: "nowrap",
                overflow: "hidden",
                textOverflow: "ellipsis",
              }}
            >
              {stripFlagEmoji(it.summary)}
            </div>
          </div>
        </div>
        <div style={{ display: "flex", alignItems: "center", gap: 8, flexShrink: 0 }}>
          {chip}
          <ChevronRight
            size={12.5}
            strokeWidth={1.5}
            style={{ color: isSelected ? "var(--text-2)" : "var(--text-4)", flexShrink: 0 }}
          />
        </div>
      </div>
    );
  };

  const openReleaseKillswitchModal = () => {
    openRiskModal({
      tone: "warn",
      badge: "解除自动熔断",
      title: "确认解除防火墙熔断并释放盯防锁？",
      subtitle:
        "解除后将删除 FDClaudeGuard_KillSwitch 防火墙阻断规则并同步解除事务盯防，恢复 Claude 通信",
      rows: [
        {
          label: "当前保护",
          value: ksUiCopy.releaseModalCurrentProtection,
          tone: "danger",
        },
        {
          label: "放行建议",
          value:
            mustFail > 0
              ? `当前仍有 ${mustFail} 项必须体检未通过，建议解除熔断前先修复异常项`
              : `当前 ${mustAll.length} 项必须体检已全部通过，可安全解除熔断与恢复启动`,
          tone: mustFail > 0 ? "danger" : "ok",
        },
      ],
      primaryLabel: "确认解除熔断并复测",
      onPrimary: async () => {
        setReleasingKs(true);
        try {
          await ipc.forceReleaseKillswitch(true);
          pushToast(
            "已解除自动熔断与盯防锁",
            "防火墙阻断规则与事务盯防锁已同步释放，正在重跑真实探针复核。",
            "ok"
          );
          await refreshPreflight(true);
        } catch (err) {
          pushToast("解除熔断失败", String(err), "danger");
        } finally {
          setReleasingKs(false);
        }
      },
    });
  };

  const officialStatusAbnormal = Boolean(
    snapshot.anthropicStatusIndicator &&
      snapshot.anthropicStatusIndicator !== "none" &&
      snapshot.anthropicStatusIndicator !== "unknown"
  );

  return (
    <section
      style={{
        display: "flex",
        flex: 1,
        minHeight: 0,
        flexDirection: "column",
        background: "var(--bg-canvas)",
      }}
    >
      {/* 58px 极简页头：移除「安全守则」按钮，保留原位守护状态灯 + 重新实测 + 唯一主 CTA */}
      <div className="page-hd">
        <div className="page-hd-left">
          <h1 className="page-title">控制台</h1>
          <span className="page-sub tabular" data-testid="console-audit-countdown">
            {snapshot.bgClaudeProcs > 0
              ? `事件守护 · 30m 漂移复核 · ${auditCountdownLabel}`
              : "事件守护 · 0 进程待机省流"}
          </span>
          {config.calm24h && (
            <button
              type="button"
              className="guard-chip guard-chip-mode"
              style={{ cursor: "pointer", height: 20 }}
              onClick={() => useGuardStore.getState().openSettingsModal("policy")}
              title="已开启 24h 冷静保护期，点击前往「安全策略」调整"
            >
              24h 冷静期
            </button>
          )}
          {deepAudit.running && (
            <span
              data-testid="console-deep-audit-badge"
              className="guard-chip guard-chip-warn tabular"
              style={{ height: 20, gap: 5 }}
              title={deepAudit.message}
            >
              <Loader2 size={10} strokeWidth={2} className="guard-spin" />
              <span>
                核验节点 {deepAudit.currentIndex}/{deepAudit.total || "?"}
              </span>
              <button
                type="button"
                onClick={() => void cancelDeepNodeAudit()}
                style={{
                  border: "none",
                  background: "transparent",
                  color: "inherit",
                  fontSize: 10.5,
                  textDecoration: "underline",
                  cursor: "pointer",
                  padding: 0,
                  marginLeft: 2,
                }}
              >
                停止
              </button>
            </span>
          )}
        </div>

        <div style={{ display: "flex", alignItems: "center", gap: 8, flexShrink: 0 }}>
          {officialStatusAbnormal && (
            <button
              type="button"
              data-testid="console-official-outage-pill"
              className="c-official-alert"
              title={`Anthropic 官方服务波动（status.anthropic.com）：${snapshot.anthropicStatusDesc || snapshot.anthropicStatusIndicator}。若遇 529 / 超时属官网侧故障，点击直达官方状态页。`}
              onClick={() => {
                void ipc.openExternalUrl(OFFICIAL_ANTHROPIC_STATUS_URL).catch((err) => {
                  pushToast("打开官方状态页失败", String(err), "danger");
                });
              }}
            >
              <span className="guard-dot warn" />
              <span>Claude官网异常 ↗</span>
            </button>
          )}
          <button
            type="button"
            data-testid="console-guard-status-pill"
            className="guard-btn guard-btn-flat tabular"
            style={{ color: guardStatusPill.color, cursor: guardStatusPill.cursor }}
            title={guardStatusPill.title}
            onClick={guardStatusPill.onClick}
          >
            <span className={guardStatusPill.dotClass} />
            <span>{guardStatusPill.label}</span>
          </button>

          <span
            aria-hidden="true"
            style={{ width: 1, height: 16, background: "var(--divider-strong)", margin: "0 2px" }}
          />

          <button
            type="button"
            className="guard-btn guard-btn-flat"
            disabled={checking || fixing || launching || exitingClaude}
            onClick={() => void refreshPreflight()}
          >
            {checking ? (
              <Loader2 size={13} strokeWidth={1.85} className="guard-spin" />
            ) : (
              <RefreshCw size={13} strokeWidth={1.45} style={{ color: "var(--text-2)" }} />
            )}
            <span>{checking ? "实测中..." : "重新实测"}</span>
          </button>

          {/* 熔断态最高优先级直出「解除熔断保护」；其次当节点异常且 Claude 仍在运行时优先直出「安全退出 Claude」防被批量修复按钮截胡 */}
          {snapshot.killSwitchActive ? (
            <button
              type="button"
              data-testid="btn-console-release-killswitch"
              className="guard-btn guard-btn-danger-soft"
              disabled={releasingKs || checking || fixing}
              onClick={openReleaseKillswitchModal}
            >
              {releasingKs ? (
                <Loader2 size={13} strokeWidth={1.85} className="guard-spin" />
              ) : (
                <Lock size={13} strokeWidth={1.55} />
              )}
              <span>{releasingKs ? "正在解除熔断..." : "解除熔断保护"}</span>
            </button>
          ) : snapshot.bgClaudeProcs > 0 && snapshot.nodeDown ? (
            <button
              type="button"
              data-testid="btn-safe-exit-claude"
              className="guard-btn guard-btn-danger-soft"
              disabled={exitingClaude || checking || fixing}
              onClick={requestSafeExitClaude}
            >
              {exitingClaude ? (
                <Loader2 size={13} strokeWidth={1.85} className="guard-spin" />
              ) : (
                <Power size={13} strokeWidth={1.55} />
              )}
              <span>
                {exitingClaude
                  ? "正在安全退出..."
                  : procBreakdown.hasOrca
                  ? `安全退出 Claude（节点异常 · ${procBreakdown.compactSummary}）`
                  : `安全退出 Claude（节点异常 · ${snapshot.bgClaudeProcs} 进程）`}
              </span>
            </button>
          ) : mustPending >= 2 && autoFixableCount >= 1 ? (
            <button
              type="button"
              data-testid="btn-batch-fix-all"
              className="guard-btn guard-btn-primary"
              disabled={checking || fixing}
              onClick={() => void oneClickFixAll()}
            >
              {fixing && <Loader2 size={13} strokeWidth={1.85} className="guard-spin" />}
              <span>{fixing ? "处理中..." : `一键处理全部 (${autoFixableCount})`}</span>
            </button>
          ) : deepAudit.running ? (
            <button
              type="button"
              data-testid="btn-launch-wait-audit"
              className="guard-btn guard-btn-primary"
              disabled
              title="正在深度核验备选节点（期间会临时切换代理通道），核验完成并恢复原锁定节点后自动解锁启动"
            >
              <Loader2 size={13} strokeWidth={1.85} className="guard-spin" />
              <span>
                核验节点中 ({deepAudit.currentIndex}/{deepAudit.total || "?"}) · 暂禁启动
              </span>
            </button>
          ) : snapshot.bgClaudeProcs > 0 && hardFailCount === 0 ? (
            <button
              type="button"
              data-testid="btn-safe-exit-claude"
              className="guard-btn guard-btn-danger-soft"
              disabled={exitingClaude || checking || fixing}
              onClick={requestSafeExitClaude}
            >
              {exitingClaude ? (
                <Loader2 size={13} strokeWidth={1.85} className="guard-spin" />
              ) : (
                <Power size={13} strokeWidth={1.55} />
              )}
              <span>
                {exitingClaude
                  ? "正在安全退出..."
                  : procBreakdown.hasOrca
                  ? `安全退出 Claude（${procBreakdown.compactSummary}）`
                  : `安全退出 Claude（${snapshot.bgClaudeProcs} 进程运行中）`}
              </span>
            </button>
          ) : blocked ? (
            <button type="button" className="guard-btn guard-btn-primary" disabled>
              <Lock size={12.5} strokeWidth={1.55} />
              <span>
                {snapshot.nodeDown && mustPending === 0
                  ? "节点不可用 · 请更换"
                  : gate.needsSync
                  ? "待同步 · 请重新实测"
                  : hardFailCount > 0
                  ? `请先处理 ${hardFailCount} 项未通过`
                  : `请先确认 ${Math.max(1, warnCount)} 项风险`}
              </span>
            </button>
          ) : (
            <button
              type="button"
              data-testid="btn-safe-launch-claude"
              className="guard-btn guard-btn-primary"
              disabled={checking || fixing || launching}
              onClick={() => void safeLaunchClaude()}
            >
              {launching ? (
                <Loader2 size={13} strokeWidth={1.85} className="guard-spin" />
              ) : (
                <Play size={11.5} strokeWidth={1.8} fill="currentColor" />
              )}
              <span>{launching ? "正在安全启动..." : "安全启动 Claude"}</span>
            </button>
          )}
        </div>
      </div>

      {/* 黄金双栏 + 各自独立 3×46px ThinScrollArea（收窄右栏让主列表更舒展） */}
      <div
        style={{
          flex: 1,
          minHeight: 0,
          display: "grid",
          gridTemplateColumns: "minmax(0, 1fr) clamp(292px, 27%, 340px)",
        }}
      >
        <ThinScrollArea style={{ borderRight: "1px solid var(--divider)" }}>
          <div
            style={{
              padding: "14px 12px 20px",
              display: "flex",
              flexDirection: "column",
              gap: 16,
            }}
          >
            {showConfirmedAccountStrip && confirmedAccount && (
              <div
                data-testid="console-confirmed-account-strip"
                className="console-acct-strip"
              >
                <div className="console-acct-strip-left">
                  <span className="console-acct-strip-ico" aria-hidden="true">
                    <User size={12.5} strokeWidth={1.6} />
                  </span>
                  <span
                    className="console-acct-strip-text"
                    title={`当前本机已登 ${confirmedAccount.displayName}${confirmedAccount.surfacePlan ? `（${confirmedAccount.surfacePlan}）` : ""} · 直接启动将沿用此号，换号请先清理`}
                  >
                    当前本机已登{" "}
                    <span className="console-acct-strip-email">{confirmedAccount.displayName}</span>
                    {confirmedAccount.surfacePlan && (
                      <span className="console-acct-strip-tag">{confirmedAccount.surfacePlan}</span>
                    )}
                    <span>· 直接启动将沿用此号，换号请先清理</span>
                  </span>
                </div>
                <button
                  type="button"
                  data-testid="btn-strip-switch-account-clean"
                  className="guard-btn guard-btn-flat guard-btn-xs"
                  style={{ flexShrink: 0 }}
                  disabled={checking || fixing || launching || exitingClaude}
                  onClick={() =>
                    openCleanModal({
                      sourceLabel: "来自控制台 · 单号卫生锁（换号清理登录状态）",
                    })
                  }
                >
                  <Trash2 size={11.5} strokeWidth={1.55} style={{ color: "var(--text-2)" }} />
                  <span>换号清理</span>
                </button>
              </div>
            )}

            {snapshot.bgClaudeProcs > 0 && hardFailCount > 0 && !snapshot.killSwitchActive && (
              <div
                data-testid="console-running-must-fail-banner"
                className="c-running-banner"
              >
                <div className="c-running-banner-left">
                  <div className="c-running-banner-ico" aria-hidden="true">
                    <ShieldAlert size={14.5} strokeWidth={1.65} />
                  </div>
                  <div style={{ minWidth: 0 }}>
                    <div
                      style={{
                        fontSize: 12.5,
                        fontWeight: 500,
                        color: "var(--text-strong)",
                        lineHeight: 1.35,
                      }}
                    >
                      Claude 正在运行（{snapshot.bgClaudeProcs} 进程），但有{" "}
                      <span style={{ color: "var(--warning-fg)" }}>{hardFailCount} 项必须项</span>
                      未通过
                    </div>
                    <div
                      style={{
                        fontSize: 11.5,
                        color: "var(--text-2)",
                        marginTop: 2,
                        lineHeight: 1.45,
                      }}
                    >
                      为防打断当前对话未自动关闭，修复配置前建议先安全清退。
                    </div>
                  </div>
                </div>
                <button
                  type="button"
                  data-testid="btn-banner-safe-exit-claude"
                  className="guard-btn guard-btn-danger-soft guard-btn-xs"
                  style={{ flexShrink: 0 }}
                  disabled={exitingClaude || checking || fixing}
                  onClick={requestSafeExitClaude}
                >
                  {exitingClaude && <Loader2 size={12} strokeWidth={1.85} className="guard-spin" />}
                  <span>{exitingClaude ? "正在清退..." : "清退并盯防"}</span>
                </button>
              </div>
            )}

            <div>
              <div style={partHdStyle}>
                <span style={partTitleStyle}>一、必须通过</span>
                {/* 终审覆盖点 B：统一展示「通过 X/Y 后安全启动」（打满无色、未打满仅数字标柔丹红，不包红框胶囊） */}
                <span
                  data-testid="console-must-summary"
                  className="tabular"
                  style={{ fontSize: 11.5, color: "var(--text-3)", textAlign: "right" }}
                >
                  通过{" "}
                  <span
                    style={
                      mustOk < mustAll.length
                        ? {
                            color: hardFailCount > 0 ? "var(--bad-fg)" : "var(--warning-fg)",
                            fontWeight: 500,
                          }
                        : undefined
                    }
                  >
                    {mustOk}/{mustAll.length}
                  </span>{" "}
                  后安全启动
                </span>
              </div>

              <div style={{ display: "flex", flexDirection: "column", gap: 12 }}>
                {MUST_CATEGORIES.map((cat) => {
                  const catItems = mustAll.filter((x) => x.cat === cat);
                  return (
                    <div key={cat}>
                      <div
                        style={{
                          fontSize: 11,
                          fontWeight: 400,
                          height: 16,
                          lineHeight: "16px",
                          color: "var(--text-3)",
                          marginBottom: 6,
                          paddingLeft: 2,
                        }}
                      >
                        {cat}
                      </div>
                      <div className="guard-card">{catItems.map(renderCheckRow)}</div>
                    </div>
                  );
                })}
              </div>
            </div>

            <div>
              <div style={partHdStyle}>
                <span style={partTitleStyle}>二、建议优化</span>
                <span className="tabular" style={{ fontSize: 11, color: "var(--text-3)" }}>
                  {`${optOk}/${optAll.length} · 不阻断启动`}
                </span>
              </div>
              <div className="guard-card">{optAll.map(renderCheckRow)}</div>
            </div>
          </div>
        </ThinScrollArea>

        <ThinScrollArea>
          <aside
            style={{
              padding: "14px 12px 20px",
              display: "flex",
              flexDirection: "column",
              gap: 12,
            }}
          >
            {selectedItem && (
              <div style={{ display: "flex", flexDirection: "column", gap: 12 }}>
                {/* 右侧顶部无外框标题头：minHeight 38px + gap 12px = 50px，与左侧 partHd(20+8) + 分类头(16+6) = 50px 精确 0px 顶齐 */}
                <div
                  style={{
                    minHeight: 38,
                    padding: "1px 2px",
                    display: "flex",
                    alignItems: "center",
                    gap: 10,
                  }}
                >
                  <div
                    className={
                      selectedItem.status === "fail"
                        ? "guard-icon-box is-fail"
                        : selectedItem.status === "warn"
                        ? "guard-icon-box is-warn"
                        : "guard-icon-box"
                    }
                    style={{ width: 32, height: 32, borderRadius: 8 }}
                  >
                    <CheckIcon name={selectedItem.icon} size={15} />
                  </div>
                  <div style={{ minWidth: 0, flex: 1 }}>
                    <h2
                      data-testid="detail-item-title"
                      title={selectedItem.title}
                      style={{
                        fontSize: 12.5,
                        fontWeight: 500,
                        lineHeight: "18px",
                        color: "var(--text-strong)",
                        margin: 0,
                        display: "-webkit-box",
                        WebkitLineClamp: 2,
                        WebkitBoxOrient: "vertical",
                        overflow: "hidden",
                        wordBreak: "break-word",
                      }}
                    >
                      {selectedItem.title}
                    </h2>
                    <div
                      className="tabular"
                      style={{
                        marginTop: 2,
                        display: "flex",
                        alignItems: "center",
                        gap: 6,
                        fontSize: 11,
                        lineHeight: "15px",
                        color: "var(--text-3)",
                        whiteSpace: "nowrap",
                        overflow: "hidden",
                        textOverflow: "ellipsis",
                      }}
                    >
                      <span>{selectedItem.part === "must" ? "启动必须项" : "建议优化"}</span>
                      <span style={{ color: "var(--text-4)" }}>·</span>
                      <span>{selectedItem.mode}</span>
                      {preflight.checkedAt && (
                        <>
                          <span style={{ color: "var(--text-4)" }}>·</span>
                          <span>{preflight.checkedAt}</span>
                        </>
                      )}
                    </div>
                  </div>
                </div>

                {/* 详情卡 1：当前状态摘要（与左侧列表副行严格同款 11.5px / 400 / --text-2） */}
                <div className="guard-card" style={{ padding: "12px 14px" }}>
                  <p
                    style={{
                      fontSize: 11.5,
                      fontWeight: 400,
                      color: "var(--text-2)",
                      margin: 0,
                      lineHeight: 1.56,
                      minHeight: 36,
                    }}
                  >
                    {stripFlagEmoji(selectedItem.summary)}
                  </p>
                </div>

                {/* 详情卡 2：实测探针数据扁平直出（去双边框套框与内层原生滚动条；异常态仅左侧微色点、右值中性） */}
                {(() => {
                  const kvRows = parseEvidenceKv(selectedItem.evidence);
                  const copyEvidenceText = async () => {
                    const text = `[${selectedItem.title}] (${selectedItem.status})\n${selectedItem.summary}\n${selectedItem.evidence}`;
                    try {
                      if (!navigator.clipboard?.writeText) {
                        throw new Error("clipboard unavailable");
                      }
                      await navigator.clipboard.writeText(text);
                      setCopiedEvidence(true);
                      pushToast("已复制实测诊断摘要", selectedItem.title, "ok");
                      window.setTimeout(() => setCopiedEvidence(false), 1800);
                    } catch {
                      pushToast("复制失败", "当前环境不支持剪贴板写入，请直接选中文本复制。", "info");
                    }
                  };
                  return (
                    <div className="guard-card" style={{ padding: "12px 14px" }}>
                      <div className="c-det-hd" style={{ marginBottom: 4 }}>
                        <span className="c-det-title">真实探针实测数据</span>
                        <button
                          type="button"
                          className={`c-copy-btn ${copiedEvidence ? "is-copied" : ""}`}
                          onClick={() => void copyEvidenceText()}
                        >
                          {copiedEvidence ? (
                            <Check size={11.5} strokeWidth={1.9} />
                          ) : (
                            <Copy size={11.5} strokeWidth={1.5} />
                          )}
                          <span>{copiedEvidence ? "已复制" : "复制诊断"}</span>
                        </button>
                      </div>

                      {kvRows && (
                        <div className="c-kv-list tabular">
                          {kvRows.map((row) => {
                            const { stacked, mono } = isStackedKvValue(row.k, row.v);
                            const dotCls =
                              row.tone === "bad"
                                ? "c-kv-dot is-bad"
                                : row.tone === "warn"
                                ? "c-kv-dot is-warn"
                                : null;
                            return (
                              <div
                                key={`${row.k}-${row.v}`}
                                className={`c-kv-row ${stacked ? "is-stacked" : ""}`}
                              >
                                <span className="c-kv-k">
                                  {dotCls && <span className={dotCls} aria-hidden="true" />}
                                  <span>{row.k}</span>
                                </span>
                                <span
                                  className={`c-kv-v ${mono ? "font-mono-code is-code-val" : ""}`.trim()}
                                >
                                  {row.v}
                                </span>
                              </div>
                            );
                          })}
                        </div>
                      )}

                      <div className={kvRows ? "c-raw-toggle-wrap" : undefined} style={kvRows ? undefined : { marginTop: 4 }}>
                        <button
                          type="button"
                          data-testid="btn-toggle-probe-evidence"
                          aria-expanded={showRawEvidence}
                          className="c-raw-toggle-btn"
                          onClick={() => setShowRawEvidence((v) => !v)}
                        >
                          <span>原始探针代码</span>
                          <span
                            style={{
                              display: "inline-flex",
                              alignItems: "center",
                              gap: 3,
                              fontSize: 11,
                              color: "var(--text-3)",
                            }}
                          >
                            <span>{showRawEvidence ? "收起" : "查看"}</span>
                            <ChevronRight
                              size={12}
                              strokeWidth={1.6}
                              style={{
                                transform: showRawEvidence ? "rotate(90deg)" : "none",
                                transition: "transform 140ms var(--ease)",
                                flexShrink: 0,
                              }}
                            />
                          </span>
                        </button>

                        {showRawEvidence && (
                          <div
                            className="font-mono-code tabular"
                            style={{
                              marginTop: 8,
                              background: "var(--code-bg)",
                              border: "1px solid var(--divider)",
                              borderRadius: 6,
                              padding: "8px 10px",
                              fontSize: 10.5,
                              lineHeight: 1.58,
                              color: "var(--code-fg)",
                              whiteSpace: "pre-wrap",
                              wordBreak: "break-all",
                              userSelect: "text",
                            }}
                          >
                            {asSafeStr(selectedItem.evidence)}
                          </div>
                        )}
                      </div>
                    </div>
                  );
                })()}

                {/* 详情卡 3：处理方式与验证说明（正文统一 11.5px 规范字阶） */}
                <div className="guard-card" style={{ padding: "12px 14px" }}>
                  <div className="c-det-hd">
                    <span className="c-det-title">处理方式与验证说明</span>
                    <span className="c-det-meta">{asSafeStr(selectedItem.mode)}</span>
                  </div>
                  <div
                    data-testid="guide-plaintext"
                    style={{
                      fontSize: 11.5,
                      color: "var(--text-2)",
                      lineHeight: 1.56,
                      userSelect: "text",
                    }}
                  >
                    {asSafeStr(selectedItem.guide) || "该项已通过真实探针验证。"}
                  </div>
                </div>

                {/* 详情卡 4：行动与排障区（核心处理恒主蓝，排障包全态统一边框按钮） */}
                <div
                  className="guard-card"
                  style={{ padding: "12px 14px", display: "flex", flexDirection: "column", gap: 8 }}
                >
                  {selectedItem.status === "ok" ? (
                    <>
                      <div style={{ display: "flex", alignItems: "flex-start", gap: 7, fontSize: 11.5, color: "var(--text-2)", lineHeight: 1.5 }}>
                        <span className="guard-dot" style={{ width: 5, height: 5, marginTop: 6 }} />
                        <span>
                          {selectedItem.id === "claude_ban" && asSafeStr(selectedItem.fixLabel).includes("节点流量")
                            ? "本地封号与认证记录已清理通过（不阻断启动；可按需顺手更换节点）。"
                            : selectedItem.id === "claude_acct" && confirmedAccount
                            ? `已确认沿用 ${confirmedAccount.displayName}；若准备登录其他账号，请先清理当前登录态。`
                            : "该项已通过真实探针验收，无需额外操作。"}
                        </span>
                      </div>
                      {selectedItem.id === "claude_ban" &&
                        asSafeStr(selectedItem.fixLabel).includes("节点流量") && (
                          <button
                            type="button"
                            data-testid="btn-ban-advisory-switch-node"
                            className="guard-btn guard-btn-flat"
                            disabled={fixing || checking}
                            style={{ width: "100%" }}
                            onClick={() => {
                              setActiveTab("nodes");
                              setNodesSubTab("quality");
                            }}
                          >
                            <span>前往「节点流量」更换节点 →（建议）</span>
                          </button>
                        )}
                      {selectedItem.id === "claude_acct" && confirmedAccount && (
                        <button
                          type="button"
                          data-testid="btn-acct-ok-switch-clean"
                          className="guard-btn guard-btn-flat"
                          disabled={fixing || checking || launching || exitingClaude}
                          style={{ width: "100%" }}
                          onClick={() =>
                            openCleanModal({
                              sourceLabel: "来自控制台 · 单号卫生锁（换号清理登录状态）",
                            })
                          }
                        >
                          <Trash2 size={12.5} strokeWidth={1.55} style={{ color: "var(--text-2)" }} />
                          <span>要换别的号？清理登录状态（先备份）</span>
                        </button>
                      )}
                      <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 8 }}>
                        <button
                          type="button"
                          className="guard-btn guard-btn-flat"
                          disabled={checking || fixing}
                          onClick={() => void refreshPreflight()}
                        >
                          {checking ? (
                            <Loader2 size={12.5} strokeWidth={1.85} className="guard-spin" />
                          ) : (
                            <RefreshCw size={12.5} strokeWidth={1.45} style={{ color: "var(--text-2)" }} />
                          )}
                          <span>{checking ? "复测中..." : "重新实测"}</span>
                        </button>
                        <button
                          type="button"
                          data-testid="btn-export-ai-diag"
                          disabled={exportingDiag}
                          className="guard-btn guard-btn-flat"
                          onClick={() => void handleExportDiag(selectedItem.id)}
                        >
                          {exportingDiag ? (
                            <Loader2 size={12.5} strokeWidth={1.85} className="guard-spin" />
                          ) : (
                            <ExternalLink size={12.5} strokeWidth={1.45} style={{ color: "var(--text-2)" }} />
                          )}
                          <span>{exportingDiag ? "导出中..." : "导出诊断"}</span>
                        </button>
                      </div>
                    </>
                  ) : (
                    <>
                      {(selectedItem.id === "opt_exit_geo" || selectedItem.id === "node_geo") &&
                      selectedItem.status === "warn" &&
                      asSafeStr(selectedItem.evidence).includes("DRIFT DETECTED") ? (
                        <>
                          <button
                            type="button"
                            data-testid="btn-reset-drift-baseline"
                            disabled={resettingDrift || checking || fixing}
                            className="guard-btn guard-btn-primary"
                            style={{ width: "100%" }}
                            onClick={async () => {
                              setResettingDrift(true);
                              try {
                                const msg = await ipc.resetNodeDriftBaseline();
                                pushToast("已重置落地 IP 漂移基准", msg, "ok");
                                await refreshPreflight(true);
                              } catch (err) {
                                pushToast("重置漂移基准失败", String(err), "danger");
                              } finally {
                                setResettingDrift(false);
                              }
                            }}
                          >
                            {resettingDrift && (
                              <Loader2 size={13} strokeWidth={1.85} className="guard-spin" />
                            )}
                            <span>
                              {resettingDrift
                                ? "重置并复测中..."
                                : "确认当前 IP 已稳定（重置漂移基准）"}
                            </span>
                          </button>
                          <button
                            type="button"
                            data-testid="btn-goto-nodes-fallback"
                            className="guard-btn guard-btn-flat"
                            disabled={fixing || checking || resettingDrift}
                            style={{ width: "100%" }}
                            onClick={() => {
                              setActiveTab("nodes");
                              setNodesSubTab("quality");
                              setNodesQualityFilter("usable");
                            }}
                          >
                            <span>前往「节点流量」更换稳定节点 →</span>
                          </button>
                        </>
                      ) : selectedItem.id === "claude_ban" ? (
                        <>
                          {selectedItem.status === "fail" ? (
                            <>
                              <button
                                type="button"
                                data-testid="btn-ban-clean-records"
                                className="guard-btn guard-btn-primary"
                                disabled={fixing || checking}
                                style={{ width: "100%" }}
                                onClick={() =>
                                  openCleanModal({
                                    sourceLabel: "来自控制台 · 本地封号与身份认证审查",
                                  })
                                }
                              >
                                <span>清理账户记录（备份）</span>
                              </button>
                              <button
                                type="button"
                                data-testid="btn-ban-switch-node"
                                className="guard-btn guard-btn-flat"
                                disabled={fixing || checking}
                                style={{ width: "100%" }}
                                onClick={() => {
                                  setActiveTab("nodes");
                                  setNodesSubTab("quality");
                                }}
                              >
                                <span>前往「节点流量」更换节点 →</span>
                              </button>
                            </>
                          ) : (
                            <>
                              <button
                                type="button"
                                data-testid="btn-ban-switch-node"
                                className="guard-btn guard-btn-primary"
                                disabled={fixing || checking || ackingBanWarn}
                                style={{ width: "100%" }}
                                onClick={() => {
                                  setActiveTab("nodes");
                                  setNodesSubTab("quality");
                                }}
                              >
                                <span>前往「节点流量」更换节点 →</span>
                              </button>
                              <button
                                type="button"
                                data-testid="btn-ban-ack-warn"
                                className="guard-btn guard-btn-flat"
                                disabled={fixing || checking || ackingBanWarn}
                                style={{ width: "100%" }}
                                onClick={() => void handleAckBanWarn("已确认节点 IP 已更换")}
                              >
                                {ackingBanWarn && (
                                  <Loader2 size={12.5} strokeWidth={1.85} className="guard-spin" />
                                )}
                                <span>已确认节点 IP 已更换，本次放行</span>
                              </button>
                            </>
                          )}
                        </>
                      ) : selectedItem.id === "claude_acct" ? (
                        <>
                          {selectedItem.status === "warn" &&
                          (asSafeStr(selectedItem.fixLabel).includes("确认继续使用当前号") ||
                            asSafeStr(selectedItem.summary).includes("确认")) ? (
                            <>
                              <button
                                type="button"
                                data-testid="btn-acct-confirm-current"
                                className="guard-btn guard-btn-primary"
                                disabled={confirmingAcct || fixing || checking}
                                style={{ width: "100%" }}
                                onClick={() => void handleConfirmCurrentAccount()}
                              >
                                {confirmingAcct && (
                                  <Loader2 size={13} strokeWidth={1.85} className="guard-spin" />
                                )}
                                <span>
                                  {confirmingAcct ? "正在确认当前号..." : "确认继续使用当前号"}
                                </span>
                              </button>
                              <button
                                type="button"
                                data-testid="btn-acct-clean-state"
                                className="guard-btn guard-btn-flat"
                                disabled={confirmingAcct || fixing || checking}
                                style={{ width: "100%" }}
                                onClick={() =>
                                  openCleanModal({
                                    sourceLabel: "来自控制台 · 单号卫生锁（清理登录状态）",
                                  })
                                }
                              >
                                <span>不是当前号，清理登录状态</span>
                              </button>
                            </>
                          ) : (
                            <button
                              type="button"
                              data-testid="btn-acct-clean-state"
                              className="guard-btn guard-btn-primary"
                              disabled={fixing || checking}
                              style={{ width: "100%" }}
                              onClick={() =>
                                openCleanModal({
                                  sourceLabel: "来自控制台 · 单号卫生锁（清理登录状态）",
                                })
                              }
                            >
                              <span>{asSafeStr(selectedItem.fixLabel) || "清理登录状态（先备份）"}</span>
                            </button>
                          )}
                        </>
                      ) : selectedItem.id === "opt_exit_geo" &&
                        selectedItem.status === "warn" &&
                        Boolean(asSafeStr(snapshot.currentNode).trim()) &&
                        snapshot.clashOnline &&
                        !asSafeStr(selectedItem.evidence).includes("跨组冲突提示:") &&
                        Boolean(
                          asSafeStr(selectedItem.fixLabel) &&
                            (asSafeStr(selectedItem.fixLabel).includes("切回同区节点") ||
                              asSafeStr(selectedItem.fixLabel).includes("更换属地一致节点") ||
                              asSafeStr(selectedItem.fixLabel).includes("更换固定单 IP 节点"))
                        ) ? (
                        <>
                          <button
                            type="button"
                            data-testid="btn-opt-exit-goto-nodes"
                            className="guard-btn guard-btn-primary"
                            disabled={fixing || checking || ackingExitNode}
                            style={{ width: "100%" }}
                            onClick={() => handleFixItemClick(selectedItem)}
                          >
                            <span>{asSafeStr(selectedItem.fixLabel)}</span>
                          </button>
                          <button
                            type="button"
                            data-testid="btn-ack-current-exit-node"
                            className="guard-btn guard-btn-flat"
                            disabled={fixing || checking || ackingExitNode}
                            style={{ width: "100%" }}
                            onClick={async () => {
                              const rawNode = asSafeStr(snapshot.currentNode);
                              if (!rawNode.trim()) return;
                              setAckingExitNode(true);
                              try {
                                const nextList = Array.from(
                                  new Set([...(config.ackedExitAdvisoryNodes ?? []), rawNode])
                                );
                                await updateConfig({ ackedExitAdvisoryNodes: nextList });
                                await refreshPreflight(true);
                                pushToast(
                                  "已确认继续使用当前节点",
                                  `已静默「${formatCleanNodeName(rawNode)}」的非禁区动态换 IP 提醒（若出口落入禁区仍保持 0ms 自动熔断）。`,
                                  "ok"
                                );
                              } catch (err) {
                                pushToast("保存节点确认状态失败", String(err), "danger");
                              } finally {
                                setAckingExitNode(false);
                              }
                            }}
                          >
                            {ackingExitNode && (
                              <Loader2 size={13} strokeWidth={1.85} className="guard-spin" />
                            )}
                            <span>
                              {ackingExitNode
                                ? "正在保存并复测..."
                                : "已知悉风险，继续使用当前节点"}
                            </span>
                          </button>
                        </>
                      ) : selectedItem.id === "node_geo" &&
                        selectedItem.status === "fail" &&
                        asSafeStr(selectedItem.fixLabel) ? (
                        <NodeGeoFailActions
                          item={selectedItem}
                          checking={checking || retestingCurrentNode}
                          fixing={fixing}
                          verifyingAgy={verifyingAgyNode}
                          onRetestPrimary={() => void retestCurrentLockedNode()}
                          onRetestSecondary={() => void refreshPreflight()}
                          onGotoNodes={() => handleFixItemClick(selectedItem)}
                        />
                      ) : asSafeStr(selectedItem.fixLabel) ? (
                        <button
                          type="button"
                          className="guard-btn guard-btn-primary"
                          disabled={fixing || checking}
                          style={{ width: "100%" }}
                          onClick={() => handleFixItemClick(selectedItem)}
                        >
                          {fixing && fixingItemId === selectedItem.id && (
                            <Loader2 size={13} strokeWidth={1.85} className="guard-spin" />
                          )}
                          <span>
                            {fixing && fixingItemId === selectedItem.id
                              ? "正在执行并实测验收..."
                              : asSafeStr(selectedItem.fixLabel)}
                          </span>
                        </button>
                      ) : (
                        <div
                          style={{
                            fontSize: 11.5,
                            color: "var(--text-2)",
                            lineHeight: 1.55,
                          }}
                        >
                          请按上方说明处理后点击右上角「重新实测」完成验收。
                        </div>
                      )}

                      {(selectedItem.id === "node_group" ||
                        selectedItem.id === "node_geo" ||
                        selectedItem.id === "node_dns" ||
                        selectedItem.id === "node_proxy" ||
                        selectedItem.id === "node_tun") &&
                        (networkRescueAlert || snapshot.exitIpMasked === "探测失败") && (
                          <button
                            type="button"
                            data-testid="btn-console-goto-network-rescue"
                            className="guard-btn guard-btn-flat"
                            style={{
                              width: "100%",
                              color: "var(--bad-fg)",
                              borderColor: "var(--bad-border)",
                            }}
                            onClick={() => openSettingsModal("recovery")}
                          >
                            <span>检测到断流 / DNS 异常 · 前往「一键网络急救」→</span>
                          </button>
                        )}

                      <button
                        type="button"
                        data-testid="btn-export-ai-diag"
                        disabled={exportingDiag}
                        className="guard-btn guard-btn-flat"
                        style={{ width: "100%" }}
                        onClick={() => void handleExportDiag(selectedItem.id)}
                      >
                        {exportingDiag ? (
                          <Loader2 size={12.5} strokeWidth={1.85} className="guard-spin" />
                        ) : (
                          <ExternalLink size={12.5} strokeWidth={1.45} style={{ color: "var(--text-2)" }} />
                        )}
                        <span>
                          {exportingDiag
                            ? "正在打包脱敏诊断包与运行日志..."
                            : "导出脱敏问题包给 AI 分析"}
                        </span>
                      </button>
                    </>
                  )}
                </div>
              </div>
            )}
          </aside>
        </ThinScrollArea>
      </div>
    </section>
  );
}

const partHdStyle: React.CSSProperties = {
  display: "flex",
  alignItems: "center",
  justifyContent: "space-between",
  gap: 10,
  height: 20,
  lineHeight: "20px",
  marginBottom: 8,
  padding: "0 2px",
};

const partTitleStyle: React.CSSProperties = {
  fontSize: 12.5,
  fontWeight: 500,
  color: "var(--text-strong)",
  whiteSpace: "nowrap",
  flexShrink: 0,
};

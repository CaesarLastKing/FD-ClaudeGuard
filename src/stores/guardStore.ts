import { create } from "zustand";
import {
  appendSideRefreshNote,
  applyThemeToDom,
  buildConfigUpdatedToast,
  buildFixItemToast,
  buildInstallUpdateToast,
  buildKillClaudeToast,
  buildRefreshPreflightToast,
  buildReleaseKillswitchToast,
  buildSwitchNodeToast,
  EMPTY_NODES,
  evaluateCurrentNodeRetestOutcome,
  IDLE_DEEP_AUDIT,
  resolveUpdateInfoAfterInstall,
} from "@/stores/guardHelpers";
import {
  AckConcurrencyTracker,
  applyOptimisticAckAllSnapshot,
  restoreAckAllSnapshotIfSameRev,
  ToastTimerRegistry,
  UpdateCheckCoordinator,
} from "@/stores/ackConcurrency";
import { resolveNextSnapshotByRev } from "@/stores/snapshotRev";
import { DEFAULT_CONFIG, FALLBACK_PREFLIGHT, FALLBACK_SNAPSHOT, FALLBACK_STARTUP_AUDIT, ipc, isTauriRuntime } from "@/lib/ipc";
import { buildAgyVerifyOutcomeToast, canAutoVerifyAgyOnBootstrap } from "@/pages/nodes/agyStatusHelpers";
import type { CleanModalState, GuardStore } from "@/stores/guardStoreTypes";
import type { AppUpdateInfo } from "@/types/guard";

export type { CleanModalState };

const toastTimers = new ToastTimerRegistry();
// 深度核验进度触发的节点列表刷新合并防抖（400ms 单飞），避免高频连续 IPC
let deepAuditNodesRefreshTimer: ReturnType<typeof setTimeout> | null = null;
let nodesRefreshInFlight = false;
// 请求代际序号：防止慢响应乱序覆盖新状态
let preflightReqSeq = 0;
let preflightInFlightCount = 0;
let preflightEventGen = 0;
let nodesReqSeq = 0;
let pendingNodesRefreshAfterVerify = false;

function reserveNodeSeqIfIdle(busy: boolean): { defer: boolean; seq: number } {
  if (busy) { pendingNodesRefreshAfterVerify = true; return { defer: true, seq: -1 }; }
  return { defer: false, seq: ++nodesReqSeq };
}
// 日志与流量并发已读精准追踪器 + 更新检查在途协调器
const logAckTracker = new AckConcurrencyTracker();
const flowAckTracker = new AckConcurrencyTracker();
const updateCheckCoord = new UpdateCheckCoordinator<AppUpdateInfo>();
let ackAllLogSnapSeq = 0;
let accountAuditReqSeq = 0;
let accountAuditInFlightCount = 0;
let configReqSeq = 0;
let configEventGen = 0;
let startupAuditReqSeq = 0;
let startupAuditEventGen = 0;
let selectedCheckTouchedGen = 0;
let riskModalIdSeq = 0;
// 深度核验事件版本号：防止 invoke 返回值晚于事件终态倒灌 running:true 永锁主按钮
let deepAuditEventSeq = 0;

export const useGuardStore = create<GuardStore>((set, get) => ({
  config: DEFAULT_CONFIG,
  configLoaded: true,
  snapshot: FALLBACK_SNAPSHOT,
  preflight: FALLBACK_PREFLIGHT,
  startupAudit: FALLBACK_STARTUP_AUDIT,
  nodeReport: EMPTY_NODES,
  deepAudit: IDLE_DEEP_AUDIT,
  supportModalOpen: false,
  settingsModalOpen: false,
  settingsModalTab: "general",
  networkRescueAlert: false,
  rollbackOverview: null,
  checking: false,
  fixing: false,
  fixingItemId: null,
  launching: false,
  exitingClaude: false,
  releasingKillswitch: false,
  switchingNodeName: null,
  retestingCurrentNode: false,
  verifyingAgyNode: false,
  activeTab: "console",
  auditSubTab: "audit",
  nodesSubTab: "quality",
  nodesQualityFilter: "usable",
  accountAudit: null,
  accountAuditLoading: false,
  accountAuditError: null,
  selectedCheckId: "node_proxy",
  playbookOpen: false,
  playbookFocusId: null,
  playbookFocusSeq: 0,
  ackedLogIds: [],
  ackedFlowIds: [],
  toasts: [],
  riskModal: null,
  cleanModal: null,
  updateInfo: null,
  updateInfoFromLive: false,
  updateChecking: false,
  updateInstalling: false,
  updateProgress: null,
  updateError: null,
  initialized: false,

  async bootstrap() {
    const seqPre = ++preflightReqSeq;
    const startPreEventGen = preflightEventGen;
    const seqNode = ++nodesReqSeq;
    const seqAudit = ++accountAuditReqSeq;
    const seqCfg = ++configReqSeq;
    const startCfgEventGen = configEventGen;
    const seqStartup = ++startupAuditReqSeq;
    const startStartupEventGen = startupAuditEventGen;
    const startSelectedGen = selectedCheckTouchedGen;
    const startAckLogSeq = logAckTracker.getSeq();
    const beforeAuditEvSeq = deepAuditEventSeq;
    preflightInFlightCount += 1;
    accountAuditInFlightCount += 1;
    set({ checking: true, accountAuditLoading: true });
    try {
      const [cfgRes, preRes, startRes, nodeRes, deepRes] = await Promise.allSettled([
        ipc.getConfig(),
        ipc.runPreflightChecks(false),
        ipc.auditStartupItems(),
        ipc.getNodesAndQuality(),
        ipc.getDeepAuditStatus(),
      ]);
      const [auditRes, snapRes] = await Promise.allSettled([
        ipc.auditAccountLocal(),
        ipc.getSnapshot(),
      ]);
      const cfgUnchanged = seqCfg === configReqSeq && configEventGen === startCfgEventGen;
      if (cfgRes.status === "fulfilled" && cfgUnchanged) {
        applyThemeToDom(cfgRes.value.theme);
      }
      const canApplyPre = seqPre === preflightReqSeq && preflightEventGen === startPreEventGen;
      const preVal = preRes.status === "fulfilled" ? preRes.value : null;
      const firstFail = preVal
        ? (preVal.items.find((x) => x.part === "must" && x.status !== "ok") ?? preVal.items[0])
        : null;
      set((state) => ({
        config: cfgRes.status === "fulfilled" && cfgUnchanged ? cfgRes.value : state.config,
        configLoaded:
          cfgRes.status === "fulfilled" ? true : cfgUnchanged ? false : state.configLoaded,
        snapshot:
          snapRes.status === "fulfilled"
            ? resolveNextSnapshotByRev(state.snapshot, snapRes.value)
            : state.snapshot,
        preflight: preVal && canApplyPre ? preVal : state.preflight,
        startupAudit:
          startRes.status === "fulfilled" &&
          seqStartup === startupAuditReqSeq &&
          startupAuditEventGen === startStartupEventGen
            ? startRes.value
            : state.startupAudit,
        nodeReport:
          nodeRes.status === "fulfilled" && seqNode === nodesReqSeq
            ? nodeRes.value
            : state.nodeReport,
        deepAudit:
          deepRes.status === "fulfilled" && deepAuditEventSeq === beforeAuditEvSeq
            ? deepRes.value
            : state.deepAudit,
        accountAudit:
          seqAudit === accountAuditReqSeq
            ? auditRes.status === "fulfilled"
              ? auditRes.value
              : null
            : state.accountAudit,
        accountAuditError:
          seqAudit === accountAuditReqSeq
            ? auditRes.status === "rejected"
              ? String(auditRes.reason)
              : null
            : state.accountAuditError,
        ackedLogIds:
          cfgRes.status === "fulfilled" && cfgUnchanged && logAckTracker.getSeq() === startAckLogSeq
            ? Array.isArray(cfgRes.value.ackedLogIds)
              ? cfgRes.value.ackedLogIds
              : []
            : state.ackedLogIds,
        selectedCheckId:
          selectedCheckTouchedGen === startSelectedGen && firstFail
            ? firstFail.id
            : state.selectedCheckId,
        initialized: true,
      }));
      if (cfgRes.status === "rejected" && cfgUnchanged) {
        get().pushToast("读取守护配置失败", String(cfgRes.reason), "danger");
      } else if (preRes.status === "rejected" || snapRes.status === "rejected") {
        const reason = preRes.status === "rejected" ? preRes.reason : (snapRes as PromiseRejectedResult).reason;
        get().pushToast("初始化探测未完全就绪", String(reason), "danger");
      }
      const st = get();
      const busy = Boolean((deepRes.status === "fulfilled" && deepRes.value.running) || st.fixing || st.deepAudit.running || st.retestingCurrentNode || st.switchingNodeName);
      if (Boolean((st.config as { autoVerifyAgyOnStartup?: boolean }).autoVerifyAgyOnStartup) && isTauriRuntime() && nodeRes.status === "fulfilled" && canAutoVerifyAgyOnBootstrap(nodeRes.value, st.snapshot.nodeDown, busy)) {
        void st.verifyAgyForCurrentNode(false, true);
      }
    } finally {
      preflightInFlightCount = Math.max(0, preflightInFlightCount - 1);
      accountAuditInFlightCount = Math.max(0, accountAuditInFlightCount - 1);
      set((state) => ({
        checking: preflightInFlightCount > 0 ? state.checking : false,
        accountAuditLoading: accountAuditInFlightCount > 0 ? state.accountAuditLoading : false,
      }));
    }
  },

  async refreshPreflight(silent = false) {
    const seq = ++preflightReqSeq;
    const { defer: deferNodes, seq: nodeSeq } = reserveNodeSeqIfIdle(get().verifyingAgyNode || get().retestingCurrentNode);
    const startEventGen = preflightEventGen;
    const seqStartup = ++startupAuditReqSeq;
    const startStartupEventGen = startupAuditEventGen;
    preflightInFlightCount += 1;
    set({ checking: true });
    try {
      const pPre = ipc.runPreflightChecks(true);
      const pStart = ipc.auditStartupItems();
      const pNode = deferNodes ? Promise.resolve(null) : ipc.getNodesAndQuality();
      pStart.catch(() => {});
      pNode.catch(() => {});
      const preflight = await pPre;
      const snapshot = await ipc.getSnapshot();
      const [startRes, nodeRes] = await Promise.allSettled([pStart, pNode]);
      if (seq !== preflightReqSeq) return;
      const eventArrivedDuringCall = preflightEventGen !== startEventGen;
      let acceptedSnap = snapshot;
      set((state) => {
        acceptedSnap = resolveNextSnapshotByRev(state.snapshot, snapshot);
        return {
          preflight: eventArrivedDuringCall ? state.preflight : preflight,
          snapshot: acceptedSnap,
          startupAudit:
            startRes.status === "fulfilled" &&
            seqStartup === startupAuditReqSeq &&
            startupAuditEventGen === startStartupEventGen
              ? startRes.value
              : state.startupAudit,
          nodeReport:
            !deferNodes && nodeRes.status === "fulfilled" && nodeRes.value && nodeSeq === nodesReqSeq
              ? nodeRes.value
              : state.nodeReport,
        };
      });
      if (!silent) {
        const toast = buildRefreshPreflightToast(acceptedSnap);
        get().pushToast(toast.title, toast.body, toast.type);
      }
    } catch (err) {
      if (seq === preflightReqSeq) {
        get().pushToast("重新实测失败", String(err), "danger");
      }
    } finally {
      preflightInFlightCount = Math.max(0, preflightInFlightCount - 1);
      if (preflightInFlightCount === 0) {
        set({ checking: false });
      }
    }
  },

  async fixPreflightItem(itemId) {
    if (get().fixing) return;
    const seqPre = ++preflightReqSeq;
    const startPreEventGen = preflightEventGen;
    const seqStartup = ++startupAuditReqSeq;
    const startStartupEventGen = startupAuditEventGen;
    const { defer: deferNodes, seq: seqNode } = reserveNodeSeqIfIdle(get().verifyingAgyNode || get().retestingCurrentNode);
    set({ fixing: true, fixingItemId: itemId });
    try {
      const res = await ipc.fixPreflightItem(itemId);
      set((state) => ({
        preflight:
          seqPre === preflightReqSeq && preflightEventGen === startPreEventGen
            ? res.report
            : state.preflight,
        snapshot: resolveNextSnapshotByRev(state.snapshot, res.snapshot),
      }));
      const [startRes, nodeRes] = await Promise.allSettled([
        ipc.auditStartupItems(),
        deferNodes ? Promise.resolve(null) : ipc.getNodesAndQuality(),
      ]);
      set((state) => ({
        startupAudit:
          startRes.status === "fulfilled" &&
          seqStartup === startupAuditReqSeq &&
          startupAuditEventGen === startStartupEventGen
            ? startRes.value
            : state.startupAudit,
        nodeReport:
          !deferNodes && nodeRes.status === "fulfilled" && nodeRes.value && seqNode === nodesReqSeq
            ? nodeRes.value
            : state.nodeReport,
        fixing: false,
        fixingItemId: null,
      }));
      const toast = buildFixItemToast(res, {
        startupFailed: startRes.status === "rejected",
        nodesFailed: nodeRes.status === "rejected",
      });
      get().pushToast(toast.title, toast.body, toast.type);
    } catch (err) {
      set({ fixing: false, fixingItemId: null });
      get().pushToast("单项修复失败", String(err), "danger");
    }
  },

  async oneClickFixAll() {
    if (get().fixing) return;
    const seqPre = ++preflightReqSeq;
    const startPreEventGen = preflightEventGen;
    const seqStartup = ++startupAuditReqSeq;
    const startStartupEventGen = startupAuditEventGen;
    const { defer: deferNodes, seq: seqNode } = reserveNodeSeqIfIdle(get().verifyingAgyNode || get().retestingCurrentNode);
    set({ fixing: true, fixingItemId: "__all__" });
    try {
      const res = await ipc.oneClickFixAll();
      set((state) => ({
        preflight:
          seqPre === preflightReqSeq && preflightEventGen === startPreEventGen
            ? res.report
            : state.preflight,
        snapshot: resolveNextSnapshotByRev(state.snapshot, res.snapshot),
        selectedCheckId: res.skippedManualId ?? state.selectedCheckId,
      }));
      const [startRes, nodeRes] = await Promise.allSettled([
        ipc.auditStartupItems(),
        deferNodes ? Promise.resolve(null) : ipc.getNodesAndQuality(),
      ]);
      set((state) => ({
        startupAudit:
          startRes.status === "fulfilled" &&
          seqStartup === startupAuditReqSeq &&
          startupAuditEventGen === startStartupEventGen
            ? startRes.value
            : state.startupAudit,
        nodeReport:
          !deferNodes && nodeRes.status === "fulfilled" && nodeRes.value && seqNode === nodesReqSeq
            ? nodeRes.value
            : state.nodeReport,
        fixing: false,
        fixingItemId: null,
      }));
      get().pushToast(
        res.skippedManualId ? "已完成可自动修复项，请配合处理剩余项" : "全部必须项已处理完毕",
        appendSideRefreshNote(res.summary, {
          startupFailed: startRes.status === "rejected",
          nodesFailed: nodeRes.status === "rejected",
        }),
        res.skippedManualId ? "info" : "ok"
      );
    } catch (err) {
      set({ fixing: false, fixingItemId: null });
      get().pushToast("一键处理失败", String(err), "danger");
    }
  },

  async safeLaunchClaude() {
    if (get().launching) return;
    set({ launching: true });
    try {
      const msg = await ipc.safeLaunchClaude();
      get().pushToast("安全启动 Claude", msg, "ok");
    } catch (err) {
      get().pushToast("启动门禁拦截", String(err), "danger");
      void get().refreshPreflight(true);
    } finally {
      set({ launching: false });
    }
  },

  async safeExitClaude() {
    if (get().exitingClaude) return;
    set({ exitingClaude: true });
    try {
      const rep = await ipc.killClaudeProcesses(true);
      const toast = buildKillClaudeToast(rep, "已安全退出 Claude");
      get().pushToast(toast.title, toast.body, toast.type);
      void get().refreshPreflight(true);
    } catch (err) {
      get().pushToast("退出 Claude 失败", String(err), "danger");
    } finally {
      set({ exitingClaude: false });
    }
  },

  async releaseKillswitch() {
    if (get().releasingKillswitch) return false;
    set({ releasingKillswitch: true });
    try {
      const ks = await ipc.forceReleaseKillswitch(true);
      const toast = buildReleaseKillswitchToast(ks);
      get().pushToast(toast.title, toast.body, toast.type);
      await get().refreshPreflight(true);
      return !ks.active;
    } catch (err) {
      get().pushToast("解除熔断失败", String(err), "danger");
      return false;
    } finally {
      set({ releasingKillswitch: false });
    }
  },

  async refreshNodes(force = false) {
    const seq = ++nodesReqSeq;
    try {
      const nodeReport = await ipc.getNodesAndQuality(force);
      if (seq !== nodesReqSeq) return true;
      set({ nodeReport });
      return true;
    } catch (err) {
      get().pushToast("刷新节点列表失败", String(err), "danger");
      return false;
    }
  },

  async retestCurrentLockedNode() {
    if (get().retestingCurrentNode || get().verifyingAgyNode) return false;
    const seq = ++nodesReqSeq;
    let appliedReport = false;
    set({ retestingCurrentNode: true });
    try {
      const nodeReport = await ipc.retestCurrentLockedNode();
      if (!isTauriRuntime()) await get().refreshPreflight(true);
      if (seq === nodesReqSeq) { pendingNodesRefreshAfterVerify = false; appliedReport = true; set({ nodeReport }); }
      else pendingNodesRefreshAfterVerify = true;
      const cur = nodeReport.nodes.find((n) => n.isCurrent);
      const outcome = evaluateCurrentNodeRetestOutcome(cur, nodeReport.currentNode, get().snapshot.nodeDown);
      get().pushToast(outcome.toast.title, outcome.toast.body, outcome.toast.type);
      return outcome.ok;
    } catch (err) {
      get().pushToast("重测当前锁定节点失败", String(err), "danger");
      return false;
    } finally {
      set({ retestingCurrentNode: false });
      if (!appliedReport && pendingNodesRefreshAfterVerify) { pendingNodesRefreshAfterVerify = false; void get().refreshNodes(false); }
    }
  },

  async verifyAgyForCurrentNode(force = true, silent = false) {
    if (get().verifyingAgyNode || get().retestingCurrentNode || Boolean(get().switchingNodeName)) return false;
    const seq = ++nodesReqSeq;
    let appliedReport = false;
    set({ verifyingAgyNode: true });
    try {
      const nodeReport = await ipc.verifyAgyForCurrentNode(force, silent);
      const outcome = buildAgyVerifyOutcomeToast(nodeReport.nodes.find((n) => n.isCurrent), nodeReport.currentNode);
      if (seq === nodesReqSeq) {
        pendingNodesRefreshAfterVerify = false;
        appliedReport = true;
        set({ nodeReport });
      } else {
        // 并发刷新推进代际号：finally 补刷新展示最新落盘态，手动触发仍弹结果反馈
        pendingNodesRefreshAfterVerify = true;
      }
      if (!silent) get().pushToast(outcome.title, outcome.body, outcome.type);
      return outcome.ok;
    } catch (err) {
      if (!silent) {
        if (String(err).includes("preflight_busy_skipped")) get().pushToast("系统正忙", "后台巡检或规则修复正在执行，请稍候重试验 AGY。", "info");
        else get().pushToast("验证当前节点 AGY 准入失败", String(err), "danger");
      }
      return false;
    } finally {
      set({ verifyingAgyNode: false });
      if (!appliedReport && pendingNodesRefreshAfterVerify) { pendingNodesRefreshAfterVerify = false; void get().refreshNodes(false); }
    }
  },

  async startDeepNodeAudit(forceAll = false, targetNode?: string, targetNodes?: string[]) {
    const beforeSeq = deepAuditEventSeq;
    try {
      const progress = await ipc.startDeepNodeAudit(forceAll, targetNode, targetNodes);
      // BUG-P0-15：若期间已收到后端推送的更新事件（尤其是 done/cancelled 终态），绝不拿滞后的 invoke 返回值把 running 覆写回 true
      if (deepAuditEventSeq === beforeSeq) {
        set({ deepAudit: progress });
      }
      if (!progress.running && progress.message) {
        get().pushToast("节点深度核验", progress.message, progress.phase === "blocked" ? "danger" : "info");
      }
    } catch (err) {
      get().pushToast("无法启动节点深度核验", String(err), "danger");
    }
  },

  async cancelDeepNodeAudit() {
    const beforeSeq = deepAuditEventSeq;
    try {
      const progress = await ipc.cancelDeepNodeAudit();
      if (deepAuditEventSeq === beforeSeq) {
        set({ deepAudit: progress });
      }
      get().pushToast("已停止深度核验", progress.message || "正在恢复原锁定节点...", "info");
    } catch (err) {
      get().pushToast("停止深度核验失败", String(err), "danger");
    }
  },

  setDeepAuditFromEvent(progress) {
    deepAuditEventSeq += 1;
    const prev = get().deepAudit;
    set({ deepAudit: progress });
    const finishedNow = !progress.running && prev.running;
    if (finishedNow) {
      if (deepAuditNodesRefreshTimer) {
        clearTimeout(deepAuditNodesRefreshTimer);
        deepAuditNodesRefreshTimer = null;
      }
      if (get().verifyingAgyNode) pendingNodesRefreshAfterVerify = true;
      else void get().refreshNodes(false);
    } else if (progress.message.startsWith("已核验")) {
      if (get().verifyingAgyNode) {
        pendingNodesRefreshAfterVerify = true;
      } else if (!deepAuditNodesRefreshTimer && !nodesRefreshInFlight) {
        // 合并高频翻牌刷新：400ms 防抖且单飞，杜绝并行堆积
        deepAuditNodesRefreshTimer = setTimeout(() => {
          deepAuditNodesRefreshTimer = null;
          if (get().verifyingAgyNode) {
            pendingNodesRefreshAfterVerify = true;
          } else if (!nodesRefreshInFlight) {
            nodesRefreshInFlight = true;
            void get()
              .refreshNodes(false)
              .finally(() => {
                nodesRefreshInFlight = false;
              });
          }
        }, 400);
      }
    }
    if (finishedNow && progress.message) {
      get().pushToast(
        progress.phase === "cancelled" ? "深度核验已停止" : "节点深度核验完成",
        progress.message,
        progress.phase === "cancelled" ? "info" : "ok"
      );
    }
  },

  async switchNode(name, forceIgnoreRisk = false) {
    if (get().verifyingAgyNode) {
      get().pushToast("无法切换节点", "正在验证 AGY 真实登录准入，请稍候完成后再切换节点", "info");
      return;
    }
    if (get().fixing) return;
    const seqPre = ++preflightReqSeq;
    const startPreEventGen = preflightEventGen;
    const seqNode = ++nodesReqSeq;
    set({ fixing: true, switchingNodeName: name });
    try {
      const res = await ipc.switchLockedNode(name, forceIgnoreRisk);
      const ext = res as typeof res & { configPersisted?: boolean; cleanupFailed?: boolean; warnings?: string[] };
      set((state) => ({
        preflight: seqPre === preflightReqSeq && preflightEventGen === startPreEventGen ? res.report : state.preflight,
        snapshot: resolveNextSnapshotByRev(state.snapshot, res.snapshot),
      }));
      const [nodeRes] = await Promise.allSettled([ipc.getNodesAndQuality()]);
      set((state) => ({
        nodeReport: nodeRes.status === "fulfilled" && seqNode === nodesReqSeq ? nodeRes.value : state.nodeReport,
        fixing: false,
        switchingNodeName: null,
      }));
      const toast = buildSwitchNodeToast({
        name,
        switched: res.switched,
        message: res.message,
        snapNode: (res.snapshot?.currentNode ?? "").trim(),
        reportVal: nodeRes.status === "fulfilled" ? nodeRes.value : null,
        nodesFailed: nodeRes.status === "rejected",
        configPersisted: ext.configPersisted,
        cleanupFailed: ext.cleanupFailed,
        warnings: ext.warnings,
      });
      get().pushToast(toast.title, toast.body, toast.type);
      void get().refreshAccountAudit(true);
    } catch (err) {
      set({ fixing: false, switchingNodeName: null });
      get().pushToast("切换节点被拦截或失败", String(err), "danger");
    }
  },

  async updateConfig(patch, toastLabel) {
    const seq = ++configReqSeq;
    try {
      const updated = await ipc.updateConfig(patch);
      if (seq !== configReqSeq) return false;
      applyThemeToDom(updated.theme);
      const needsStartupReaudit = patch.bootStart !== undefined || patch.bootHudOnly !== undefined;
      const seqStartup = needsStartupReaudit ? ++startupAuditReqSeq : startupAuditReqSeq;
      const startStartupEventGen = startupAuditEventGen;
      const startupAudit = needsStartupReaudit
        ? await ipc.auditStartupItems().catch(() => get().startupAudit)
        : get().startupAudit;
      if (seq !== configReqSeq) return false;
      set((state) => {
        const ids = new Set(state.snapshot.triggeredPlaybookIds);
        if (updated.calm24h) ids.add("pb_24h");
        else ids.delete("pb_24h");
        return {
          config: updated,
          configLoaded: true,
          startupAudit:
            needsStartupReaudit &&
            seqStartup === startupAuditReqSeq &&
            startupAuditEventGen === startStartupEventGen
              ? startupAudit
              : state.startupAudit,
          snapshot: { ...state.snapshot, triggeredPlaybookIds: Array.from(ids) },
        };
      });
      if (toastLabel) {
        const t = buildConfigUpdatedToast(patch, updated, toastLabel);
        get().pushToast(t.title, t.body, t.type);
      }
      return true;
    } catch (err) {
      get().pushToast("保存配置失败", String(err), "danger");
      return false;
    }
  },

  setActiveTab(tab) {
    if (tab === "logs") {
      set({ activeTab: "audit", auditSubTab: "logs" });
      void get().refreshAccountAudit(true);
      return;
    }
    if (tab === "config") {
      set({ settingsModalOpen: true, settingsModalTab: "policy" });
      return;
    }
    if (tab === "maintain") {
      set({ settingsModalOpen: true, settingsModalTab: "recovery" });
      return;
    }
    set({ activeTab: tab });
    if (tab === "nodes") {
      if (get().retestingCurrentNode || get().verifyingAgyNode) { pendingNodesRefreshAfterVerify = true; }
      else { void get().refreshNodes(); }
    } else if (tab === "audit") {
      void get().refreshAccountAudit(true);
    }
  },

  openSettingsModal(tab) {
    set((state) => ({
      settingsModalOpen: true,
      settingsModalTab: tab ?? (state.networkRescueAlert ? "recovery" : state.settingsModalTab),
    }));
  },
  closeSettingsModal() { set({ settingsModalOpen: false }); },
  toggleSettingsModal() {
    set((state) => ({
      settingsModalOpen: !state.settingsModalOpen,
      settingsModalTab: !state.settingsModalOpen && state.networkRescueAlert ? "recovery" : state.settingsModalTab,
    }));
  },
  setSettingsModalTab(tab) { set({ settingsModalTab: tab }); },
  setNetworkRescueAlert(alert) { set({ networkRescueAlert: alert }); },
  setRollbackOverview(overview) { set({ rollbackOverview: overview }); },
  setAuditSubTab(sub) { set({ auditSubTab: sub }); },

  async refreshStartupAudit() {
    const seq = ++startupAuditReqSeq;
    const startEventGen = startupAuditEventGen;
    try {
      const startupAudit = await ipc.auditStartupItems();
      if (seq !== startupAuditReqSeq || startupAuditEventGen !== startEventGen) return;
      set({ startupAudit });
    } catch (err) {
      if (seq === startupAuditReqSeq && startupAuditEventGen === startEventGen) {
        void ipc.logFrontendEvent("WARN", "guardStore", `refreshStartupAudit failed: ${String(err)}`);
      }
    }
  },

  setStartupAudit(report) {
    startupAuditEventGen += 1;
    set({ startupAudit: report });
  },

  async refreshAccountAudit(silent = false) {
    const seq = ++accountAuditReqSeq;
    accountAuditInFlightCount += 1;
    set({ accountAuditLoading: true, accountAuditError: null });
    try {
      const report = await ipc.auditAccountLocal();
      if (seq !== accountAuditReqSeq) return;
      set({ accountAudit: report, accountAuditError: null });
      if (!silent) {
        get().pushToast(
          "本地只读审计已刷新",
          "已重扫 ~/.claude.json、备份残留、settings.json、离线行为与桌面端日志。",
          "ok"
        );
      }
    } catch (err) {
      if (seq !== accountAuditReqSeq) return;
      const msg = String(err);
      set({ accountAuditError: msg });
      if (!silent) {
        get().pushToast("账户审计刷新失败", msg, "danger");
      }
    } finally {
      accountAuditInFlightCount = Math.max(0, accountAuditInFlightCount - 1);
      if (accountAuditInFlightCount === 0) {
        set({ accountAuditLoading: false });
      }
    }
  },

  setAccountAudit(report) {
    accountAuditReqSeq += 1;
    set((state) => ({
      accountAudit: report,
      accountAuditLoading: accountAuditInFlightCount > 0 ? state.accountAuditLoading : false,
      accountAuditError: null,
    }));
  },

  patchAccountQuota(quota) {
    // 后台事件驱动（+20s静默防抖）本地额度同步只就地合并 quota，绝不递增 accountAuditReqSeq 防止锁死并发中的 refreshAccountAudit
    set((s) => (s.accountAudit ? { accountAudit: { ...s.accountAudit, quota } } : s));
  },

  setNodesSubTab(sub) { set({ nodesSubTab: sub }); },
  setNodesQualityFilter(filter) { set({ nodesQualityFilter: filter }); },
  setSelectedCheckId(id) { selectedCheckTouchedGen += 1; set({ selectedCheckId: id }); },

  focusFirstUnhealthyCheck() {
    selectedCheckTouchedGen += 1;
    const items = get().preflight.items;
    const first =
      items.find((x) => x.part === "must" && x.status !== "ok") ??
      items.find((x) => x.status !== "ok") ??
      items[0];
    if (first) {
      set({ activeTab: "console", selectedCheckId: first.id });
    }
  },

  setPlaybookOpen(open) { set({ playbookOpen: open }); },
  openPlaybookFocus(ruleId) {
    set((state) => ({ playbookOpen: true, playbookFocusId: ruleId, playbookFocusSeq: state.playbookFocusSeq + 1 }));
  },
  async ackLogId(id) { return get().ackLogIds([id]); },

  async ackLogIds(ids) {
    const uniq = Array.from(new Set(ids.filter(Boolean)));
    if (uniq.length === 0) return true;
    let seq = 0;
    set((state) => {
      const begun = logAckTracker.begin(uniq, state.ackedLogIds);
      seq = begun.seq;
      return { ackedLogIds: begun.nextAckedIds };
    });
    try {
      const snap = await ipc.ackLogEvents(uniq);
      logAckTracker.confirm(seq);
      set((state) => ({ snapshot: resolveNextSnapshotByRev(state.snapshot, snap) }));
      return true;
    } catch (err) {
      set((state) => ({ ackedLogIds: logAckTracker.rollback(seq, state.ackedLogIds) }));
      get().pushToast("同步已读游标失败", String(err), "danger");
      return false;
    }
  },

  async ackAllLogIds(ids, excludeCritical = false) {
    const prevSnap = get().snapshot;
    const prevRev = prevSnap.rev ?? 0;
    const allSeq = ++ackAllLogSnapSeq;
    let seq = 0;
    set((state) => {
      const begun = logAckTracker.begin(ids, state.ackedLogIds);
      seq = begun.seq;
      return {
        ackedLogIds: begun.nextAckedIds,
        snapshot: applyOptimisticAckAllSnapshot(state.snapshot, excludeCritical),
      };
    });
    try {
      const snap = await ipc.ackAllLogEvents(excludeCritical);
      logAckTracker.confirm(seq);
      set((state) => ({ snapshot: resolveNextSnapshotByRev(state.snapshot, snap) }));
      return true;
    } catch (err) {
      set((state) => ({
        ackedLogIds: logAckTracker.rollback(seq, state.ackedLogIds),
        snapshot:
          allSeq === ackAllLogSnapSeq
            ? restoreAckAllSnapshotIfSameRev(state.snapshot, prevSnap, prevRev)
            : state.snapshot,
      }));
      if (allSeq === ackAllLogSnapSeq) {
        // 异步向后端拉取权威快照校准（最佳努力，失败不覆盖已展示的错误 Toast）
        void ipc.getSnapshot().then((fresh) => {
          set((state) => ({ snapshot: resolveNextSnapshotByRev(state.snapshot, fresh) }));
        }).catch(() => {});
      }
      get().pushToast("同步全部已读失败", String(err), "danger");
      return false;
    }
  },

  async ackAllFlowIds(ids) {
    let seq = 0;
    let uniq: string[] = [];
    set((state) => {
      const begun = flowAckTracker.begin(ids, state.ackedFlowIds);
      seq = begun.seq;
      uniq = begun.uniq;
      return { ackedFlowIds: begun.nextAckedIds };
    });
    try {
      const snap = await ipc.ackFlowAnomalies(uniq);
      flowAckTracker.confirm(seq);
      set((state) => ({ snapshot: resolveNextSnapshotByRev(state.snapshot, snap) }));
      return true;
    } catch (err) {
      set((state) => ({ ackedFlowIds: flowAckTracker.rollback(seq, state.ackedFlowIds) }));
      get().pushToast("同步流量已处理状态失败", String(err), "danger");
      return false;
    }
  },

  pushToast(title, body, type = "info", options) {
    const id = `${Date.now()}-${Math.random().toString(36).slice(2, 7)}`;
    set((state) => {
      const dropped = state.toasts.length >= 4 ? state.toasts.slice(0, state.toasts.length - 3) : [];
      toastTimers.clearMany(dropped.map((d) => d.id));
      return {
        toasts: [
          ...state.toasts.slice(-3),
          { id, title, body, type, badge: options?.badge, action: options?.action },
        ],
      };
    });
    toastTimers.schedule(id, options?.durationMs ?? 4800, () => get().dismissToast(id));
  },

  dismissToast(id) {
    toastTimers.clear(id);
    set((state) => ({ toasts: state.toasts.filter((t) => t.id !== id) }));
  },

  openRiskModal(modal) {
    const prev = get().riskModal;
    // 先清空旧引用再触发 prev.onCancel，彻底杜绝 onCancel 内同步重入导致递归栈溢出或误关新弹窗
    if (prev?.open) {
      set({ riskModal: null });
      try {
        prev.onCancel?.();
      } catch {
        // 清理旧弹窗回调失败不阻断新弹窗展示
      }
    }
    const id = ++riskModalIdSeq;
    set({ riskModal: { ...modal, id, open: true } });
    return id;
  },

  closeRiskModal() { set({ riskModal: null }); },
  closeRiskModalIf(id) { set((state) => (state.riskModal?.id === id ? { riskModal: null } : state)); },
  openCleanModal(modal) { set({ cleanModal: { ...(modal ?? {}), open: true } }); },
  closeCleanModal() { set({ cleanModal: null }); },
  setSnapshot(snap) { set((state) => ({ snapshot: resolveNextSnapshotByRev(state.snapshot, snap) })); },

  setPreflightFromEvent(report) {
    // 仅推进事件代际号（不破坏正在进行的 refreshPreflight 的 checking 复位与 Toast）
    preflightEventGen += 1;
    const prevGeo = get().preflight.items.find((x) => x.id === "node_geo");
    const nextGeo = report.items.find((x) => x.id === "node_geo");
    const geoChanged =
      prevGeo?.status !== nextGeo?.status || prevGeo?.summary !== nextGeo?.summary;
    set({ preflight: report });
    // 后台 15 分钟全量巡检或节点事件触发出口状态变更时，复用带代际号保护的 refreshNodes；
    // 原地单测（retestingCurrentNode）或 AGY 验真（verifyingAgyNode）进行中时跳过二次 refreshNodes，防止事件先于返回值送达误丢结果
    if (get().initialized && !get().retestingCurrentNode && (geoChanged || get().activeTab === "nodes")) {
      if (get().verifyingAgyNode) pendingNodesRefreshAfterVerify = true;
      else void get().refreshNodes(false);
    }
    if (get().initialized && geoChanged) {
      void get().refreshAccountAudit(true);
    }
  },

  setConfigFromEvent(cfg) {
    // P1-1 + P-02：递增 configEventGen 防止 bootstrap 旧只读响应倒灌，不递增 configReqSeq 保留 updateConfig 自身 Toast
    configEventGen += 1;
    applyThemeToDom(cfg.theme);
    set({ config: cfg, configLoaded: true, ackedLogIds: cfg.ackedLogIds ?? [] });
  },

  setSupportModalOpen(open) {
    set({ supportModalOpen: open });
  },

  async hydrateCachedUpdateInfo() {
    try {
      const cached = await ipc.getCachedAppUpdate();
      if (cached) {
        set((state) =>
          state.updateInfoFromLive && state.updateInfo !== null
            ? state
            : { updateInfo: state.updateInfo ?? cached }
        );
      }
      return get().updateInfo ?? cached;
    } catch {
      return null;
    }
  },

  setUpdateInfo(info) {
    set({ updateInfo: info, updateInfoFromLive: info !== null });
  },

  async checkForAppUpdate(silent = false) {
    if (get().updateInstalling) return get().updateInfo;
    return updateCheckCoord.run(
      silent,
      get().updateChecking,
      () => get().updateInfo,
      async (isLatest) => {
        set({ updateChecking: true, updateError: null });
        try {
          const info = await ipc.checkAppUpdate(!silent);
          if (!isLatest()) return get().updateInfo ?? info;
          set({ updateInfo: info, updateInfoFromLive: true });
          if (!silent) {
            get().pushToast(
              info.available ? `发现新版本 v${info.latestVersion ?? ""}` : "当前已是最新版本",
              info.message,
              info.available ? "info" : "ok"
            );
          }
          return info;
        } catch (err) {
          if (!isLatest()) return null;
          const msg = String(err);
          if (!silent) {
            set({ updateError: msg });
            get().pushToast("检查更新失败", msg, "danger");
          }
          return null;
        }
      },
      () => set({ updateChecking: false })
    );
  },

  setUpdateProgress(progress) {
    set({ updateProgress: progress });
  },

  async installAppUpdate() {
    if (get().updateInstalling) return;
    const prevInfo = get().updateInfo;
    const expectedVer = prevInfo?.available ? (prevInfo.latestVersion ?? null) : null;
    updateCheckCoord.invalidate();
    set({ updateChecking: false, updateInstalling: true, updateProgress: null, updateError: null });
    try {
      const outcome = await ipc.installAppUpdate(expectedVer);
      const nextInfo = resolveUpdateInfoAfterInstall(prevInfo, outcome);
      if (nextInfo !== undefined) set({ updateInfo: nextInfo, updateInfoFromLive: nextInfo !== null });
      const toast = buildInstallUpdateToast(outcome);
      get().pushToast(toast.title, toast.body, toast.type);
    } catch (err) {
      const msg = String(err);
      set({ updateError: msg });
      get().pushToast("自动更新安装失败", msg, "danger");
    } finally {
      set({ updateInstalling: false, updateProgress: null });
    }
  },
}));

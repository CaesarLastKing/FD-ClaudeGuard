import { useEffect, useMemo, useRef, useState } from "react";
import {
  Activity,
  BookOpen,
  ChevronDown,
  Clock,
  CreditCard,
  EyeOff,
  Fingerprint,
  Globe,
  History,
  Link2,
  Loader2,
  RefreshCw,
  Shield,
  Trash2,
  Users,
} from "lucide-react";
import { ThinScrollArea } from "@/components/ThinScrollArea";
import { ipc } from "@/lib/ipc";
import {
  FIVE_HOUR_RESET_MAX_MS,
  SEVEN_DAY_RESET_MAX_MS,
  formatDurationAge,
  formatResetCountdown,
  isQuotaResetOutOfBounds,
  resolveAgeHours,
} from "@/lib/protocol";
import { LogAnalysisPage } from "@/pages/LogAnalysisPage";
import { useGuardStore } from "@/stores/guardStore";
import type { AccountAuditReport, ArchivedAccountSummary } from "@/types/guard";

function formatHistoryTimestamp(ms: number): string {
  if (!ms || Number.isNaN(ms)) return "未知时间";
  const d = new Date(ms);
  const pad = (n: number) => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(
    d.getHours()
  )}:${pad(d.getMinutes())}`;
}

function isKycPendingOrBlocked(status?: string | null): boolean {
  if (!status) return false;
  const s = status.trim().toLowerCase();
  if (!s) return false;
  return s !== "verified" && s !== "approved" && s !== "not_required";
}

function formatKycPendingDetail(status: string): string {
  const s = status.trim().toLowerCase();
  if (s === "expired") {
    return "实名验证已过期（待重新完成 KYC · 未通过前属高敏态）";
  }
  if (s === "failed" || s === "declined" || s === "rejected") {
    return `实名验证未通过 (${status}) · 风险偏高，请核实官方提示`;
  }
  return `待完成 Persona 实名验证 (${status}) · 未通过前属高敏态`;
}

function extractSkFromInput(raw: string): string | null {
  if (!raw) return null;
  const m = raw.match(/sk-ant-sid[0-9a-zA-Z_-]{16,}/);
  return m ? m[0] : null;
}

interface MetricAction {
  label: string;
  primary?: boolean;
  disabled?: boolean;
  busy?: boolean;
  onClick?: () => void;
}

interface MetricCell {
  k: string;
  v: string;
  cls: "ok" | "warn" | "danger";
  boxState?: "" | "is-warn" | "is-danger";
  /** 工具无法自动检测时贴克制中性灰「无法自动检测」标签 */
  manual?: boolean;
  btn?: MetricAction;
}

interface ReadonlyCell {
  k: string;
  v: string;
  cls?: "" | "warn";
  boxState?: "" | "is-warn";
}

interface AuditGroupView {
  part: "user" | "tool";
  id: string;
  icon: React.ReactNode;
  prefix: string;
  prefixCls: "redline" | "warn-exp" | "privacy-low";
  title: string;
  status: "ok" | "pending" | "warn" | "danger";
  statusText: string;
  summary: string;
  isSkPanel?: boolean;
  readonlyMetrics?: ReadonlyCell[];
  cols?: 1 | 2 | 3;
  metrics?: MetricCell[];
  advice?: string;
  allowReverify?: boolean;
  /** 展开区右下角简洁跳转按钮（如「查看宝典详解 →」「前往控制台 →」） */
  footerAction?: {
    label: string;
    testId?: string;
    onClick: () => void;
  };
}

function formatBytesReadable(bytes: number): string {
  if (bytes >= 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
  if (bytes >= 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${bytes} B`;
}

function scoreColorCss(colorToken: string): { pillCls: string; barColor: string } {
  switch (colorToken) {
    case "red":
      return { pillCls: "s-crit", barColor: "var(--bad-dot)" };
    case "orange":
      return { pillCls: "s-mid", barColor: "var(--warning-dot)" };
    case "amber":
      return { pillCls: "s-watch", barColor: "var(--warning-dot)" };
    default:
      return { pillCls: "s-safe", barColor: "var(--ok-dot)" };
  }
}

/** 唯一前端单号隔离回退真源：严格对齐后端 `allow_cli_ages` 白名单（含无 UUID 封号 bound_org 回退） */
function canFallbackCliAges(r: AccountAuditReport): boolean {
  const src = r.primarySource;
  if (src !== "cli" && src !== "cli_stale" && src !== "cli_and_desktop") {
    return false;
  }
  if (!r.cloudVerified) return true;
  const cliOrg = r.local.claudeJson.orgUuidPrefix8?.trim().toLowerCase();
  const cloudOrg = (r.cloudSnapshot?.orgIdPrefix8 ?? r.orgIdPrefix8)?.trim().toLowerCase();
  return Boolean(cliOrg && cloudOrg && cliOrg === cloudOrg);
}

/**
 * 实时视图挂机时钟推进（R2-FE-P1-2 严格主源锁定）：
 * - 当后端聚合字段 `explicitHours != null` 时，**只基于后端真源做线性时钟推进**，绝不用次级 `iso` 反向覆写后端聚合值（守住 `inferred_sub_pair` 覆盖与 `cli > cloud` 锁源）；
 * - 仅当 `explicitHours == null`（兼容旧历史快照）时，才回退解析 `iso`。
 */
function resolveLiveAgeHours(
  explicitHours: number | null | undefined,
  iso: string | null | undefined,
  auditedAtMs: number,
  nowMs: number,
  isHistory: boolean,
): number | null {
  if (typeof explicitHours === "number" && Number.isFinite(explicitHours) && explicitHours >= 0) {
    const base = Math.floor(explicitHours);
    if (!isHistory && auditedAtMs > 0 && nowMs > auditedAtMs) {
      const extraHours = Math.floor((nowMs - auditedAtMs) / 3_600_000);
      return base + Math.max(0, extraHours);
    }
    return base;
  }
  return resolveAgeHours(null, iso, nowMs);
}

function clampPct(pct: number | null | undefined): number {
  if (typeof pct !== "number" || !Number.isFinite(pct)) return 0;
  return Math.max(0, Math.min(100, pct));
}

export function AccountAuditPage() {
  const report = useGuardStore((s) => s.accountAudit);
  const loading = useGuardStore((s) => s.accountAuditLoading);
  const auditError = useGuardStore((s) => s.accountAuditError);
  const subTab = useGuardStore((s) => s.auditSubTab);
  const setSubTab = useGuardStore((s) => s.setAuditSubTab);
  const refreshAccountAudit = useGuardStore((s) => s.refreshAccountAudit);
  const setAccountAudit = useGuardStore((s) => s.setAccountAudit);
  const patchAccountQuota = useGuardStore((s) => s.patchAccountQuota);
  const refreshPreflight = useGuardStore((s) => s.refreshPreflight);
  const setActiveTab = useGuardStore((s) => s.setActiveTab);
  const setSelectedCheckId = useGuardStore((s) => s.setSelectedCheckId);
  const setNodesSubTab = useGuardStore((s) => s.setNodesSubTab);
  const setSnapshot = useGuardStore((s) => s.setSnapshot);
  const openCleanModal = useGuardStore((s) => s.openCleanModal);
  const openRiskModal = useGuardStore((s) => s.openRiskModal);
  const closeRiskModalIf = useGuardStore((s) => s.closeRiskModalIf);
  const pushToast = useGuardStore((s) => s.pushToast);
  const snapshot = useGuardStore((s) => s.snapshot);
  const config = useGuardStore((s) => s.config);

  const [openGroupId, setOpenGroupId] = useState<string | null>(null);
  const [subShowExpire, setSubShowExpire] = useState(false);
  const [showKycExplain, setShowKycExplain] = useState(false);
  const [guideOpen, setGuideOpen] = useState(false);
  const [guideFlashSection, setGuideFlashSection] = useState<string | null>(null);
  const [weightTableOpen, setWeightTableOpen] = useState(false);
  const [forceSkInputMode, setForceSkInputMode] = useState(false);
  const [skInput, setSkInput] = useState("");
  const [showHowSk, setShowHowSk] = useState(false);
  const [busyKey, setBusyKey] = useState<string | null>(null);
  const [logFilter, setLogFilter] = useState<"all" | "403" | "net">("all");
  const [showDenoised, setShowDenoised] = useState(false);
  const [expandedLogId, setExpandedLogId] = useState<string | null>(null);
  const [showFullLogConsole, setShowFullLogConsole] = useState(false);
  const [viewingHistoryOrg, setViewingHistoryOrg] = useState<string | null>(null);
  const [historyReport, setHistoryReport] = useState<AccountAuditReport | null>(null);
  const [historyLoading, setHistoryLoading] = useState(false);

  const skInputRef = useRef<HTMLInputElement | null>(null);
  const mountedRef = useRef(true);
  const busyKeyRef = useRef<string | null>(null);
  const pendingMismatchSkRef = useRef<string>("");
  const ownedMismatchModalIdRef = useRef<number | null>(null);
  const historyReqSeqRef = useRef(0);

  busyKeyRef.current = busyKey;

  const isViewingHistory = Boolean(viewingHistoryOrg && historyReport);
  const activeReport = isViewingHistory ? historyReport : report;

  // 订阅后台 20s 轻量本地额度文件变动，收到最新官方 5h/7d 快照即时更新界面
  useEffect(() => {
    let active = true;
    let unlisten: (() => void) | null = null;
    void ipc.listenQuotaUpdated((nextQuota) => {
      if (!active) return;
      patchAccountQuota(nextQuota);
    }).then((fn) => {
      if (!active) {
        fn();
      } else {
        unlisten = fn;
      }
    });
    return () => {
      active = false;
      unlisten?.();
    };
  }, [patchAccountQuota]);

  // 打开单页防封宝典抽屉并平滑滚动高亮指定章节
  const openGuideDrawer = (sectionId?: string) => {
    setGuideOpen(true);
    if (!sectionId) {
      setGuideFlashSection(null);
      return;
    }
    setGuideFlashSection(null);
    window.setTimeout(() => {
      const target = document.getElementById(sectionId);
      if (target) {
        target.scrollIntoView({ behavior: "smooth", block: "start" });
        setGuideFlashSection(sectionId);
      }
    }, 60);
  };

  // 跳转到控制台并定位对应检查项
  const jumpToConsoleCheck = (checkId: string) => {
    setSelectedCheckId(checkId);
    setActiveTab("console");
  };

  const handleSelectCurrentAccount = () => {
    historyReqSeqRef.current += 1;
    setHistoryLoading(false);
    setViewingHistoryOrg(null);
    setHistoryReport(null);
    setSubTab("audit");
  };

  const handleSelectHistoryAccount = async (item: ArchivedAccountSummary) => {
    if (historyLoading) return;
    const seq = ++historyReqSeqRef.current;
    setHistoryLoading(true);
    try {
      const loaded = await ipc.getAccountAuditHistoryReport(item.orgPrefix8);
      if (!mountedRef.current || seq !== historyReqSeqRef.current) return;
      if (loaded) {
        setViewingHistoryOrg(item.orgPrefix8);
        setHistoryReport(loaded);
        setForceSkInputMode(false);
        setSubTab("audit");
      } else {
        pushToast("未找到该历史档案", `组织 ${item.orgPrefix8} 的历史快照不存在或已被删除。`, "info");
      }
    } catch (err) {
      if (!mountedRef.current || seq !== historyReqSeqRef.current) return;
      pushToast("加载历史档案失败", String(err), "danger");
    } finally {
      if (mountedRef.current && seq === historyReqSeqRef.current) {
        setHistoryLoading(false);
      }
    }
  };

  const handleDeleteHistoryAccount = (item: ArchivedAccountSummary) => {
    const label = item.emailMasked || `org ${item.orgPrefix8}`;
    openRiskModal({
      tone: "warn",
      badge: "删除历史记录",
      title: `确认删除历史账号档案「${label}」？`,
      subtitle: "仅删除本工具保存的脱敏历史评分与状态快照，不会影响 Claude 客户端登录态或云端账号",
      rows: [
        {
          label: "目标档案",
          value: `${label} · 组织 ${item.orgPrefix8} · ${item.plan} · 上次评分 ${item.score} 分`,
          tone: "normal",
        },
        {
          label: "删除影响",
          value: "删除后将从左侧历史归档列表移除，如需再次记录只需重新登录并审计该账号",
          tone: "ok",
        },
      ],
      primaryLabel: "确认删除记录",
      onPrimary: async () => {
        try {
          const nextList = await ipc.deleteAccountAuditHistory(item.orgPrefix8);
          if (viewingHistoryOrg?.toLowerCase() === item.orgPrefix8.toLowerCase()) {
            setViewingHistoryOrg(null);
            setHistoryReport(null);
          }
          if (report) {
            const curOrg = report.orgIdPrefix8?.toLowerCase();
            setAccountAudit({
              ...report,
              archivedAccounts: nextList.filter(
                (a) => !curOrg || a.orgPrefix8.toLowerCase() !== curOrg
              ),
            });
          }
          pushToast("已删除历史账号档案", `已移除 ${label} (${item.orgPrefix8}) 的历史记录。`, "ok");
        } catch (err) {
          pushToast("删除历史记录失败", String(err), "danger");
        }
      },
    });
  };

  useEffect(() => {
    if (!report && !loading && !auditError) {
      void refreshAccountAudit(true);
    }
  }, [report, loading, auditError, refreshAccountAudit]);

  useEffect(() => {
    if (!guideOpen) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key !== "Escape") return;
      const st = useGuardStore.getState();
      if (st.settingsModalOpen || st.supportModalOpen || st.riskModal?.open || st.cleanModal?.open) {
        return;
      }
      setGuideOpen(false);
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [guideOpen]);

  const extractedSk = useMemo(() => extractSkFromInput(skInput), [skInput]);

  // R2-P1-14 + R2-FE-P1-1：页面卸载时彻底清空内存中的 sessionKey 输入态，且仅按 owned id 关闭本页所属跨端确认窗（绝不误杀全局安全退出等无辜弹窗）
  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      historyReqSeqRef.current += 1;
      pendingMismatchSkRef.current = "";
      setSkInput("");
      if (ownedMismatchModalIdRef.current != null) {
        const ownedId = ownedMismatchModalIdRef.current;
        ownedMismatchModalIdRef.current = null;
        closeRiskModalIf(ownedId);
      }
    };
  }, [closeRiskModalIf]);

  const focusCloudVerifyInput = () => {
    setGuideOpen(false);
    // P2-3 + P2-5：若当前正在查看历史归档快照，先作废在途历史加载并清理 historyReport，切回本机实时档案
    historyReqSeqRef.current += 1;
    setHistoryLoading(false);
    if (viewingHistoryOrg || historyReport) {
      setViewingHistoryOrg(null);
      setHistoryReport(null);
    }
    setSubTab("audit");
    setForceSkInputMode(true);
    setOpenGroupId("g-cloud");
    window.setTimeout(() => skInputRef.current?.focus(), 40);
  };

  const runVerifyCloudWithSk = async (skToUse: string, allowSwitchPrimary: boolean) => {
    if (!skToUse || busyKeyRef.current || !mountedRef.current) return;
    busyKeyRef.current = "verify_sk";
    setBusyKey("verify_sk");
    let keepSkForMismatchConfirm = false;
    try {
      // R2-P1-14：仅把正则提取出的最小 sessionKey 传入 IPC，避免整段 Copy as cURL 附带其他 Cookie/请求头穿过 IPC
      const updated = await ipc.verifyAccountCloudWithSk(skToUse, undefined, allowSwitchPrimary);
      pendingMismatchSkRef.current = "";
      ownedMismatchModalIdRef.current = null;
      if (!mountedRef.current) return;
      setSkInput("");
      setForceSkInputMode(false);
      setAccountAudit(updated);
      setOpenGroupId("g-cloud");
      let clipboardCleared = false;
      try {
        if (navigator.clipboard?.readText && navigator.clipboard?.writeText) {
          const clipText = await navigator.clipboard.readText();
          if (clipText && clipText.includes("sk-ant-sid")) {
            await navigator.clipboard.writeText("");
            clipboardCleared = true;
          }
        }
      } catch {
        // 浏览器/WebView 剪贴板权限拒绝时静默跳过，不打断核验主流程
      }
      pushToast(
        `云端核验完成（第 ${Math.max(1, updated.verifyCount)} 次，明文已清零）`,
        clipboardCleared
          ? "已同步顶部账号状态、官方属地与实时额度窗口，并自动清空剪贴板中的 sessionKey 残留。"
          : "已同步顶部账号状态、官方属地与实时额度窗口。",
        "ok"
      );
      void refreshPreflight(true);
    } catch (err) {
      const msg = String(err);
      if (!allowSwitchPrimary && msg.includes("[ORG_MISMATCH_CONFIRM]") && mountedRef.current) {
        keepSkForMismatchConfirm = true;
        pendingMismatchSkRef.current = skToUse;
        const cleanMsg = msg.replace(/^.*\[ORG_MISMATCH_CONFIRM\]\s*/, "");
        ownedMismatchModalIdRef.current = openRiskModal({
          tone: "warn",
          badge: "跨端账号确认",
          title: "浏览器账号与本机账号存在差异，确认以此号写入主档案？",
          subtitle:
            "确认后将以当前浏览器账号写入主审计档案，不影响本机 CLI 文件；取消或离开页面将立即清零内存凭据",
          rows: [
            {
              label: "账号对比",
              value: cleanMsg,
              tone: "danger",
            },
            {
              label: "继续核验",
              value: "以当前浏览器/桌面端账号为主力档案完成云端核验，并在「多号混登」中如实保留本机残留提示",
              tone: "ok",
            },
          ],
          primaryLabel: "确认并写入主档案",
          onPrimary: async () => {
            const pendingSk = pendingMismatchSkRef.current;
            pendingMismatchSkRef.current = "";
            ownedMismatchModalIdRef.current = null;
            if (!pendingSk || !mountedRef.current) return;
            await runVerifyCloudWithSk(pendingSk, true);
          },
          onCancel: () => {
            // 用户取消或弹窗被外部全局弹窗顶替时均立即清零内存中的 sessionKey 与归属 ID，杜绝凭证滞留
            pendingMismatchSkRef.current = "";
            ownedMismatchModalIdRef.current = null;
            if (mountedRef.current) setSkInput("");
          },
        });
      } else {
        pendingMismatchSkRef.current = "";
        ownedMismatchModalIdRef.current = null;
        if (mountedRef.current) {
          pushToast("云端核验未通过", msg, "danger");
        }
      }
    } finally {
      if (!keepSkForMismatchConfirm) {
        pendingMismatchSkRef.current = "";
        if (mountedRef.current) setSkInput("");
      }
      busyKeyRef.current = null;
      if (mountedRef.current) setBusyKey(null);
    }
  };

  /** PROBE-01 + R2-P1-14 + Zone-B P1-2：纯 sessionKey 原样传递；若粘贴了 Copy as cURL，保留 Sec-Ch-Ua* RFC 8941 结构化双引号并以单引号安全包裹最小白名单头与伴生 Cookie 传入 IPC */
  const buildMinimalProbePayload = (raw: string, sk: string): string => {
    const trimmed = raw.trim();
    if (!/curl\s|-H\s|--header|-b\s|--cookie/i.test(trimmed)) {
      return sk;
    }
    const norm = trimmed
      .replace(/\^\\"/g, '\\"')
      .replace(/\^"/g, '\\"')
      .replace(/\^%/g, "%")
      .replace(/\^&/g, "&");
    const safeHeaders: string[] = [];
    const rawCookies: string[] = [];
    const headerRe = /(?:-H|--header)\s+(?:'([^'\r\n]+)'|"((?:\\.|[^"\\\r\n])+)")/gi;
    let hm: RegExpExecArray | null;
    while ((hm = headerRe.exec(norm)) !== null) {
      const rawLine = (hm[1] ?? hm[2] ?? "").replace(/\\"/g, '"');
      const idx = rawLine.indexOf(":");
      if (idx <= 0) continue;
      const k = rawLine.slice(0, idx).trim().toLowerCase();
      const v = rawLine
        .slice(idx + 1)
        .trim()
        .replace(/[\r\n']/g, "");
      if (!v) continue;
      if (
        k === "user-agent" ||
        k === "sec-ch-ua" ||
        k === "sec-ch-ua-mobile" ||
        k === "sec-ch-ua-platform" ||
        k === "accept-language"
      ) {
        safeHeaders.push(`-H '${k}: ${v.slice(0, 240)}'`);
      } else if (k === "cookie") {
        rawCookies.push(v);
      }
    }
    const cookieRe = /(?:-b|--cookie)\s+(?:'([^'\r\n]+)'|"((?:\\.|[^"\\\r\n])+)")/gi;
    let cm: RegExpExecArray | null;
    while ((cm = cookieRe.exec(norm)) !== null) {
      const cStr = cm[1] ?? cm[2] ?? "";
      if (cStr) rawCookies.push(cStr);
    }
    const allowedCookies = new Set([
      "cf_clearance",
      "__cf_bm",
      "_cfuvid",
      "anthropic-device-id",
      "ant-did",
      "lastactiveorg",
      "activitysessionid",
    ]);
    const keptCookies: string[] = [`sessionKey=${sk}`];
    for (const blob of rawCookies) {
      for (const part of blob.split(";")) {
        const eq = part.indexOf("=");
        if (eq <= 0) continue;
        const ck = part.slice(0, eq).trim();
        const cv = part.slice(eq + 1).trim();
        if (cv && cv.length <= 2048 && !/[\r\n"';\\]/.test(cv) && allowedCookies.has(ck.toLowerCase())) {
          keptCookies.push(`${ck}=${cv}`);
        }
      }
    }
    if (safeHeaders.length === 0 && keptCookies.length <= 1) {
      return sk;
    }
    return `curl "https://claude.ai/api/organizations" ${safeHeaders.join(" ")} -b "${keptCookies.join("; ")}"`;
  };

  const handleVerifyCloud = async (allowSwitchPrimary = false) => {
    if (!extractedSk) return;
    const minimalPayload = buildMinimalProbePayload(skInput, extractedSk);
    await runVerifyCloudWithSk(minimalPayload, allowSwitchPrimary);
  };

  const handleFixTelemetryEnv = async () => {
    if (busyKey) return;
    setBusyKey("fix_tel_env");
    try {
      const res = await ipc.fixClaudeTelemetryEnv();
      if (res.report) setAccountAudit(res.report);
      pushToast("已补齐 4/4 隐私降噪开关", res.message, "ok");
      void refreshPreflight(true);
    } catch (err) {
      pushToast("写入隐私降噪失败", String(err), "danger");
    } finally {
      setBusyKey(null);
    }
  };

  const handleCleanTelemetryDir = async () => {
    if (busyKey) return;
    setBusyKey("clean_tel_dir");
    try {
      const res = await ipc.cleanClaudeTelemetryDir();
      if (res.report) setAccountAudit(res.report);
      pushToast("已清空待传遥测目录", res.message, "ok");
      void refreshPreflight(true);
    } catch (err) {
      pushToast("清空遥测目录失败", String(err), "danger");
    } finally {
      setBusyKey(null);
    }
  };

  const handleRestoreOfficialEndpoint = async () => {
    if (busyKey) return;
    setBusyKey("restore_endpoint");
    try {
      const res = await ipc.restoreClaudeOfficialEndpoint();
      if (res.report) setAccountAudit(res.report);
      pushToast("已还原官方原生端点", res.message, "ok");
      void refreshPreflight(true);
    } catch (err) {
      pushToast("还原官方端点失败", String(err), "danger");
    } finally {
      setBusyKey(null);
    }
  };

  const handleCleanCliWithBackup = async () => {
    if (busyKey) return;
    setBusyKey("clean_cli");
    try {
      const res = await ipc.cleanClaudeCliCredentialsWithBackup();
      if (res.report) setAccountAudit(res.report);
      pushToast("已完成 CLI 原子备份并清理", res.message, "ok");
      void refreshPreflight(true);
    } catch (err) {
      pushToast("清理 CLI 凭据失败", String(err), "danger");
    } finally {
      setBusyKey(null);
    }
  };

  const handleEnableHold = async () => {
    if (busyKey) return;
    setBusyKey("enable_hold");
    try {
      const defaultSecs = config.killHoldSeconds ?? 45;
      const rep = await ipc.killClaudeProcesses(true);
      const latest = useGuardStore.getState().snapshot;
      setSnapshot({
        ...latest,
        bgClaudeProcs: rep.afterCount,
        killHoldActive: rep.killHoldActive ?? true,
        killHoldRemainingSecs: rep.killHoldRemainingSecs ?? defaultSecs,
      });
      pushToast(`已开启 ${defaultSecs}s 防复活盯防`, rep.message, "ok");
      void refreshAccountAudit(true);
    } catch (err) {
      pushToast("开启防复活盯防失败", String(err), "danger");
    } finally {
      setBusyKey(null);
    }
  };

  const unreadLogsCount = snapshot.unreadLogAnomalies ?? 0;
  // P0-7：与 Sidebar/HudCard 严格对齐，未拆分快照（unreadLogCritical/Warnings 均 undefined）保守视为存在高危，绝不静默自动清零
  const hasExplicitLogSplit =
    snapshot.unreadLogCritical !== undefined || snapshot.unreadLogWarnings !== undefined;
  const unreadCriticalCount = hasExplicitLogSplit
    ? (snapshot.unreadLogCritical ?? 0)
    : unreadLogsCount;
  const autoAckInFlightRef = useRef(false);
  const autoAckedSigRef = useRef<string | null>(null);
  // 30 秒轻量时钟刷新，避免 5h / 7d 额度倒计时与云端核验相对时间长期冻结
  const [quotaClockTick, setQuotaClockTick] = useState(0);
  useEffect(() => {
    const timer = window.setInterval(() => setQuotaClockTick((n) => n + 1), 30_000);
    return () => window.clearInterval(timer);
  }, []);

  // 进入「实时日志」子页查看时，自动消除已查阅的普通 warn 级未读角标（侧边栏 / 顶栏 / 悬浮窗同步归零）；
  // 高危 critical 异常绝不自动清零；P0-7：按待标已读 ID 签名防重入，即使后端 >500 截断导致未读仍 >0 也绝不进入无限 IPC 死循环。
  useEffect(() => {
    if (subTab !== "logs") {
      autoAckInFlightRef.current = false;
      autoAckedSigRef.current = null;
      return;
    }
    if (unreadLogsCount <= 0) {
      autoAckedSigRef.current = null;
      return;
    }
    if (unreadCriticalCount > 0) {
      return;
    }
    const allIds = report?.logFlowItems.map((i) => i.id) ?? [];
    const batchSig = `${unreadLogsCount}:${allIds.join(",")}`;
    if (autoAckInFlightRef.current || autoAckedSigRef.current === batchSig) {
      return;
    }
    autoAckInFlightRef.current = true;
    autoAckedSigRef.current = batchSig;
    void useGuardStore
      .getState()
      .ackAllLogIds(allIds)
      .finally(() => {
        autoAckInFlightRef.current = false;
      });
  }, [subTab, unreadLogsCount, unreadCriticalCount, report]);

  // 组装上下两段共 7 项（严格对齐 v12 结构；查看历史快照时展示该历史账号的评估详情并保护本机写操作）
  const groups = useMemo<AuditGroupView[]>(() => {
    if (!activeReport) return [];
    const cur = activeReport;
    const { local, cloudSnapshot, cloudVerified, cloudStale, geoConsistency } = cur;
    const isRealLocal = !cloudVerified;

    const regDays = cur.accountAgeDays;
    const subDays = cur.subscriptionAgeDays;
    const isFreePlan = cur.plan.toLowerCase().includes("free");
    const nowRefMs = isViewingHistory && cur.auditedAtMs > 0 ? cur.auditedAtMs : Date.now();
    // 严格遵守后端单号隔离真源（与后端 allow_cli_ages 100% 一致）
    const allowCliIsoFallback = canFallbackCliAges(cur);
    const regHours =
      cur.accountAgeHours != null
        ? resolveLiveAgeHours(cur.accountAgeHours, null, cur.auditedAtMs, nowRefMs, isViewingHistory)
        : regDays != null
        ? resolveLiveAgeHours(
            (allowCliIsoFallback ? local.claudeJson.accountAgeHours : null) ??
              cloudSnapshot?.accountAgeHours,
            (allowCliIsoFallback ? local.claudeJson.accountCreatedAt : null) ??
              cloudSnapshot?.accountCreatedAt,
            cur.auditedAtMs,
            nowRefMs,
            isViewingHistory,
          )
        : null;
    const subHours = isFreePlan
      ? null
      : cur.subscriptionAgeHours != null
      ? resolveLiveAgeHours(cur.subscriptionAgeHours, null, cur.auditedAtMs, nowRefMs, isViewingHistory)
      : subDays != null
      ? resolveLiveAgeHours(
          (allowCliIsoFallback ? local.claudeJson.subscriptionAgeHours : null) ??
            cloudSnapshot?.subscriptionAgeHours,
          (allowCliIsoFallback ? local.claudeJson.subscriptionCreatedAt : null) ??
            cloudSnapshot?.subscriptionCreatedAt,
          cur.auditedAtMs,
          nowRefMs,
          isViewingHistory,
        )
      : null;
    const regAgeText = formatDurationAge(regHours, regDays);
    const subAgeText = isFreePlan ? null : formatDurationAge(subHours, subDays);
    const kycStatusRaw = cloudSnapshot?.personaKycStatus ?? null;
    const kycStatusLower = kycStatusRaw?.trim().toLowerCase() ?? "";
    const kycVerified = kycStatusLower === "verified" || kycStatusLower === "approved";
    const kycNotReq = kycStatusLower === "not_required";
    const kycBlocked = isKycPendingOrBlocked(kycStatusRaw);
    const kycProbeUnknown =
      !isRealLocal && cloudSnapshot?.kycProbeOk === false && !kycVerified && !kycNotReq && !kycBlocked;
    const kycHours = resolveLiveAgeHours(
      cloudSnapshot?.personaKycAgeHours,
      cloudSnapshot?.personaKycCompletedAt,
      cur.auditedAtMs,
      nowRefMs,
      isViewingHistory,
    );
    const kycAgeText = formatDurationAge(kycHours, null);
    // R2-FE-P1-2 + R4 终审收口：
    // 1. 历史态冻结采用后端布尔真源；
    // 2. 实时态合取 `subHours == null || subHours < 24`，彻底杜绝 `1 天 Xh` 与 `24h 敏感期` 自相矛盾；
    // 3. 严格遵守同号隔离（排除跨端 CLI 主号误读桌面副号）并在有效正时间戳中取最新值，避免旧跃迁遮蔽新升级。
    const desktopUpgradeMatchesPrimary =
      !(local.crossClientOrgMismatch && cur.primarySource === "cli") &&
      (!cur.orgIdPrefix8 ||
        !local.desktop.inferredUpgradeOrgPrefix8 ||
        cur.orgIdPrefix8.trim().toLowerCase() ===
          local.desktop.inferredUpgradeOrgPrefix8.trim().toLowerCase());
    const validDesktopUpgradeTsList = desktopUpgradeMatchesPrimary
      ? [local.desktop.inferredPaidUpgradeAtMs, local.desktop.detectedPlanAtMs].filter(
          (ts): ts is number =>
            typeof ts === "number" && Number.isFinite(ts) && ts > 0 && ts <= nowRefMs + 300_000,
        )
      : [];
    const latestDesktopUpgradeTs =
      validDesktopUpgradeTsList.length > 0 ? Math.max(...validDesktopUpgradeTsList) : null;
    const withinSub24h = subHours == null || subHours < 24;
    const withinDesktop24h =
      latestDesktopUpgradeTs != null
        ? nowRefMs - latestDesktopUpgradeTs < 86_400_000
        : cur.auditedAtMs > 0
        ? nowRefMs - cur.auditedAtMs < 86_400_000
        : true;
    const liveRecentLocalUpgrade24h =
      Boolean(cur.recentLocalUpgrade24h) &&
      (isViewingHistory || (withinSub24h && withinDesktop24h));
    const recentLocalUpgrade24h = liveRecentLocalUpgrade24h;
    const inNewWindow = isViewingHistory && typeof cur.inNewAcctWindow === "boolean"
      ? cur.inNewAcctWindow
      : regHours != null
      ? regHours < 7 * 24
      : typeof cur.inNewAcctWindow === "boolean"
      ? cur.inNewAcctWindow
      : regDays != null && regDays < 7;
    const inPayWindow = isViewingHistory && typeof cur.inPayWindow === "boolean"
      ? cur.inPayWindow
      : !isFreePlan &&
        ((subHours != null
          ? subHours < 24
          : typeof cur.inPayWindow === "boolean"
          ? cur.inPayWindow
          : subDays != null && subDays === 0) ||
          recentLocalUpgrade24h);
    const inKycWindow = isViewingHistory && typeof cur.inKyc72hWindow === "boolean"
      ? cur.inKyc72hWindow
      : kycVerified && kycHours != null
      ? kycHours < 72
      : typeof cur.inKyc72hWindow === "boolean"
      ? cur.inKyc72hWindow
      : false;
    const planChanged = local.desktop.planChangedHits > 0;
    const windowAnyWarn = inNewWindow || inPayWindow || inKycWindow || planChanged || kycBlocked;
    const windowMissingInfo =
      regDays == null || isRealLocal || kycProbeUnknown || (!kycVerified && !kycNotReq && !kycBlocked);

    const gWindowStatus: AuditGroupView["status"] = windowAnyWarn
      ? "warn"
      : windowMissingInfo
      ? "pending"
      : "ok";
    const gWindowStatusText = kycBlocked
      ? kycStatusLower === "expired"
        ? "实名已过期"
        : "待实名核验"
      : inNewWindow || inPayWindow || inKycWindow || planChanged
      ? "高敏观察"
      : windowMissingInfo
      ? "待核观察"
      : "已过观察";

    const kycSummaryPart = isRealLocal
      ? "KYC 状态待云端核验"
      : kycBlocked
      ? kycStatusLower === "expired"
        ? "Persona KYC 已过期（待重新完成实名）"
        : `Persona KYC 待完成 (${kycStatusRaw})`
      : kycVerified
      ? inKycWindow
        ? `过 KYC 仅 ${kycAgeText ?? "不足 1h"}（观察期内）`
        : "Persona KYC 已过 3 天经验复核期"
      : kycProbeUnknown
      ? "KYC 状态探测未完成（接口或网络波动）"
      : "未触发实名抽检";

    const safeSubDays =
      subDays != null && Number.isFinite(subDays)
        ? Math.max(0, Math.floor(subDays))
        : subHours != null && Number.isFinite(subHours)
        ? Math.max(0, Math.floor(subHours / 24))
        : null;
    const subCycleDay = safeSubDays != null ? (safeSubDays % 30) + 1 : null;
    const subSummaryPart = isFreePlan
      ? "Free 无订阅"
      : subCycleDay != null
      ? `本月订阅第 ${subCycleDay} 天`
      : "订阅状态待核";

    const payWindowSummary = isFreePlan
      ? "Free 无订阅"
      : recentLocalUpgrade24h && subAgeText == null
      ? "24h 内本地升级（敏感期）"
      : subAgeText == null
      ? "支付时间待核"
      : inPayWindow
      ? `支付 ${subAgeText}（24h 敏感期）`
      : `支付 ${subAgeText}（已过 24h）`;

    const gWindow: AuditGroupView = {
      part: "user",
      id: "g-window",
      icon: <Clock size={15} strokeWidth={1.45} />,
      prefix: "社区经验",
      prefixCls: "warn-exp",
      title: "高敏观察窗（新号 / 支付 / KYC）",
      status: gWindowStatus,
      statusText: gWindowStatusText,
      summary: `注册 ${regAgeText ?? "待核"} · ${payWindowSummary} · ${kycSummaryPart}${
        planChanged ? ` · ${local.desktop.planChangedHits} 次套餐跳变` : ""
      }。`,
      cols: 3,
      metrics: [
        {
          k: "新号观察 (<7 天)",
          v:
            regAgeText == null
              ? "未读到注册时间（需云端核验）"
              : inNewWindow
              ? `仅注册 ${regAgeText} · 高敏观察期内`
              : `已注册 ${regAgeText} · 已过观察`,
          cls: inNewWindow ? "warn" : "ok",
          boxState: inNewWindow ? "is-warn" : "",
        },
        {
          k: "支付复审 (<24h)",
          v: isFreePlan
            ? "Free 无订阅（不适用支付复审）"
            : recentLocalUpgrade24h
            ? `本地观测到 24h 内升级${subAgeText ? `（距今 ${subAgeText}）` : ""} · 敏感期内`
            : subAgeText == null
            ? "未读到订阅开通时间（待核验）"
            : inPayWindow
            ? `刚订阅 ${subAgeText} · 24h 敏感期内`
            : `已订阅 ${subAgeText} · 已过敏感期`,
          cls: inPayWindow ? "warn" : "ok",
          boxState: inPayWindow ? "is-warn" : "",
        },
        {
          k: "过 KYC 复核 (<72h)",
          v: isRealLocal
            ? "待核 KYC 状态与时间（需云端核验）"
            : kycBlocked && kycStatusRaw
            ? formatKycPendingDetail(kycStatusRaw)
            : kycVerified
            ? inKycWindow
              ? `距今 ${kycAgeText ?? "不足 1h"}（实名护城河 +10 · 建议满 72h）`
              : "已过 3 天 · 实名护城河 +10"
            : kycNotReq
            ? "未触发实名抽检（无需复核）"
            : "未返回 KYC 记录（待核）",
          cls: inKycWindow || kycBlocked ? "warn" : "ok",
          boxState: inKycWindow || kycBlocked ? "is-warn" : "",
        },
      ],
      advice: kycBlocked
        ? "当前账号已触发 Persona 实名抽检且尚未完成（或验证链接已过期），未通过前属高敏态：请锁死单一干净节点低频操作，按官方指引完成实名核验并平稳度过 72h 复核期。"
        : "新号 7 天、支付/升级 24 小时及过 KYC 72 小时内容错率偏低，建议锁死单一稳定节点低频使用，避免切节点或跨设备折腾。",
      footerAction: {
        label: "查看宝典详解 →",
        onClick: () => openGuideDrawer("doc-sec-window"),
      },
    };

    // 支付方式与卡源隔离（支付 24h 敏感期已归回高敏观察窗，此处聚焦渠道、账单标与卡源盲区提示）
    const activeFlags = cloudSnapshot?.activeFlagTypes ?? [];
    const billingDangerFlags = activeFlags.filter((f) => {
      const fl = f.toLowerCase();
      return (
        fl.includes("billing") ||
        fl.includes("payment") ||
        fl.includes("subscription_pause") ||
        fl.includes("billable_usage_paused") ||
        fl.includes("chargeback") ||
        fl.includes("fraud")
      );
    });
    const hasBillingFlag = billingDangerFlags.length > 0;
    const rawChannel = cloudSnapshot?.merchantChannel || cur.merchantChannel || "";
    const paymentChannelText = isFreePlan
      ? "Free 无订阅 · 暂不适用支付风控"
      : rawChannel && rawChannel !== "渠道未知"
      ? `${cur.plan} · ${rawChannel}`
      : `${cur.plan} · 支付渠道待核验`;
    const gPaymentStatus: AuditGroupView["status"] = hasBillingFlag
      ? "danger"
      : !isFreePlan && isRealLocal
      ? "pending"
      : "ok";
    const gPaymentStatusText = hasBillingFlag
      ? "账单异常"
      : isFreePlan
      ? "免检正常"
      : !isFreePlan && isRealLocal
      ? "待核账单"
      : "支付平稳";

    const gPayment: AuditGroupView = {
      part: "user",
      id: "g-payment",
      icon: <CreditCard size={15} strokeWidth={1.45} />,
      prefix: hasBillingFlag ? "官方红线" : "社区经验",
      prefixCls: hasBillingFlag ? "redline" : "warn-exp",
      title: "支付方式与卡源隔离",
      status: gPaymentStatus,
      statusText: gPaymentStatusText,
      summary: isFreePlan
        ? "Free 无订阅，暂不涉及支付渠道复审；未来升级订阅请严守一卡一号与四同原则。"
        : hasBillingFlag
        ? `云端检出账单/订阅受限标记（${billingDangerFlags.join(" / ")}），建议优先核实官方账单状态。`
        : `${paymentChannelText} · ${subSummaryPart} · 云端 0 条账单异常 · 卡源需自行核对。`,
      cols: 3,
      metrics: [
        {
          k: "订阅与渠道",
          v: paymentChannelText,
          cls: isFreePlan ? "ok" : rawChannel && rawChannel !== "渠道未知" ? "ok" : "warn",
          boxState: "",
        },
        {
          k: "云端账单标",
          v: isRealLocal
            ? "待云端核验（本地无法直读账单标）"
            : hasBillingFlag
            ? `命中 ${billingDangerFlags.join(" / ")}`
            : "0 条账单/订阅异常",
          cls: hasBillingFlag ? "danger" : "ok",
          boxState: hasBillingFlag ? "is-danger" : "",
        },
        {
          k: "卡源与四同",
          v: "勿用 U 卡/黑卡/封号卡，坚持一卡一号",
          cls: "ok",
          boxState: "",
          manual: true,
        },
      ],
      advice:
        "工具仅可读取支付渠道与云端账单标；银行卡/U 卡归属与复用情况无法自动检测，请务必自行核对并坚持一卡一号、四码一致。",
      footerAction: {
        label: "查看宝典详解 →",
        onClick: () => openGuideDrawer("doc-sec-payment"),
      },
    };

    const activeSchedCount =
      local.hygiene.activeScheduledTasksCount ?? local.hygiene.scheduledTasksCount;
    const histSchedCount = local.hygiene.historicalScheduledTasksCount ?? 0;
    const schedWarn = activeSchedCount >= 6;
    const rhythmBad = local.behavior.overnightBotRhythmSuspected;
    const rate429High = local.desktop.rateLimit429Hits >= 3 || local.desktop.highSideSessionHits > 0;
    const rate429Mild = !rate429High && local.desktop.rateLimit429Hits > 0;
    const quotaRelaySuspected = Boolean(cur.multiAcctQuotaRelaySuspected);
    const autoDanger = rhythmBad || rate429High || quotaRelaySuspected;
    const autoWarn = !autoDanger && (rate429Mild || schedWarn);

    const gAuto: AuditGroupView = {
      part: "user",
      id: "g-auto",
      icon: <Activity size={15} strokeWidth={1.45} />,
      prefix: "官方红线",
      prefixCls: "redline",
      title: "自动化与多号接替",
      status: autoDanger ? "danger" : autoWarn ? "warn" : "ok",
      statusText: quotaRelaySuspected
        ? "多号接替"
        : rhythmBad || rate429High
        ? "存在机刷"
        : schedWarn && !rate429Mild
        ? "定时偏多"
        : autoWarn
        ? "偶发限流"
        : "节律正常",
      summary: quotaRelaySuspected
        ? cur.multiAcctQuotaRelayDetail ??
          "近 7 天检测到本机多号额度用尽高频接替痕迹，易触发同设备连坐风控。"
        : autoDanger
        ? `检测到跨夜活跃 ${local.behavior.activeHours24h} 小时、429 限流 ${local.desktop.rateLimit429Hits} 次、活跃定时任务 ${activeSchedCount} 个，建议恢复常规人工节奏。`
        : schedWarn
        ? `检测到 ${activeSchedCount} 个近期活跃定时任务（≥6 轻度提醒阈值），另有 ${histSchedCount} 个历史留存脚本（不计风险），建议控制执行频率。`
        : `无跨夜机刷 · ${local.desktop.rateLimit429Hits} 次 429 · 活跃定时 ${activeSchedCount} · 近 7 天无多号额度用尽接替。`,
      cols: 3,
      metrics: [
        {
          k: "跨夜节律与定时",
          v: rhythmBad
            ? `24h 活跃 ${local.behavior.activeHours24h}h · 疑似机刷`
            : `人工停顿正常 · 活跃定时 ${activeSchedCount}${
                histSchedCount > 0 ? `（历史 ${histSchedCount} 不计分）` : ""
              }`,
          cls: rhythmBad ? "danger" : schedWarn ? "warn" : "ok",
          boxState: rhythmBad ? "is-danger" : schedWarn ? "is-warn" : "",
          btn:
            local.hygiene.scheduledTasksDir && (activeSchedCount > 0 || histSchedCount > 0)
              ? {
                  label: "打开目录查看",
                  primary: false,
                  onClick: () => {
                    if (local.hygiene.scheduledTasksDir) {
                      void ipc
                        .openFileFolder(local.hygiene.scheduledTasksDir)
                        .catch((err) => pushToast("打开文件夹失败", String(err), "danger"));
                    }
                  },
                }
              : undefined,
        },
        {
          k: "并发与 429 限流",
          v: `峰值 ${local.desktop.maxSideSessionsSeen} · ${local.desktop.rateLimit429Hits} 次 429${
            cur.quota.softLocked ? " · 软锁" : ""
          }`,
          cls: rate429High ? "danger" : rate429Mild || cur.quota.softLocked ? "warn" : "ok",
          boxState: rate429High ? "is-danger" : rate429Mild ? "is-warn" : "",
        },
        {
          k: "多号额度接替",
          v: quotaRelaySuspected
            ? "近 7 天检出前号耗尽后高频切号接替"
            : "近 7 天 0 次高频轮换",
          cls: quotaRelaySuspected ? "danger" : "ok",
          boxState: quotaRelaySuspected ? "is-danger" : "",
        },
      ],
      advice:
        "保持自然人工节律，避免单个账号 5h/7d 额度耗尽后同机同 IP 立即切号接力使用；仅近期活跃定时任务 ≥6 个时做轻微提醒，历史脚本不扣分。",
      footerAction: {
        label: "查看宝典详解 →",
        onClick: () => openGuideDrawer("doc-sec-multi"),
      },
    };

    // 新增：出口网络、账号来源与跨设备（反映机房/共享/滥用梯度评分 + 透明标注盲区「无法自动检测」）
    const ipRiskLower = (cur.exitIpRiskLevel ?? "").trim().toLowerCase();
    const isIpAbuser = ipRiskLower === "abuser";
    const isIpProxy = ipRiskLower === "proxy";
    const isIpHosting = ipRiskLower === "hosting";
    const ipTierText = isIpAbuser
      ? "高危滥用段（abuser · -16 分，请立即换节点）"
      : isIpProxy
      ? "共享代理段（proxy · -10 分，建议换纯净节点）"
      : isIpHosting
      ? "常规机房段（hosting · -4 分，建议优先静态住宅/ISP）"
      : cur.exitIpPurity
      ? `${cur.exitIpPurity}`
      : "节点质量待测（请前往节点流量页测速）";

    const gNetDevice: AuditGroupView = {
      part: "user",
      id: "g-net-device",
      icon: <Fingerprint size={15} strokeWidth={1.45} />,
      prefix: isIpAbuser ? "官方红线" : "社区经验",
      prefixCls: isIpAbuser ? "redline" : "warn-exp",
      title: "出口网络、账号来源与跨设备",
      status: isIpAbuser ? "danger" : isIpProxy || isIpHosting ? "warn" : "ok",
      statusText: isIpAbuser
        ? "高危出口"
        : isIpProxy
        ? "共享代理"
        : isIpHosting
        ? "机房出口"
        : "出口良好",
      summary: isIpAbuser
        ? "当前出口命中高危滥用段（已计入评分），请立即更换干净节点；账号来源与跨设备请自行核对。"
        : isIpProxy
        ? "当前出口属共享代理段（已计入评分），建议切换更纯净节点；账号来源与跨设备请自行核对。"
        : isIpHosting
        ? "常规机房出口（已计入评分）· 账号来源与跨设备请自行核对。"
        : "出口 IP 纯净度良好 · 账号来源、手机端出口与对话合规需自行核对。",
      cols: 3,
      metrics: [
        {
          k: "出口 IP 类型",
          v: ipTierText,
          cls: isIpAbuser ? "danger" : isIpProxy || isIpHosting ? "warn" : "ok",
          boxState: isIpAbuser ? "is-danger" : isIpProxy || isIpHosting ? "is-warn" : "",
        },
        {
          k: "账号来源与指纹",
          v: "优先自建一手号；换号隔离浏览器配置",
          cls: "ok",
          boxState: "",
          manual: true,
        },
        {
          k: "跨设备与合规",
          v: "手机与电脑同国出口；避免触发审查或外借",
          cls: "ok",
          boxState: "",
          manual: true,
        },
      ],
      advice:
        "出口机房/共享/滥用段已按梯度独立计入 100 分评分（不被跨洲吞分）；标注「无法自动检测」的项受系统与隐私边界限制，请自行把关。",
      footerAction: {
        label: "查看宝典详解 →",
        onClick: () => openGuideDrawer("doc-sec-network"),
      },
    };

    // 第 3 项：注册归属地与出口一致性核对
    const showSkInput = !isViewingHistory && (isRealLocal || forceSkInputMode);
    const isCrossMismatch = geoConsistency === "cross_continent_mismatch";
    const geoLabel = cur.workspaceGeo ?? "待核";
    const exitLabel = `${cur.exitCountry ?? "未知"}${
      cur.exitColo ? `(${cur.exitColo})` : ""
    }`;

    const gCloud: AuditGroupView = showSkInput
      ? {
          part: "tool",
          id: "g-cloud",
          icon: <Globe size={15} strokeWidth={1.45} />,
          prefix: "官方红线",
          prefixCls: "redline",
          title: "归属地与出口一致",
          status: isCrossMismatch ? "danger" : isRealLocal ? "pending" : "ok",
          statusText: isCrossMismatch ? "跨洲错配" : isRealLocal ? "待核归属" : "重验核对",
          summary:
            "输入一次性 sk，同步顶部 4 项账号云端本体状态，并绑定隐藏注册归属地长期自动比对出口。",
          isSkPanel: true,
        }
      : {
          part: "tool",
          id: "g-cloud",
          icon: <Globe size={15} strokeWidth={1.45} />,
          prefix: "官方红线",
          prefixCls: "redline",
          title: "归属地与出口一致",
          status: isCrossMismatch ? "danger" : isRealLocal ? "pending" : "ok",
          statusText: isCrossMismatch ? "跨洲错配" : isRealLocal ? "待核归属" : "同区一致",
          summary: isCrossMismatch
            ? `账号注册属地 ${geoLabel} 与当前出口 ${exitLabel} 跨洲错配，强烈建议切回同区稳定节点。`
            : isRealLocal
            ? "该历史快照尚未做云端核验，归属地为待核状态。"
            : cloudStale
            ? `已绑定注册属地 ${geoLabel}（与当前出口 ${exitLabel} 一致）；云端状态为 ${
                cur.cloudAgeDays ?? 8
              } 天前快照，建议按需重验。`
            : `账号注册属地 ${geoLabel} 与当前出口 ${exitLabel} 同区一致。`,
          readonlyMetrics: [
            {
              k: "出口 IP 纯净度",
              v: cur.exitIpPurity ?? "节点流量体检联动中",
            },
            {
              k: "属地绑定状态",
              v: isRealLocal
                ? "该历史快照未绑定云端属地"
                : cloudStale
                ? `属地 ${geoLabel} 长期有效 · 云端 ${cur.cloudAgeDays ?? 8} 天前核验`
                : `已绑定属地 ${geoLabel} · 第 ${Math.max(1, cur.verifyCount)} 次核验`,
              cls: cloudStale ? "warn" : "",
              boxState: cloudStale ? "is-warn" : "",
            },
          ],
          cols: 1,
          metrics: [
            {
              k: "注册属地 × 当前出口节点",
              v: isRealLocal
                ? `属地待核 × ${exitLabel}`
                : isCrossMismatch
                ? `${geoLabel} × ${exitLabel} · 跨洲错配（高风险诱因）`
                : `${geoLabel} × ${exitLabel} · 同区一致（持续自动比对）`,
              cls: isCrossMismatch ? "danger" : "ok",
              boxState: isCrossMismatch ? "is-danger" : "",
              btn: isViewingHistory
                ? { label: "历史快照只读", primary: false, disabled: true }
                : isCrossMismatch
                ? {
                    label: "前往切换同区节点 →",
                    primary: true,
                    onClick: () => {
                      setActiveTab("nodes");
                      setNodesSubTab("quality");
                    },
                  }
                : { label: "节点已匹配", primary: false, disabled: true },
            },
          ],
          advice: isViewingHistory
            ? "当前正在查阅该历史账号的存档快照；如需重新核验，请先在客户端切换至该账号并回到本机当前档案。"
            : isCrossMismatch
            ? "归属地与出口跨洲错配属已知高风险诱因，强烈建议切回同区稳定节点；切换后随时可点击右侧「重验 sk」刷新云端状态。"
            : "绑定注册属地后工具会自动持续比对当前出口；如需更新对话状态、警告标或实时额度，可随时点击右侧重验。",
          allowReverify: !isViewingHistory,
        };

    // 第 4 项：多号混登、设备指纹与旧号残留防连坐（100% 由单一真源 cur.topology 6 态驱动，彻底告别假绿与按钮误置灰）
    const cliOrg = local.claudeJson.orgUuidPrefix8;
    const desktopOrgs = local.desktop.orgIdPrefixes;
    const detectedList = cur.detectedAccounts ?? [];
    const lookupOrgLabel = (org: string) =>
      detectedList.find((d) => d.orgPrefix8.toLowerCase() === org.toLowerCase())?.displayLabel ??
      `org ${org}`;
    const topo = cur.topology;
    const hygieneState =
      topo?.hygieneState ??
      (local.desktop.accountBannedHits > 0 || local.desktop.crossOrg404Hits > 0
        ? "high_risk_ban_contamination"
        : local.crossClientOrgMismatch || desktopOrgs.length > 1
        ? "cross_surface_mix"
        : desktopOrgs.length === 0 && !cliOrg
        ? "clean_empty"
        : desktopOrgs.length > 0 && cliOrg
        ? "clean_synced_single"
        : "single_surface_clean");

    const cliLabel = topo?.cliAccount ?? (cliOrg ? lookupOrgLabel(cliOrg) : "未登录");
    const desktopLabel =
      topo && topo.desktopAccounts.length > 0
        ? topo.desktopAccounts.join(" / ")
        : desktopOrgs.length > 0
        ? desktopOrgs.map(lookupOrgLabel).join(" / ")
        : "桌面端已清空（无登录态）";

    const isHighRiskMix = hygieneState === "high_risk_ban_contamination";
    const isCrossMix = hygieneState === "cross_surface_mix";
    const isCliStaleOrPolluted = hygieneState === "single_surface_stale_or_polluted";
    const mixWarnOrBad = isHighRiskMix || isCrossMix || isCliStaleOrPolluted;

    const backupSummary =
      local.hygiene.backupAccounts.length > 0
        ? local.hygiene.backupAccounts
            .map(
              (b) =>
                `${b.backupCount} 份备份：${b.emailMasked ?? b.orgPrefix}${
                  b.planLabel ? ` (${b.planLabel})` : ""
                }`
            )
            .join(" · ")
        : "0 份历史旧备份";
    const cliHasCleanupTarget =
      topo?.hasCliCleanupTarget ??
      (local.hygiene.backupFileCount > 0 ||
        local.credentials.exists ||
        Boolean(cliOrg) ||
        Boolean(local.claudeJson.cachedUsage));
    const cliReasonsText =
      topo && topo.cliStaleReasons.length > 0 ? `（${topo.cliStaleReasons.join("；")}）` : "";
    const orphanCount = topo?.sessionDirOrphans.length ?? local.desktop.sessionDirOrgPrefixes?.length ?? 0;

    const gMixStatusText =
      hygieneState === "high_risk_ban_contamination"
        ? "高危污染"
        : hygieneState === "cross_surface_mix"
        ? "跨端混登"
        : hygieneState === "single_surface_stale_or_polluted"
        ? "CLI 残留预警"
        : hygieneState === "clean_empty"
        ? "双端已空"
        : hygieneState === "clean_synced_single"
        ? "双端一致"
        : "单端纯净";

    const gMix: AuditGroupView = {
      part: "tool",
      id: "g-mix",
      icon: <Users size={15} strokeWidth={1.45} />,
      prefix: "官方红线",
      prefixCls: "redline",
      title: "单号与设备纯净",
      status: isHighRiskMix ? "danger" : isCrossMix || isCliStaleOrPolluted ? "warn" : "ok",
      statusText: gMixStatusText,
      summary:
        topo?.headline ??
        (mixWarnOrBad
          ? `桌面端 [${desktopLabel}] 与 CLI [${cliLabel}] 存在账号差异或残留。`
          : `本机单端纯净（桌面端：${desktopLabel} · CLI：${cliLabel}）。`),
      readonlyMetrics: [
        {
          k: "本机设备指纹（换号前后对照）",
          v: `machineID ${local.claudeJson.machineIdPrefix8 ?? "—"} · userID ${
            local.claudeJson.userIdPrefix8 ?? "—"
          }`,
        },
        {
          k: "跨组织 404 / 封禁残留 / 会话目录",
          v: `${local.desktop.crossOrg404Hits} 次 404 · ${local.desktop.accountBannedHits} 封禁残留${
            orphanCount > 0 ? ` · ${orphanCount} 个旧会话目录` : ""
          }`,
          cls: isHighRiskMix || orphanCount > 0 ? "warn" : "",
          boxState: isHighRiskMix ? "is-warn" : "",
        },
      ],
      cols: 2,
      metrics: [
        {
          k: "桌面端登录态（Cookies / 日志）",
          v:
            desktopOrgs.length === 0
              ? orphanCount > 0
                ? `已清空登录态（Claude-Data 尚留 ${orphanCount} 个旧会话目录）`
                : "已清空（无登录态与组织残留）"
              : isCrossMix || isHighRiskMix
              ? desktopLabel
              : `${desktopLabel}（单端纯净）`,
          cls: isHighRiskMix ? "danger" : isCrossMix ? "warn" : "ok",
          boxState: isHighRiskMix ? "is-danger" : isCrossMix ? "is-warn" : "",
          btn: {
            label:
              isHighRiskMix || isCrossMix
                ? "分项清理（桌面+CLI可选）→"
                : "打开分项清理清单 →",
            primary: isHighRiskMix || isCrossMix,
            onClick: () =>
              openCleanModal({
                sourceLabel: "来自账户审计 · 多号与残留分项清理",
                onCompleted: () => void refreshAccountAudit(true),
              }),
          },
        },
        {
          k: "CLI 账号态、失效凭据与历史备份",
          v: cliHasCleanupTarget
            ? `${cliLabel}${cliReasonsText} · ${backupSummary}`
            : "CLI 已彻底清空（0 登录态 · 0 历史备份）",
          cls: isCliStaleOrPolluted || isCrossMix || local.hygiene.backupAccounts.length > 1 ? "warn" : "ok",
          boxState:
            isCliStaleOrPolluted || isCrossMix || local.hygiene.backupAccounts.length > 1
              ? "is-warn"
              : "",
          btn: cliHasCleanupTarget
            ? {
                label:
                  busyKey === "clean_cli"
                    ? "备份清理中..."
                    : isCliStaleOrPolluted
                    ? "立即清理 CLI 残留与备份"
                    : "清理 CLI 凭据与备份",
                primary: isCliStaleOrPolluted || local.hygiene.backupAccounts.length > 1,
                disabled: false,
                busy: busyKey === "clean_cli",
                onClick: () => void handleCleanCliWithBackup(),
              }
            : { label: "CLI 已纯净", primary: false, disabled: true },
        },
      ],
      advice:
        topo?.detail ??
        "打开「分项清理」默认同时勾选桌面端与 CLI 登录态并展示各自脱敏账号，取消勾选即可保留指定端；只要存在 CLI 旧号/备份，随时可点击右侧按钮一键先备份再彻底清除。",
    };

    // 第 5 项：官方 API 端点防反代检测
    const settingsEpBad = Boolean(local.hygiene.settingsNonOfficialEndpoint);
    const sysEnvEpBad = local.hygiene.systemEnvEndpointConflicts.length > 0;
    const epBad = settingsEpBad || sysEnvEpBad;

    const gEndpoint: AuditGroupView = {
      part: "tool",
      id: "g-endpoint",
      icon: <Link2 size={15} strokeWidth={1.45} />,
      prefix: "官方红线",
      prefixCls: "redline",
      title: "官方原生 API 端点",
      status: epBad ? "danger" : "ok",
      statusText: epBad ? "非官端点" : "原生端点",
      summary: epBad
        ? `检出非官方端点改写（${
            local.hygiene.settingsNonOfficialEndpoint ??
            local.hygiene.systemEnvEndpointConflicts[0]
          }），强烈建议还原官方原生端点。`
        : "未检出非官方 ANTHROPIC_BASE_URL / API_URL 改写，消费级订阅直连原生官方端点。",
      cols: 2,
      metrics: [
        {
          k: "settings.json ANTHROPIC_BASE_URL",
          v: local.hygiene.settingsNonOfficialEndpoint ?? "默认官方（未改写）",
          cls: settingsEpBad ? "danger" : "ok",
          boxState: settingsEpBad ? "is-danger" : "",
          btn: settingsEpBad
            ? {
                label: busyKey === "restore_endpoint" ? "还原中..." : "一键备份还原官方端点",
                primary: true,
                busy: busyKey === "restore_endpoint",
                onClick: () => void handleRestoreOfficialEndpoint(),
              }
            : undefined,
        },
        {
          k: "系统环境变量 API 端点冲突",
          v: sysEnvEpBad
            ? local.hygiene.systemEnvEndpointConflicts.join(" · ")
            : "0 冲突 · 原生直连",
          cls: sysEnvEpBad ? "danger" : "ok",
          boxState: sysEnvEpBad ? "is-danger" : "",
          btn: sysEnvEpBad
            ? {
                label: busyKey === "restore_endpoint" ? "还原中..." : "一键清理系统端点冲突",
                primary: true,
                busy: busyKey === "restore_endpoint",
                onClick: () => void handleRestoreOfficialEndpoint(),
              }
            : undefined,
        },
      ],
      advice:
        "消费级订阅强烈建议直连官方原生端点，避免叠加第三方共享反代中转池引发连坐。",
    };

    // 第 6 项：Clash 断连回传 Cookie 403 防护（5 重严格防漏链判定：运行中全就绪绝不误判漏链，任一缺口精准标出）
    const disProxyBad = !cur.runtimeProxyOk;
    const holdActiveNow = isViewingHistory
      ? cur.runtimeKillHoldActive
      : Boolean(snapshot.killHoldActive || cur.runtimeKillHoldActive);
    const bgProcsNow = isViewingHistory
      ? cur.runtimeBgProcs
      : snapshot.bgClaudeProcs ?? cur.runtimeBgProcs;
    const disGaps = cur.runtimeDisconnectGaps ?? [];
    const disGuardOk =
      cur.runtimeDisconnectGuardOk !== undefined
        ? cur.runtimeDisconnectGuardOk
        : !disProxyBad;
    const disRuntimeGap = !disGuardOk || disGaps.length > 0;
    const dis403Bad = local.desktop.cookie403Hits > 0;
    const disHasIssue = disProxyBad || disRuntimeGap || dis403Bad;
    const isRunningGuarded = bgProcsNow > 0 && !holdActiveNow && !disHasIssue;

    const gDisconnect: AuditGroupView = {
      part: "tool",
      id: "g-disconnect",
      icon: <Shield size={15} strokeWidth={1.45} />,
      prefix: "官方红线",
      prefixCls: "redline",
      title: "断连防漏与 403 防护",
      status: disProxyBad || dis403Bad ? "danger" : disRuntimeGap ? "warn" : "ok",
      statusText: disHasIssue
        ? "存在漏链"
        : isRunningGuarded
        ? "运行护航中"
        : "防护就绪",
      summary: disHasIssue
        ? `${
            disGaps.length > 0
              ? `5 重防漏链存在缺口：${disGaps.join("、")}`
              : disProxyBad
              ? "TUN 代理离线或异常"
              : "运行护航存在缺口"
          }；日志捕获 ${local.desktop.cookie403Hits} 次退出回传 Cookie 403。`
        : isRunningGuarded
        ? `Claude 正在运行（${bgProcsNow} 进程），Clash/TUN、规则锁死、Fake-IP DNS、0 异常直连与自动 4 层热熔断 5 重防护已全就绪，0 次 Cookie 403。`
        : "代理 TUN 接管在线、5 重防漏链与防复活盯防就绪、日志 0 次断连回传 Cookie 403。",
      cols: 3,
      metrics: [
        {
          k: "5 重防漏链底座（TUN / 规则 / DNS / 热熔断）",
          v: disProxyBad
            ? "TUN 离线 / 代理异常"
            : disGaps.length > 0
            ? `缺口：${disGaps[0]}`
            : "5 重防漏链全部在线就绪",
          cls: disProxyBad ? "danger" : disRuntimeGap ? "warn" : "ok",
          boxState: disProxyBad ? "is-danger" : disRuntimeGap ? "is-warn" : "",
          btn:
            disProxyBad || disRuntimeGap
              ? {
                  label: "前往控制台补齐 →",
                  primary: true,
                  onClick: () => setActiveTab("console"),
                }
              : {
                  label: "查看控制台",
                  primary: false,
                  onClick: () => setActiveTab("console"),
                },
        },
        {
          k: "运行护航 & 切代理防复活盯防",
          v: holdActiveNow
            ? `${snapshot.killHoldRemainingSecs ?? 45}s 盯防保护中`
            : bgProcsNow > 0
            ? disRuntimeGap
              ? `${bgProcsNow} 进程运行中 · 建议补齐防漏链或先清退`
              : `${bgProcsNow} 进程正常运行 · 自动热熔断护航中`
            : "0 后台残留 · 盯防就绪",
          cls: bgProcsNow > 0 && disRuntimeGap ? "warn" : "ok",
          boxState: bgProcsNow > 0 && disRuntimeGap ? "is-warn" : "",
          btn:
            bgProcsNow > 0 && !holdActiveNow
              ? {
                  label:
                    busyKey === "enable_hold"
                      ? "强杀盯防中..."
                      : disRuntimeGap
                      ? `立即清退并盯防 ${config.killHoldSeconds ?? 45}s`
                      : `切代理前清退并盯防 ${config.killHoldSeconds ?? 45}s`,
                  primary: disRuntimeGap,
                  busy: busyKey === "enable_hold",
                  onClick: () => void handleEnableHold(),
                }
              : {
                  label: holdActiveNow ? "已开启盯防" : "盯防就绪",
                  primary: false,
                  disabled: true,
                },
        },
        {
          k: "断连回传 Cookie 403",
          v: dis403Bad
            ? `近期命中 ${local.desktop.cookie403Hits} 次前兆`
            : "0 次命中",
          cls: dis403Bad ? "danger" : "ok",
          boxState: dis403Bad ? "is-danger" : "",
          btn: {
            label: dis403Bad ? "查看日志异常 →" : "查看日志异常",
            primary: dis403Bad,
            onClick: () => setSubTab("logs"),
          },
        },
      ],
      advice:
        `Claude 正常使用时需满足 5 重硬防线（Clash 在线、TUN 接管、策略组规则锁死、Fake-IP DNS 无泄漏且 0 异常直连、开启运行中自动 4 层热熔断）；平时正常使用无需手动强杀，仅在准备手动切换节点、重启或关闭 Clash 代理前再点「清退并盯防 ${config.killHoldSeconds ?? 45}s」即可阻断断连瞬间的裸连回传。`,
      footerAction: {
        label: "前往控制台 →",
        testId: "btn-goto-console-disconnect",
        onClick: () => jumpToConsoleCheck("node_tun"),
      },
    };

    // 第 7 项：本机遥测开关与缓存清理（2 列固定位，未装 CLI 且 0 B 缓存自动豁免）
    const cliInstalled = local.hygiene.cliInstalled !== false;
    const telDirBad = local.hygiene.telemetryTotalBytes > 0;
    const cliTelExempt = !cliInstalled && !telDirBad;
    const telEnvBad = !cliTelExempt && local.hygiene.privacyMissingKeys.length > 0;
    const telAnyBad = telEnvBad || telDirBad;

    const gTelemetry: AuditGroupView = {
      part: "tool",
      id: "g-telemetry",
      icon: <EyeOff size={15} strokeWidth={1.45} />,
      prefix: "隐私降噪",
      prefixCls: "privacy-low",
      title: "CLI 隐私降噪与缓存",
      status: telAnyBad ? "warn" : "ok",
      statusText: cliTelExempt ? "未装 CLI · 豁免" : telAnyBad ? "缺降噪项" : "降噪已全",
      summary: cliTelExempt
        ? "本机未检测到 Claude Code CLI 且 ~/.claude/telemetry 为 0 B，已自动豁免通过（仅作用于命令行 CLI，不影响桌面端）。"
        : telAnyBad
        ? `${
            telEnvBad
              ? `settings.json 缺 ${local.hygiene.privacyMissingKeys.length} 项 CLI 降噪变量`
              : "4/4 CLI 降噪变量已全"
          }，${
            telDirBad
              ? `telemetry 目录存在 ${formatBytesReadable(local.hygiene.telemetryTotalBytes)} 待传缓存`
              : "telemetry 目录 0 B"
          }。`
        : "4/4 官方 CLI 隐私降噪环境变量均已开启（已关闭非必要遥测与错误上报），待传 telemetry 目录为 0 B。",
      cols: 2,
      metrics: [
        {
          k: "settings.json 4 项降噪开关（仅 CLI）",
          v: cliTelExempt
            ? "未安装 Claude Code CLI（自动豁免）"
            : telEnvBad
            ? `仅 ${local.hygiene.privacyEnabledCount} / 4（缺 ${local.hygiene.privacyMissingKeys
                .map((k) => k.replace(/^DISABLE_/, ""))
                .join(" & ")}）`
            : "4 / 4 已全部开启（非必要上报已关闭）",
          cls: telEnvBad ? "warn" : "ok",
          boxState: telEnvBad ? "is-warn" : "",
          btn: cliTelExempt
            ? { label: "未装 CLI · 已豁免", primary: false, disabled: true }
            : telEnvBad
            ? {
                label: busyKey === "fix_tel_env" ? "写入中..." : "一键补齐 4/4 开关",
                primary: true,
                busy: busyKey === "fix_tel_env",
                onClick: () => void handleFixTelemetryEnv(),
              }
            : { label: "配置已完整", primary: false, disabled: true },
        },
        {
          k: "~/.claude/telemetry 待传遥测队列",
          v: telDirBad
            ? `待传 ${local.hygiene.telemetryFileCount} 个文件 (${formatBytesReadable(
                local.hygiene.telemetryTotalBytes
              )})`
            : "0 文件 (0 B · 无需清理)",
          cls: telDirBad ? "warn" : "ok",
          boxState: telDirBad ? "is-warn" : "",
          btn: telDirBad
            ? {
                label: busyKey === "clean_tel_dir" ? "清空中..." : "一键清空待传遥测",
                primary: true,
                busy: busyKey === "clean_tel_dir",
                onClick: () => void handleCleanTelemetryDir(),
              }
            : { label: "目录已干净", primary: false, disabled: true },
        },
      ],
      advice:
        "【遥测与降噪是什么】「遥测（Telemetry）」是 Claude Code CLI 后台自动向官方发送的使用统计、崩溃堆栈与版本检查请求，断网失败后会囤积在 ~/.claude/telemetry/ 等联网重试；开启「4 项官方降噪开关」代表通知 CLI 关闭这些非必要后台上报（减少无关设备指纹与断网回传噪音，完全不影响正常对话与登录）。补齐开关前会自动保存首次基线，随时可一键撤回；安全退出或熔断时也会自动清空待传目录。",
      footerAction: {
        label: "前往控制台 →",
        testId: "btn-goto-console-telemetry",
        onClick: () => jumpToConsoleCheck("claude_tel"),
      },
    };

    const list = [
      gWindow,
      gPayment,
      gAuto,
      gNetDevice,
      gCloud,
      gDisconnect,
      gMix,
      gEndpoint,
      gTelemetry,
    ];
    if (!isViewingHistory) return list;
    return list.map((g) => ({
      ...g,
      allowReverify: false,
      metrics: g.metrics?.map((m) =>
        m.btn
          ? {
              ...m,
              btn: {
                ...m.btn,
                primary: false,
                disabled: true,
                label: "历史快照只读",
                onClick: undefined,
              },
            }
          : m
      ),
    }));
  }, [
    activeReport,
    isViewingHistory,
    forceSkInputMode,
    busyKey,
    snapshot.killHoldActive,
    snapshot.killHoldRemainingSecs,
    snapshot.bgClaudeProcs,
    config.killHoldSeconds,
    setActiveTab,
    setNodesSubTab,
    openCleanModal,
    refreshAccountAudit,
    setSubTab,
    quotaClockTick,
  ]);

  const userGroups = groups.filter((g) => g.part === "user");
  const toolGroups = groups.filter((g) => g.part === "tool");

  const renderGroupList = (list: AuditGroupView[]) =>
    list.map((g) => {
      const isOpen = openGroupId === g.id;
      const iconCls =
        g.status === "danger" ? "is-fail" : g.status === "warn" ? "is-warn" : "";
      const stCls =
        g.status === "danger"
          ? "st-danger"
          : g.status === "warn"
          ? "st-warn"
          : g.status === "pending"
          ? "st-pending"
          : "st-ok";

      return (
        <div
          key={g.id}
          data-testid={`audit-group-${g.id}`}
          className={`audit-group ${isOpen ? "is-open" : ""} ${
            g.status === "danger" ? "is-danger-row" : ""
          }`}
        >
          <div
            className="audit-row"
            role="button"
            tabIndex={0}
            onClick={() => setOpenGroupId(isOpen ? null : g.id)}
            onKeyDown={(e) => {
              if (e.key === "Enter" || e.key === " ") {
                e.preventDefault();
                setOpenGroupId(isOpen ? null : g.id);
              }
            }}
          >
            <div className="audit-left">
              <div className={`guard-icon-box ${iconCls}`}>{g.icon}</div>
              <div className="audit-text">
                <div className="audit-title-line">
                  <span className={`audit-prefix-tag ${g.prefixCls}`}>
                    <span className="audit-pt-dot" />
                    {g.prefix}
                  </span>
                  <span className="audit-title">{g.title}</span>
                </div>
                <div className="audit-summary">{g.summary}</div>
              </div>
            </div>
            <div className="audit-right">
              <span className={`audit-status-pill ${stCls}`}>{g.statusText}</span>
              <ChevronDown size={12.5} strokeWidth={1.5} className="audit-chev" />
            </div>
          </div>

          {isOpen && (
            <div className="audit-detail tabular">
              {g.isSkPanel ? (
                <div className="audit-sk-box">
                  <div className="audit-sk-row">
                    <input
                      ref={skInputRef}
                      data-testid="audit-sk-input"
                      className="audit-sk-input"
                      type="password"
                      autoComplete="off"
                      spellCheck={false}
                      value={skInput}
                      onChange={(e) => setSkInput(e.target.value)}
                      placeholder="粘贴 sessionKey 的 Value（sk-ant-sid...）或 Copy as cURL 整段"
                    />
                    <button
                      type="button"
                      data-testid="btn-verify-cloud-sk"
                      className="guard-btn guard-btn-primary guard-btn-sm"
                      disabled={!extractedSk || busyKey === "verify_sk"}
                      onClick={() => void handleVerifyCloud(false)}
                    >
                      {busyKey === "verify_sk" && (
                        <Loader2 size={13} strokeWidth={2} className="guard-spin" />
                      )}
                      <span>{busyKey === "verify_sk" ? "核验中..." : "开始核验"}</span>
                    </button>
                  </div>
                  <div className="audit-sk-sub">
                    <span
                      data-testid="audit-sk-feedback"
                      style={{
                        color: extractedSk
                          ? "var(--success)"
                          : skInput.trim().length > 0
                          ? "var(--danger-bright)"
                          : "var(--text-3)",
                      }}
                    >
                      {extractedSk
                        ? `已提取有效 sessionKey（${extractedSk.slice(
                            0,
                            14
                          )}••••${extractedSk.slice(-4)}），其余内容已忽略且绝不落盘`
                        : skInput.trim().length > 0
                        ? "未识别到有效 sessionKey（需以 sk-ant-sid 开头）：请勿粘贴网页/JS 链接，点击右侧「怎么 10 秒复制？」从 Cookies 复制 sessionKey 的 Value"
                        : `经本机代理 (${
                            report?.runtimeClashPort ?? 7890
                          }) 只读查询一次并绑定档案，同步回填顶部对话可用、警告与实名状态，明文用完即焚`}
                    </span>
                    <button
                      type="button"
                      data-testid="btn-toggle-sk-how"
                      className="audit-text-btn"
                      onClick={() => setShowHowSk((v) => !v)}
                    >
                      怎么 10 秒复制？ {showHowSk ? "▴" : "▾"}
                    </button>
                  </div>
                  <div
                    style={{
                      marginTop: 6,
                      fontSize: 11,
                      lineHeight: 1.48,
                      color: "var(--text-2)",
                      padding: "6px 10px",
                      borderRadius: 6,
                      background: "var(--bg-card-band)",
                      border: "1px dashed var(--divider-strong)",
                    }}
                  >
                    防封建议：注册不满 7 天的新号或刚升级付费 24 小时内的高敏期，建议优先使用上方<strong>零发网本地审计</strong>；确需云端核验时，推荐从浏览器 Network 右键请求选择{" "}
                    <span className="font-mono-code" style={{ color: "var(--text-1)" }}>
                      Copy as cURL
                    </span>{" "}
                    整段粘贴（工具会自动提取同源 <span className="font-mono-code">cf_clearance</span> 伴生凭证并以单线程温和节律请求，用完即焚）。
                  </div>
                  {showHowSk && (
                    <div className="audit-sk-how" data-testid="audit-sk-how-panel">
                      <div style={{ marginBottom: 8, color: "var(--text-1)", fontWeight: 500 }}>
                        推荐方式（Chrome / Edge 10 秒定位，准确率 100%）：
                      </div>
                      <ol
                        style={{
                          margin: "0 0 10px 18px",
                          padding: 0,
                          display: "flex",
                          flexDirection: "column",
                          gap: 4,
                          lineHeight: 1.55,
                        }}
                      >
                        <li>
                          先确认浏览器当前登录的 <span className="font-mono-code">claude.ai</span>{" "}
                          是你想核验的目标账号
                          {report?.emailMasked && report.emailMasked !== "未检测到本机账号"
                            ? `（本机当前展示：${report.emailMasked}）`
                            : ""}
                          。
                        </li>
                        <li>
                          按 <strong>F12</strong> 打开开发者工具 → 顶部切到{" "}
                          <strong>Application（应用）</strong> → 左侧展开{" "}
                          <strong>Storage（存储）→ Cookies</strong> → 点击{" "}
                          <span className="font-mono-code">https://claude.ai</span>。
                        </li>
                        <li>
                          在右侧列表中找到 <strong>sessionKey</strong> 一行，复制其{" "}
                          <strong>Value</strong>（以{" "}
                          <span className="font-mono-code">sk-ant-sid...</span>{" "}
                          开头），粘贴到上方输入框点击「开始核验」。
                        </li>
                      </ol>

                      {/* 轻量深浅主题自适应 SVG 定位引导图（零隐私泄露） */}
                      <svg
                        viewBox="0 0 620 158"
                        role="img"
                        aria-label="Chrome DevTools Application Storage Cookies sessionKey 复制步骤示意图"
                        style={{
                          width: "100%",
                          maxWidth: 620,
                          height: "auto",
                          display: "block",
                          borderRadius: 8,
                          border: "1px solid var(--border)",
                          background: "var(--bg-card)",
                          marginBottom: 8,
                        }}
                      >
                        {/* 顶栏 Tabs */}
                        <rect x="0" y="0" width="620" height="28" fill="var(--bg-subtle)" />
                        <line x1="0" y1="28" x2="620" y2="28" stroke="var(--border)" />
                        <text x="16" y="18" fontSize="10.5" fill="var(--text-3)">Elements</text>
                        <text x="76" y="18" fontSize="10.5" fill="var(--text-3)">Console</text>
                        <text x="132" y="18" fontSize="10.5" fill="var(--text-3)">Network</text>
                        <rect x="188" y="4" width="112" height="20" rx="5" fill="var(--primary)" fillOpacity="0.16" stroke="var(--primary)" />
                        <text x="197" y="18" fontSize="10.5" fontWeight="600" fill="var(--primary)">① Application / 应用</text>

                        {/* 左侧 Storage 树 */}
                        <rect x="0" y="28" width="186" height="130" fill="var(--bg-subtle)" fillOpacity="0.45" />
                        <line x1="186" y1="28" x2="186" y2="158" stroke="var(--border)" />
                        <text x="14" y="48" fontSize="10" fontWeight="600" fill="var(--text-2)">Storage（存储）</text>
                        <text x="22" y="68" fontSize="10" fill="var(--text-3)">▸ Local Storage</text>
                        <text x="22" y="86" fontSize="10" fill="var(--text-3)">▸ Session Storage</text>
                        <text x="22" y="104" fontSize="10" fontWeight="600" fill="var(--text-1)">▾ ② Cookies</text>
                        <rect x="26" y="112" width="148" height="22" rx="5" fill="var(--primary)" fillOpacity="0.18" stroke="var(--primary)" />
                        <text x="34" y="127" fontSize="10.5" fontWeight="600" fill="var(--primary)">https://claude.ai</text>

                        {/* 右侧 Cookie 表 */}
                        <text x="202" y="47" fontSize="10" fontWeight="600" fill="var(--text-3)">Name</text>
                        <text x="336" y="47" fontSize="10" fontWeight="600" fill="var(--text-3)">Value（双击此格复制）</text>
                        <line x1="186" y1="54" x2="620" y2="54" stroke="var(--border)" />
                        <text x="202" y="72" fontSize="10" fill="var(--text-3)">lastActiveOrg</text>
                        <text x="336" y="72" fontSize="10" fill="var(--text-3)">a4722ea6-xxxx-xxxx...</text>

                        {/* 高亮 sessionKey 行 */}
                        <rect x="194" y="82" width="416" height="28" rx="6" fill="var(--success)" fillOpacity="0.14" stroke="var(--success)" />
                        <text x="202" y="100" fontSize="11" fontWeight="700" fill="var(--text-1)">③ sessionKey</text>
                        <text x="336" y="100" fontSize="11" fontWeight="600" fill="var(--success)" fontFamily="monospace">sk-ant-sid01-••••••••••••</text>

                        <text x="202" y="130" fontSize="10" fill="var(--text-3)">cf_clearance</text>
                        <text x="336" y="130" fontSize="10" fill="var(--text-3)">无需复制</text>
                        <text x="202" y="148" fontSize="9.5" fill="var(--text-3)">提示：也可在 Network 右键 API 请求点 Copy as cURL 整段粘贴，工具会自动提取</text>
                      </svg>
                    </div>
                  )}
                </div>
              ) : (
                <>
                  {g.readonlyMetrics && g.readonlyMetrics.length > 0 && (
                    <div className="audit-readonly-strip">
                      {g.readonlyMetrics.map((rm) => (
                        <div key={rm.k} className={`audit-readonly-box ${rm.boxState ?? ""}`}>
                          <span className="k">{rm.k}</span>
                          <span className={`v ${rm.cls ?? ""}`}>{rm.v}</span>
                        </div>
                      ))}
                    </div>
                  )}

                  {g.metrics && g.metrics.length > 0 && (
                    <div
                      className={`audit-metric-strip ${
                        g.cols === 1 ? "cols-1" : g.cols === 2 ? "cols-2" : ""
                      }`}
                    >
                      {g.metrics.map((m) => (
                        <div key={m.k} className={`audit-metric-box ${m.boxState ?? ""}`}>
                          <div>
                            <div className="audit-metric-k-row">
                              <div className="k">{m.k}</div>
                              {m.manual && (
                                <span className="audit-manual-tag">无法自动检测</span>
                              )}
                            </div>
                            <div className={`v ${m.cls}`}>{m.v}</div>
                          </div>
                          {m.btn && (
                            <div className="audit-metric-act">
                              <button
                                type="button"
                                className={`guard-btn ${
                                  m.btn.primary ? "guard-btn-primary" : "guard-btn-flat"
                                } guard-btn-xs`}
                                disabled={m.btn.disabled || m.btn.busy}
                                onClick={m.btn.onClick}
                              >
                                {m.btn.busy && (
                                  <Loader2 size={11} strokeWidth={2} className="guard-spin" />
                                )}
                                <span>{m.btn.label}</span>
                              </button>
                            </div>
                          )}
                        </div>
                      ))}
                    </div>
                  )}

                  {g.advice && (
                    <div className="audit-advice-bar">
                      <span>
                        <strong>{g.part === "tool" ? "说明：" : "避坑提示："}</strong>
                        {g.advice}
                      </span>
                      {(g.allowReverify || g.footerAction) && (
                        <div className="audit-advice-actions">
                          {g.allowReverify && (
                            <button
                              type="button"
                              className="audit-text-btn"
                              onClick={focusCloudVerifyInput}
                            >
                              重验 sk
                            </button>
                          )}
                          {g.footerAction && (
                            <button
                              type="button"
                              data-testid={g.footerAction.testId}
                              className="guard-btn guard-btn-flat guard-btn-xs"
                              onClick={g.footerAction.onClick}
                            >
                              {g.footerAction.label}
                            </button>
                          )}
                        </div>
                      )}
                    </div>
                  )}
                </>
              )}
            </div>
          )}
        </div>
      );
    });

  const renderTopCloudStats = (r: AccountAuditReport) => {
    const snap = r.cloudSnapshot;
    const stale = r.cloudStale;
    const staleTag = r.cloudAgeDays ? `（${r.cloudAgeDays} 天前）` : "（超 7 天）";

    if (!r.cloudVerified || !snap) {
      return (
        <div className="audit-profile-stats">
          <div className="audit-pstat">
            <div className="audit-pstat-k">
              <span>对话可用状态</span>
            </div>
            <div className="audit-pstat-v muted">待 sk 实证</div>
            <div className="audit-pstat-sub">
              {r.local.desktop.accountBannedHits > 0
                ? `本地命中 ${r.local.desktop.accountBannedHits} 次封号残留`
                : "本地 0 封号 · 待云端实证"}
            </div>
          </div>

          <div className="audit-pstat">
            <div className="audit-pstat-k">
              <span>官方警告与静默标</span>
              <button
                type="button"
                className="audit-help-btn"
                title="查看官方静默标、Persona 与 Portal 风控区别"
                onClick={() => setShowKycExplain((v) => !v)}
              >
                ?
              </button>
            </div>
            <div className="audit-pstat-v muted">待 sk 实证</div>
            <div className="audit-pstat-sub">后台隐性观察标 · 容错率预警</div>
          </div>

          <div className="audit-pstat">
            <div className="audit-pstat-k">
              <span>Persona 实名 KYC</span>
              <button
                type="button"
                className="audit-help-btn"
                title="查看官方静默标、Persona 与 Portal 风控区别"
                onClick={() => setShowKycExplain((v) => !v)}
              >
                ?
              </button>
            </div>
            <div className="audit-pstat-v muted">待 sk 实证</div>
            <div className="audit-pstat-sub">敏感/付费抽检 · 过审抗风险提升</div>
          </div>

          <div className="audit-pstat">
            <div className="audit-pstat-k">
              <span>Portal 风控门户</span>
              <button
                type="button"
                className="audit-help-btn"
                title="查看官方静默标、Persona 与 Portal 风控区别"
                onClick={() => setShowKycExplain((v) => !v)}
              >
                ?
              </button>
            </div>
            <div className="audit-pstat-v muted" data-testid="portal-unverified-value">
              待 sk 实证
            </div>
            <div className="audit-pstat-sub">
              {r.local.desktop.portalVerifyHits > 0
                ? `本地命中 ${r.local.desktop.portalVerifyHits} 次 · 待 sk 云端复核`
                : "本地 0 拦截 · 需 sk 查云端挂起"}
            </div>
          </div>
        </div>
      );
    }

    const kycStatusNorm = snap.personaKycStatus?.trim().toLowerCase() ?? null;
    const kycVerified = kycStatusNorm === "verified" || kycStatusNorm === "approved";
    const kycNotReq = kycStatusNorm === "not_required";
    const kycBlocked = kycStatusNorm != null && !kycVerified && !kycNotReq;
    const kycProbeUnknown = snap.kycProbeOk === false && !kycVerified && !kycNotReq && !kycBlocked;

    const chatProbeState = snap.chatProbeState ?? (snap.chatAvailable ? "ok" : "restricted");
    const chatRestricted = !snap.chatAvailable || chatProbeState === "restricted";
    const chatUnknown = !snap.isBanned && !chatRestricted && chatProbeState === "unknown";

    return (
      <div className="audit-profile-stats">
        {/* 1. 对话可用状态 */}
        <div className="audit-pstat">
          <div className="audit-pstat-k">
            <span>对话可用状态</span>
          </div>
          <div
            className={`audit-pstat-v ${
              snap.isBanned || chatRestricted
                ? "danger"
                : chatUnknown
                ? "warn"
                : stale
                ? "muted"
                : ""
            }`}
          >
            {(!stale || snap.isBanned || chatRestricted || chatUnknown) && (
              <span
                className={`guard-dot ${
                  snap.isBanned || chatRestricted
                    ? "danger"
                    : chatUnknown
                    ? "warn"
                    : ""
                }`}
              />
            )}
            <span>
              {snap.isBanned
                ? "账号已封禁"
                : chatRestricted
                ? "对话受限"
                : chatUnknown
                ? "对话探测未完成"
                : stale
                ? `对话可用${staleTag}`
                : "对话可用"}
            </span>
          </div>
          <div className="audit-pstat-sub">
            {snap.isBanned
              ? snap.appealsRedirectEnabled
                ? "官方实锤封禁 · 允许提交申诉"
                : "官方实锤封禁 · 无申诉入口"
              : chatRestricted
              ? "对话接口实锤受限 · 请核实官方提示"
              : chatUnknown
              ? "本次网络或 CF 波动未测通对话域，可稍后重验"
              : stale
              ? "核验超 7 天，建议重验刷新"
              : "对话畅通 · 无封禁限制"}
          </div>
        </div>

        {/* 2. 官方警告与静默标 */}
        <div className="audit-pstat">
          <div className="audit-pstat-k">
            <span>官方警告与静默标</span>
            <button
              type="button"
              className="audit-help-btn"
              title="查看官方静默标、Persona 与 Portal 风控区别"
              onClick={() => setShowKycExplain((v) => !v)}
            >
              ?
            </button>
          </div>
          <div
            className={`audit-pstat-v ${
              stale ? "muted" : snap.hasMonitoringNotice ? "warn" : ""
            }`}
          >
            {!stale && (
              <span className={`guard-dot ${snap.hasMonitoringNotice ? "warn" : ""}`} />
            )}
            <span>
              {snap.hasMonitoringNotice
                ? stale
                  ? `存在警告标${staleTag}`
                  : `${snap.activeFlagTypes.length} 条静默监控`
                : stale
                ? `0 警告${staleTag}`
                : "0 警告 · 干净"}
            </span>
          </div>
          <div className="audit-pstat-sub">
            {snap.hasMonitoringNotice
              ? snap.warningSummaryZh
                ? `命中：${snap.warningSummaryZh}`
                : "已进后台观察 · 疑跨区/高频诱发"
              : stale
              ? "上次无后台观察标 · 建议重验"
              : "无官方警告与后台观察标"}
          </div>
        </div>

        {/* 3. Persona 实名 KYC */}
        <div className="audit-pstat">
          <div className="audit-pstat-k">
            <span>Persona 实名 KYC</span>
            <button
              type="button"
              className="audit-help-btn"
              title="查看官方静默标、Persona 与 Portal 风控区别"
              onClick={() => setShowKycExplain((v) => !v)}
            >
              ?
            </button>
          </div>
          <div
            className={`audit-pstat-v ${stale ? "muted" : kycBlocked || kycProbeUnknown ? "warn" : ""}`}
          >
            {!stale && (
              <span className={`guard-dot ${kycBlocked || kycProbeUnknown ? "warn" : ""}`} />
            )}
            <span
              title={
                kycVerified
                  ? "已通过 Persona 实名认证 (verified)"
                  : kycNotReq
                  ? "当前账号无需实名验证"
                  : kycProbeUnknown
                  ? "本次 /kyc_status 探针因网络或接口波动未测通，绝不误判为已正常"
                  : undefined
              }
            >
              {kycVerified
                ? stale
                  ? `已通过${staleTag}`
                  : "已通过 (KYC)"
                : kycNotReq
                ? stale
                  ? `无需验证${staleTag}`
                  : "无需验证"
                : kycBlocked
                ? (snap.personaKycStatus ?? "").trim().toLowerCase() === "expired"
                  ? "实名已过期"
                  : "待验证"
                : kycProbeUnknown
                ? "探测未完成"
                : "状态正常"}
            </span>
          </div>
          <div className="audit-pstat-sub">
            {kycVerified
              ? "已过实名 · 抗误杀能力提升 (+10)"
              : kycBlocked
              ? (snap.personaKycStatus ?? "").trim().toLowerCase() === "expired"
                ? "实名链接已过期，请固定干净节点重新核验"
                : "请保持固定干净节点完成官方核验"
              : kycProbeUnknown
              ? "本次网络或接口波动未测通，可稍后重验"
              : "未触发实名抽检"}
          </div>
        </div>

        {/* 4. Portal 风控门户 */}
        <div className="audit-pstat">
          <div className="audit-pstat-k">
            <span>Portal 风控门户</span>
            <button
              type="button"
              className="audit-help-btn"
              title="查看官方静默标、Persona 与 Portal 风控区别"
              onClick={() => setShowKycExplain((v) => !v)}
            >
              ?
            </button>
          </div>
          {(() => {
            const isPortalHold =
              snap.portalHold || snap.portalState === "hold" || snap.portalState === "local_hold";
            const isPortalUnknown = !isPortalHold && snap.portalState === "unknown";
            return (
              <>
                <div
                  className={`audit-pstat-v ${
                    isPortalHold ? "danger" : stale || isPortalUnknown ? "muted" : ""
                  }`}
                >
                  {!stale && !isPortalUnknown && (
                    <span className={`guard-dot ${isPortalHold ? "danger" : ""}`} />
                  )}
                  <span>
                    {isPortalHold
                      ? "触发挂起"
                      : isPortalUnknown
                      ? "接口未返回"
                      : stale
                      ? `无挂起${staleTag}`
                      : "无挂起 (clear)"}
                  </span>
                </div>
                <div
                  className="audit-pstat-sub"
                  title={
                    isPortalUnknown
                      ? "官方未暴露该接口字段（常见于 Free / 正常未触发风控门户账号），请结合对话可用状态与本地日志确认"
                      : undefined
                  }
                >
                  {snap.portalState === "local_hold"
                    ? "本地日志实锤该账号触发 Portal 挂起 · 请核实申诉"
                    : isPortalHold
                    ? "风控极高危 · 已限制并需申诉"
                    : isPortalUnknown
                    ? "官方未开放该字段 · 对话正常无拦截"
                    : stale
                    ? "风险极高项 · 本地持续 0 拦截"
                    : "未被风控挂起 · 正常放行"}
                </div>
              </>
            );
          })()}
        </div>
      </div>
    );
  };

  if (!report) {
    if (subTab === "logs") {
      return (
        <section className="audit-page" data-testid="account-audit-page">
          <div className="audit-page-hd">
            <div className="audit-page-hd-left">
              <h1 className="audit-page-title">账户审计</h1>
              <p className="audit-page-sub">本地只读体检与按需云端核验，提前排查账号风控隐患</p>
            </div>
            <div className="audit-hd-btns">
              <button
                type="button"
                className="guard-btn guard-btn-flat guard-btn-sm"
                onClick={() => setSubTab("audit")}
              >
                返回账号审计
              </button>
            </div>
          </div>
          <div style={{ flex: 1, minHeight: 0, display: "flex", flexDirection: "column" }}>
            <LogAnalysisPage />
          </div>
        </section>
      );
    }
    return (
      <section className="audit-page" style={{ alignItems: "center", justifyContent: "center" }}>
        {loading ? (
          <div style={{ display: "flex", alignItems: "center", gap: 8, color: "var(--text-2)" }}>
            <Loader2 size={16} strokeWidth={2} className="guard-spin" />
            <span>正在执行本地只读账户审计...</span>
          </div>
        ) : (
          <div
            className="guard-card"
            data-testid="audit-load-error-card"
            style={{
              maxWidth: 420,
              padding: "20px 22px",
              display: "flex",
              flexDirection: "column",
              gap: 10,
              alignItems: "flex-start",
            }}
          >
            <div style={{ fontSize: 15, fontWeight: 600, color: "var(--danger-bright)" }}>
              本地账户审计加载失败
            </div>
            <div style={{ fontSize: 12.5, color: "var(--text-2)", lineHeight: 1.55 }}>
              {auditError || "未能完成本地账号与日志扫描，请点击下方按钮重试。"}
            </div>
            <div style={{ display: "flex", gap: 8, marginTop: 4 }}>
              <button
                type="button"
                data-testid="btn-retry-account-audit"
                className="guard-btn guard-btn-primary guard-btn-sm"
                onClick={() => void refreshAccountAudit(false)}
              >
                <RefreshCw size={13} strokeWidth={2} />
                <span>重试审计</span>
              </button>
              <button
                type="button"
                className="guard-btn guard-btn-flat guard-btn-sm"
                onClick={() => setSubTab("logs")}
              >
                查看实时异常日志流
              </button>
            </div>
          </div>
        )}
      </section>
    );
  }

  const viewReport = activeReport ?? report;
  const { scoreResult } = viewReport;
  const { pillCls, barColor } = scoreColorCss(scoreResult.colorToken);
  const needCloudPrompt = !isViewingHistory && (!viewReport.cloudVerified || viewReport.cloudStale);
  const archivedAccounts = report.archivedAccounts ?? [];

  const visibleFlowLogs = report.logFlowItems.filter((item) => {
    if (!showDenoised && item.denoised) return false;
    if (logFilter === "all") return true;
    return item.cat === logFilter;
  });

  const nonDenoisedLogCount = report.logFlowItems.filter((i) => !i.denoised).length;
  const log403Count = report.logFlowItems.filter((i) => i.cat === "403" && !i.denoised).length;
  const logNetCount = report.logFlowItems.filter((i) => i.cat === "net").length;

  return (
    <section className="audit-page" data-testid="account-audit-page">
      {/* 页头 */}
      <div className="audit-page-hd">
        <div className="audit-page-hd-left">
          <h1 className="audit-page-title">账户审计</h1>
          <p className="audit-page-sub">本地只读体检与按需云端核验，提前排查账号风控隐患</p>
        </div>
        <div className="audit-hd-btns">
          <button
            type="button"
            data-testid="btn-open-anti-ban-guide"
            className="audit-guide-btn"
            onClick={() => setGuideOpen(true)}
          >
            <BookOpen size={13.5} strokeWidth={1.45} />
            <span>防封宝典</span>
          </button>

          <span className="audit-hd-sep" aria-hidden="true" />

          <button
            type="button"
            data-testid="btn-rescan-account-audit"
            disabled={loading}
            className="guard-btn guard-btn-flat guard-btn-sm"
            onClick={() => {
              historyReqSeqRef.current += 1;
              setHistoryLoading(false);
              setViewingHistoryOrg(null);
              setHistoryReport(null);
              void refreshAccountAudit(false);
            }}
          >
            {loading ? (
              <Loader2 size={13} strokeWidth={1.85} className="guard-spin" />
            ) : (
              <RefreshCw size={13} strokeWidth={1.45} />
            )}
            <span>{loading ? "审计中..." : "重新审计"}</span>
          </button>

          <div className="audit-seg-wrap" role="tablist">
            <button
              type="button"
              role="tab"
              aria-selected={subTab === "audit"}
              data-testid="tab-account-audit"
              className={`audit-seg-btn ${subTab === "audit" ? "active" : ""}`}
              onClick={() => setSubTab("audit")}
            >
              安全审计
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={subTab === "logs"}
              data-testid="tab-account-logs"
              className={`audit-seg-btn ${subTab === "logs" ? "active" : ""}`}
              onClick={() => setSubTab("logs")}
            >
              <span>实时日志</span>
              {unreadLogsCount > 0 && (
                <span
                  className="guard-chip guard-chip-warn tabular"
                  style={{ height: 17, padding: "0 5px", fontSize: 10 }}
                >
                  {unreadLogsCount}
                </span>
              )}
            </button>
          </div>
        </div>
      </div>

      {/* Master-Detail 双栏骨架 */}
      <div className="audit-workspace">
        {/* 左栏 244px（ThinScrollArea 悬浮细滑块） */}
        <ThinScrollArea className="audit-acct-pane-host">
          <section className="audit-acct-pane">
          <div className="audit-acct-top">
            {(() => {
              const extraAccounts = (report.detectedAccounts ?? []).filter((a) => !a.isPrimary);
              const totalAccounts = Math.max(1, (report.detectedAccounts ?? []).length);
              return (
                <>
                  <div className="audit-acct-group">
                    <div className="audit-pane-hd">
                      <span className="audit-pane-title tabular">当前档案 ({totalAccounts})</span>
                    </div>

                    <div
                      className={`audit-acct-card tabular ${!isViewingHistory ? "is-selected" : ""}`}
                    data-testid="audit-current-account-card"
                    onClick={handleSelectCurrentAccount}
                    onKeyDown={(e) => {
                      if (e.key === "Enter" || e.key === " ") {
                        e.preventDefault();
                        handleSelectCurrentAccount();
                      }
                    }}
                    role="button"
                    tabIndex={0}
                  >
                    <div className="audit-acct-row1">
                      <div className="audit-acct-mail">
                        <span
                          className={`guard-dot ${
                            report.hasDangerIssue
                              ? "danger"
                              : report.pendingIssueCount > 0 || totalAccounts > 1
                              ? "warn"
                              : ""
                          }`}
                        />
                        <span className="audit-acct-mail-txt">
                          {!report.cloudVerified &&
                          report.orgIdPrefix8 &&
                          report.emailMasked.startsWith("桌面端账号")
                            ? `新号 · ${report.orgIdPrefix8}`
                            : report.emailMasked}
                        </span>
                      </div>
                      <span className="guard-chip guard-chip-neutral">
                        {!report.cloudVerified && report.plan === "未知" ? "待核验" : report.plan}
                      </span>
                    </div>

                    <div className="audit-acct-sub">
                      <span
                        style={{
                          color:
                            report.geoConsistency === "cross_continent_mismatch"
                              ? "var(--danger-bright)"
                              : "var(--text-3)",
                        }}
                      >
                        {report.workspaceGeo
                          ? `归属 ${report.workspaceGeo} · 出口 ${
                              report.exitColo ?? report.exitCountry ?? "未知"
                            }`
                          : `属地待核 · 出口 ${report.exitCountry ?? "未知"}`}
                      </span>
                      {!report.cloudVerified && totalAccounts > 1 && (
                        <span
                          title={report.quota.stampTooltip}
                          style={{
                            color: "var(--primary-hover)",
                            fontWeight: 500,
                            flexShrink: 0,
                          }}
                        >
                          新登录
                        </span>
                      )}
                    </div>

                    {(() => {
                      const nowMs = Date.now();
                      const q5ResetTs = report.quota.fiveHourResetsAt
                        ? Date.parse(report.quota.fiveHourResetsAt)
                        : NaN;
                      const q7ResetTs = report.quota.sevenDayResetsAt
                        ? Date.parse(report.quota.sevenDayResetsAt)
                        : NaN;
                      const q5Oob = isQuotaResetOutOfBounds(
                        report.quota.fiveHourResetsAt,
                        FIVE_HOUR_RESET_MAX_MS,
                        nowMs,
                      );
                      const q7Oob = isQuotaResetOutOfBounds(
                        report.quota.sevenDayResetsAt,
                        SEVEN_DAY_RESET_MAX_MS,
                        nowMs,
                      );
                      const quotaOob = q5Oob || q7Oob;
                      const q5Expired = quotaOob || (Number.isFinite(q5ResetTs) && q5ResetTs <= nowMs);
                      const q7Expired = quotaOob || (Number.isFinite(q7ResetTs) && q7ResetTs <= nowMs);
                      const q5Countdown = quotaOob
                        ? null
                        : formatResetCountdown(report.quota.fiveHourResetsAt, true, FIVE_HOUR_RESET_MAX_MS, nowMs);
                      const q7Countdown = quotaOob
                        ? null
                        : formatResetCountdown(report.quota.sevenDayResetsAt, true, SEVEN_DAY_RESET_MAX_MS, nowMs);
                      const rawSource = report.quota.sourceLabel?.trim() || "";
                      const displaySource =
                        rawSource === "状态栏实时" ? "状态栏本地" : rawSource;
                      const quotaMetaSource = quotaOob
                        ? "异常缓存已拦截"
                        : displaySource && displaySource !== "暂无"
                        ? report.quota.stampShort && report.quota.stampShort !== "暂无"
                          ? `${displaySource} · ${report.quota.stampShort}`
                          : displaySource
                        : report.quota.stampShort && report.quota.stampShort !== "暂无"
                        ? report.quota.stampShort
                        : "本地暂无";
                      const oobTooltip =
                        "检测到异常重置时间（超出 Claude 物理窗口上限），已自动拦截不展示";

                      return (
                        <div className="audit-acct-quota">
                          <div
                            className="audit-q-meta"
                            data-testid="audit-quota-source-meta"
                            title={quotaOob ? oobTooltip : report.quota.stampTooltip}
                          >
                            <span className="audit-q-platform">Claude 额度</span>
                            <span className="audit-q-source">{quotaMetaSource}</span>
                          </div>
                          <div className="audit-q-col">
                            <div
                              className="audit-q-row"
                              title={
                                quotaOob
                                  ? oobTooltip
                                  : report.quota.fiveHourOfflineNote ?? report.quota.stampTooltip
                              }
                            >
                              <span>
                                5h 额度
                                {q5Countdown && (
                                  <span style={{ color: "var(--text-4)", marginLeft: 4, fontSize: 10 }}>
                                    {q5Countdown}
                                  </span>
                                )}
                              </span>
                              <span style={{ fontWeight: 500, color: "var(--text-1)" }}>
                                {!q5Expired && report.quota.fiveHourPct != null
                                  ? `${report.quota.fiveHourPct}%`
                                  : q5Expired || report.quota.fiveHourOfflineNote
                                  ? "待同步"
                                  : "—"}
                              </span>
                            </div>
                            <div className="audit-q-track">
                              <div
                                className="audit-q-fill"
                                style={{
                                  width: `${q5Expired ? 0 : clampPct(report.quota.fiveHourPct)}%`,
                                }}
                              />
                            </div>
                          </div>
                          <div className="audit-q-col">
                            <div
                              className="audit-q-row"
                              title={
                                quotaOob
                                  ? oobTooltip
                                  : report.quota.sevenDayOfflineNote ?? report.quota.stampTooltip
                              }
                            >
                              <span>
                                7d 额度
                                {q7Countdown && (
                                  <span style={{ color: "var(--text-4)", marginLeft: 4, fontSize: 10 }}>
                                    {q7Countdown}
                                  </span>
                                )}
                              </span>
                              <span style={{ fontWeight: 500, color: "var(--text-1)" }}>
                                {!q7Expired && report.quota.sevenDayPct != null
                                  ? `${report.quota.sevenDayPct}%`
                                  : q7Expired || report.quota.sevenDayOfflineNote
                                  ? "待同步"
                                  : "—"}
                              </span>
                            </div>
                            <div className="audit-q-track">
                              <div
                                className="audit-q-fill soft"
                                style={{
                                  width: `${q7Expired ? 0 : clampPct(report.quota.sevenDayPct)}%`,
                                }}
                              />
                            </div>
                          </div>
                        </div>
                      );
                    })()}

                    <div className="audit-acct-tags">
                      <span
                        style={{
                          color: report.hasDangerIssue
                            ? "var(--bad-fg)"
                            : report.pendingIssueCount > 0
                            ? "var(--warning-fg)"
                            : "var(--text-2)",
                          fontWeight: report.pendingIssueCount > 0 || report.hasDangerIssue ? 500 : 400,
                        }}
                      >
                        {report.pendingIssueCount > 0
                          ? `${report.pendingIssueCount} 项待处理`
                          : report.hasDangerIssue
                          ? "存在高危"
                          : "状态安全"}
                      </span>
                      <span style={{ color: "var(--text-3)" }}>
                        {(() => {
                          const allowCardCliFallback = canFallbackCliAges(report);
                          const cardNowMs = Date.now();
                          const cardRegHours =
                            report.accountAgeHours != null
                              ? resolveLiveAgeHours(
                                  report.accountAgeHours,
                                  null,
                                  report.auditedAtMs,
                                  cardNowMs,
                                  false,
                                )
                              : report.accountAgeDays != null
                              ? resolveLiveAgeHours(
                                  (allowCardCliFallback
                                    ? report.local.claudeJson.accountAgeHours
                                    : null) ?? report.cloudSnapshot?.accountAgeHours,
                                  (allowCardCliFallback
                                    ? report.local.claudeJson.accountCreatedAt
                                    : null) ?? report.cloudSnapshot?.accountCreatedAt,
                                  report.auditedAtMs,
                                  cardNowMs,
                                  false,
                                )
                              : null;
                          return (
                            formatDurationAge(cardRegHours, report.accountAgeDays) ??
                            (!report.cloudVerified ? "未核验" : "年龄未知")
                          );
                        })()}
                      </span>
                    </div>
                  </div>

                  {extraAccounts.map((acc) => (
                    <div
                      key={acc.orgPrefix8}
                      data-testid={`audit-extra-account-${acc.orgPrefix8}`}
                      className="audit-acct-extra tabular"
                    >
                      <div className="audit-acct-row1">
                        <div className="audit-acct-mail" style={{ fontSize: 12.5 }}>
                          <span className="guard-dot warn" />
                          <span className="audit-acct-mail-txt">
                            {acc.emailMasked ?? `组织 ${acc.orgPrefix8}`}
                          </span>
                        </div>
                        {acc.plan && (
                          <span
                            className="guard-chip guard-chip-neutral"
                            style={{ fontSize: 10.5, padding: "1px 6px" }}
                          >
                            {acc.plan}
                          </span>
                        )}
                      </div>
                      <div className="audit-acct-sub">
                        <span>
                          旧残留 · {acc.orgPrefix8}
                        </span>
                        <button
                          type="button"
                          onClick={() => openCleanModal({ sourceLabel: "来自账户审计多号残留" })}
                          style={{
                            border: "none",
                            background: "transparent",
                            padding: 0,
                            color: "var(--primary-hover)",
                            fontSize: 11,
                            fontWeight: 500,
                            cursor: "pointer",
                          }}
                        >
                          去清理 →
                        </button>
                      </div>
                    </div>
                  ))}
                  </div>

                  {archivedAccounts.length > 0 && (
                    <div className="audit-history-section" data-testid="audit-history-section">
                      <div className="audit-pane-hd">
                        <span
                          className="audit-pane-title tabular"
                          style={{ display: "inline-flex", alignItems: "center", gap: 5 }}
                        >
                          <History size={11.5} strokeWidth={1.6} />
                          <span>历史归档 ({archivedAccounts.length})</span>
                        </span>
                      </div>

                      {archivedAccounts.map((item) => {
                        const selected =
                          isViewingHistory &&
                          viewingHistoryOrg?.toLowerCase() === item.orgPrefix8.toLowerCase();
                        const kycPending = isKycPendingOrBlocked(item.personaKycStatus);
                        const dotCls =
                          item.isBanned || item.portalHold || item.hasDangerIssue
                            ? "danger"
                            : kycPending || item.hasMonitoringNotice || item.pendingIssueCount > 0
                            ? "warn"
                            : "";
                        const statusTag = item.isBanned
                          ? "已封禁"
                          : item.portalHold
                          ? "Portal挂起"
                          : kycPending
                          ? item.personaKycStatus?.toLowerCase() === "expired"
                            ? "KYC过期"
                            : "待KYC"
                          : item.hasMonitoringNotice
                          ? "有警告标"
                          : item.cloudVerified
                          ? `${item.score} 分`
                          : `${item.score} 分 · 估`;
                        return (
                          <div
                            key={item.orgPrefix8}
                            data-testid={`audit-history-card-${item.orgPrefix8}`}
                            className={`audit-history-card tabular ${selected ? "is-selected" : ""}`}
                            role="button"
                            tabIndex={0}
                            onClick={() => void handleSelectHistoryAccount(item)}
                            onKeyDown={(e) => {
                              if (e.key === "Enter" || e.key === " ") {
                                e.preventDefault();
                                void handleSelectHistoryAccount(item);
                              }
                            }}
                          >
                            <div className="audit-acct-row1">
                              <div className="audit-acct-mail" style={{ fontSize: 12 }}>
                                <span className={`guard-dot ${dotCls}`} />
                                <span className="audit-acct-mail-txt">
                                  {item.emailMasked.startsWith("桌面端账号")
                                    ? `org ${item.orgPrefix8}`
                                    : item.emailMasked}
                                </span>
                              </div>
                              <div style={{ display: "inline-flex", alignItems: "center", gap: 4, flexShrink: 0 }}>
                                <span
                                  className="guard-chip guard-chip-neutral"
                                  style={{ fontSize: 10, padding: "1px 5px" }}
                                >
                                  {item.plan === "未知" ? "历史" : item.plan}
                                </span>
                                <button
                                  type="button"
                                  data-testid={`btn-delete-history-${item.orgPrefix8}`}
                                  className="audit-history-del"
                                  title="删除该历史账号记录"
                                  aria-label={`删除历史账号 ${item.emailMasked}`}
                                  onClick={(e) => {
                                    e.stopPropagation();
                                    handleDeleteHistoryAccount(item);
                                  }}
                                >
                                  <Trash2 size={12} strokeWidth={1.6} />
                                </button>
                              </div>
                            </div>
                            <div className="audit-acct-sub">
                              <span
                                style={{
                                  overflow: "hidden",
                                  textOverflow: "ellipsis",
                                  whiteSpace: "nowrap",
                                  minWidth: 0,
                                }}
                              >
                                {item.workspaceGeo ? `归属 ${item.workspaceGeo}` : `org ${item.orgPrefix8}`}
                                {item.merchantChannel && !item.merchantChannel.includes("Free")
                                  ? ` · ${item.merchantChannel}`
                                  : item.plan.toLowerCase().includes("free")
                                  ? " · Free 无订阅"
                                  : ` · ${item.orgPrefix8}`}
                              </span>
                              <span
                                style={{
                                  color:
                                    dotCls === "danger"
                                      ? "var(--bad-fg)"
                                      : dotCls === "warn"
                                      ? "var(--warning-fg)"
                                      : "var(--text-3)",
                                  fontWeight: dotCls ? 500 : 400,
                                  flexShrink: 0,
                                }}
                              >
                                {statusTag}
                              </span>
                            </div>
                          </div>
                        );
                      })}
                    </div>
                  )}
                </>
              );
            })()}

            <div className="audit-history-section" data-testid="audit-log-monitor-section">
              <div className="audit-pane-hd">
                <span
                  className="audit-pane-title"
                  style={{ display: "inline-flex", alignItems: "center", gap: 5 }}
                >
                  <Activity size={11.5} strokeWidth={1.6} />
                  <span>日志监控</span>
                </span>
              </div>

              <button
                type="button"
                data-testid="audit-pulse-card"
                className="audit-live-pulse"
                onClick={() => setSubTab("logs")}
              >
                <div
                  style={{
                    width: "100%",
                    display: "flex",
                    alignItems: "center",
                    justifyContent: "space-between",
                    gap: 10,
                    fontSize: 12,
                    fontWeight: 500,
                    color: "var(--text-strong)",
                  }}
                >
                  <span style={{ display: "flex", alignItems: "center", gap: 6 }}>
                    <span className={`guard-dot ${unreadLogsCount > 0 ? "warn" : ""}`} />
                    实时异常日志流
                  </span>
                  <span
                    className="tabular"
                    style={{
                      fontSize: 11,
                      flexShrink: 0,
                      color: unreadLogsCount > 0 ? "var(--warning)" : "var(--text-3)",
                    }}
                  >
                    {unreadLogsCount} 未读
                  </span>
                </div>
                <div style={{ fontSize: 11.5, color: "var(--text-2)", lineHeight: 1.48 }}>
                  {report.local.desktop.cookie403Hits > 0
                    ? `捕获 ${report.local.desktop.cookie403Hits} 条退出回传 Cookie 403 高危前兆；${report.denoisedOauth403Count} 条 OAuth 403 已降噪。`
                    : report.local.desktop.cfShield403Hits > 0
                    ? `403 消歧：${report.local.desktop.cfShield403Hits} 条 CF 入口盾（非封号）；${report.denoisedOauth403Count} 条背景 OAuth 403 已自动降噪。`
                    : unreadLogsCount > 0
                    ? `捕获 ${unreadLogsCount} 条待核异常事件（含鉴权 / 403 预警，未降噪）；另有 ${
                        report.denoisedOauth403Count
                      } 条背景 OAuth 403 已静默降噪。`
                    : nonDenoisedLogCount > 0
                    ? `近 24 小时已确认留档 ${nonDenoisedLogCount} 条历史记录（未读已清零）；另有 ${report.denoisedOauth403Count} 条背景 OAuth 403 已静默降噪。`
                    : `近 24 小时日志平稳；${report.denoisedOauth403Count} 条背景 OAuth 403 已静默降噪。`}
                </div>
                <div style={{ fontSize: 11.5, color: "var(--primary)", fontWeight: 500 }}>
                  进入日志流 →
                </div>
              </button>
            </div>
          </div>

          <div className="audit-foot-hint">
            Anthropic 风控为黑盒模型，无“集齐必封”公式；本页仅保留经真机验证有效的防封项。
          </div>
          </section>
        </ThinScrollArea>

        {/* 右栏视图 A：账号安全审计（ThinScrollArea 悬浮细滑块） */}
        {subTab === "audit" ? (
          <ThinScrollArea>
            <section className="audit-detail-pane" data-testid="audit-detail-view">
            {/* 右侧顶部无外框标题行 + 首卡包裹在 .audit-detail-group（gap 8px）中，与左侧 .audit-acct-group 精确 0px 顶齐 */}
            <div className="audit-detail-group">
            <div className="audit-pane-hd">
              <span className="audit-pane-title">
                {isViewingHistory ? "历史归档详情与风险快照" : "档案详情与风险体检"}
              </span>
              {isViewingHistory ? (
                <span
                  data-testid="audit-history-banner"
                  className="tabular"
                  style={{
                    display: "inline-flex",
                    alignItems: "center",
                    gap: 5,
                    fontSize: 11,
                    color: "var(--primary)",
                  }}
                >
                  <History size={11.5} strokeWidth={1.6} />
                  <span>历史快照 · 记录于 {formatHistoryTimestamp(viewReport.auditedAtMs)}</span>
                </span>
              ) : (
                <span style={{ fontSize: 11, color: "var(--text-3)" }}>
                  {viewReport.cloudVerified
                    ? "云端已实证 · 本地实时监控"
                    : "本地只读检测 · 可按需云端核验"}
                </span>
              )}
            </div>

            <div className="guard-card tabular">
              <div className="audit-profile-top">
                {(() => {
                  const isFreeAccount = viewReport.plan.toLowerCase().includes("free");
                  const profileNowMs =
                    isViewingHistory && viewReport.auditedAtMs > 0
                      ? viewReport.auditedAtMs
                      : Date.now();
                  const endsAtRaw = viewReport.cloudSnapshot?.subscriptionEndsAt;
                  const isExpired = Boolean(
                    endsAtRaw &&
                      /^\d{4}-\d{2}-\d{2}/.test(endsAtRaw) &&
                      Date.parse(endsAtRaw) < profileNowMs - 86_400_000
                  );
                  const rawDays = viewReport.subscriptionAgeDays;
                  const allowProfileCliFallback = canFallbackCliAges(viewReport);
                  const profileRegHours =
                    viewReport.accountAgeHours != null
                      ? resolveLiveAgeHours(
                          viewReport.accountAgeHours,
                          null,
                          viewReport.auditedAtMs,
                          profileNowMs,
                          isViewingHistory,
                        )
                      : viewReport.accountAgeDays != null
                      ? resolveLiveAgeHours(
                          (allowProfileCliFallback
                            ? viewReport.local.claudeJson.accountAgeHours
                            : null) ?? viewReport.cloudSnapshot?.accountAgeHours,
                          (allowProfileCliFallback
                            ? viewReport.local.claudeJson.accountCreatedAt
                            : null) ?? viewReport.cloudSnapshot?.accountCreatedAt,
                          viewReport.auditedAtMs,
                          profileNowMs,
                          isViewingHistory,
                        )
                      : null;
                  const profileRegText = formatDurationAge(
                    profileRegHours,
                    viewReport.accountAgeDays,
                  );
                  const profileSubHours = isFreeAccount
                    ? null
                    : viewReport.subscriptionAgeHours != null
                    ? resolveLiveAgeHours(
                        viewReport.subscriptionAgeHours,
                        null,
                        viewReport.auditedAtMs,
                        profileNowMs,
                        isViewingHistory,
                      )
                    : rawDays != null
                    ? resolveLiveAgeHours(
                        (allowProfileCliFallback
                          ? viewReport.local.claudeJson.subscriptionAgeHours
                          : null) ?? viewReport.cloudSnapshot?.subscriptionAgeHours,
                        (allowProfileCliFallback
                          ? viewReport.local.claudeJson.subscriptionCreatedAt
                          : null) ?? viewReport.cloudSnapshot?.subscriptionCreatedAt,
                        viewReport.auditedAtMs,
                        profileNowMs,
                        isViewingHistory,
                      )
                    : null;
                  const profileSubText = isFreeAccount
                    ? null
                    : formatDurationAge(profileSubHours, rawDays);
                  const profileDeviceText = formatDurationAge(
                    viewReport.localDeviceAgeHours != null
                      ? resolveAgeHours(viewReport.localDeviceAgeHours, null, profileNowMs)
                      : viewReport.localDeviceAgeDays != null
                      ? resolveAgeHours(
                          viewReport.local.claudeJson.localDeviceAgeHours,
                          viewReport.local.claudeJson.firstStartTime,
                          profileNowMs,
                        )
                      : null,
                    viewReport.localDeviceAgeDays,
                  );
                  const safeProfileRawDays =
                    rawDays != null && Number.isFinite(rawDays)
                      ? Math.max(0, Math.floor(rawDays))
                      : profileSubHours != null && Number.isFinite(profileSubHours)
                      ? Math.max(0, Math.floor(profileSubHours / 24))
                      : null;
                  const cycleDay = safeProfileRawDays != null ? (safeProfileRawDays % 30) + 1 : null;
                  const planTag =
                    viewReport.plan && viewReport.plan !== "未知" ? viewReport.plan : "订阅";
                  const subPrimaryLabel = isExpired
                    ? `${planTag} 已过期`
                    : cycleDay != null
                    ? `${planTag} 订阅 · 第 ${cycleDay} 天`
                    : `${planTag} 订阅`;
                  const channelLabel =
                    viewReport.merchantChannel && viewReport.merchantChannel.trim()
                      ? viewReport.merchantChannel.trim()
                      : isFreeAccount
                      ? "Free 无订阅"
                      : "订阅方式未知";

                  return (
                    <div
                      style={{
                        display: "flex",
                        flexDirection: "column",
                        gap: 6,
                        minWidth: 0,
                        flex: 1,
                      }}
                    >
                      {/* 第 1 行：邮箱 + 套餐/来源胶囊 + 支付渠道 + 属地胶囊（对齐 preview-audit-v3） */}
                      <div className="audit-profile-id-line">
                        <span className="audit-profile-email">{viewReport.emailMasked}</span>
                        {isViewingHistory ? (
                          <span className="guard-chip guard-chip-mode" style={{ padding: "0 7px" }}>
                            历史归档快照
                          </span>
                        ) : (
                          viewReport.primarySource &&
                          viewReport.primarySource !== "none" && (
                            <span
                              className={`guard-chip ${
                                viewReport.primarySource === "cli_stale"
                                  ? "guard-chip-warn"
                                  : "guard-chip-mode"
                              }`}
                              style={{ padding: "0 7px" }}
                              title="当前顶部主档案的识别来源"
                            >
                              {viewReport.primarySource === "desktop_web"
                                ? `${planTag} · 桌面/网页`
                                : viewReport.primarySource === "cli_and_desktop"
                                ? `${planTag} · 桌面+CLI`
                                : viewReport.primarySource === "cli_stale"
                                ? "CLI 残留 · 凭据失效/跨号"
                                : `${planTag} · CLI`}
                            </span>
                          )
                        )}
                        <span
                          data-testid="audit-merchant-channel"
                          className="guard-chip guard-chip-neutral"
                          style={{ height: 21, padding: "0 7px", fontSize: 10.5 }}
                          title="账号订阅支付方式（云端核验优先，未核验时读取本机 ~/.claude.json 缓存；历史归档同步记录）"
                        >
                          {channelLabel}
                        </span>
                        <span
                          className={`audit-geo-pill ${viewReport.workspaceGeo ? "is-verified" : ""}`}
                        >
                          {viewReport.workspaceGeo ? `属地 ${viewReport.workspaceGeo}` : "属地 待核"}
                        </span>
                      </div>

                      {/* 第 2 行：组织 xxxxxxxx 置顶最前 · 注册 X 天 · 订阅 Y 天 ⇄ · 本机 Z 天 */}
                      <div
                        style={{
                          display: "flex",
                          alignItems: "center",
                          gap: 7,
                          fontSize: 11.5,
                          color: "var(--text-3)",
                          flexWrap: "wrap",
                          minHeight: 20,
                        }}
                      >
                        <span>
                          组织{" "}
                          <span className="font-mono-code" style={{ color: "var(--text-2)" }}>
                            {viewReport.orgIdPrefix8 ?? "未知"}
                          </span>
                        </span>
                        <span style={{ opacity: 0.55 }}>·</span>
                        <span>注册 {profileRegText ?? "未知"}</span>
                        <span style={{ opacity: 0.55 }}>·</span>
                        {isFreeAccount ? (
                          <span>Free 免费版</span>
                        ) : (
                          <button
                            type="button"
                            data-testid="btn-sub-toggle"
                            className="audit-sub-toggle"
                            style={{
                              height: 20,
                              padding: "0 6px",
                              fontSize: 11,
                              ...(isExpired
                                ? {
                                    color: "var(--bad-fg)",
                                    background: "var(--bad-bg)",
                                    borderColor: "var(--bad-border)",
                                  }
                                : {}),
                            }}
                            title={
                              viewReport.cloudVerified
                                ? "云端实时核验 · 点击切换「订阅时长」与「到期/续费日」"
                                : "本机缓存套餐（点击「云端核验」可刷新）· 点击切换「订阅时长」与「预计续费日」"
                            }
                            onClick={() => setSubShowExpire((v) => !v)}
                          >
                            <span>
                              {subShowExpire
                                ? viewReport.subscriptionRenewLabel
                                : isExpired
                                ? `${planTag} 已过期`
                                : profileSubText != null
                                ? `订阅 ${profileSubText}`
                                : subPrimaryLabel}
                            </span>
                            <span style={{ opacity: 0.55, fontSize: 10 }}>⇄</span>
                          </button>
                        )}
                        <span style={{ opacity: 0.55 }}>·</span>
                        <span>本机 {profileDeviceText ?? "未知"}</span>
                      </div>
                    </div>
                  );
                })()}

                <div className="audit-profile-actions">
                  {isViewingHistory ? (
                    <span className="audit-verify-age tabular">
                      存档于 {formatHistoryTimestamp(viewReport.auditedAtMs)}
                    </span>
                  ) : needCloudPrompt ? (
                    <button
                      type="button"
                      data-testid="btn-cloud-prompt-pill"
                      className="audit-verify-age is-prompt tabular"
                      title="云端核验后可补全官方本体状态与归属地，评分更真实完整（未核验本地估分封顶 76）"
                      onClick={focusCloudVerifyInput}
                    >
                      <span className="audit-pulse-blue-dot" />
                      <span>
                        {!viewReport.cloudVerified
                          ? "本地封顶 76"
                          : `${viewReport.cloudAgeDays ?? 8} 天前核验`}
                      </span>
                    </button>
                  ) : (
                    <span className="audit-verify-age tabular">
                      {(() => {
                        const verifiedMs = viewReport.cloudSnapshot?.verifiedAtMs;
                        let label = "已核验";
                        if (typeof verifiedMs === "number" && Number.isFinite(verifiedMs) && verifiedMs > 0) {
                          const diffMins = Math.max(0, Math.floor((Date.now() - verifiedMs) / 60_000));
                          if (diffMins < 5) label = "刚刚同步";
                          else if (diffMins < 60) label = `${diffMins} 分钟前核验`;
                          else if (diffMins < 1440) label = `${Math.floor(diffMins / 60)}h 前核验`;
                          else {
                            const d = Math.floor(diffMins / 1440);
                            const remH = Math.floor((diffMins % 1440) / 60);
                            label = d < 7 ? `${d} 天 ${remH}h 前核验` : `${d} 天前核验`;
                          }
                        } else if (typeof viewReport.cloudAgeDays === "number" && viewReport.cloudAgeDays > 0) {
                          label = `${viewReport.cloudAgeDays} 天前核验`;
                        } else {
                          label = "刚刚同步";
                        }
                        return `${label}${viewReport.verifyCount > 1 ? ` (第 ${viewReport.verifyCount} 次)` : ""}`;
                      })()}
                    </span>
                  )}

                  <button
                    type="button"
                    data-testid="btn-score-pill"
                    className={`audit-score-pill ${pillCls} tabular`}
                    title="点击查看账户风险评分明细与防封宝典权重依据"
                    onClick={() => setGuideOpen(true)}
                  >
                    {!viewReport.cloudVerified
                      ? `${scoreResult.score} 分 · 本地估`
                      : `${scoreResult.score} 分 · ${scoreResult.levelLabel}`}
                  </button>

                  {isViewingHistory ? (
                    <button
                      type="button"
                      className="guard-btn guard-btn-flat guard-btn-sm"
                      onClick={handleSelectCurrentAccount}
                    >
                      返回本机账号
                    </button>
                  ) : (
                    <button
                      type="button"
                      data-testid="btn-top-cloud-verify"
                      className={`guard-btn ${
                        needCloudPrompt ? "guard-btn-primary" : "guard-btn-flat"
                      } guard-btn-sm`}
                      onClick={focusCloudVerifyInput}
                    >
                      {!viewReport.cloudVerified ? "云端核验" : "重验 sk"}
                    </button>
                  )}
                </div>
              </div>

              {renderTopCloudStats(viewReport)}

              {showKycExplain && (
                <div className="audit-kyc-explain" data-testid="kyc-explain-box">
                  <div>
                    <div>
                      <strong>官方警告与静默标</strong>
                      ：账号仍可正常对话，但后台已挂入观察队列或计费提示；接口若返回具体标记会直接译出，否则属黑盒观察标（常由跨区漂移、高频 429 或异常计费诱发）。
                    </div>
                    <div>
                      <strong>Persona 实名 KYC</strong>
                      ：第三方证件/人脸核验，常见于高敏区或升级/付费抽检；
                      <strong>通过并平稳度过 72h 后能显著提升账号抗误杀能力</strong>
                      ，与「无需验证」不同。
                    </div>
                    <div>
                      <strong>Portal 风控门户</strong>：<strong>风险极高！</strong>
                      代表 Anthropic 风控已主动挂起账号要求强制申诉；一旦触发，建议在彻底清洗本机环境前不要同机切换备用号。
                    </div>
                  </div>
                  <button
                    type="button"
                    className="audit-text-btn"
                    onClick={() => setShowKycExplain(false)}
                  >
                    收起
                  </button>
                </div>
              )}
            </div>
            </div>

            {/* 一、需用户自行注意与克制 */}
            <div className="audit-part-block">
              <div className="audit-part-hd">
                <div className="audit-part-title">一、需用户自行注意与克制</div>
                <span className="audit-part-sub">事前监测预警，避免不当使用习惯触发风控</span>
              </div>
              <div className="guard-card">{renderGroupList(userGroups)}</div>
            </div>

            {/* 二、工具可介入防御与修复 */}
            <div className="audit-part-block">
              <div className="audit-part-hd">
                <div className="audit-part-title">二、工具可介入防御与修复</div>
                <span className="audit-part-sub">发现隐患可点开直接处理或联动修复</span>
              </div>
              <div className="guard-card">{renderGroupList(toolGroups)}</div>
            </div>
            </section>
          </ThinScrollArea>
        ) : (
          /* 右栏视图 B：实时异常日志流（ThinScrollArea 悬浮细滑块） */
          <ThinScrollArea>
            <section className="audit-detail-pane" data-testid="audit-logs-view">
            <div className="audit-log-banner">
              <span>
                <strong>7 类 403 精准消歧引擎：</strong>结合本机 {report.plan} 套餐自动区分「无害背景
                OAuth 403」「CF 入口盾」「断连回传 Cookie 403」与「官方实锤封号」。
              </span>
              <div style={{ display: "flex", alignItems: "center", gap: 8, flexShrink: 0 }}>
                <span className="guard-chip guard-chip-neutral tabular">
                  已自动降噪 {report.denoisedOauth403Count} 条
                </span>
                <button
                  type="button"
                  className="guard-btn guard-btn-flat guard-btn-xs"
                  onClick={() => setShowFullLogConsole((v) => !v)}
                >
                  {showFullLogConsole ? "返回消歧精简流" : "打开完整取证日志台"}
                </button>
              </div>
            </div>

            {showFullLogConsole ? (
              <div style={{ display: "flex", flexDirection: "column", gap: 12 }}>
                <LogAnalysisPage embedded />
              </div>
            ) : (
              <>
                <div
                  style={{
                    display: "flex",
                    alignItems: "center",
                    justifyContent: "space-between",
                    gap: 12,
                    flexWrap: "wrap",
                  }}
                >
                  <div style={{ display: "flex", alignItems: "center", gap: 4 }}>
                    <button
                      type="button"
                      className={`filter-tab ${logFilter === "all" ? "active" : ""}`}
                      onClick={() => setLogFilter("all")}
                    >
                      <span>全部安全异常</span>
                      <span className="tabular" style={{ fontSize: 11, color: "var(--text-3)" }}>
                        {nonDenoisedLogCount}
                      </span>
                    </button>
                    <button
                      type="button"
                      className={`filter-tab ${logFilter === "403" ? "active" : ""}`}
                      onClick={() => setLogFilter("403")}
                    >
                      <span>403 精准消歧</span>
                      <span className="tabular" style={{ fontSize: 11, color: "var(--text-3)" }}>
                        {log403Count}
                        {report.denoisedOauth403Count > 0 ? ` + ${report.denoisedOauth403Count} 降噪` : ""}
                      </span>
                    </button>
                    <button
                      type="button"
                      className={`filter-tab ${logFilter === "net" ? "active" : ""}`}
                      onClick={() => setLogFilter("net")}
                    >
                      <span>代理断连</span>
                      <span className="tabular" style={{ fontSize: 11, color: "var(--text-3)" }}>
                        {logNetCount}
                      </span>
                    </button>
                  </div>
                  <div style={{ display: "flex", alignItems: "center", gap: 12 }}>
                    <label
                      style={{
                        fontSize: 12,
                        color: "var(--text-2)",
                        display: "inline-flex",
                        alignItems: "center",
                        gap: 6,
                        cursor: "pointer",
                      }}
                    >
                      <input
                        type="checkbox"
                        className="guard-checkbox"
                        checked={showDenoised}
                        onChange={(e) => setShowDenoised(e.target.checked)}
                      />
                      <span>显示已降噪的 OAuth 403 ({report.denoisedOauth403Count})</span>
                    </label>
                    <button
                      type="button"
                      className="guard-btn guard-btn-flat guard-btn-sm"
                      onClick={async () => {
                        if (unreadLogsCount <= 0) {
                          pushToast("未读角标已清零", "当前已无待核未读提醒。", "ok");
                          return;
                        }
                        const allIds = report.logFlowItems.map((i) => i.id);
                        const ok = await useGuardStore.getState().ackAllLogIds(allIds);
                        if (ok) {
                          pushToast("已全部标为已读", "未读角标已同步清零。", "ok");
                        }
                      }}
                    >
                      全部标为已读
                    </button>
                  </div>
                </div>

                <div className="guard-card">
                  {visibleFlowLogs.length === 0 ? (
                    <div
                      style={{
                        padding: 20,
                        fontSize: 12.5,
                        color: "var(--text-2)",
                        lineHeight: 1.6,
                      }}
                    >
                      当前筛选下暂无异常日志；如需查看全部原始运行事件或模拟测试，可点右上「打开完整取证日志台」。
                    </div>
                  ) : (
                    visibleFlowLogs.map((l) => {
                      const exp = expandedLogId === l.id;
                      const chipCls =
                        l.chipTone === "danger"
                          ? "guard-chip-fail"
                          : l.chipTone === "warn"
                          ? "guard-chip-warn"
                          : "guard-chip-neutral";
                      return (
                        <div
                          key={l.id}
                          className="audit-log-item"
                          onClick={() => setExpandedLogId(exp ? null : l.id)}
                        >
                          <div
                            style={{
                              display: "flex",
                              alignItems: "center",
                              justifyContent: "space-between",
                              gap: 12,
                            }}
                          >
                            <div
                              style={{
                                display: "flex",
                                alignItems: "center",
                                gap: 8,
                                fontSize: 13,
                                fontWeight: 500,
                              }}
                            >
                              <span className={`guard-chip ${chipCls}`}>{l.chipLabel}</span>
                              <span>{l.title}</span>
                            </div>
                            <span
                              className="font-mono-code tabular"
                              style={{ fontSize: 11, color: "var(--text-3)", flexShrink: 0 }}
                            >
                              {l.timeLabel}
                            </span>
                          </div>
                          <div
                            style={{
                              marginTop: 4,
                              fontSize: 12,
                              color: "var(--text-2)",
                              lineHeight: 1.5,
                            }}
                          >
                            {l.desc}
                          </div>
                          {exp && <div className="audit-log-raw">{l.rawSanitized}</div>}
                        </div>
                      );
                    })
                  )}
                </div>
              </>
            )}
            </section>
          </ThinScrollArea>
        )}
      </div>

      {/* 右侧滑出「防封宝典」白皮书级抽屉（零卡片套娃 + ThinScrollArea） */}
      {guideOpen && (
        <div
          className="audit-drawer-backdrop"
          data-testid="anti-ban-guide-drawer"
          role="dialog"
          aria-modal="true"
          aria-label="防封宝典"
          onClick={(e) => {
            if (e.target === e.currentTarget) setGuideOpen(false);
          }}
        >
          <div className="audit-drawer-panel">
            <div className="audit-drawer-hd">
              <div
                style={{
                  fontSize: 14.5,
                  fontWeight: 500,
                  color: "var(--text-strong)",
                  display: "flex",
                  alignItems: "center",
                  gap: 8,
                }}
              >
                <BookOpen size={15} strokeWidth={1.55} style={{ color: "var(--primary)" }} />
                <span>防封宝典 · 风险权重与审计依据</span>
              </div>
              <button
                type="button"
                className="guard-btn guard-btn-flat guard-btn-xs"
                onClick={() => setGuideOpen(false)}
              >
                关闭
              </button>
            </div>

            <ThinScrollArea>
              <div className="audit-drawer-body">
              {/* 单层动态评分卡（零嵌套子卡片） */}
              <div className="audit-score-card tabular">
                <div
                  style={{
                    display: "flex",
                    alignItems: "center",
                    justifyContent: "space-between",
                    gap: 10,
                  }}
                >
                  <div>
                    <div style={{ fontSize: 11.5, color: "var(--text-3)" }}>
                      当前账户防御参考分（基础 100 · 过实名/Portal 解锁 110 · 非官方黑盒分）
                    </div>
                    <div
                      style={{
                        display: "flex",
                        alignItems: "baseline",
                        gap: 8,
                        marginTop: 4,
                      }}
                    >
                      <span
                        style={{
                          fontSize: 22,
                          fontWeight: 500,
                          lineHeight: 1,
                          color: barColor,
                        }}
                      >
                        {scoreResult.score}
                      </span>
                      <span style={{ fontSize: 12, color: "var(--text-2)" }}>
                        / {scoreResult.maxScore || 100} · <span style={{ color: "var(--text-strong)", fontWeight: 500 }}>{scoreResult.levelLabel}</span>
                      </span>
                    </div>
                  </div>
                  <div style={{ display: "flex", alignItems: "center", gap: 6, flexShrink: 0 }}>
                    <span
                      className={`audit-score-pill ${pillCls}`}
                      style={{ cursor: "default" }}
                    >
                      {scoreResult.confidenceLabel}
                    </span>
                    <button
                      type="button"
                      className={`guard-btn ${
                        needCloudPrompt ? "guard-btn-primary" : "guard-btn-flat"
                      } guard-btn-xs`}
                      onClick={focusCloudVerifyInput}
                    >
                      {needCloudPrompt ? "立即云端核验 →" : "重验 sk"}
                    </button>
                  </div>
                </div>

                <div className="audit-score-track">
                  <div
                    className="audit-score-bar"
                    style={{
                      width: `${Math.min(
                        100,
                        Math.max(0, Math.round((scoreResult.score / (scoreResult.maxScore || 100)) * 100))
                      )}%`,
                      background: barColor,
                    }}
                  />
                </div>

                {scoreResult.blindSpotNote && (
                  <div
                    style={{
                      fontSize: 11.5,
                      color: "var(--text-2)",
                      background: "var(--primary-soft)",
                      border: "1px solid var(--primary-border)",
                      borderRadius: 7,
                      padding: "7px 9px",
                      display: "flex",
                      alignItems: "center",
                      justifyContent: "space-between",
                      gap: 8,
                    }}
                  >
                    <span>{scoreResult.blindSpotNote}</span>
                    <button
                      type="button"
                      className="audit-text-btn"
                      onClick={focusCloudVerifyInput}
                    >
                      去核验 →
                    </button>
                  </div>
                )}

                <div className="audit-deduct-list">
                  {scoreResult.deductions.length > 0 ? (
                    scoreResult.deductions.map((d) => {
                      const col =
                        d.tone === "danger"
                          ? "var(--danger-bright)"
                          : d.tone === "warn"
                          ? "var(--warning)"
                          : d.tone === "ok"
                          ? "var(--success)"
                          : "var(--text-3)";
                      return (
                        <div key={d.id} className="audit-deduct-item">
                          <div style={{ minWidth: 0 }}>
                            <div
                              style={{
                                fontSize: 12.5,
                                fontWeight: 500,
                                color: "var(--text-strong)",
                                lineHeight: 1.4,
                              }}
                            >
                              {d.title}
                            </div>
                            <div
                              style={{
                                fontSize: 11.5,
                                color: "var(--text-3)",
                                marginTop: 2,
                                lineHeight: 1.5,
                              }}
                            >
                              {d.desc}
                            </div>
                          </div>
                          <span
                            className="tabular"
                            style={{
                              fontSize: 12,
                              fontWeight: 500,
                              color: col,
                              whiteSpace: "nowrap",
                              flexShrink: 0,
                            }}
                          >
                            {d.deltaLabel}
                          </span>
                        </div>
                      );
                    })
                  ) : (
                    <div className="audit-deduct-item">
                      <div>
                        <div
                          style={{
                            fontSize: 12.5,
                            fontWeight: 500,
                            color: "var(--text-strong)",
                          }}
                        >
                          全部检查项均无扣分
                        </div>
                        <div style={{ fontSize: 11.5, color: "var(--text-3)", marginTop: 2 }}>
                          本地环境与云端状态均处于稳健区间
                        </div>
                      </div>
                      <span
                        className="tabular"
                        style={{ color: "var(--ok-fg)", fontWeight: 500 }}
                      >
                        100
                      </span>
                    </div>
                  )}
                </div>
              </div>

              {/* 正文：单页白皮书级防封知识流（按 5 大分类一级大标题分区，不拆 Tab） */}
              <section
                id="doc-sec-network"
                className={`audit-doc-section ${guideFlashSection === "doc-sec-network" ? "is-flash" : ""}`}
              >
                <div
                  style={{
                    display: "flex",
                    alignItems: "baseline",
                    justifyContent: "space-between",
                    gap: 8,
                  }}
                >
                  <span style={{ fontSize: 13.5, fontWeight: 500, color: "var(--text-strong)" }}>
                    一、网络与出口 IP（归属地、机房与断连防漏）
                  </span>
                  <span style={{ fontSize: 11.5, color: "var(--text-3)" }}>可自动检测 · 占 26 分</span>
                </div>

                <div className="audit-doc-entry is-high">
                  <div className="audit-doc-title">
                    <span>1. 账号属地与出口 IP 错配、机房/共享 IP 或高频换城</span>
                    <span className="audit-w-pill w-high">高危诱因</span>
                  </div>
                  <div className="audit-doc-body">
                    Anthropic 严格执行支持国家与地区政策。若账号注册属地（如美区）与当前代理出口跨洲错配（如连澳洲/日本节点），或使用已知商业
                    VPN、云机房滥用段、共享代理池及对话中途频繁跳城市，极易触发自动风控。
                    <strong>建议长期锁死单一、稳定、与属地一致的原生静态住宅或干净 ISP 节点。</strong>
                  </div>
                </div>

                <div className="audit-doc-entry is-high">
                  <div className="audit-doc-title">
                    <span>2. 防止代理断连瞬间裸奔回传（Cookie 403）</span>
                    <span className="audit-w-pill w-high">官方红线</span>
                  </div>
                  <div className="audit-doc-body">
                    Clash 断开或切换节点瞬间，后台残留的 Claude
                    进程发送退出清理请求可能直接暴露本地真实网络特征。切节点或重启代理前建议先开启「防复活盯防」，并保持运行中自动 4 层热熔断开启。
                  </div>
                </div>
              </section>

              <section
                id="doc-sec-payment"
                className={`audit-doc-section ${guideFlashSection === "doc-sec-payment" ? "is-flash" : ""}`}
              >
                <div
                  style={{
                    display: "flex",
                    alignItems: "baseline",
                    justifyContent: "space-between",
                    gap: 8,
                  }}
                >
                  <span style={{ fontSize: 13.5, fontWeight: 500, color: "var(--text-strong)" }}>
                    二、支付方式与卡源隔离
                  </span>
                  <span className="audit-manual-tag">卡源无法自动检测</span>
                </div>

                <div className="audit-doc-entry is-high">
                  <div className="audit-doc-title">
                    <span>1. 虚拟 U 卡、共享代充与封号卡连坐</span>
                    <span className="audit-manual-tag">无法自动检测</span>
                  </div>
                  <div className="audit-doc-body">
                    <ul className="audit-doc-bullets">
                      <li>
                        <strong>切勿复用封号卡：</strong>
                        曾给已封禁账号付过款的银行卡或虚拟 U 卡，绑到新号上极易秒触发审核甚至直接连坐封号。
                      </li>
                      <li>
                        <strong>警惕共享代充与高危 U 卡段：</strong>
                        低价代充常拿同一张卡给几十个号付款，或虚拟卡 BIN 段被大面积滥用，同卡/同渠道只要有账号违规，其他正常号也容易被批量波及。
                      </li>
                    </ul>
                  </div>
                </div>

                <div className="audit-doc-entry is-mid">
                  <div className="audit-doc-title">
                    <span>2. 升级 Max 或换卡时的「四码一致」建议</span>
                    <span className="audit-manual-tag">无法自动检测</span>
                  </div>
                  <div className="audit-doc-body">
                    升级高阶套餐或更换支付方式时较容易抽检触发实名核验。尽量保证
                    <strong>发卡行国家、账单区、代理出口 IP 与实名证件签发地</strong>
                    一致，有助于降低触发二次复审的概率。
                  </div>
                </div>
              </section>

              <section
                id="doc-sec-multi"
                className={`audit-doc-section ${guideFlashSection === "doc-sec-multi" ? "is-flash" : ""}`}
              >
                <div
                  style={{
                    display: "flex",
                    alignItems: "baseline",
                    justifyContent: "space-between",
                    gap: 8,
                  }}
                >
                  <span style={{ fontSize: 13.5, fontWeight: 500, color: "var(--text-strong)" }}>
                    三、多号连坐、额度接替与反代红线
                  </span>
                  <span style={{ fontSize: 11.5, color: "var(--text-3)" }}>重点加重 · 占 42 分</span>
                </div>

                <div className="audit-doc-entry is-high">
                  <div className="audit-doc-title">
                    <span>1. 多号同机混登、旧封号残留与换号四步清理</span>
                    <span className="audit-w-pill w-high">高危连坐</span>
                  </div>
                  <div className="audit-doc-body">
                    同机 CLI 与桌面端混登不同账号、或未清理旧封号目录与设备指纹（machineID/userID），容易牵连新号。换号建议按序：①
                    开防复活盯防强杀进程 → ② 备份清理桌面端与 CLI 残留 → ③ 核对设备指纹与浏览器独立配置档 → ④
                    使用独立干净节点与未关联支付方式。
                  </div>
                </div>

                <div className="audit-doc-entry is-high">
                  <div className="audit-doc-title">
                    <span>2. 多号额度用尽后高频接替使用</span>
                    <span className="audit-w-pill w-high">高危诱因</span>
                  </div>
                  <div className="audit-doc-body">
                    同一台设备、同一出口 IP 在单个账号 5h / 7d 额度耗尽或软锁后，立即切换另一账号接力高强度使用，极易被识别为多号绕过限额或共享池行为，引发同机账号连锁风控。
                  </div>
                </div>

                <div className="audit-doc-entry is-high">
                  <div className="audit-doc-title">
                    <span>3. 消费级订阅接入第三方共享反代</span>
                    <span className="audit-w-pill w-high">官方红线</span>
                  </div>
                  <div className="audit-doc-body">
                    个人 Pro / Max 订阅若通过 <code>ANTHROPIC_BASE_URL</code>{" "}
                    走第三方共享反代中转池，会与大量陌生账号混用出口与请求特征，极易引发批量连坐。强烈建议消费级账号直连官方原生端点。
                  </div>
                </div>

                <div className="audit-doc-entry is-mid">
                  <div className="audit-doc-title">
                    <span>4. 账号来源（自建 vs 买号/合租）与跨设备同国</span>
                    <span className="audit-manual-tag">无法自动检测</span>
                  </div>
                  <div className="audit-doc-body">
                    优先自建一手号，避开合租/拼车/批量成品号；手机 App、平板与电脑同时在线时保持同一国家出口，避免短时间跨洲漂移。
                  </div>
                </div>
              </section>

              <section
                id="doc-sec-window"
                className={`audit-doc-section ${guideFlashSection === "doc-sec-window" ? "is-flash" : ""}`}
              >
                <div
                  style={{
                    display: "flex",
                    alignItems: "baseline",
                    justifyContent: "space-between",
                    gap: 8,
                  }}
                >
                  <span style={{ fontSize: 13.5, fontWeight: 500, color: "var(--text-strong)" }}>
                    四、高敏观察窗与使用节律
                  </span>
                  <span style={{ fontSize: 11.5, color: "var(--text-3)" }}>含支付 24h 复审</span>
                </div>

                <div className="audit-doc-entry is-mid">
                  <div className="audit-doc-title">
                    <span>1. 守好 3 个高敏脆弱观察窗</span>
                    <span className="audit-w-pill w-mid">经验预警</span>
                  </div>
                  <div className="audit-doc-body">
                    <strong>新号注册不满 7 天</strong>、<strong>绑卡或升级套餐后 24 小时</strong>
                    、以及<strong>刚通过 KYC 或解封后的前 72 小时</strong>
                    ，风控容错率明显偏低。此期间倾向于锁死单一稳定节点并保持低频人工对话，避免大幅波动。
                  </div>
                </div>

                <div className="audit-doc-entry is-high">
                  <div className="audit-doc-title">
                    <span>2. 自动化脚本机刷、429 限流与使用合规</span>
                    <span className="audit-w-pill w-high">官方红线</span>
                  </div>
                  <div className="audit-doc-body">
                    24×7 无人值守定时脚本、失控的子代理循环或持续压线高频触发 429
                    限流，容易被识别为非人工自动化滥用；同时避免高频触发内容安全审查、越狱提示词或外借账号。{" "}
                    <span className="audit-manual-tag" style={{ marginLeft: 4 }}>
                      对话内容无法自动检测
                    </span>
                  </div>
                </div>
              </section>

              <section
                id="doc-sec-cloud"
                className={`audit-doc-section ${guideFlashSection === "doc-sec-cloud" ? "is-flash" : ""}`}
              >
                <div
                  style={{
                    display: "flex",
                    alignItems: "baseline",
                    justifyContent: "space-between",
                    gap: 8,
                  }}
                >
                  <span style={{ fontSize: 13.5, fontWeight: 500, color: "var(--text-strong)" }}>
                    五、云端状态、403 报错与数据边界速查
                  </span>
                  <span style={{ fontSize: 11.5, color: "var(--text-3)" }}>看懂信号不误判</span>
                </div>

                <div className="audit-doc-entry is-info">
                  <div className="audit-doc-title">
                    <span>1. 读懂 3 个云端官方风控状态</span>
                  </div>
                  <div className="audit-doc-body">
                    <ul className="audit-doc-bullets">
                      <li>
                        <strong>Portal 风控门户（风险极高）：</strong>
                        代表账号已被风控主动挂起要求申诉；触发后切勿未清理环境就同机切备用号。
                      </li>
                      <li>
                        <strong>官方静默标（后台观察）：</strong>
                        还能正常对话，但后台已被贴上观察标记，常与跨区漂移、高频 429
                        或计费异常相关，需格外稳健使用。
                      </li>
                      <li>
                        <strong>Persona 实名 KYC（抗风控护城河）：</strong>
                        敏感区或付费抽检触发的证件核验；通过并平稳度过 72
                        小时后，抗误杀能力显著高于未验证账号。
                      </li>
                    </ul>
                  </div>
                </div>

                <div className="audit-doc-entry is-info">
                  <div className="audit-doc-title">
                    <span>2. 别把普通 403 当封号（4 类速辨）</span>
                  </div>
                  <div className="audit-doc-body">
                    <strong>CF 入口盾 403</strong> 是节点 IP 弹盾（换干净同区节点即可，非封号）；
                    <strong>背景 OAuth 403</strong> 是套餐权限边界（无害，工具已自动降噪）；
                    <strong>退出回传 Cookie 403</strong> 是断连漏 IP 前兆；只有命中{" "}
                    <strong>account_banned</strong> 才是官方实锤封号。
                  </div>
                </div>

                <div className="audit-doc-entry is-info">
                  <div className="audit-doc-title">
                    <span>3. 工具能查什么 / 不能查什么</span>
                  </div>
                  <div className="audit-doc-body">
                    可自动获取：<strong>出口 IP/质量/地区</strong>（本地）、<strong>账户属地</strong>
                    （输 sk）、<strong>商户渠道</strong>（Stripe/Apple/Google）；受支付与隐私隔离保护，
                    <strong>银行卡/U 卡发卡国、账号来源、手机端出口与对话正文绝不由软件读取</strong>
                    ，标有「无法自动检测」的项需由你自行核对。
                  </div>
                </div>
              </section>

              {/* 底部默认折叠的 100 分权重表（同步最新 6 项可测权重 = 100 分） */}
              <section className="audit-doc-section" style={{ paddingBottom: 6 }}>
                <button
                  type="button"
                  data-testid="btn-toggle-weight-table"
                  className="audit-weight-btn"
                  onClick={() => setWeightTableOpen((v) => !v)}
                >
                  <span>查看 100/110 分制评分权重明细（6 项基础 100 分 + 实名/过 Portal +10 分）</span>
                  <span style={{ color: "var(--text-3)", fontSize: 12 }}>
                    {weightTableOpen ? "收起 ▴" : "展开 ▾"}
                  </span>
                </button>
                {weightTableOpen && (
                  <div className="audit-weight-table tabular" data-testid="weight-table-box">
                    <div className="audit-weight-row">
                      <span>出口属地与 IP 质量/漂移（跨洲 -20 / 滥用 -16 / 共享 -10 / 机房 -4 / 漂移 -6）</span>
                      <span className="audit-w-pill w-high">占 26 分</span>
                    </div>
                    <div className="audit-weight-row">
                      <span>多号连坐与额度用尽接替（封号残留封顶 ≤55 / 混登或接替 -16）</span>
                      <span className="audit-w-pill w-high">占 24 分</span>
                    </div>
                    <div className="audit-weight-row">
                      <span>官方 API 端点防反代（非官反代硬封顶 ≤60）</span>
                      <span className="audit-w-pill w-high">占 18 分</span>
                    </div>
                    <div className="audit-weight-row">
                      <span>云端本体状态与风控标（封号 ≤15 · Portal 挂起 ≤35 · 严重限制 ≤50 · KYC 过期 ≤55）</span>
                      <span className="audit-w-pill w-high">占 16 分</span>
                    </div>
                    <div className="audit-weight-row">
                      <span>人机节律与断连防漏（机刷 / 高频 429 / Cookie 403）</span>
                      <span className="audit-w-pill w-mid">占 10 分</span>
                    </div>
                    <div className="audit-weight-row">
                      <span>高敏观察窗（新号 / 支付 24h / 过 KYC 72h）与隐私降噪</span>
                      <span className="audit-w-pill w-low">占 6 分</span>
                    </div>
                    <div className="audit-weight-row">
                      <span>Persona 实名 / 过 Portal 护城河（过验即解锁上限 110；免 KYC 上限 100）</span>
                      <span className="audit-w-pill w-ok">上限 +10 分</span>
                    </div>
                    <div className="audit-weight-row">
                      <span>未完成 sk 云端核验（存在云端盲区诚实封顶）</span>
                      <span className="audit-w-pill w-low">封顶 76 分</span>
                    </div>
                    <div className="audit-weight-row">
                      <span>U 卡/黑卡卡源 · 账号来源 · 手机/跨设备出口 · 对话内容合规</span>
                      <span className="audit-w-pill w-low">无法自动检测</span>
                    </div>
                  </div>
                )}
              </section>

              <div
                style={{
                  fontSize: 11,
                  color: "var(--text-3)",
                  lineHeight: 1.55,
                  padding: "4px 2px",
                }}
              >
                免责与客观声明：本工具的「安全评分」是基于公开政策、本机实测特征与社区高频样本构建的
                <strong>启发式防御参考分</strong>
                ，绝不等同于 Anthropic 内部黑盒风控分；高分不承诺永不封号，低分仅代表存在较多已知可优化隐患。
              </div>
              </div>
            </ThinScrollArea>
          </div>
        </div>
      )}
    </section>
  );
}

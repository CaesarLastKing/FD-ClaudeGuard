import type {
  AccountAuditReport,
  AppConfig,
  AppConfigPatch,
  AppUpdateInfo,
  AuditSubTab,
  BackupInfo,
  DeepAuditProgress,
  GuardSnapshot,
  NavTab,
  NodeReport,
  PreflightReport,
  RiskModalState,
  RollbackOverview,
  SettingsModalTab,
  StartupAuditReport,
  ToastAction,
  ToastMessage,
} from "@/types/guard";

export interface CleanModalState {
  open: boolean;
  sourceLabel?: string;
  onCompleted?: (info: BackupInfo, selectedCategories: string[]) => void | Promise<void>;
}

export interface GuardStore {
  config: AppConfig;
  configLoaded: boolean;
  snapshot: GuardSnapshot;
  preflight: PreflightReport;
  startupAudit: StartupAuditReport;
  nodeReport: NodeReport;
  deepAudit: DeepAuditProgress;
  supportModalOpen: boolean;
  settingsModalOpen: boolean;
  settingsModalTab: SettingsModalTab;
  networkRescueAlert: boolean;
  rollbackOverview: RollbackOverview | null;
  checking: boolean;
  fixing: boolean;
  fixingItemId: string | null;
  launching: boolean;
  exitingClaude: boolean;
  releasingKillswitch: boolean;
  switchingNodeName: string | null;
  retestingCurrentNode: boolean;
  verifyingAgyNode: boolean;
  activeTab: NavTab;
  auditSubTab: AuditSubTab;
  nodesSubTab: "quality" | "traffic";
  nodesQualityFilter: "usable" | "fixed" | "same" | "quarantine";
  accountAudit: AccountAuditReport | null;
  accountAuditLoading: boolean;
  accountAuditError: string | null;
  selectedCheckId: string;
  playbookOpen: boolean;
  playbookFocusId: string | null;
  playbookFocusSeq: number;
  ackedLogIds: string[];
  ackedFlowIds: string[];
  toasts: ToastMessage[];
  riskModal: RiskModalState | null;
  cleanModal: CleanModalState | null;
  updateInfo: AppUpdateInfo | null;
  updateInfoFromLive: boolean;
  updateChecking: boolean;
  updateInstalling: boolean;
  updateProgress: {
    stage: string;
    downloadedBytes: number;
    totalBytes?: number | null;
    percent?: number | null;
  } | null;
  updateError: string | null;
  initialized: boolean;

  bootstrap: () => Promise<void>;
  refreshPreflight: (silent?: boolean) => Promise<void>;
  fixPreflightItem: (itemId: string) => Promise<void>;
  oneClickFixAll: () => Promise<void>;
  safeLaunchClaude: () => Promise<void>;
  safeExitClaude: () => Promise<void>;
  releaseKillswitch: () => Promise<boolean>;
  refreshNodes: (force?: boolean) => Promise<boolean>;
  retestCurrentLockedNode: () => Promise<boolean>;
  verifyAgyForCurrentNode: (force?: boolean, silent?: boolean) => Promise<boolean>;
  startDeepNodeAudit: (
    forceAll?: boolean,
    targetNode?: string,
    targetNodes?: string[]
  ) => Promise<void>;
  cancelDeepNodeAudit: () => Promise<void>;
  setDeepAuditFromEvent: (progress: DeepAuditProgress) => void;
  switchNode: (name: string, forceIgnoreRisk?: boolean) => Promise<void>;
  updateConfig: (patch: AppConfigPatch, toastLabel?: string) => Promise<boolean>;
  setActiveTab: (tab: NavTab) => void;
  setAuditSubTab: (sub: AuditSubTab) => void;
  setNodesSubTab: (sub: "quality" | "traffic") => void;
  setNodesQualityFilter: (filter: "usable" | "fixed" | "same" | "quarantine") => void;
  refreshStartupAudit: () => Promise<void>;
  setStartupAudit: (report: StartupAuditReport) => void;
  refreshAccountAudit: (silent?: boolean) => Promise<void>;
  setAccountAudit: (report: AccountAuditReport) => void;
  patchAccountQuota: (quota: AccountAuditReport["quota"]) => void;
  setSelectedCheckId: (id: string) => void;
  focusFirstUnhealthyCheck: () => void;
  setPlaybookOpen: (open: boolean) => void;
  openPlaybookFocus: (ruleId: string) => void;
  ackLogId: (id: string) => Promise<boolean>;
  ackLogIds: (ids: string[]) => Promise<boolean>;
  ackAllLogIds: (ids: string[], excludeCritical?: boolean) => Promise<boolean>;
  ackAllFlowIds: (ids: string[]) => Promise<boolean>;
  pushToast: (
    title: string,
    body: string,
    type?: ToastMessage["type"],
    options?: { badge?: string; action?: ToastAction; durationMs?: number }
  ) => void;
  dismissToast: (id: string) => void;
  openRiskModal: (modal: Omit<RiskModalState, "open" | "id">) => number;
  closeRiskModal: () => void;
  closeRiskModalIf: (id: number) => void;
  openCleanModal: (modal?: Omit<CleanModalState, "open">) => void;
  closeCleanModal: () => void;
  setSnapshot: (snap: GuardSnapshot) => void;
  setPreflightFromEvent: (report: PreflightReport) => void;
  setConfigFromEvent: (cfg: AppConfig) => void;
  setSupportModalOpen: (open: boolean) => void;
  openSettingsModal: (tab?: SettingsModalTab) => void;
  closeSettingsModal: () => void;
  toggleSettingsModal: () => void;
  setSettingsModalTab: (tab: SettingsModalTab) => void;
  setNetworkRescueAlert: (alert: boolean) => void;
  setRollbackOverview: (overview: RollbackOverview | null) => void;
  hydrateCachedUpdateInfo: () => Promise<AppUpdateInfo | null>;
  setUpdateInfo: (info: AppUpdateInfo | null) => void;
  checkForAppUpdate: (silent?: boolean) => Promise<AppUpdateInfo | null>;
  installAppUpdate: () => Promise<void>;
  setUpdateProgress: (
    progress: {
      stage: string;
      downloadedBytes: number;
      totalBytes?: number | null;
      percent?: number | null;
    } | null
  ) => void;
}

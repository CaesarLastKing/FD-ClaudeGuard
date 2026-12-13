import type { ReleaseItem, ReleasesManifest } from "./types.ts";

/** 发布信息状态模式 */
export type ReleaseSourceMode = "loading" | "live" | "fallback";

/** 未取得线上发布证据时的统一占位文案 */
export const UNVERIFIED_RELEASE_META_TEXT = "见官方发布页";

/** 双源拉取默认总预算（毫秒，对齐边缘 Worker 上游探测预算） */
export const DEFAULT_TOTAL_TIMEOUT_MS = 10000;

/** 主源默认子超时上限（毫秒），避免单源挂死耗尽总预算且不早于 Worker 回源超时 */
export const DEFAULT_PRIMARY_TIMEOUT_MS = 6500;

/** 安全安装包文件名白名单正则（严防反引号/引号/分号等剪贴板 PowerShell 命令注入） */
export const SAFE_INSTALLER_FILENAME_RE = /^[A-Za-z0-9._ -]+-setup\.exe$/;

/** 默认官方 GitHub Releases 根地址（用于兜底校验下载直链前缀） */
const DEFAULT_OFFICIAL_RELEASES_URL = "https://github.com/CaesarLastKing/FD-ClaudeGuard/releases";

/** 双源拉取入参 */
export interface FetchReleasesOptions {
  releasesApiPath: string;
  githubApiReleasesUrl: string;
  githubReleasesUrl: string;
  fetchImpl?: typeof fetch;
  totalTimeoutMs?: number;
  primaryTimeoutMs?: number;
  now?: () => number;
}

/** 双源拉取结果 */
export interface FetchReleasesResult {
  sourceMode: "live" | "fallback";
  latest: ReleaseItem | null;
  history: ReleaseItem[];
  usedSource: "primary" | "github" | "none";
}

/** 下载区与首屏 CTA 展示模型 */
export interface DownloadCtaModel {
  sourceMode: ReleaseSourceMode;
  isDirectDownload: boolean;
  href: string;
  directDownloadFilename: string | null;
  versionPillText: string;
  heroBadgeText: string;
  heroPrimaryLabel: string;
  cardPrimaryLabel: string;
  displayFilename: string;
  versionDisplayText: string;
  sizeText: string;
  dateText: string;
  sha256Text: string;
  canCopySha256: boolean;
  verifyCommand: string;
  canCopyVerifyCommand: boolean;
  downloadSubNote: string;
}

/**
 * 格式化安装包体积；未证实态或未知体积统一展示“见官方发布页”
 */
export function formatReleaseSize(sizeBytes: number, sourceMode: ReleaseSourceMode = "live"): string {
  if (sourceMode !== "live" || !Number.isFinite(sizeBytes) || sizeBytes <= 0) {
    return UNVERIFIED_RELEASE_META_TEXT;
  }
  const mb = sizeBytes / (1024 * 1024);
  return mb >= 1 ? `${mb.toFixed(2)} MB` : `${Math.max(1, Math.round(sizeBytes / 1024))} KB`;
}

/**
 * 格式化发布日期；未证实态或空值统一展示“见官方发布页”
 */
export function formatReleaseDate(isoOrDate: string, sourceMode: ReleaseSourceMode = "live"): string {
  const trimmed = typeof isoOrDate === "string" ? isoOrDate.trim() : "";
  if (sourceMode !== "live" || !trimmed) {
    return UNVERIFIED_RELEASE_META_TEXT;
  }
  return trimmed.slice(0, 10);
}

/**
 * 格式化 SHA-256 指纹；未证实态或缺失 digest 统一展示“见官方发布页”
 */
export function formatReleaseSha256(sha256: string, sourceMode: ReleaseSourceMode = "live"): string {
  const trimmed = typeof sha256 === "string" ? sha256.trim() : "";
  if (sourceMode !== "live" || !trimmed) {
    return UNVERIFIED_RELEASE_META_TEXT;
  }
  return trimmed;
}

function isNonEmptyHttpsUrl(value: unknown): value is string {
  return typeof value === "string" && value.trim().startsWith("https://");
}

/**
 * 校验下载直链必须严格命中官方 GitHub Release 下载前缀（`<githubReleasesUrl>/download/<tag>/<file>`），
 * 使用 WHATWG URL 归一化并严格拦截路径穿越（.. / \ / %2e / %2f / %5c）、端口/凭据/query/hash 注入及非 `-setup.exe` 后缀绕过
 */
export function isOfficialReleaseDownloadUrl(
  url: unknown,
  githubReleasesUrl: string = DEFAULT_OFFICIAL_RELEASES_URL
): url is string {
  if (!isNonEmptyHttpsUrl(url)) return false;
  const trimmed = url.trim();
  if (trimmed.includes("..") || trimmed.includes("\\") || /%2e|%2f|%5c/i.test(trimmed)) {
    return false;
  }
  const base = (githubReleasesUrl || DEFAULT_OFFICIAL_RELEASES_URL).trim().replace(/\/+$/, "");
  if (base.includes("..") || base.includes("\\") || /%2e|%2f|%5c/i.test(base)) {
    return false;
  }
  try {
    const baseParsed = new URL(base);
    if (
      baseParsed.protocol !== "https:" ||
      baseParsed.hostname !== "github.com" ||
      baseParsed.port !== "" ||
      baseParsed.username !== "" ||
      baseParsed.password !== "" ||
      baseParsed.search !== "" ||
      baseParsed.hash !== ""
    ) {
      return false;
    }
    const basePath = baseParsed.pathname.replace(/\/+$/, "");
    if (!basePath || basePath === "/") return false;

    const parsed = new URL(trimmed);
    if (
      parsed.protocol !== "https:" ||
      parsed.hostname !== "github.com" ||
      parsed.port !== "" ||
      parsed.username !== "" ||
      parsed.password !== "" ||
      parsed.search !== "" ||
      parsed.hash !== ""
    ) {
      return false;
    }

    const requiredPathPrefix = `${basePath}/download/`;
    if (!parsed.pathname.startsWith(requiredPathPrefix)) return false;
    const relPath = parsed.pathname.slice(requiredPathPrefix.length);
    const segments = relPath.split("/");
    if (segments.length !== 2 || !segments[0] || !segments[1]) return false;
    if (segments[0] === "." || segments[0] === ".." || segments[1] === "." || segments[1] === "..") {
      return false;
    }

    const decodedFile = decodeURIComponent(segments[1]);
    if (decodedFile.includes("..") || decodedFile.includes("/") || decodedFile.includes("\\")) {
      return false;
    }
    return isSafeInstallerFilename(decodedFile);
  } catch {
    return false;
  }
}

/**
 * 校验安装包文件名严格符合安全白名单格式
 */
export function isSafeInstallerFilename(filename: unknown): filename is string {
  return typeof filename === "string" && SAFE_INSTALLER_FILENAME_RE.test(filename.trim());
}

function isValidReleaseItem(
  item: unknown,
  githubReleasesUrl: string = DEFAULT_OFFICIAL_RELEASES_URL
): item is ReleaseItem {
  if (!item || typeof item !== "object") return false;
  const rel = item as Partial<ReleaseItem>;
  return (
    typeof rel.version === "string" &&
    rel.version.trim().length > 0 &&
    isOfficialReleaseDownloadUrl(rel.url, githubReleasesUrl) &&
    isSafeInstallerFilename(rel.filename)
  );
}

/**
 * 解析 GitHub Releases API 列表，仅保留非草稿、非预发布且含 `-setup.exe` 安装包的条目
 */
export function parseGithubReleases(rawList: unknown[], githubReleasesUrl: string): ReleaseItem[] {
  const normalizedBaseUrl = githubReleasesUrl.replace(/\/+$/, "");
  const items: ReleaseItem[] = [];
  for (const entry of rawList) {
    if (!entry || typeof entry !== "object") continue;
    const rel = entry as Record<string, unknown>;
    if (rel.draft || rel.prerelease) continue;

    const assets = Array.isArray(rel.assets) ? rel.assets : [];
    const exe = assets.find((a) => {
      if (!a || typeof a !== "object") return false;
      const rec = a as Record<string, unknown>;
      return (
        isSafeInstallerFilename(rec.name) &&
        isOfficialReleaseDownloadUrl(rec.browser_download_url, normalizedBaseUrl)
      );
    }) as Record<string, unknown> | undefined;

    if (!exe || !isOfficialReleaseDownloadUrl(exe.browser_download_url, normalizedBaseUrl)) continue;
    const version = String(rel.tag_name || "").replace(/^v/i, "").trim();
    if (!version) continue;

    const digestRaw = typeof exe.digest === "string" ? exe.digest.trim() : "";
    const shaMatch = digestRaw.match(/^sha256:([a-fA-F0-9]{64})$/);

    items.push({
      version,
      publishedAt: String(rel.published_at || rel.created_at || ""),
      filename: String(exe.name),
      url: exe.browser_download_url,
      releasePageUrl: String(rel.html_url || `${normalizedBaseUrl}/tag/v${version}`),
      sizeBytes: Number(exe.size) || 0,
      sha256: shaMatch ? shaMatch[1].toUpperCase() : "",
      platform: "windows-x86_64",
      installerType: "NSIS",
      minOs: "Windows 10 / 11 (x64)",
    });
  }
  return items;
}

/**
 * 根据线上证实状态构建首屏徽标、下载按钮与元数据展示模型
 */
export function resolveDownloadCta(
  sourceMode: ReleaseSourceMode,
  latest: ReleaseItem | null,
  githubReleasesUrl: string
): DownloadCtaModel {
  const officialLatestPage = `${githubReleasesUrl.replace(/\/+$/, "")}/latest`;

  if (sourceMode === "live" && isValidReleaseItem(latest, githubReleasesUrl)) {
    const safeFilename = latest.filename.trim();
    const sha256Text = formatReleaseSha256(latest.sha256, "live");
    const hasRealSha256 = sha256Text !== UNVERIFIED_RELEASE_META_TEXT;
    return {
      sourceMode: "live",
      isDirectDownload: true,
      href: latest.url.trim(),
      directDownloadFilename: safeFilename,
      versionPillText: `v${latest.version}`,
      heroBadgeText: `现网最新版 v${latest.version} · GitHub 官方直链`,
      heroPrimaryLabel: `直接下载 Windows 安装包 (v${latest.version})`,
      cardPrimaryLabel: "直接下载",
      displayFilename: safeFilename,
      versionDisplayText: `v${latest.version}`,
      sizeText: formatReleaseSize(latest.sizeBytes, "live"),
      dateText: formatReleaseDate(latest.publishedAt, "live"),
      sha256Text,
      canCopySha256: hasRealSha256,
      verifyCommand: `Get-FileHash ".\\${safeFilename}" -Algorithm SHA256`,
      canCopyVerifyCommand: true,
      downloadSubNote: "直连 GitHub Releases 官方构建，本页静默直接下载，附带完整 SHA-256 指纹校验。",
    };
  }

  const effectiveMode: ReleaseSourceMode = sourceMode === "loading" ? "loading" : "fallback";
  return {
    sourceMode: effectiveMode,
    isDirectDownload: false,
    href: officialLatestPage,
    directDownloadFilename: null,
    versionPillText: effectiveMode === "loading" ? "同步发布信息" : "官方发布页",
    heroBadgeText:
      effectiveMode === "loading"
        ? "正在同步官方最新发布信息…"
        : "前往 GitHub Releases 获取官方最新版",
    heroPrimaryLabel: "前往 GitHub Releases 获取最新版",
    cardPrimaryLabel: "前往 GitHub 官方发布页",
    displayFilename: "Windows x64 安装包（以官方发布页最新文件名为准）",
    versionDisplayText: UNVERIFIED_RELEASE_META_TEXT,
    sizeText: UNVERIFIED_RELEASE_META_TEXT,
    dateText: UNVERIFIED_RELEASE_META_TEXT,
    sha256Text: UNVERIFIED_RELEASE_META_TEXT,
    canCopySha256: false,
    verifyCommand: 'Get-FileHash ".\\<官方发布页实际安装包文件名>" -Algorithm SHA256',
    canCopyVerifyCommand: false,
    downloadSubNote:
      effectiveMode === "loading"
        ? "正在向官方发布源核验最新版本与直链元数据，亦可直接前往 GitHub Releases 官方发布页获取。"
        : "暂未取得线上直链元数据，请前往 GitHub Releases 官方发布页获取最新版安装包与 SHA-256 指纹。",
  };
}

async function fetchJsonWithTimeout(
  url: string,
  headers: Record<string, string>,
  timeoutMs: number,
  fetchImpl: typeof fetch
): Promise<{ ok: true; data: unknown } | { ok: false }> {
  if (timeoutMs <= 0) return { ok: false };
  const controller = new AbortController();
  const timer = globalThis.setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetchImpl(url, {
      method: "GET",
      headers,
      signal: controller.signal,
    });
    const contentType = (res.headers.get("content-type") || "").toLowerCase();
    if (!res.ok || !contentType.includes("application/json")) {
      return { ok: false };
    }
    const data = (await res.json()) as unknown;
    return { ok: true, data };
  } catch {
    // 单源网络错误、超时、非 200 或 JSON 解析异常独立收敛，允许回退到下一来源
    return { ok: false };
  } finally {
    globalThis.clearTimeout(timer);
  }
}

/**
 * 双源独立容错拉取已证实发布元数据：
 * 1) 优先请求同源边缘缓存接口（子超时上限避免吃光总预算）
 * 2) 主源任意异常且剩余预算 > 0 时，自动回退 GitHub Releases API
 * 3) 双源均失败时进入 fallback 态，绝不产出未证实直链
 */
export async function fetchVerifiedReleases(options: FetchReleasesOptions): Promise<FetchReleasesResult> {
  const fetchImpl = options.fetchImpl ?? globalThis.fetch;
  const totalTimeoutMs = options.totalTimeoutMs ?? DEFAULT_TOTAL_TIMEOUT_MS;
  const primaryTimeoutMs = options.primaryTimeoutMs ?? DEFAULT_PRIMARY_TIMEOUT_MS;
  const now = options.now ?? (() => Date.now());
  const deadline = now() + totalTimeoutMs;

  const primaryBudget = Math.min(primaryTimeoutMs, Math.max(0, deadline - now()));
  const primaryRes = await fetchJsonWithTimeout(options.releasesApiPath, {}, primaryBudget, fetchImpl);
  if (primaryRes.ok && primaryRes.data && typeof primaryRes.data === "object") {
    const manifest = primaryRes.data as Partial<ReleasesManifest>;
    if (isValidReleaseItem(manifest.latest, options.githubReleasesUrl)) {
      const history = Array.isArray(manifest.history)
        ? manifest.history.filter((item) => isValidReleaseItem(item, options.githubReleasesUrl))
        : [manifest.latest];
      return {
        sourceMode: "live",
        latest: manifest.latest,
        history: history.length > 0 ? history : [manifest.latest],
        usedSource: "primary",
      };
    }
  }

  const remainingBudget = Math.max(0, deadline - now());
  const githubRes = await fetchJsonWithTimeout(
    options.githubApiReleasesUrl,
    { Accept: "application/vnd.github+json" },
    remainingBudget,
    fetchImpl
  );
  if (githubRes.ok && Array.isArray(githubRes.data)) {
    const history = parseGithubReleases(githubRes.data, options.githubReleasesUrl);
    if (history.length > 0) {
      return {
        sourceMode: "live",
        latest: history[0],
        history,
        usedSource: "github",
      };
    }
  }

  return {
    sourceMode: "fallback",
    latest: null,
    history: [],
    usedSource: "none",
  };
}

/**
 * FD Claude Guard 官网边缘 Worker（Cloudflare Workers + Static Assets）
 *
 * 职责：
 * 1. /api/releases：优先从 GitHub Releases API 拉取最新版本、SHA-256 与历史安装包清单，
 *    并在 Cloudflare 边缘缓存 10 分钟；
 * 2. 当 GitHub REST API 因 Cloudflare 共享出口 IP 触发 403/429 匿名限流或上游故障时，
 *    自动免限流回退至 GitHub Releases CDN 静态直链 `latest.json`（结合 HEAD 大小探测与 24h stale 缓存合并），
 *    彻底消除官网下载按钮 502；
 * 3. 其余全部路径：交由 Cloudflare Static Assets 免费托管静态页面。
 */

const GITHUB_REPO = "CaesarLastKing/FD-ClaudeGuard";
const GITHUB_API_URL = `https://api.github.com/repos/${GITHUB_REPO}/releases?per_page=10`;
const GITHUB_LATEST_JSON_URL = `https://github.com/${GITHUB_REPO}/releases/latest/download/latest.json`;
const TRUSTED_DOWNLOAD_PREFIX = `https://github.com/${GITHUB_REPO}/releases/download/`;
const SAFE_INSTALLER_FILENAME_RE = /^[A-Za-z0-9._ -]+-setup\.exe$/i;

const CACHE_TTL_SECONDS = 600;
const FALLBACK_CACHE_TTL_SECONDS = 300;
const STALE_CACHE_TTL_SECONDS = 86400;
const PRIMARY_CACHE_KEY_URL = "https://rookiebird.org/api/releases?schema=v2";
const STALE_CACHE_KEY_URL = "https://rookiebird.org/api/releases?schema=v2&stale=1";

/**
 * 提取 GitHub Release 资产原生的 SHA-256 摘要
 */
export function extractSha256(digest) {
  if (typeof digest !== "string") return "";
  const matched = digest.trim().match(/^sha256:([a-fA-F0-9]{64})$/);
  return matched ? matched[1].toUpperCase() : "";
}

const TRUSTED_DOWNLOAD_PATH_PREFIX = `/${GITHUB_REPO}/releases/download/`;
const TRUSTED_RELEASE_PAGE_PREFIX = `https://github.com/${GITHUB_REPO}/releases/`;
const SAFE_SEMVER_RE = /^\d+(?:\.\d+){1,3}(?:-[0-9A-Za-z.-]+)?$/;

/**
 * 校验安装包直链必须来自官方仓库的 Releases 下载前缀且为 NSIS 安装包
 * 严格防路径穿越（.. / %2e / 反斜杠）与 query/hash/userinfo/port 注入
 */
export function isTrustedReleaseDownloadUrl(url) {
  if (typeof url !== "string") return false;
  const trimmed = url.trim();
  if (!trimmed.startsWith(TRUSTED_DOWNLOAD_PREFIX)) return false;
  if (trimmed.includes("..") || trimmed.includes("\\") || /%2e|%2f|%5c/i.test(trimmed)) {
    return false;
  }
  try {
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
    if (!parsed.pathname.startsWith(TRUSTED_DOWNLOAD_PATH_PREFIX)) return false;
    const relPath = parsed.pathname.slice(TRUSTED_DOWNLOAD_PATH_PREFIX.length);
    const segments = relPath.split("/");
    if (segments.length !== 2 || !segments[0] || !segments[1]) return false;
    if (segments[0] === "." || segments[0] === ".." || segments[1] === "." || segments[1] === "..") {
      return false;
    }
    return SAFE_INSTALLER_FILENAME_RE.test(decodeURIComponent(segments[1]));
  } catch {
    return false;
  }
}

/**
 * 归一化 GitHub Releases REST API 返回列表
 */
export function normalizeReleases(rawList) {
  const items = [];
  for (const rel of rawList) {
    if (!rel || rel.draft || rel.prerelease) continue;
    const assets = Array.isArray(rel.assets) ? rel.assets : [];
    const exeAsset = assets.find(
      (a) => a && typeof a.name === "string" && SAFE_INSTALLER_FILENAME_RE.test(a.name)
    );
    if (!exeAsset || !exeAsset.browser_download_url) continue;
    if (!isTrustedReleaseDownloadUrl(exeAsset.browser_download_url)) continue;

    const version = String(rel.tag_name || "").replace(/^v/i, "").trim();
    if (!SAFE_SEMVER_RE.test(version)) continue;

    const fallbackPageUrl = `https://github.com/${GITHUB_REPO}/releases/tag/v${version}`;
    const rawHtmlUrl = typeof rel.html_url === "string" ? rel.html_url.trim() : "";
    const releasePageUrl =
      rawHtmlUrl.startsWith(TRUSTED_RELEASE_PAGE_PREFIX) && !rawHtmlUrl.includes("..")
        ? rawHtmlUrl
        : fallbackPageUrl;

    items.push({
      version,
      publishedAt: String(rel.published_at || rel.created_at || ""),
      filename: String(exeAsset.name),
      url: String(exeAsset.browser_download_url),
      releasePageUrl,
      sizeBytes: Number(exeAsset.size) || 0,
      sha256: extractSha256(exeAsset.digest),
      platform: "windows-x86_64",
      installerType: "NSIS",
      minOs: "Windows 10 / 11 (x64)",
    });
  }
  return items;
}

/**
 * 将 Tauri 签名更新清单 latest.json 转换为与 /api/releases 100% 兼容的 ReleaseItem
 */
export function normalizeLatestJsonFallback(latestJson, options = {}) {
  if (!latestJson || typeof latestJson !== "object") return null;

  const version = String(latestJson.version || "").replace(/^v/i, "").trim();
  if (!SAFE_SEMVER_RE.test(version)) return null;

  const winPlatform = latestJson.platforms && latestJson.platforms["windows-x86_64"];
  const rawUrl = winPlatform && typeof winPlatform.url === "string" ? winPlatform.url.trim() : "";
  if (!isTrustedReleaseDownloadUrl(rawUrl)) return null;

  let filename = `FD.Claude.Guard_${version}_x64-setup.exe`;
  try {
    const seg = new URL(rawUrl).pathname.split("/").pop() || "";
    const decoded = decodeURIComponent(seg).trim();
    if (decoded && decoded.toLowerCase().endsWith("-setup.exe")) {
      filename = decoded;
    }
  } catch {
    // 保留默认文件名
  }

  const staleHistory = Array.isArray(options.staleHistory) ? options.staleHistory : [];
  const matchedStale = staleHistory.find((item) => item && item.version === version);
  const probedSize = Number(options.sizeBytes) || 0;
  const sizeBytes = probedSize > 0 ? probedSize : Number(matchedStale?.sizeBytes) || 0;
  const sha256 = typeof matchedStale?.sha256 === "string" ? matchedStale.sha256 : "";

  const latestItem = {
    version,
    publishedAt: String(latestJson.pub_date || matchedStale?.publishedAt || ""),
    filename,
    url: rawUrl,
    releasePageUrl: `https://github.com/${GITHUB_REPO}/releases/tag/v${version}`,
    sizeBytes,
    sha256,
    platform: "windows-x86_64",
    installerType: "NSIS",
    minOs: "Windows 10 / 11 (x64)",
  };

  const mergedHistory = [latestItem];
  for (const oldItem of staleHistory) {
    if (oldItem && oldItem.version && oldItem.version !== version) {
      mergedHistory.push(oldItem);
    }
  }

  return {
    latest: latestItem,
    history: mergedHistory.slice(0, 10),
  };
}

/**
 * 带超时保护的 fetch 封装，防止上游慢响应拖垮 Worker
 */
async function fetchWithTimeout(fetchFn, url, init = {}, timeoutMs = 5000) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    return await fetchFn(url, { ...init, signal: controller.signal });
  } finally {
    clearTimeout(timer);
  }
}

/**
 * 轻量 HEAD 探测安装包字节数（失败时静默返回 0，不阻断降级响应）
 */
async function probeInstallerSizeBytes(fetchFn, downloadUrl) {
  try {
    const res = await fetchWithTimeout(
      fetchFn,
      downloadUrl,
      {
        method: "HEAD",
        redirect: "follow",
        headers: { "User-Agent": "fd-claude-guard-site/1.1" },
      },
      2500
    );
    if (!res.ok) return 0;
    const len = Number(res.headers.get("content-length") || "0");
    return Number.isFinite(len) && len > 0 ? len : 0;
  } catch {
    return 0;
  }
}

/**
 * 构建带标准安全与缓存头的 JSON 响应
 */
function buildJsonResponse(payload, status, cacheSeconds, extraHeaders = {}) {
  const cacheControl =
    cacheSeconds > 0
      ? `public, max-age=${cacheSeconds}, s-maxage=${cacheSeconds}`
      : "no-store";
  return new Response(JSON.stringify(payload), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": cacheControl,
      "X-Content-Type-Options": "nosniff",
      ...extraHeaders,
    },
  });
}

/**
 * /api/releases 核心处理函数（支持依赖注入便于单测）
 */
export async function handleReleasesApi(request, env, ctx, deps = {}) {
  const fetchFn = deps.fetch || fetch;
  const cache = deps.cache !== undefined ? deps.cache : typeof caches !== "undefined" ? caches.default : null;
  const primaryKey = new Request(PRIMARY_CACHE_KEY_URL, { method: "GET" });
  const staleKey = new Request(STALE_CACHE_KEY_URL, { method: "GET" });

  if (cache) {
    const cached = await cache.match(primaryKey);
    if (cached) {
      return cached;
    }
  }

  // 读取冷备缓存（用于限流降级时复用 SHA-256 / 历史列表，或作为最终保底）
  let stalePayload = null;
  if (cache) {
    try {
      const staleRes = await cache.match(staleKey);
      if (staleRes && staleRes.ok) {
        stalePayload = await staleRes.json();
      }
    } catch {
      stalePayload = null;
    }
  }

  // 一级上游：GitHub Releases REST API（支持可选 GITHUB_TOKEN 提升限额）
  const ghHeaders = {
    "User-Agent": "fd-claude-guard-site/1.1",
    Accept: "application/vnd.github+json",
    "X-GitHub-Api-Version": "2022-11-28",
  };
  if (env && typeof env.GITHUB_TOKEN === "string" && env.GITHUB_TOKEN.trim()) {
    ghHeaders.Authorization = `Bearer ${env.GITHUB_TOKEN.trim()}`;
  }

  let primaryError = "";
  try {
    const ghRes = await fetchWithTimeout(fetchFn, GITHUB_API_URL, { headers: ghHeaders }, 5000);
    if (ghRes.ok) {
      const rawList = await ghRes.json();
      const history = normalizeReleases(Array.isArray(rawList) ? rawList : []);
      if (history.length > 0) {
        const payload = {
          schemaVersion: 1,
          source: "github-releases",
          updatedAt: new Date().toISOString(),
          latest: history[0],
          history,
        };
        const response = buildJsonResponse(payload, 200, CACHE_TTL_SECONDS, {
          "X-Release-Source": "github-releases",
        });
        if (cache && ctx && typeof ctx.waitUntil === "function") {
          const staleResp = buildJsonResponse(payload, 200, STALE_CACHE_TTL_SECONDS, {
            "X-Release-Source": "github-releases-stale",
          });
          ctx.waitUntil(
            Promise.all([cache.put(primaryKey, response.clone()), cache.put(staleKey, staleResp)])
          );
        }
        return response;
      }
      primaryError = "GitHub Releases 列表为空";
    } else {
      primaryError = `GitHub API HTTP ${ghRes.status}`;
    }
  } catch (err) {
    primaryError = `GitHub API 请求异常: ${err instanceof Error ? err.message : String(err)}`;
  }

  // 二级免限流兜底：GitHub Releases CDN 静态直链 latest.json（不消耗 API 配额）
  let fallbackError = "";
  try {
    const latestRes = await fetchWithTimeout(
      fetchFn,
      GITHUB_LATEST_JSON_URL,
      {
        method: "GET",
        redirect: "follow",
        headers: {
          "User-Agent": "fd-claude-guard-site/1.1",
          Accept: "application/json",
        },
      },
      5000
    );
    if (latestRes.ok) {
      const latestJson = await latestRes.json();
      const rawUrl = latestJson?.platforms?.["windows-x86_64"]?.url || "";
      const staleHistory = Array.isArray(stalePayload?.history) ? stalePayload.history : [];
      const versionStr = String(latestJson?.version || "").replace(/^v/i, "").trim();
      const matchedStale = staleHistory.find((item) => item && item.version === versionStr);
      const probedSize =
        Number(matchedStale?.sizeBytes) > 0
          ? Number(matchedStale.sizeBytes)
          : isTrustedReleaseDownloadUrl(rawUrl)
            ? await probeInstallerSizeBytes(fetchFn, rawUrl)
            : 0;

      const normalized = normalizeLatestJsonFallback(latestJson, {
        sizeBytes: probedSize,
        staleHistory,
      });
      if (normalized) {
        const payload = {
          schemaVersion: 1,
          source: "github-latest-json",
          updatedAt: new Date().toISOString(),
          latest: normalized.latest,
          history: normalized.history,
        };
        const response = buildJsonResponse(payload, 200, FALLBACK_CACHE_TTL_SECONDS, {
          "X-Release-Source": "github-latest-json",
        });
        if (cache && ctx && typeof ctx.waitUntil === "function") {
          ctx.waitUntil(cache.put(primaryKey, response.clone()));
        }
        return response;
      }
      fallbackError = "latest.json 结构校验失败或下载地址不受信任";
    } else {
      fallbackError = `latest.json HTTP ${latestRes.status}`;
    }
  } catch (err) {
    fallbackError = `latest.json 请求异常: ${err instanceof Error ? err.message : String(err)}`;
  }

  // 三级保底：返回 24h 边缘 stale 缓存（避免向访问者暴露 502）
  if (stalePayload && stalePayload.latest && stalePayload.latest.version) {
    const payload = {
      ...stalePayload,
      source: "edge-stale-cache",
      updatedAt: new Date().toISOString(),
    };
    return buildJsonResponse(payload, 200, 60, {
      "X-Release-Source": "edge-stale-cache",
    });
  }

  return buildJsonResponse(
    {
      error: "GitHub Releases 上游与免限流兜底均暂不可用",
      primaryError,
      fallbackError,
    },
    502,
    0
  );
}

export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);

    if (url.pathname === "/api/releases" && (request.method === "GET" || request.method === "HEAD")) {
      return handleReleasesApi(request, env, ctx);
    }

    return env.ASSETS.fetch(request);
  },
};

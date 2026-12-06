/**
 * FD Claude Guard 官网边缘 Worker（Cloudflare Workers + Static Assets）
 *
 * 职责：
 * 1. /api/releases：从 GitHub Releases 拉取最新版本与历史安装包清单，
 *    并在 Cloudflare 边缘缓存 10 分钟，彻底避免前端直调 GitHub API 触发 60 次/小时匿名限流；
 * 2. 其余全部路径：交由 Cloudflare Static Assets 免费托管静态页面。
 */

const GITHUB_REPO = "CaesarLastKing/FD-ClaudeGuard";
const GITHUB_API_URL = `https://api.github.com/repos/${GITHUB_REPO}/releases?per_page=10`;
const CACHE_TTL_SECONDS = 600;

function extractSha256(digest) {
  if (typeof digest !== "string") return "";
  const matched = digest.trim().match(/^sha256:([a-fA-F0-9]{64})$/);
  return matched ? matched[1].toUpperCase() : "";
}

function normalizeReleases(rawList) {
  const items = [];
  for (const rel of rawList) {
    if (!rel || rel.draft || rel.prerelease) continue;
    const assets = Array.isArray(rel.assets) ? rel.assets : [];
    const exeAsset = assets.find(
      (a) => a && typeof a.name === "string" && a.name.toLowerCase().endsWith("-setup.exe")
    );
    if (!exeAsset || !exeAsset.browser_download_url) continue;

    const version = String(rel.tag_name || "").replace(/^v/i, "").trim();
    if (!version) continue;

    items.push({
      version,
      publishedAt: String(rel.published_at || rel.created_at || ""),
      filename: String(exeAsset.name),
      url: String(exeAsset.browser_download_url),
      releasePageUrl: String(rel.html_url || `https://github.com/${GITHUB_REPO}/releases/tag/v${version}`),
      sizeBytes: Number(exeAsset.size) || 0,
      sha256: extractSha256(exeAsset.digest),
      platform: "windows-x86_64",
      installerType: "NSIS",
      minOs: "Windows 10 / 11 (x64)",
    });
  }
  return items;
}

async function handleReleasesApi(request, ctx) {
  const cache = caches.default;
  const cacheKey = new Request("https://rookiebird.org/api/releases?schema=v1", { method: "GET" });

  const cached = await cache.match(cacheKey);
  if (cached) {
    return cached;
  }

  const ghRes = await fetch(GITHUB_API_URL, {
    headers: {
      "User-Agent": "fd-claude-guard-site/1.0",
      Accept: "application/vnd.github+json",
      "X-GitHub-Api-Version": "2022-11-28",
    },
  });

  if (!ghRes.ok) {
    return new Response(
      JSON.stringify({ error: `GitHub Releases 上游返回 HTTP ${ghRes.status}` }),
      {
        status: 502,
        headers: {
          "Content-Type": "application/json; charset=utf-8",
          "Cache-Control": "no-store",
        },
      }
    );
  }

  const rawList = await ghRes.json();
  const history = normalizeReleases(Array.isArray(rawList) ? rawList : []);
  if (history.length === 0) {
    return new Response(
      JSON.stringify({ error: "未在 GitHub Releases 中找到 Windows 安装包资产" }),
      {
        status: 404,
        headers: {
          "Content-Type": "application/json; charset=utf-8",
          "Cache-Control": "no-store",
        },
      }
    );
  }

  const payload = {
    schemaVersion: 1,
    source: "github-releases",
    updatedAt: new Date().toISOString(),
    latest: history[0],
    history,
  };

  const response = new Response(JSON.stringify(payload), {
    status: 200,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": `public, max-age=${CACHE_TTL_SECONDS}, s-maxage=${CACHE_TTL_SECONDS}`,
      "X-Content-Type-Options": "nosniff",
    },
  });

  ctx.waitUntil(cache.put(cacheKey, response.clone()));
  return response;
}

export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);

    if (url.pathname === "/api/releases" && (request.method === "GET" || request.method === "HEAD")) {
      return handleReleasesApi(request, ctx);
    }

    return env.ASSETS.fetch(request);
  },
};

/**
 * 官网核心配置（支持通过环境变量 VITE_SITE_ORIGIN 覆盖）
 * 官网由 Cloudflare Workers Static Assets 托管在 rookiebird.org，
 * 安装包直接使用 GitHub Releases 官方构建产物，并由同源 /api/releases 做 10 分钟边缘缓存。
 */
export interface SiteConfig {
  siteOrigin: string;
  githubRepo: string;
  githubUrl: string;
  githubReleasesUrl: string;
  githubApiReleasesUrl: string;
  securityAuditUrl: string;
  releasesApiPath: string;
}

const siteOrigin = (import.meta.env.VITE_SITE_ORIGIN || "https://rookiebird.org").replace(/\/+$/, "");
const githubRepo = "CaesarLastKing/FD-ClaudeGuard";

export const SITE_CONFIG: SiteConfig = {
  siteOrigin,
  githubRepo,
  githubUrl: `https://github.com/${githubRepo}`,
  githubReleasesUrl: `https://github.com/${githubRepo}/releases`,
  githubApiReleasesUrl: `https://api.github.com/repos/${githubRepo}/releases?per_page=10`,
  securityAuditUrl: `https://github.com/${githubRepo}/blob/main/SECURITY-AUDIT.md`,
  releasesApiPath: "/api/releases",
};

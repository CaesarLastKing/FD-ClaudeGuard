/**
 * 单个版本安装包的发布元数据（源自 GitHub Releases）
 */
export interface ReleaseItem {
  version: string;
  publishedAt: string;
  filename: string;
  url: string;
  releasePageUrl?: string;
  sizeBytes: number;
  sha256: string;
  platform: "windows-x86_64";
  installerType: "NSIS";
  minOs: string;
}

/**
 * 边缘缓存接口 /api/releases 返回结构
 */
export interface ReleasesManifest {
  schemaVersion: number;
  source: string;
  updatedAt: string;
  latest: ReleaseItem;
  history: ReleaseItem[];
}

/**
 * 构建期生成的静态兜底站点数据
 */
export interface SiteStaticData {
  generatedAt: string;
  productName: string;
  displayName: string;
  license: string;
  fallbackVersion: string;
  fallbackDate: string;
  fallbackFilename: string;
}

import { describe, it } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import ts from "typescript";

async function transpileTsModuleForNode20(relPath) {
  const sourceUrl = new URL(relPath, import.meta.url);
  const rawTs = fs.readFileSync(sourceUrl, "utf8");
  const { outputText } = ts.transpileModule(rawTs, {
    compilerOptions: {
      module: ts.ModuleKind.ESNext,
      target: ts.ScriptTarget.ES2022,
    },
    fileName: "releaseSource.ts",
  });
  const b64 = Buffer.from(outputText, "utf8").toString("base64");
  return await import(`data:text/javascript;base64,${b64}`);
}

async function loadReleaseSourceCompat() {
  try {
    return await import("../website/src/releaseSource.ts");
  } catch (err) {
    if (err && (err.code === "ERR_UNKNOWN_FILE_EXTENSION" || /Unknown file extension/i.test(String(err.message)))) {
      return await transpileTsModuleForNode20("../website/src/releaseSource.ts");
    }
    throw err;
  }
}

const {
  DEFAULT_PRIMARY_TIMEOUT_MS,
  DEFAULT_TOTAL_TIMEOUT_MS,
  SAFE_INSTALLER_FILENAME_RE,
  UNVERIFIED_RELEASE_META_TEXT,
  fetchVerifiedReleases,
  formatReleaseDate,
  formatReleaseSha256,
  formatReleaseSize,
  isOfficialReleaseDownloadUrl,
  isSafeInstallerFilename,
  parseGithubReleases,
  resolveDownloadCta,
} = await loadReleaseSourceCompat();

const GITHUB_RELEASES_URL = "https://github.com/CaesarLastKing/FD-ClaudeGuard/releases";
const GITHUB_API_URL = "https://api.github.com/repos/CaesarLastKing/FD-ClaudeGuard/releases?per_page=10";
const EXPECTED_LATEST_PAGE = `${GITHUB_RELEASES_URL}/latest`;

function createSampleGithubRelease(overrides = {}) {
  return {
    tag_name: "v0.5.8",
    draft: false,
    prerelease: false,
    published_at: "2026-12-13T08:15:30Z",
    html_url: `${GITHUB_RELEASES_URL}/tag/v0.5.8`,
    assets: [
      {
        name: "FD.Claude.Guard_0.5.8_x64-setup.exe",
        browser_download_url: `${GITHUB_RELEASES_URL}/download/v0.5.8/FD.Claude.Guard_0.5.8_x64-setup.exe`,
        size: 11534336,
        digest: `sha256:${"a".repeat(64)}`,
      },
    ],
    ...overrides,
  };
}

describe("website/src/releaseSource.ts 只展示有发布证据的版本与双源回退", () => {
  it("① 首屏 loading 态：CTA 指向 /releases/latest，无 .exe 直链，元数据统一为 见官方发布页", () => {
    const cta = resolveDownloadCta("loading", null, GITHUB_RELEASES_URL);

    assert.equal(cta.sourceMode, "loading");
    assert.equal(cta.isDirectDownload, false);
    assert.equal(cta.href, EXPECTED_LATEST_PAGE);
    assert.equal(cta.directDownloadFilename, null);
    assert.equal(cta.href.includes(".exe"), false);
    assert.equal(cta.displayFilename.includes(".exe"), false);
    assert.equal(cta.heroBadgeText, "正在同步官方最新发布信息…");

    assert.equal(formatReleaseSize(0, "loading"), UNVERIFIED_RELEASE_META_TEXT);
    assert.equal(formatReleaseSize(11114906, "loading"), UNVERIFIED_RELEASE_META_TEXT);
    assert.equal(formatReleaseDate("2026-12-13", "loading"), UNVERIFIED_RELEASE_META_TEXT);
    assert.equal(formatReleaseSha256("A".repeat(64), "loading"), UNVERIFIED_RELEASE_META_TEXT);
    assert.equal(cta.sizeText, UNVERIFIED_RELEASE_META_TEXT);
    assert.equal(cta.dateText, UNVERIFIED_RELEASE_META_TEXT);
    assert.equal(cta.sha256Text, UNVERIFIED_RELEASE_META_TEXT);
    assert.equal(cta.canCopySha256, false);
    assert.equal(cta.canCopyVerifyCommand, false);

    const renderedText = [
      cta.heroBadgeText,
      cta.heroPrimaryLabel,
      cta.cardPrimaryLabel,
      cta.displayFilename,
      cta.sizeText,
      cta.dateText,
      cta.sha256Text,
      cta.verifyCommand,
    ].join(" ");
    assert.equal(renderedText.includes("约 10.6 MB"), false);
    assert.equal(renderedText.includes("同步中"), false);
    assert.equal(renderedText.includes("0.5.5"), false);
  });

  it("② 主源抛网络错误 → 自动回退备源 GitHub API 成功 → 进入 live 态（含无 digest 场景）", async () => {
    const calls = [];
    const fakeFetch = async (url) => {
      calls.push(String(url));
      if (String(url) === "/api/releases") {
        throw new TypeError("network connection failed");
      }
      if (String(url) === GITHUB_API_URL) {
        return new Response(
          JSON.stringify([
            createSampleGithubRelease({
              assets: [
                {
                  name: "FD.Claude.Guard_0.5.8_x64-setup.exe",
                  browser_download_url: `${GITHUB_RELEASES_URL}/download/v0.5.8/FD.Claude.Guard_0.5.8_x64-setup.exe`,
                  size: 11534336,
                  digest: `sha256:${"b".repeat(64)}`,
                },
              ],
            }),
            createSampleGithubRelease({
              tag_name: "v0.5.7",
              published_at: "2026-12-12T04:00:00Z",
              assets: [
                {
                  name: "FD.Claude.Guard_0.5.7_x64-setup.exe",
                  browser_download_url: `${GITHUB_RELEASES_URL}/download/v0.5.7/FD.Claude.Guard_0.5.7_x64-setup.exe`,
                  size: 11000000,
                },
              ],
            }),
          ]),
          { status: 200, headers: { "Content-Type": "application/json" } }
        );
      }
      throw new Error(`Unexpected URL: ${url}`);
    };

    const result = await fetchVerifiedReleases({
      releasesApiPath: "/api/releases",
      githubApiReleasesUrl: GITHUB_API_URL,
      githubReleasesUrl: GITHUB_RELEASES_URL,
      fetchImpl: fakeFetch,
    });

    assert.deepEqual(calls, ["/api/releases", GITHUB_API_URL]);
    assert.equal(result.sourceMode, "live");
    assert.equal(result.usedSource, "github");
    assert.equal(result.history.length, 2);
    assert.ok(result.latest);
    assert.equal(result.latest.version, "0.5.8");

    const cta = resolveDownloadCta(result.sourceMode, result.latest, GITHUB_RELEASES_URL);
    assert.equal(cta.isDirectDownload, true);
    assert.equal(cta.href, `${GITHUB_RELEASES_URL}/download/v0.5.8/FD.Claude.Guard_0.5.8_x64-setup.exe`);
    assert.equal(cta.directDownloadFilename, "FD.Claude.Guard_0.5.8_x64-setup.exe");
    assert.equal(cta.heroBadgeText, "现网最新版 v0.5.8 · GitHub 官方直链");
    assert.equal(cta.sizeText, "11.00 MB");
    assert.equal(cta.dateText, "2026-12-13");
    assert.equal(cta.sha256Text, "B".repeat(64));
    assert.equal(cta.canCopySha256, true);
    assert.equal(cta.canCopyVerifyCommand, true);

    // 当 live 态没有 digest（sha256 为空字符串）时，显示 见官方发布页 而非 同步中…
    const noDigestCta = resolveDownloadCta("live", result.history[1], GITHUB_RELEASES_URL);
    assert.equal(noDigestCta.sha256Text, UNVERIFIED_RELEASE_META_TEXT);
    assert.equal(noDigestCta.canCopySha256, false);
    assert.equal(noDigestCta.sha256Text.includes("同步中"), false);
  });

  it("③ 主源返回非法 JSON 或非 JSON 响应 → 自动回退备源 GitHub API 成功", async () => {
    for (const primaryMode of ["invalid-json", "non-json-html", "http-502", "missing-fields"]) {
      const calls = [];
      const fakeFetch = async (url) => {
        calls.push(String(url));
        if (String(url) === "/api/releases") {
          if (primaryMode === "invalid-json") {
            return new Response("{not-valid-json", {
              status: 200,
              headers: { "Content-Type": "application/json" },
            });
          }
          if (primaryMode === "non-json-html") {
            return new Response("<html><body>Just a moment...</body></html>", {
              status: 200,
              headers: { "Content-Type": "text/html" },
            });
          }
          if (primaryMode === "http-502") {
            return new Response(JSON.stringify({ error: "bad gateway" }), {
              status: 502,
              headers: { "Content-Type": "application/json" },
            });
          }
          return new Response(JSON.stringify({ latest: { version: "0.5.8" } }), {
            status: 200,
            headers: { "Content-Type": "application/json" },
          });
        }
        return new Response(JSON.stringify([createSampleGithubRelease()]), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        });
      };

      const result = await fetchVerifiedReleases({
        releasesApiPath: "/api/releases",
        githubApiReleasesUrl: GITHUB_API_URL,
        githubReleasesUrl: GITHUB_RELEASES_URL,
        fetchImpl: fakeFetch,
      });

      assert.deepEqual(calls, ["/api/releases", GITHUB_API_URL], `模式 ${primaryMode} 应触发回退`);
      assert.equal(result.sourceMode, "live");
      assert.equal(result.usedSource, "github");
      assert.equal(result.latest?.version, "0.5.8");
    }
  });

  it("④ 主源与备源均失败 → 进入 fallback 态，CTA 指向 /releases/latest，绝不暴露 .exe 直链与虚构元数据", async () => {
    const fakeFetch = async (url) => {
      if (String(url) === "/api/releases") {
        return new Response("upstream error", { status: 503 });
      }
      throw new Error("GitHub API unreachable");
    };

    const result = await fetchVerifiedReleases({
      releasesApiPath: "/api/releases",
      githubApiReleasesUrl: GITHUB_API_URL,
      githubReleasesUrl: GITHUB_RELEASES_URL,
      fetchImpl: fakeFetch,
    });

    assert.equal(result.sourceMode, "fallback");
    assert.equal(result.usedSource, "none");
    assert.equal(result.latest, null);
    assert.deepEqual(result.history, []);

    const cta = resolveDownloadCta(result.sourceMode, result.latest, GITHUB_RELEASES_URL);
    assert.equal(cta.isDirectDownload, false);
    assert.equal(cta.href, EXPECTED_LATEST_PAGE);
    assert.equal(cta.directDownloadFilename, null);
    assert.equal(cta.href.includes(".exe"), false);
    assert.equal(cta.displayFilename.includes(".exe"), false);
    assert.equal(cta.heroBadgeText, "前往 GitHub Releases 获取官方最新版");
    assert.equal(cta.versionDisplayText, UNVERIFIED_RELEASE_META_TEXT);
    assert.equal(cta.sizeText, UNVERIFIED_RELEASE_META_TEXT);
    assert.equal(cta.dateText, UNVERIFIED_RELEASE_META_TEXT);
    assert.equal(cta.sha256Text, UNVERIFIED_RELEASE_META_TEXT);
    assert.equal(cta.canCopySha256, false);
    assert.equal(cta.canCopyVerifyCommand, false);
  });

  it("⑤ 主源单次挂起超时不耗尽总预算 → 备源仍可在剩余预算内成功完成", async () => {
    const calls = [];
    const fakeFetch = (url, init = {}) => {
      calls.push(String(url));
      if (String(url) === "/api/releases") {
        return new Promise((_resolve, reject) => {
          init.signal?.addEventListener(
            "abort",
            () => reject(new DOMException("The operation was aborted", "AbortError")),
            { once: true }
          );
        });
      }
      return Promise.resolve(
        new Response(JSON.stringify([createSampleGithubRelease()]), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        })
      );
    };

    const result = await fetchVerifiedReleases({
      releasesApiPath: "/api/releases",
      githubApiReleasesUrl: GITHUB_API_URL,
      githubReleasesUrl: GITHUB_RELEASES_URL,
      fetchImpl: fakeFetch,
      totalTimeoutMs: 250,
      primaryTimeoutMs: 60,
    });

    assert.deepEqual(calls, ["/api/releases", GITHUB_API_URL]);
    assert.equal(result.sourceMode, "live");
    assert.equal(result.usedSource, "github");
    assert.equal(result.latest?.version, "0.5.8");
  });

  it("⑥ parseGithubReleases 过滤 draft / prerelease 与非 -setup.exe 资产", () => {
    const parsed = parseGithubReleases(
      [
        createSampleGithubRelease({ tag_name: "v0.6.0-rc1", prerelease: true }),
        createSampleGithubRelease({ tag_name: "v0.6.1", draft: true }),
        createSampleGithubRelease({
          tag_name: "v0.5.9",
          assets: [{ name: "notes.txt", browser_download_url: "https://example.com/notes.txt", size: 120 }],
        }),
        createSampleGithubRelease({ tag_name: "v0.5.8" }),
      ],
      GITHUB_RELEASES_URL
    );

    assert.equal(parsed.length, 1);
    assert.equal(parsed[0].version, "0.5.8");
  });

  it("⑦ FIX-07：默认超时对齐边缘 Worker 预算，且严格拦截非官方域下载 URL 与恶意文件名剪贴板注入", async () => {
    assert.equal(DEFAULT_PRIMARY_TIMEOUT_MS, 6500);
    assert.equal(DEFAULT_TOTAL_TIMEOUT_MS, 10000);
    assert.equal(SAFE_INSTALLER_FILENAME_RE.test("FD.Claude.Guard_0.5.8_x64-setup.exe"), true);
    assert.equal(SAFE_INSTALLER_FILENAME_RE.test("FD Claude Guard_0.5.8_x64-setup.exe"), true);
    assert.equal(isSafeInstallerFilename('FD_0.5.8"; Start-Process calc; "-setup.exe'), false);
    assert.equal(isSafeInstallerFilename("../FD.Claude.Guard_0.5.8_x64-setup.exe"), false);
    assert.equal(
      isOfficialReleaseDownloadUrl(
        `${GITHUB_RELEASES_URL}/download/v0.5.8/FD.Claude.Guard_0.5.8_x64-setup.exe`,
        GITHUB_RELEASES_URL
      ),
      true
    );
    assert.equal(
      isOfficialReleaseDownloadUrl(
        "https://evil-mirror.example.com/download/v0.5.8/FD.Claude.Guard_0.5.8_x64-setup.exe",
        GITHUB_RELEASES_URL
      ),
      false
    );

    // 伪造第三方域名的 latest 条目必须被拒并回退安全占位
    const untrustedUrlCta = resolveDownloadCta(
      "live",
      {
        version: "0.5.8",
        publishedAt: "2026-12-13T08:00:00Z",
        filename: "FD.Claude.Guard_0.5.8_x64-setup.exe",
        url: "https://attacker.example.org/FD.Claude.Guard_0.5.8_x64-setup.exe",
        releasePageUrl: EXPECTED_LATEST_PAGE,
        sizeBytes: 11534336,
        sha256: "A".repeat(64),
        platform: "windows-x86_64",
        installerType: "NSIS",
        minOs: "Windows 10 / 11 (x64)",
      },
      GITHUB_RELEASES_URL
    );
    assert.equal(untrustedUrlCta.sourceMode, "fallback");
    assert.equal(untrustedUrlCta.isDirectDownload, false);
    assert.equal(untrustedUrlCta.href, EXPECTED_LATEST_PAGE);
    assert.equal(untrustedUrlCta.canCopyVerifyCommand, false);

    // 恶意文件名尝试注入 PowerShell 命令时必须被拒，绝不拼入 verifyCommand
    const maliciousName = 'FD_0.5.8"; Invoke-Expression calc; "-setup.exe';
    const injectionCta = resolveDownloadCta(
      "live",
      {
        version: "0.5.8",
        publishedAt: "2026-12-13T08:00:00Z",
        filename: maliciousName,
        url: `${GITHUB_RELEASES_URL}/download/v0.5.8/FD.Claude.Guard_0.5.8_x64-setup.exe`,
        releasePageUrl: EXPECTED_LATEST_PAGE,
        sizeBytes: 11534336,
        sha256: "A".repeat(64),
        platform: "windows-x86_64",
        installerType: "NSIS",
        minOs: "Windows 10 / 11 (x64)",
      },
      GITHUB_RELEASES_URL
    );
    assert.equal(injectionCta.sourceMode, "fallback");
    assert.equal(injectionCta.canCopyVerifyCommand, false);
    assert.equal(injectionCta.verifyCommand.includes("Invoke-Expression"), false);
  });

  it("⑧ P1-2：isOfficialReleaseDownloadUrl 强制 WHATWG URL 归一化，拦截路径穿越、百分号编码绕过、非法后缀与 query/hash", () => {
    const validSpacesUrl = `${GITHUB_RELEASES_URL}/download/v0.5.8/FD%20Claude%20Guard_0.5.8_x64-setup.exe`;
    assert.equal(isOfficialReleaseDownloadUrl(validSpacesUrl, GITHUB_RELEASES_URL), true);

    const rejectedUrls = [
      // 路径穿越 .. 与反斜杠
      `${GITHUB_RELEASES_URL}/download/../../evil/repo/releases/download/v0.5.8/FD.Claude.Guard_0.5.8_x64-setup.exe`,
      `${GITHUB_RELEASES_URL}/download/v0.5.8/..\\FD.Claude.Guard_0.5.8_x64-setup.exe`,
      // 大小写混合百分号编码穿越 %2e%2e / %2f / %5c
      `${GITHUB_RELEASES_URL}/download/%2e%2e/%2E%2E/evil/FD.Claude.Guard_0.5.8_x64-setup.exe`,
      `${GITHUB_RELEASES_URL}/download/v0.5.8%2fevil/FD.Claude.Guard_0.5.8_x64-setup.exe`,
      `${GITHUB_RELEASES_URL}/download/v0.5.8/FD%5cClaude.Guard_0.5.8_x64-setup.exe`,
      // 非法后缀绕过（非 -setup.exe）
      `${GITHUB_RELEASES_URL}/download/v0.5.8/evil.bat`,
      `${GITHUB_RELEASES_URL}/download/v0.5.8/FD.Claude.Guard_0.5.8_x64.exe`,
      // ?query 与 #hash 注入
      `${GITHUB_RELEASES_URL}/download/v0.5.8/FD.Claude.Guard_0.5.8_x64-setup.exe?redirect=https://evil.test`,
      `${GITHUB_RELEASES_URL}/download/v0.5.8/FD.Claude.Guard_0.5.8_x64-setup.exe#payload`,
      // 多余或缺失路径段、端口、userinfo
      `${GITHUB_RELEASES_URL}/download/v0.5.8/extra/FD.Claude.Guard_0.5.8_x64-setup.exe`,
      `${GITHUB_RELEASES_URL}/download/FD.Claude.Guard_0.5.8_x64-setup.exe`,
      "https://user:pass@github.com/CaesarLastKing/FD-ClaudeGuard/releases/download/v0.5.8/FD.Claude.Guard_0.5.8_x64-setup.exe",
      "https://github.com:8443/CaesarLastKing/FD-ClaudeGuard/releases/download/v0.5.8/FD.Claude.Guard_0.5.8_x64-setup.exe",
    ];

    for (const badUrl of rejectedUrls) {
      assert.equal(
        isOfficialReleaseDownloadUrl(badUrl, GITHUB_RELEASES_URL),
        false,
        `应当拒绝不安全的下载 URL: ${badUrl}`
      );
    }

    // 即使 latest.filename 看似合法，只要 url 带穿越或非 -setup.exe 后缀也必须回退到官方发布页
    const traversalCta = resolveDownloadCta(
      "live",
      {
        version: "0.5.8",
        publishedAt: "2026-12-13T08:00:00Z",
        filename: "FD.Claude.Guard_0.5.8_x64-setup.exe",
        url: `${GITHUB_RELEASES_URL}/download/%2e%2e/evil/evil.bat`,
        releasePageUrl: EXPECTED_LATEST_PAGE,
        sizeBytes: 11534336,
        sha256: "A".repeat(64),
        platform: "windows-x86_64",
        installerType: "NSIS",
        minOs: "Windows 10 / 11 (x64)",
      },
      GITHUB_RELEASES_URL
    );
    assert.equal(traversalCta.sourceMode, "fallback");
    assert.equal(traversalCta.isDirectDownload, false);
    assert.equal(traversalCta.href, EXPECTED_LATEST_PAGE);
  });

  it("⑨ G2 兼容回归：Node 20 无原生 .ts 导入能力时，TypeScript 内存转译回退加载器仍完整导出全部符号", async () => {
    const transpiledMod = await transpileTsModuleForNode20("../website/src/releaseSource.ts");
    assert.equal(typeof transpiledMod.fetchVerifiedReleases, "function");
    assert.equal(typeof transpiledMod.isOfficialReleaseDownloadUrl, "function");
    assert.equal(typeof transpiledMod.resolveDownloadCta, "function");
    assert.equal(
      transpiledMod.isOfficialReleaseDownloadUrl(
        `${GITHUB_RELEASES_URL}/download/v0.5.8/FD.Claude.Guard_0.5.8_x64-setup.exe`,
        GITHUB_RELEASES_URL
      ),
      true
    );
  });
});

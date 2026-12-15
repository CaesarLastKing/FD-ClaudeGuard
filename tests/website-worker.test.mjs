import { describe, it } from "node:test";
import assert from "node:assert/strict";
import {
  extractSha256,
  isTrustedReleaseDownloadUrl,
  normalizeReleases,
  normalizeLatestJsonFallback,
  handleReleasesApi,
} from "../website/worker.js";

function createMemoryCache() {
  const store = new Map();
  return {
    async match(req) {
      const hit = store.get(req.url);
      return hit ? hit.clone() : undefined;
    },
    async put(req, res) {
      store.set(req.url, res.clone());
    },
    _store: store,
  };
}

function createCtx() {
  const pending = [];
  return {
    waitUntil(p) {
      pending.push(Promise.resolve(p));
    },
    async flush() {
      await Promise.all(pending);
    },
  };
}

describe("website/worker.js /api/releases 免限流兜底与安全契约", () => {
  it("校验官方仓库下载地址白名单（拒绝外部域名与非安装器后缀）", () => {
    assert.equal(
      isTrustedReleaseDownloadUrl(
        "https://github.com/CaesarLastKing/FD-ClaudeGuard/releases/download/v0.4.34/FD.Claude.Guard_0.4.34_x64-setup.exe"
      ),
      true
    );
    assert.equal(
      isTrustedReleaseDownloadUrl(
        "https://evil.example.com/CaesarLastKing/FD-ClaudeGuard/releases/download/v0.4.34/FD.Claude.Guard_0.4.34_x64-setup.exe"
      ),
      false
    );
    assert.equal(
      isTrustedReleaseDownloadUrl(
        "https://github.com/CaesarLastKing/FD-ClaudeGuard/releases/download/v0.4.34/payload.zip"
      ),
      false
    );
    // 路径穿越与 URL 参数/userinfo/端口绕过负例（红队 P1 回归）
    assert.equal(
      isTrustedReleaseDownloadUrl(
        "https://github.com/CaesarLastKing/FD-ClaudeGuard/releases/download/../../../../EvilUser/EvilRepo/releases/download/v1/malware-setup.exe"
      ),
      false
    );
    assert.equal(
      isTrustedReleaseDownloadUrl(
        "https://github.com/CaesarLastKing/FD-ClaudeGuard/releases/download/%2e%2e/%2e%2e/Evil/repo/evil-setup.exe"
      ),
      false
    );
    assert.equal(
      isTrustedReleaseDownloadUrl(
        "https://github.com/CaesarLastKing/FD-ClaudeGuard/releases/download/v0.4.38/FD.Claude.Guard_0.4.38_x64-setup.exe?foo=1"
      ),
      false
    );
    assert.equal(
      isTrustedReleaseDownloadUrl(
        "https://github.com/CaesarLastKing/FD-ClaudeGuard/releases/download/v0.4.38/FD.Claude.Guard_0.4.38_x64-setup.exe#frag"
      ),
      false
    );
    assert.equal(
      isTrustedReleaseDownloadUrl(
        "https://github.com/CaesarLastKing/FD-ClaudeGuard/releases/download/v0.4.38/%ZZ-setup.exe"
      ),
      false
    );
    assert.equal(
      isTrustedReleaseDownloadUrl(
        "https://github.com/CaesarLastKing/FD-ClaudeGuard/releases/download/v0.4.38/bad%24(whoami)-setup.exe"
      ),
      false
    );
    assert.equal(
      normalizeLatestJsonFallback({
        version: "../../evil",
        platforms: {
          "windows-x86_64": {
            url: "https://github.com/CaesarLastKing/FD-ClaudeGuard/releases/download/v0.4.38/FD.Claude.Guard_0.4.38_x64-setup.exe",
          },
        },
      }),
      null
    );
    assert.equal(extractSha256("sha256:" + "a".repeat(64)), "A".repeat(64));
    assert.equal(extractSha256("md5:1234"), "");
  });

  it("GitHub REST API 触发 403 匿名限流时自动回退 latest.json 返回 HTTP 200 并探测包体大小", async () => {
    const cache = createMemoryCache();
    const ctx = createCtx();
    const fakeFetch = async (url, init = {}) => {
      if (String(url).includes("api.github.com/repos/")) {
        return new Response(JSON.stringify({ message: "API rate limit exceeded" }), {
          status: 403,
          headers: { "Content-Type": "application/json" },
        });
      }
      if (String(url).endsWith("/releases/latest/download/latest.json")) {
        return new Response(
          JSON.stringify({
            version: "0.4.34",
            pub_date: "2026-12-07T17:09:00.151Z",
            platforms: {
              "windows-x86_64": {
                signature: "sig-ok",
                url: "https://github.com/CaesarLastKing/FD-ClaudeGuard/releases/download/v0.4.34/FD.Claude.Guard_0.4.34_x64-setup.exe",
              },
            },
          }),
          { status: 200, headers: { "Content-Type": "application/json" } }
        );
      }
      if (init.method === "HEAD") {
        return new Response(null, { status: 200, headers: { "Content-Length": "11426802" } });
      }
      throw new Error(`Unexpected URL: ${url}`);
    };

    const res = await handleReleasesApi(
      new Request("https://rookiebird.org/api/releases"),
      {},
      ctx,
      { fetch: fakeFetch, cache }
    );
    await ctx.flush();

    assert.equal(res.status, 200);
    assert.equal(res.headers.get("X-Release-Source"), "github-latest-json");
    const body = await res.json();
    assert.equal(body.source, "github-latest-json");
    assert.equal(body.latest.version, "0.4.34");
    assert.equal(body.latest.filename, "FD.Claude.Guard_0.4.34_x64-setup.exe");
    assert.equal(body.latest.sizeBytes, 11426802);
    assert.equal(body.history.length, 1);
  });

  it("存在 24h stale 缓存时，降级 latest.json 合并复用同版本 SHA-256 与历史归档", async () => {
    const cache = createMemoryCache();
    const ctx = createCtx();
    const stalePayload = {
      schemaVersion: 1,
      source: "github-releases",
      updatedAt: "2026-12-07T17:10:00Z",
      latest: {
        version: "0.4.34",
        publishedAt: "2026-12-07T17:08:57Z",
        filename: "FD.Claude.Guard_0.4.34_x64-setup.exe",
        url: "https://github.com/CaesarLastKing/FD-ClaudeGuard/releases/download/v0.4.34/FD.Claude.Guard_0.4.34_x64-setup.exe",
        sizeBytes: 11426802,
        sha256: "B".repeat(64),
        platform: "windows-x86_64",
        installerType: "NSIS",
        minOs: "Windows 10 / 11 (x64)",
      },
      history: [
        {
          version: "0.4.34",
          publishedAt: "2026-12-07T17:08:57Z",
          filename: "FD.Claude.Guard_0.4.34_x64-setup.exe",
          url: "https://github.com/CaesarLastKing/FD-ClaudeGuard/releases/download/v0.4.34/FD.Claude.Guard_0.4.34_x64-setup.exe",
          sizeBytes: 11426802,
          sha256: "B".repeat(64),
          platform: "windows-x86_64",
          installerType: "NSIS",
          minOs: "Windows 10 / 11 (x64)",
        },
        {
          version: "0.4.32",
          publishedAt: "2026-12-07T08:21:30Z",
          filename: "FD.Claude.Guard_0.4.32_x64-setup.exe",
          url: "https://github.com/CaesarLastKing/FD-ClaudeGuard/releases/download/v0.4.32/FD.Claude.Guard_0.4.32_x64-setup.exe",
          sizeBytes: 11380000,
          sha256: "C".repeat(64),
          platform: "windows-x86_64",
          installerType: "NSIS",
          minOs: "Windows 10 / 11 (x64)",
        },
      ],
    };
    await cache.put(
      new Request("https://rookiebird.org/api/releases?schema=v2&stale=1"),
      new Response(JSON.stringify(stalePayload), { status: 200 })
    );

    const fakeFetch = async (url) => {
      if (String(url).includes("api.github.com")) {
        return new Response("rate limited", { status: 429 });
      }
      return new Response(
        JSON.stringify({
          version: "0.4.34",
          pub_date: "2026-12-07T17:09:00.151Z",
          platforms: {
            "windows-x86_64": {
              url: "https://github.com/CaesarLastKing/FD-ClaudeGuard/releases/download/v0.4.34/FD.Claude.Guard_0.4.34_x64-setup.exe",
            },
          },
        }),
        { status: 200 }
      );
    };

    const res = await handleReleasesApi(
      new Request("https://rookiebird.org/api/releases"),
      {},
      ctx,
      { fetch: fakeFetch, cache }
    );
    assert.equal(res.status, 200);
    const body = await res.json();
    assert.equal(body.latest.sha256, "B".repeat(64));
    assert.equal(body.history.length, 2);
    assert.equal(body.history[1].version, "0.4.32");
  });

  it("latest.json 下载地址被篡改为外部域名时 Fail-Closed 拒绝采信", () => {
    const out = normalizeLatestJsonFallback({
      version: "0.4.34",
      platforms: {
        "windows-x86_64": {
          url: "https://attacker.invalid/FD.Claude.Guard_0.4.34_x64-setup.exe",
        },
      },
    });
    assert.equal(out, null);

    const rels = normalizeReleases([
      {
        tag_name: "v0.4.34",
        assets: [
          {
            name: "FD.Claude.Guard_0.4.34_x64-setup.exe",
            browser_download_url: "https://attacker.invalid/FD.Claude.Guard_0.4.34_x64-setup.exe",
          },
        ],
      },
    ]);
    assert.equal(rels.length, 0);
  });
});

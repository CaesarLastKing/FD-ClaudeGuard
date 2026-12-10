#!/usr/bin/env node
/**
 * 发版前强门禁与 CHANGELOG 自动提取脚本（零 PowerShell 5.1 引号解析风险）：
 * 1. 若在 CI tag 触发（GITHUB_REF_NAME=vX.Y.Z），强制断言 Tag 与 package.json 版本号 100% 一致；
 * 2. 从 CHANGELOG.md 提取当前版本章节并写出 .release-notes.md 供 tauri-action 发布使用。
 */
import fs from "node:fs";
import path from "node:path";
import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";

const SEMVER_RE = /^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?$/;

export function extractChangelogSection(changelog, ver) {
  if (!SEMVER_RE.test(ver)) {
    throw new Error(`无效的版本号格式: ${ver}`);
  }
  const escaped = ver.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  // 使用 (?:\]|\s|$) 作为严格右边界，彻底杜绝正式版 0.4.2 误命中预发布版 0.4.2-beta.1
  const re = new RegExp(
    `(^##\\s+\\[?v?${escaped}(?:\\]|\\s|$)[\\s\\S]*?)(?=^##\\s+|$(?![\\r\\n]))`,
    "m"
  );
  const match = changelog.match(re);
  if (!match) return null;
  return match[1].replace(/\r?\n---\s*$/, "").trim();
}

const isMain =
  process.argv[1] &&
  path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url));

if (isMain) {
  const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
  const pkg = JSON.parse(fs.readFileSync(path.join(root, "package.json"), "utf8"));
  const ver = String(pkg.version || "").trim();
  if (!SEMVER_RE.test(ver)) {
    console.error(`[ReleaseGate] 无效的 package.json version: ${ver}`);
    process.exit(1);
  }

  const refName = String(process.env.GITHUB_REF_NAME || "").trim();
  const refType = String(process.env.GITHUB_REF_TYPE || "").trim();
  const eventName = String(process.env.GITHUB_EVENT_NAME || "").trim();
  if (refName && refName.startsWith("v") && (!refType || refType === "tag") && refName !== `v${ver}`) {
    console.error(
      `[ReleaseGate] Git Tag (${refName}) 与 package.json 版本号 (v${ver}) 不一致，已阻断发布防止覆写旧 Release！`
    );
    process.exit(1);
  }
  if (eventName === "workflow_dispatch") {
    let tagExists = false;
    try {
      execFileSync("git", ["rev-parse", "-q", "--verify", `refs/tags/v${ver}`], {
        cwd: root,
        stdio: "ignore",
      });
      tagExists = true;
    } catch {
      tagExists = false;
    }
    if (tagExists) {
      console.error(
        `[ReleaseGate] workflow_dispatch 触发但 Tag v${ver} 已存在，已阻断发布以防覆写旧版本 Release！请先递增全仓版本号。`
      );
      process.exit(1);
    }
  }

  const changelog = fs.readFileSync(path.join(root, "CHANGELOG.md"), "utf8");
  const matchedSection = extractChangelogSection(changelog, ver);
  if (!matchedSection && process.env.CI) {
    console.error(`[ReleaseGate] CHANGELOG.md 缺失 ## [${ver}] 章节，请先补充完整变更说明再发版。`);
    process.exit(1);
  }

  const section =
    matchedSection ||
    `## FD Claude Guard v${ver}\n\n- 完整更新明细请见 [CHANGELOG.md](https://github.com/CaesarLastKing/FD-ClaudeGuard/blob/main/CHANGELOG.md)`;

  const footer = [
    "",
    "---",
    "- 完整变更记录：[CHANGELOG.md](https://github.com/CaesarLastKing/FD-ClaudeGuard/blob/main/CHANGELOG.md) · 安全与隐私边界：[SECURITY-AUDIT.md](https://github.com/CaesarLastKing/FD-ClaudeGuard/blob/main/SECURITY-AUDIT.md)",
    "- 本发布包含 `latest.json` 与 Ed25519 签名文件（`.sig`），客户端可在顶栏更新提示或「系统设置 → 版本更新」一键验证升级。",
    "- 注：本开源软件暂未购买商业 Authenticode 代码签名证书，首次运行若出现 Windows SmartScreen 提示，点「更多信息 → 仍要运行」即可。",
  ].join("\n");

  fs.writeFileSync(path.join(root, ".release-notes.md"), `${section}\n${footer}\n`, "utf8");
  console.log(`✅ 已校验版本一致性 (v${ver}) 并生成 .release-notes.md`);
}

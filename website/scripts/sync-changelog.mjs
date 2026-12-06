#!/usr/bin/env node
/**
 * 将仓库根目录 package.json 版本真源同步为官网轻量静态兜底数据
 * 输出：website/src/generated/site-data.json
 */
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const WEBSITE_DIR = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const REPO_ROOT = path.resolve(WEBSITE_DIR, "..");
const OUTPUT_PATH = path.join(WEBSITE_DIR, "src", "generated", "site-data.json");
const PKG_PATH = path.join(REPO_ROOT, "package.json");

function main() {
  if (!fs.existsSync(PKG_PATH)) {
    if (fs.existsSync(OUTPUT_PATH)) {
      console.log("[sync-data] 未检测到上级 package.json，保留现有 site-data.json 快照。");
      return;
    }
    throw new Error("未找到 package.json 且缺少 site-data.json 兜底快照。");
  }

  const pkg = JSON.parse(fs.readFileSync(PKG_PATH, "utf8"));
  const version = String(pkg.version || "0.4.12").trim();

  const data = {
    generatedAt: new Date().toISOString(),
    productName: "FD Claude Guard",
    displayName: "FD Claude 安全启动器",
    license: String(pkg.license || "GPL-3.0"),
    fallbackVersion: version,
    fallbackDate: new Date().toISOString().slice(0, 10),
    fallbackFilename: `FD.Claude.Guard_${version}_x64-setup.exe`,
  };

  fs.mkdirSync(path.dirname(OUTPUT_PATH), { recursive: true });
  fs.writeFileSync(OUTPUT_PATH, `${JSON.stringify(data, null, 2)}\n`, "utf8");
  console.log(`[sync-data] 已同步 v${version} -> ${path.relative(WEBSITE_DIR, OUTPUT_PATH)}`);
}

main();

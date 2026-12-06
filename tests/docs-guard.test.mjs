import { describe, it } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");

function walkMarkdown(dir, out = []) {
  for (const ent of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, ent.name);
    if (ent.isDirectory()) {
      if (["node_modules", "target", "dist", ".git", ".tmp", ".runtime", "website"].includes(ent.name)) {
        continue;
      }
      walkMarkdown(full, out);
    } else if (ent.name.endsWith(".md")) {
      out.push(full);
    }
  }
  return out;
}

describe("文档结构化、真源唯一与路径守卫", () => {
  it("DG-01: 单一规则入口 AGENTS.md 体积受控且 CLAUDE.md 仅作轻量指针", () => {
    const agentsPath = path.join(ROOT, "AGENTS.md");
    const claudePath = path.join(ROOT, "CLAUDE.md");
    const indexPath = path.join(ROOT, "docs/INDEX.md");
    const lessonsPath = path.join(ROOT, "docs/LESSONS.md");

    for (const p of [agentsPath, claudePath, indexPath, lessonsPath]) {
      assert.equal(fs.existsSync(p), true, `缺少核心文档: ${path.relative(ROOT, p)}`);
    }

    const agentsSize = fs.statSync(agentsPath).size;
    const claudeText = fs.readFileSync(claudePath, "utf8");
    assert.ok(agentsSize < 6144, `AGENTS.md 体积过大 (${agentsSize} bytes >= 6144)`);
    assert.ok(Buffer.byteLength(claudeText, "utf8") < 1024, "CLAUDE.md 应保持为 < 1 KB 的轻量指针");
    assert.match(claudeText, /AGENTS\.md/, "CLAUDE.md 必须指向 AGENTS.md");
  });

  it("DG-02: AGENTS.md 全仓目录地图与真实一级目录及 docs/ 子目录 100% 同步", () => {
    const agentsText = fs.readFileSync(path.join(ROOT, "AGENTS.md"), "utf8");
    const ignoredRootDirs = new Set(["node_modules", "dist", ".git", ".github", ".tmp", ".runtime", ".local-private"]);

    const realRootDirs = fs
      .readdirSync(ROOT, { withFileTypes: true })
      .filter((e) => e.isDirectory() && !ignoredRootDirs.has(e.name))
      .map((e) => e.name);

    for (const dir of realRootDirs) {
      assert.ok(agentsText.includes(`\`${dir}/\``), `AGENTS.md 目录地图漏列仓库一级目录: ${dir}/`);
    }

    const realDocsSubdirs = fs
      .readdirSync(path.join(ROOT, "docs"), { withFileTypes: true })
      .filter((e) => e.isDirectory())
      .map((e) => e.name);

    for (const sub of realDocsSubdirs) {
      assert.ok(agentsText.includes(`\`docs/${sub}/\``), `AGENTS.md 目录地图漏列 docs/ 子目录: docs/${sub}/`);
    }
  });

  it("DG-03: 活跃文档零断链（相对路径与 file:// 链接全部真实存在）", () => {
    const mdFiles = [
      path.join(ROOT, "README.md"),
      path.join(ROOT, "AGENTS.md"),
      path.join(ROOT, "CLAUDE.md"),
      path.join(ROOT, "SECURITY-AUDIT.md"),
      ...walkMarkdown(path.join(ROOT, "docs")),
    ].filter((f) => fs.existsSync(f) && !path.relative(ROOT, f).replace(/\\/g, "/").startsWith("docs/archive/"));

    const linkRe = /\[[^\]]*\]\(([^)]+)\)/g;
    const broken = [];

    for (const file of mdFiles) {
      const rel = path.relative(ROOT, file).replace(/\\/g, "/");
      const text = fs.readFileSync(file, "utf8");
      let m;
      while ((m = linkRe.exec(text))) {
        const target = m[1].trim().split("#")[0].split("?")[0];
        if (!target || /^(https?:|mailto:|ms-windows-store:|conversation:|#)/.test(target)) continue;
        const resolved = target.startsWith("file:///")
          ? decodeURIComponent(target.slice(8))
          : path.resolve(path.dirname(file), target);
        if (!fs.existsSync(resolved)) {
          broken.push(`${rel} -> ${m[1]}`);
        }
      }
    }

    assert.deepEqual(broken, [], `发现活跃文档断链:\n${broken.join("\n")}`);
  });

  it("DG-04: .rgignore 覆盖冻结归档与大体积噪音目录", () => {
    const rgignorePath = path.join(ROOT, ".rgignore");
    assert.equal(fs.existsSync(rgignorePath), true, "缺少 .rgignore");
    const content = fs.readFileSync(rgignorePath, "utf8");
    for (const pat of ["docs/archive/", "docs/mockups/", "website/dist/"]) {
      assert.ok(content.includes(pat), `.rgignore 未屏蔽噪音目录: ${pat}`);
    }
  });

  it("DG-05: 活跃规则与教训文档不含硬编码个人绝对路径", () => {
    const targets = [
      "AGENTS.md",
      "CLAUDE.md",
      "docs/INDEX.md",
      "docs/LESSONS.md",
      "docs/README.md",
      ...walkMarkdown(path.join(ROOT, "docs/active")).map((p) => path.relative(ROOT, p).replace(/\\/g, "/")),
    ];
    for (const rel of targets) {
      const text = fs.readFileSync(path.join(ROOT, rel), "utf8");
      assert.equal(/C:[\\/]Users[\\/]/i.test(text), false, `${rel} 泄露了硬编码个人路径`);
    }
  });

  it("DG-06: 高频文档体积受控（INDEX < 6KB, LESSONS < 8KB, active 热表 < 8KB, 其他 active < 20KB）", () => {
    const coreActiveHot = new Set([
      "docs/active/feature-backlog.md",
      "docs/active/bug-tracker.md",
      "docs/active/decisions-open.md",
      "docs/active/remaining-backlog-ranked.md",
    ]);
    const budgets = [
      { rel: "docs/INDEX.md", maxBytes: 6144 },
      { rel: "docs/LESSONS.md", maxBytes: 8192 },
      ...walkMarkdown(path.join(ROOT, "docs/active")).map((p) => {
        const rel = path.relative(ROOT, p).replace(/\\/g, "/");
        return { rel, maxBytes: coreActiveHot.has(rel) ? 8192 : 20480 };
      }),
    ];
    for (const { rel, maxBytes } of budgets) {
      const size = fs.statSync(path.join(ROOT, rel)).size;
      assert.ok(size < maxBytes, `${rel} 超出体积预算 (${size} bytes >= ${maxBytes})`);
    }
  });

  it("DG-07: 仓库根与 docs/ 根目录仅允许白名单内的 Markdown 文件", () => {
    const allowedRootMd = new Set(["README.md", "AGENTS.md", "CLAUDE.md", "CHANGELOG.md", "SECURITY-AUDIT.md"]);
    const rootMds = fs
      .readdirSync(ROOT, { withFileTypes: true })
      .filter((e) => e.isFile() && e.name.endsWith(".md"))
      .map((e) => e.name);
    for (const f of rootMds) {
      assert.ok(allowedRootMd.has(f), `仓库根目录禁止散落未授权 Markdown 文件: ${f}`);
    }

    const allowedDocsRootMd = new Set(["README.md", "INDEX.md", "LESSONS.md"]);
    const docsRootMds = fs
      .readdirSync(path.join(ROOT, "docs"), { withFileTypes: true })
      .filter((e) => e.isFile() && e.name.endsWith(".md"))
      .map((e) => e.name);
    for (const f of docsRootMds) {
      assert.ok(allowedDocsRootMd.has(f), `docs/ 根目录禁止散落未授权 Markdown 文件: docs/${f}`);
    }
  });
});

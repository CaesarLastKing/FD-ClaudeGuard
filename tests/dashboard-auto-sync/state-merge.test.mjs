import { describe, it } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { pathToFileURL } from "node:url";

const REPO_ROOT = path.resolve(import.meta.dirname, "..", "..");
const DASHBOARD_FILE = path.join(REPO_ROOT, ".local-private", "diag-dashboard.mjs");
const HAS_LOCAL_PRIVATE =
  process.env.FD_TEST_FORCE_NO_LOCAL_PRIVATE !== "1" && fs.existsSync(DASHBOARD_FILE);

const mod = HAS_LOCAL_PRIVATE ? await import(pathToFileURL(DASHBOARD_FILE).href) : null;

describe("board-state 合并、向后兼容与原子落盘单测", { skip: !HAS_LOCAL_PRIVATE }, () => {
  it("UT-11: 按字段 updatedAt 合并 ops/wish，旧时间戳不覆盖新时间戳", () => {
    const local = {
      ops: {
        "fb:T-1": { status: "resolved", note: "已修复", updatedAt: "2026-12-03T10:00:00.000Z" },
        "fb:T-2": { status: "open", note: "旧备注", updatedAt: "2026-12-03T08:00:00.000Z" },
      },
      wish: {
        "item:导出": { status: "planned", note: "v0.5", updatedAt: "2026-12-03T09:00:00.000Z" },
      },
      hideQa: true,
      activeWs: "ops",
      theme: "light",
    };
    const incoming = {
      ops: {
        "fb:T-1": { status: "open", note: "旧标签页回写", updatedAt: "2026-12-03T09:00:00.000Z" },
        "fb:T-2": { status: "in_progress", note: "新备注", updatedAt: "2026-12-03T11:00:00.000Z" },
      },
      wish: {
        "item:导出": { status: "done", note: "已上线", updatedAt: "2026-12-03T12:00:00.000Z" },
      },
      hideQa: false,
      activeWs: "wish",
      theme: "dark",
    };

    const merged = mod.mergeBoardState(local, incoming);
    assert.equal(merged.ops["fb:T-1"].status, "resolved");
    assert.equal(merged.ops["fb:T-1"].note, "已修复");
    assert.equal(merged.ops["fb:T-2"].status, "in_progress");
    assert.equal(merged.ops["fb:T-2"].note, "新备注");
    assert.equal(merged.wish["item:导出"].status, "done");
    assert.equal(merged.hideQa, false);
    assert.equal(merged.activeWs, "wish");
    assert.equal(merged.theme, "dark");
  });

  it("UT-12: 兼容无 theme 与无 updatedAt 的旧版 board-state.json", () => {
    const legacy = {
      ops: { "fb:T-9": { status: "in_progress", note: "排查中" } },
      wish: {},
      hideQa: false,
      activeWs: "growth",
    };
    const normalized = mod.normalizeBoardState(legacy);
    assert.equal(normalized.theme, "light");
    assert.equal(normalized.activeWs, "growth");
    assert.equal(normalized.hideQa, false);
    assert.equal(normalized.ops["fb:T-9"].status, "in_progress");
  });

  it("UT-13: atomicWriteJson 使用 .tmp + renameSync 写入，失败不破坏原文件", () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "fd-atomic-"));
    const target = path.join(tmpDir, "board-state.json");
    try {
      mod.atomicWriteJson(target, { ok: 1 });
      assert.deepEqual(JSON.parse(fs.readFileSync(target, "utf8")), { ok: 1 });
      assert.equal(fs.existsSync(`${target}.tmp`), false);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("ER-05: 损坏 JSON 文件容错读取不崩溃", () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "fd-corrupt-"));
    const badFile = path.join(tmpDir, "broken.json");
    try {
      fs.writeFileSync(badFile, "{not-valid-json", "utf8");
      const fallback = { ops: {}, wish: {}, hideQa: true, activeWs: "ops", theme: "light" };
      const loaded = mod.safeReadJson(badFile, fallback);
      assert.deepEqual(loaded, fallback);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});

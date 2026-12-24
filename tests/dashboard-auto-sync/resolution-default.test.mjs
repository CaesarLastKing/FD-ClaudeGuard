import { describe, it } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { pathToFileURL } from "node:url";

const REPO_ROOT = path.resolve(import.meta.dirname, "..", "..");
const DASHBOARD_FILE = path.join(REPO_ROOT, ".local-private", "diag-dashboard.mjs");
const TEMPLATE_FILE = path.join(REPO_ROOT, ".local-private", "diag-template.html");
const HAS_LOCAL_PRIVATE = fs.existsSync(DASHBOARD_FILE) && fs.existsSync(TEMPLATE_FILE);
const mod = HAS_LOCAL_PRIVATE ? await import(pathToFileURL(DASHBOARD_FILE).href) : null;

const T0 = 1_766_000_000;
const row = (id, dev, eventType, tag, env = {}, level = "error") => ({
  id,
  client_event_id: `cid-${id}`,
  install_id_hash: dev,
  app_version: "0.5.29",
  category: "tool_diag",
  event_type: eventType,
  level,
  tag,
  signature: "s",
  event_json: JSON.stringify({ env }),
  created_at_unix: T0 + id,
});
const receipt = (id, dev, tag, cids) =>
  row(id, dev, "fix_incident_resolved", tag, { failedClientEventIds: cids, resolvedBy: "auto_fix" }, "info");

const rows = () => [
  row(21, "dev-a", "preflight_must_persistent_fail", "node_group"),
  receipt(22, "dev-a", "node_group", ["cid-21"]),
  row(23, "dev-a", "preflight_must_persistent_fail", "node_tun"),
  row(24, "dev-a", "one_click_fix_auto_failed", "node_tun"),
  receipt(25, "dev-a", "node_tun", ["cid-23", "cid-24"]),
  row(26, "dev-a", "fix_item_failed", "node_dns"),
  // 另一设备同 tag / 同 cid，不得串用 dev-a 的回执
  { ...row(27, "dev-b", "fix_item_failed", "node_tun"), client_event_id: "cid-23" },
  row(28, "anonymous", "fix_item_failed", "node_tun"),
  receipt(29, "anonymous", "node_tun", ["cid-28"]),
];

describe("DIAG-0529 看板按恢复回执默认归档", { skip: !HAS_LOCAL_PRIVATE && "缺少 .local-private" }, () => {
  const byId = () => new Map(mod.normalizeTelemetryRowsWithResolution(rows()).map((e) => [e.id, e]));
  const todo = (events, ops = {}) =>
    mod.computeDeltas(
      { generatedAtIso: "2026-12-24T10:00:00Z", telemetryEvents: events },
      { generatedAtIso: "2026-12-24T06:00:00Z", telemetryEvents: [] },
      { ops }
    ).ops.todoDelta;

  it("有回执默认已解决；无回执、异设备、匿名仍待处理", () => {
    const events = byId();
    for (const id of [21, 23, 24]) assert.equal(mod.defaultTelemetryStatus(events.get(id)), "resolved", `#${id}`);
    for (const id of [26, 27, 28]) assert.equal(mod.defaultTelemetryStatus(events.get(id)), "open", `#${id}`);
    assert.equal(events.get(24).resolution.resolvedBy, "auto_fix");
    assert.equal(todo([...events.values()]), 3);
  });

  it("人工状态优先于回执", () => {
    const events = [...byId().values()];
    assert.equal(todo(events, { "tel:24": { status: "open" } }), 4);
    assert.equal(todo(events, { "tel:26": { status: "ignored" } }), 2);
  });

  it("旧快照没有 resolution 字段时沿用原默认值", () => {
    assert.equal(mod.defaultTelemetryStatus({ level: "error" }), "open");
    assert.equal(mod.defaultTelemetryStatus({ level: "info" }), "ignored");
  });

  it("前端默认状态与后端同口径", () => {
    const html = fs.readFileSync(TEMPLATE_FILE, "utf8");
    const src = /function defaultTelStatus\(e\) \{[\s\S]*?\n {6}\}/.exec(html)?.[0];
    assert.ok(src, "模板中应存在 defaultTelStatus");
    const front = new Function(`${src}; return defaultTelStatus;`)();
    const samples = [...byId().values(), { level: "info" }, { level: "warn" }, { level: "error", resolution: { resolved: null } }];
    for (const e of samples) assert.equal(front(e), mod.defaultTelemetryStatus(e));
  });
});

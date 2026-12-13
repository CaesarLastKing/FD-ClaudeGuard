/**
 * 云端免日志根因定位、二级限流与故障-升级-恢复时间线管理查询模块（DIAG-01 & DIAG-02）
 *
 * 零 D1 表迁移约束：100% 复用现有 `telemetry_events`、`device_installs`、`feedback_reports` 与 `rate_limits` 列。
 */

import {
  fetchResolutionRowsForFailures,
  matchResolutionForFailureRow,
  safeParseEventJson,
} from "./resolution_matcher.js";

/**
 * 基于 `Math.floor(nowUnix / windowSecs)` 的时间窗桶不可逆哈希键（彻底消除跨 UTC 零点瞬时清零漏洞，且绝不落盘明文 IP）
 */
export async function hashWindowRateBucketKey(scope, rawKey, windowSecs, salt = "", nowUnix = null) {
  const now = typeof nowUnix === "number" ? nowUnix : Math.floor(Date.now() / 1000);
  const win = Math.max(1, Number(windowSecs) || 3600);
  const slot = Math.floor(now / win);
  const input = new TextEncoder().encode(`fd-rl-v2:${salt}:${win}:${slot}:${scope}:${rawKey}`);
  const digest = await crypto.subtle.digest("SHA-256", input);
  const hex = Array.from(new Uint8Array(digest))
    .slice(0, 12)
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
  return `${scope}:${hex}`;
}

/**
 * 细粒度设备级限流校验（供前置已通过 `${scopePrefix}_ip` 单 IP 粗限流且完成 JSON 解析后调用，避免同请求重复扣两次 `*_ip` 桶）
 */
export async function checkDeviceTierRateLimit(
  db,
  checkRateLimitFn,
  scopePrefix,
  ip,
  installHash,
  deviceMaxPerHour,
  windowSecs,
  salt = ""
) {
  const normInst = typeof installHash === "string" && installHash.trim() ? installHash.trim() : "anonymous";
  return await checkRateLimitFn(
    db,
    `${scopePrefix}_dev`,
    `${ip}:${normInst}`,
    deviceMaxPerHour,
    windowSecs,
    salt
  );
}

/**
 * 写入接口前置单出口 IP 粗限流 + 受限 JSON 读取（防大包/畸形 JSON 在限流超限后继续白耗 Worker CPU）
 */
export async function readJsonAfterIpRateLimit(
  request,
  db,
  checkRateLimitFn,
  readJsonWithLimitFn,
  { scopePrefix, ip, ipMaxPerHour = 200, windowSecs = 3600, salt = "", maxBytes, rateLimitMessage }
) {
  const ipAllowed = await checkRateLimitFn(
    db,
    `${scopePrefix}_ip`,
    ip,
    ipMaxPerHour,
    windowSecs,
    salt
  );
  if (!ipAllowed) {
    return { error: rateLimitMessage, status: 429 };
  }
  return await readJsonWithLimitFn(request, maxBytes);
}

/**
 * 二级限流校验（对齐 heartbeat.js）：
 * 1) 粗粒度单出口 IP 阈值（默认 200/h），防止同机场热门节点多用户共用出口 IP 误触发 429；
 * 2) 细粒度 `ip:installHash` 阈值（如 fb=15/h、tel=30/h、wish=20/h），精准拦截单设备高频刷接口。
 */
export async function checkTwoTierRateLimit(
  db,
  checkRateLimitFn,
  scopePrefix,
  ip,
  installHash,
  ipMaxPerHour,
  deviceMaxPerHour,
  windowSecs,
  salt = ""
) {
  const ipAllowed = await checkRateLimitFn(
    db,
    `${scopePrefix}_ip`,
    ip,
    ipMaxPerHour,
    windowSecs,
    salt
  );
  if (!ipAllowed) {
    return false;
  }
  return await checkDeviceTierRateLimit(
    db,
    checkRateLimitFn,
    scopePrefix,
    ip,
    installHash,
    deviceMaxPerHour,
    windowSecs,
    salt
  );
}

/**
 * 1) `?kind=event&id=<id>`（或 `&client_event_id=<cid>&install_id=<hash>`）：
 *    返回单条 `telemetry_events` 完整详情并解析 `event_json` 为 `event_payload`（直接查看 `diagTrail`/`dnsProbe`/`runtimeSnap`）+ 配对 `resolution`
 */
export async function handleAdminSingleEventQuery(env, url, jsonResp) {
  const rawId = (url.searchParams.get("id") || "").trim();
  const clientEventId = (url.searchParams.get("client_event_id") || "").trim();
  const installId = (url.searchParams.get("install_id") || "").trim();

  let row = null;
  if (rawId && /^\d+$/.test(rawId)) {
    row = await env.DB.prepare(
      `SELECT id, client_event_id, install_id_hash, app_version, category, event_type, level, tag, signature, event_json, repeat_count, last_seen_at, created_at_unix
       FROM telemetry_events WHERE id = ?`
    )
      .bind(Number(rawId))
      .first();
  } else if (clientEventId && installId) {
    row = await env.DB.prepare(
      `SELECT id, client_event_id, install_id_hash, app_version, category, event_type, level, tag, signature, event_json, repeat_count, last_seen_at, created_at_unix
       FROM telemetry_events WHERE install_id_hash = ? AND client_event_id = ?`
    )
      .bind(installId, clientEventId)
      .first();
  } else if (clientEventId) {
    row = await env.DB.prepare(
      `SELECT id, client_event_id, install_id_hash, app_version, category, event_type, level, tag, signature, event_json, repeat_count, last_seen_at, created_at_unix
       FROM telemetry_events WHERE client_event_id = ? ORDER BY id DESC LIMIT 1`
    )
      .bind(clientEventId)
      .first();
  } else {
    return jsonResp({ ok: false, message: "缺少 event id 或 client_event_id 参数" }, 400);
  }

  if (!row) {
    return jsonResp({ ok: false, message: "未找到对应的遥测诊断事件" }, 404);
  }

  const eventPayload = safeParseEventJson(row.event_json);
  const resMap = await fetchResolutionRowsForFailures(env.DB, [row]);
  const devResolves = resMap.get(String(row.install_id_hash || "")) || [];
  const resolution = matchResolutionForFailureRow(row, devResolves);

  const { event_json: _omitted, ...meta } = row;
  return jsonResp({
    ok: true,
    event: {
      ...meta,
      event_payload: eventPayload,
      resolution,
    },
  });
}

/**
 * 2) `?kind=events`：支持 `&event_type=&tag=&version=&limit=`（上限 100），
 *    并自动关联同设备 `fix_incident_resolved` 标注每条故障终态 `resolution`
 */
export async function handleAdminEventsListQuery(env, url, jsonResp) {
  const eventType = (url.searchParams.get("event_type") || "").trim().slice(0, 64);
  const tag = (url.searchParams.get("tag") || "").trim().slice(0, 64);
  const version = (url.searchParams.get("version") || "").trim().slice(0, 32);
  const rawLimit = Number(url.searchParams.get("limit") || 30);
  const limit = Number.isFinite(rawLimit) ? Math.max(1, Math.min(100, Math.floor(rawLimit))) : 30;

  const conds = [];
  const binds = [];
  if (eventType) {
    conds.push("event_type = ?");
    binds.push(eventType);
  }
  if (tag) {
    conds.push("tag = ?");
    binds.push(tag);
  }
  if (version) {
    conds.push("app_version = ?");
    binds.push(version);
  }
  const whereClause = conds.length > 0 ? `WHERE ${conds.join(" AND ")}` : "";
  const sql = `SELECT id, client_event_id, install_id_hash, app_version, category, event_type, level, tag, signature, repeat_count, last_seen_at, created_at_unix FROM telemetry_events ${whereClause} ORDER BY last_seen_at DESC, created_at_unix DESC LIMIT ?`;
  const evList = await env.DB.prepare(sql)
    .bind(...binds, limit)
    .all();
  const rows = evList?.results || [];

  const resMap = await fetchResolutionRowsForFailures(env.DB, rows);
  const items = rows.map((r) => {
    const devResolves = resMap.get(String(r.install_id_hash || "")) || [];
    return {
      ...r,
      resolution: matchResolutionForFailureRow(r, devResolves),
    };
  });
  return jsonResp({ ok: true, items });
}

/**
 * 3) `?kind=device&install_id=<hash>`：聚合返回设备档案、最近 80 条遥测事件（含解析后的 `env` 摘要与故障-升级-恢复配对链）及关联工单单号列表
 */
export async function handleAdminDeviceTimelineQuery(env, url, jsonResp) {
  const installId = (url.searchParams.get("install_id") || "").trim().slice(0, 64);
  if (!installId) {
    return jsonResp({ ok: false, message: "缺少 install_id 参数" }, 400);
  }

  const [deviceRow, eventsRes, ticketsRes] = await Promise.all([
    env.DB.prepare(
      "SELECT install_id_hash, first_seen_unix, first_seen_iso, last_seen_unix, last_seen_iso, first_version, last_version, os_arch, ip_masked, client_country, last_event, total_heartbeats FROM device_installs WHERE install_id_hash = ?"
    )
      .bind(installId)
      .first(),
    env.DB.prepare(
      "SELECT id, client_event_id, install_id_hash, app_version, category, event_type, level, tag, signature, event_json, repeat_count, last_seen_at, created_at_unix FROM telemetry_events WHERE install_id_hash = ? ORDER BY created_at_unix DESC, id DESC LIMIT 80"
    )
      .bind(installId)
      .all(),
    env.DB.prepare(
      "SELECT ticket_id, app_version, bytes_size, client_country, created_at_iso, created_at_unix FROM feedback_reports WHERE install_id_hash = ? ORDER BY created_at_unix DESC LIMIT 30"
    )
      .bind(installId)
      .all(),
  ]);

  const rawEvents = eventsRes?.results || [];
  const resMap = await fetchResolutionRowsForFailures(env.DB, rawEvents);
  const resolveRows = resMap.get(installId) || [];

  const timeline = rawEvents.map((r) => {
    const parsed = safeParseEventJson(r.event_json);
    const envObj = parsed && typeof parsed.env === "object" ? parsed.env : null;
    const trailLen = Array.isArray(envObj?.diagTrail) ? envObj.diagTrail.length : 0;
    const { event_json: _omitted, ...base } = r;
    return {
      ...base,
      has_diag_trail: trailLen > 0,
      diag_trail_count: trailLen,
      has_dns_probe: Array.isArray(envObj?.dnsProbe),
      runtime_snap: envObj?.runtimeSnap || null,
      env_summary: envObj
        ? {
            failedStatus: envObj.failedStatus ?? null,
            failedSummary: envObj.failedSummary ?? null,
            resolvedBy: envObj.resolvedBy ?? null,
            resolvedVersion: envObj.resolvedVersion ?? null,
            attempts: envObj.attempts ?? null,
            elapsedSecs: envObj.elapsedSecs ?? null,
          }
        : null,
      resolution: matchResolutionForFailureRow(r, resolveRows),
    };
  });

  return jsonResp({
    ok: true,
    install_id_hash: installId,
    device: deviceRow || null,
    events: timeline,
    tickets: ticketsRes?.results || [],
  });
}

function safeParseJsonArray(raw) {
  try {
    const parsed = JSON.parse(raw || "[]");
    return Array.isArray(parsed) ? parsed : [];
  } catch {
    return [];
  }
}

/**
 * 4) `?kind=wishlist`：管理端祈愿池全量聚合查询（从 index.js 抽离减重，保持口径 100% 不变）
 */
export async function handleAdminWishlistQuery(env, safeScalarStr, jsonResp) {
  const [totalsRow, identDevicesRow, anonRow, uniqueIpsRow] = await Promise.all([
    env.DB.prepare("SELECT COUNT(*) AS total_submissions FROM wishlist_submissions").first(),
    env.DB.prepare("SELECT COUNT(DISTINCT install_id_hash) AS unique_devices FROM wishlist_submissions WHERE install_id_hash != ? AND install_id_hash != ?").bind("anonymous", "").first(),
    env.DB.prepare("SELECT COUNT(*) AS anonymous_submissions FROM wishlist_submissions WHERE install_id_hash = ? OR install_id_hash = ?").bind("anonymous", "").first(),
    env.DB.prepare("SELECT COUNT(DISTINCT client_ip) AS unique_ips FROM wishlist_submissions WHERE client_ip != ? AND client_ip != ?").bind("unknown", "").first(),
  ]);

  const MAX_AGG_ROWS = 5000;
  const PAGE_SIZE = 500;
  const itemCounts = new Map();
  const customCounts = new Map();
  const seenItemVote = new Set();
  const seenCustomVote = new Set();
  const recent = [];
  let scannedRows = 0;
  let lastId = Number.MAX_SAFE_INTEGER;

  while (scannedRows < MAX_AGG_ROWS) {
    const pageLimit = Math.min(PAGE_SIZE, MAX_AGG_ROWS - scannedRows);
    const batch =
      (
        await env.DB.prepare(
          "SELECT id, install_id_hash, device_info, client_ip, client_country, app_version, selected_items_json, custom_wishes_json, created_at_iso FROM wishlist_submissions WHERE id < ? ORDER BY id DESC LIMIT ?"
        )
          .bind(lastId, pageLimit)
          .all()
      ).results || [];
    if (batch.length === 0) break;
    for (const r of batch) {
      if (scannedRows >= MAX_AGG_ROWS) break;
      scannedRows += 1;
      if (recent.length < 50) {
        recent.push({
          id: r.id,
          install_id_hash: r.install_id_hash,
          device_info: r.device_info,
          client_ip: r.client_ip,
          client_country: r.client_country,
          app_version: r.app_version,
          selected_items: safeParseJsonArray(r.selected_items_json),
          custom_wishes: safeParseJsonArray(r.custom_wishes_json),
          created_at_iso: r.created_at_iso,
        });
      }
      const cleanHash = safeScalarStr(r.install_id_hash, "").trim();
      const devKey = cleanHash && cleanHash !== "anonymous" ? cleanHash : `row:${r.id}`;
      for (const rawItem of safeParseJsonArray(r.selected_items_json)) {
        const s = safeScalarStr(rawItem, "").trim();
        if (!s) continue;
        const voteKey = `${devKey}\0${s}`;
        if (seenItemVote.has(voteKey)) continue;
        seenItemVote.add(voteKey);
        itemCounts.set(s, (itemCounts.get(s) || 0) + 1);
      }
      for (const rawCustom of safeParseJsonArray(r.custom_wishes_json)) {
        const c = safeScalarStr(rawCustom, "").trim();
        if (!c) continue;
        const voteKey = `${devKey}\0${c}`;
        if (seenCustomVote.has(voteKey)) continue;
        seenCustomVote.add(voteKey);
        customCounts.set(c, (customCounts.get(c) || 0) + 1);
      }
      lastId = r.id;
    }
    if (batch.length < pageLimit) break;
  }

  const totalSubmissions = Math.max(Number(totalsRow?.total_submissions ?? 0), scannedRows);
  const ranking = Array.from(itemCounts.entries())
    .sort((a, b) => b[1] - a[1])
    .map(([name, votes]) => ({ name, votes }));
  const customWishesObj = Object.create(null);
  for (const [k, v] of customCounts.entries()) {
    if (k === "__proto__" || k === "constructor" || k === "prototype") continue;
    customWishesObj[k] = v;
  }

  return jsonResp({
    ok: true,
    summary: {
      total_submissions: totalSubmissions,
      unique_devices: Number(identDevicesRow?.unique_devices ?? 0),
      anonymous_submissions: Number(anonRow?.anonymous_submissions ?? 0),
      unique_ips: Number(uniqueIpsRow?.unique_ips ?? 0),
      ranking_sample_limit: MAX_AGG_ROWS,
      sampled_rows: scannedRows,
      truncated: totalSubmissions > scannedRows,
      ranking,
      custom_wishes: customWishesObj,
    },
    recent,
  });
}

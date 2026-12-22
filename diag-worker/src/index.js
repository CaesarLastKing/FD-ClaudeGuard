/**
 * FD Claude Guard 脱敏诊断日志与排障工单接收服务（Cloudflare Worker + D1）
 *
 * 100% 对齐客户端 src-tauri/src/telemetry/mod.rs 契约：
 * - POST /api/v1/feedback/report  主动一键上报脱敏诊断，返回唯一工单号 FD-YYYYMMDD-XXXXXXXX
 * - POST /api/v1/telemetry/batch  后台低频 L2 高价值故障事件（熔断/防裸奔/致命报错）
 * - GET  /api/v1/admin/ticket     作者凭 Bearer ADMIN_QUERY_KEY 按工单号或最近列表查单
 * - GET  /health                  健康探针
 */

import {
  handleHeartbeatRequest,
  maskIpAddress,
  normalizeValidClientEventId,
  normalizeValidInstallIdHash,
  queryGrowthDailyRowsWithFallback,
} from "./heartbeat.js";
import {
  handleAdminDeviceTimelineQuery,
  handleAdminEventsListQuery,
  handleAdminSingleEventQuery,
  handleAdminWishlistQuery,
} from "./admin_diag.js";
import {
  SAFE_META_KEY_RE,
  SENSITIVE_KEY_RE,
  isSensitiveJsonKey,
  safeScalarStr,
  scrubSensitiveHeaders,
  scrubSensitiveText,
  scrubSensitiveValue,
} from "./sanitize.js";
import {
  BAD_REQ_IP_LIMIT,
  BAD_REQ_IP_WINDOW_SECS,
  checkDeviceTierRateLimit,
  checkRateLimit,
  checkTwoTierRateLimit,
  checkWeightedRateLimit,
  hashWindowRateBucketKey,
  isRateLimitExceeded,
  readJsonAfterIpRateLimit,
  recordBadRequestAndCheckAllowed,
} from "./rate_limit.js";

// 保持历史导出 100% 兼容，便于单测直接引用脱敏与限流纯函数
export {
  BAD_REQ_IP_LIMIT,
  BAD_REQ_IP_WINDOW_SECS,
  SAFE_META_KEY_RE,
  SENSITIVE_KEY_RE,
  checkDeviceTierRateLimit,
  checkRateLimit,
  checkTwoTierRateLimit,
  checkWeightedRateLimit,
  hashWindowRateBucketKey,
  isRateLimitExceeded,
  isSensitiveJsonKey,
  readJsonAfterIpRateLimit,
  recordBadRequestAndCheckAllowed,
  safeScalarStr,
  scrubSensitiveHeaders,
  scrubSensitiveText,
  scrubSensitiveValue,
};

const MAX_FEEDBACK_BYTES = 512 * 1024; // 单次主动排障上报上限 512 KB
const MAX_FEEDBACK_BYTES_PER_IP_HOUR = 8 * 1024 * 1024; // 单 IP 每小时排障上报字节配额 8 MB
const MAX_FEEDBACK_IP_HITS_PER_HOUR = 40; // 单 IP 每小时排障上报次数上限 40 次
const MAX_BATCH_BYTES = 128 * 1024; // 单次 L2 批量事件上限 128 KB
const MAX_EVENTS_PER_BATCH = 15;
const MAX_TELEMETRY_EVENTS_PER_IP_HOUR = 300; // 单出口 IP 每小时遥测事件写入上限（防轮换 install_id_hash 刷爆永久表）
// 云端诊断工单、遥测日志、日活明细、总装机表与功能祈愿投票均长期留存不自动删除（定时任务仅清理过期限流桶）

function jsonResp(data, status = 200) {
  return new Response(JSON.stringify(data), { status, headers: { "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store" } });
}

function generateTicketId(now) {
  const yyyy = now.getUTCFullYear(), mm = String(now.getUTCMonth() + 1).padStart(2, "0"), dd = String(now.getUTCDate()).padStart(2, "0");
  const buf = new Uint8Array(4);
  crypto.getRandomValues(buf);
  return `FD-${yyyy}${mm}${dd}-${Array.from(buf, (b) => b.toString(16).padStart(2, "0")).join("").toUpperCase()}`;
}

/** 恒定时间 Bearer 密钥校验（先 SHA-256 归一定长 32 字节再使用 timingSafeEqual，杜绝长度与逐字符时序侧信道） */
async function verifyBearerTokenConstantTime(authHeader, expectedSecret) {
  if (!expectedSecret || typeof expectedSecret !== "string") return false;
  const enc = new TextEncoder();
  const [aBuf, bBuf] = await Promise.all([
    crypto.subtle.digest("SHA-256", enc.encode(String(authHeader || ""))),
    crypto.subtle.digest("SHA-256", enc.encode(`Bearer ${expectedSecret}`)),
  ]);
  const a = new Uint8Array(aBuf), b = new Uint8Array(bBuf);
  if (typeof crypto.subtle.timingSafeEqual === "function") return crypto.subtle.timingSafeEqual(a, b);
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}

async function readJsonWithLimit(request, maxBytes) {
  const clHeader = request.headers.get("Content-Length");
  if (clHeader !== null) {
    const declared = Number(clHeader);
    if (Number.isFinite(declared) && declared > maxBytes) {
      return { error: `载荷大小超出限制 (${declared} B / 上限 ${maxBytes} B)`, status: 413 };
    }
  }

  let bytes = 0;
  let raw = "";
  if (request.body && typeof request.body.getReader === "function") {
    const reader = request.body.getReader();
    const decoder = new TextDecoder("utf-8", { fatal: false });
    const chunks = [];
    try {
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        if (!value) continue;
        bytes += value.byteLength;
        if (bytes > maxBytes) {
          try { await reader.cancel(); } catch {}
          return { error: `载荷大小超出限制 (>${maxBytes} B)`, status: 413 };
        }
        chunks.push(decoder.decode(value, { stream: true }));
      }
      chunks.push(decoder.decode());
      raw = chunks.join("");
    } catch {
      return { error: "读取请求体失败", status: 400 };
    }
  } else {
    raw = await request.text();
    bytes = new TextEncoder().encode(raw).length;
    if (bytes > maxBytes) {
      return { error: `载荷大小超出限制 (${bytes} B / 上限 ${maxBytes} B)`, status: 413 };
    }
  }

  if (bytes === 0) {
    return { error: "请求体为空", status: 400 };
  }
  try {
    const rawParsed = JSON.parse(raw);
    if (!rawParsed || typeof rawParsed !== "object" || Array.isArray(rawParsed)) {
      return { error: "请求体必须为 JSON 对象", status: 400 };
    }
    // 必须在 JSON.parse 之后递归脱敏，杜绝 \uXXXX 转义绕过在落盘序列化时还原明文凭据
    const parsed = scrubSensitiveValue(rawParsed);
    const rawClean = JSON.stringify(parsed);
    return { parsed, rawClean, bytes };
  } catch {
    return { error: "无效的 JSON 请求体", status: 400 };
  }
}

export default {
  async fetch(request, env) {
    try {
      return await handleFetch(request, env);
    } catch (err) {
      let safePath = "<invalid-url>";
      try { safePath = new URL(request.url).pathname; } catch {}
      console.error(`[diag-worker] unhandled error on ${request?.method || "UNKNOWN"} ${safePath}: ${String(err?.message || err || "unknown")}`);
      return jsonResp({ ok: false, message: "服务内部处理异常，请稍后重试" }, 500);
    }
  },

  /** 定时仅清理过期限流桶；云端诊断工单、遥测日志、日活明细、总装机表与功能祈愿池全部长期留存不删除 */
  async scheduled(_event, env) {
    const now = Math.floor(Date.now() / 1000);
    await env.DB.batch([env.DB.prepare("DELETE FROM rate_limits WHERE expires_at_unix < ?").bind(now)]);
  },
};

/** 仅信任 Cloudflare 边缘注入的 CF-Connecting-IP，缺失统一归入共享 "unknown" 桶，绝不读可伪造头 */
function resolveClientIp(request) {
  return (request.headers.get("CF-Connecting-IP") || "").trim() || "unknown";
}

/** 1. POST /api/v1/feedback/report：主动一键上报脱敏排障单号（滑动窗 + 原子字节预扣 + 畸形包隔离） */
async function handleFeedbackReport(request, env, { ip, country, rlSalt }) {
  const clHeader = request.headers.get("Content-Length");
  const declaredBytes = clHeader !== null ? Number(clHeader) : 0;
  const projectedBytes =
    Number.isFinite(declaredBytes) && declaredBytes > 0 && declaredBytes <= MAX_FEEDBACK_BYTES ? declaredBytes : 0;
  if (await isRateLimitExceeded(env.DB, "fb_bytes_ip", ip, MAX_FEEDBACK_BYTES_PER_IP_HOUR, rlSalt, 3600, projectedBytes)) {
    return jsonResp({ ok: false, message: "上报流量超出小时配额，请稍后再试" }, 429);
  }
  const body = await readJsonAfterIpRateLimit(request, env.DB, checkRateLimit, readJsonWithLimit, {
    scopePrefix: "fb",
    ip,
    ipMaxPerHour: MAX_FEEDBACK_IP_HITS_PER_HOUR,
    maxBytes: MAX_FEEDBACK_BYTES,
    salt: rlSalt,
    rateLimitMessage: "上报过于频繁，请稍后再试",
  });
  if (body.error) {
    return jsonResp({ ok: false, message: body.error }, body.status);
  }

  const parsed = body.parsed || {};
  const installHash = normalizeValidInstallIdHash(parsed.install_id_hash ?? parsed.installIdHash);
  if (!installHash) {
    if (!(await recordBadRequestAndCheckAllowed(env.DB, checkRateLimit, ip, rlSalt))) {
      return jsonResp({ ok: false, message: "上报过于频繁，请稍后再试" }, 429);
    }
    return jsonResp({ ok: false, message: "无效的匿名设备标识格式" }, 400);
  }
  if (!(await checkRateLimit(env.DB, "fb_ip", ip, MAX_FEEDBACK_IP_HITS_PER_HOUR, 3600, rlSalt))) {
    return jsonResp({ ok: false, message: "上报过于频繁，请稍后再试" }, 429);
  }
  if (!(await checkDeviceTierRateLimit(env.DB, checkRateLimit, "fb", ip, installHash, 15, 3600, rlSalt))) {
    return jsonResp({ ok: false, message: "上报过于频繁，请稍后再试" }, 429);
  }
  // 原子字节预扣：单条条件 UPSERT 同时检查并累加字节配额，超限直接拒绝且不污染计数，彻底消除并发 TOCTOU
  if (!(await checkWeightedRateLimit(env.DB, "fb_bytes_ip", ip, body.bytes, MAX_FEEDBACK_BYTES_PER_IP_HOUR, 3600, rlSalt))) {
    return jsonResp({ ok: false, message: "上报流量超出小时配额，请稍后再试" }, 429);
  }

  const now = new Date();
  const nowUnix = Math.floor(now.getTime() / 1000);
  const createdAtIso = now.toISOString();
  const ticketId = generateTicketId(now);
  const appVersion = safeScalarStr(parsed.app_version ?? parsed.appVersion, "unknown").slice(0, 32) || "unknown";

  await env.DB.prepare(
    `INSERT INTO feedback_reports
     (ticket_id, install_id_hash, app_version, payload_json, bytes_size, client_country, created_at_unix, created_at_iso)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
  )
    .bind(ticketId, installHash, appVersion, body.rawClean, body.bytes, country.slice(0, 8), nowUnix, createdAtIso)
    .run();

  return jsonResp({ ok: true, ticket_id: ticketId, created_at: createdAtIso, uploaded_bytes: body.bytes });
}

/** 2. POST /api/v1/telemetry/batch：后台 L2 低频故障事件批量上报（畸形包前置走 bad_req_ip，防耗尽共享 NAT 业务桶） */
async function handleTelemetryBatch(request, env, { ip, rlSalt }) {
  const body = await readJsonAfterIpRateLimit(request, env.DB, checkRateLimit, readJsonWithLimit, {
    scopePrefix: "tel",
    ip,
    maxBytes: MAX_BATCH_BYTES,
    salt: rlSalt,
    rateLimitMessage: "rate limited",
  });
  if (body.error) {
    return jsonResp({ ok: false, message: body.error }, body.status);
  }

  const rejectBad = async (message) => {
    if (!(await recordBadRequestAndCheckAllowed(env.DB, checkRateLimit, ip, rlSalt))) {
      return jsonResp({ ok: false, message: "rate limited" }, 429);
    }
    return jsonResp({ ok: false, message }, 400);
  };

  const rawEvents = Array.isArray(body.parsed?.events) ? body.parsed.events : [];
  if (rawEvents.length === 0 || rawEvents.length > MAX_EVENTS_PER_BATCH) {
    return await rejectBad("事件数组为空或超过单批上限");
  }
  const events = rawEvents.filter((ev) => ev && typeof ev === "object" && !Array.isArray(ev));
  if (events.length !== rawEvents.length) {
    return await rejectBad("事件数组元素必须为 JSON 对象");
  }

  const parsed = body.parsed || {};
  const installHash = normalizeValidInstallIdHash(parsed.install_id_hash ?? parsed.installIdHash);
  if (!installHash) {
    return await rejectBad("无效的匿名设备标识格式");
  }
  // 严禁缺失或非法 client_event_id 回退生成随机 UUID 灌写永久表
  const eventCids = [];
  for (const ev of events) {
    const cid = normalizeValidClientEventId(ev?.client_event_id);
    if (!cid) {
      return await rejectBad("事件缺少有效的 client_event_id");
    }
    eventCids.push(cid);
  }

  if (!(await checkRateLimit(env.DB, "tel_ip", ip, 200, 3600, rlSalt))) {
    return jsonResp({ ok: false, message: "rate limited" }, 429);
  }
  if (!(await checkDeviceTierRateLimit(env.DB, checkRateLimit, "tel", ip, installHash, 30, 3600, rlSalt))) {
    return jsonResp({ ok: false, message: "rate limited" }, 429);
  }
  if (!(await checkWeightedRateLimit(env.DB, "tel_ev_ip", ip, events.length, MAX_TELEMETRY_EVENTS_PER_IP_HOUR, 3600, rlSalt))) {
    return jsonResp({ ok: false, message: "rate limited" }, 429);
  }

  const appVersion = safeScalarStr(parsed.app_version ?? parsed.appVersion, "unknown").slice(0, 32) || "unknown";
  const nowUnix = Math.floor(Date.now() / 1000);
  // 服务端原子幂等去重：依靠 (install_id_hash, client_event_id) 唯一索引 + 单条 UPSERT 累加 repeat_count
  const stmts = events.map((ev, idx) =>
    env.DB.prepare(
      `INSERT INTO telemetry_events
       (client_event_id, install_id_hash, app_version, category, event_type, level, tag, signature, event_json, created_at_unix, repeat_count, last_seen_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?)
       ON CONFLICT(install_id_hash, client_event_id) DO UPDATE SET
         repeat_count = telemetry_events.repeat_count + 1,
         last_seen_at = ?
       RETURNING repeat_count`
    ).bind(
      eventCids[idx],
      installHash,
      appVersion,
      safeScalarStr(ev?.category, "unknown").slice(0, 32) || "unknown",
      safeScalarStr(ev?.event_type, "unknown").slice(0, 64) || "unknown",
      safeScalarStr(ev?.level, "info").slice(0, 16) || "info",
      safeScalarStr(ev?.tag, "").slice(0, 64),
      safeScalarStr(ev?.signature, "").slice(0, 240),
      JSON.stringify(ev),
      nowUnix,
      nowUnix,
      nowUnix
    )
  );

  const batchResults = await env.DB.batch(stmts);
  let accepted = 0;
  let deduped = 0;
  for (let i = 0; i < events.length; i++) {
    const rep = Number(batchResults?.[i]?.results?.[0]?.repeat_count ?? 1);
    if (rep > 1) deduped += 1;
    else accepted += 1;
  }
  return jsonResp({ ok: true, accepted, deduped });
}

/** 2.5 POST /api/v1/wishlist：AI 工具箱功能祈愿池提交（畸形包前置走 bad_req_ip，防耗尽共享 NAT 业务桶） */
async function handleWishlistSubmit(request, env, { ip, country, rlSalt }) {
  const body = await readJsonAfterIpRateLimit(request, env.DB, checkRateLimit, readJsonWithLimit, {
    scopePrefix: "wish",
    ip,
    maxBytes: 16 * 1024,
    salt: rlSalt,
    rateLimitMessage: "提交过于频繁，请稍后再试",
  });
  if (body.error) {
    return jsonResp({ ok: false, message: body.error }, body.status);
  }

  const parsed = body.parsed || {};
  const installHash = normalizeValidInstallIdHash(parsed.install_id_hash ?? parsed.installIdHash);
  if (!installHash) {
    if (!(await recordBadRequestAndCheckAllowed(env.DB, checkRateLimit, ip, rlSalt))) {
      return jsonResp({ ok: false, message: "提交过于频繁，请稍后再试" }, 429);
    }
    return jsonResp({ ok: false, message: "无效的匿名设备标识格式" }, 400);
  }

  const selectedItems = Array.isArray(parsed.selected_items || parsed.selectedItems)
    ? (parsed.selected_items || parsed.selectedItems)
        .map((s) => safeScalarStr(s, "").trim().slice(0, 32))
        .filter(Boolean)
        .slice(0, 20)
    : [];
  const customWishes = Array.isArray(parsed.custom_wishes || parsed.customWishes)
    ? (parsed.custom_wishes || parsed.customWishes)
        .map((s) => safeScalarStr(s, "").trim().slice(0, 20))
        .filter(Boolean)
        .slice(0, 10)
    : [];
  if (selectedItems.length === 0 && customWishes.length === 0) {
    if (!(await recordBadRequestAndCheckAllowed(env.DB, checkRateLimit, ip, rlSalt))) {
      return jsonResp({ ok: false, message: "提交过于频繁，请稍后再试" }, 429);
    }
    return jsonResp({ ok: false, message: "祈愿内容为空" }, 400);
  }

  if (!(await checkRateLimit(env.DB, "wish_ip", ip, 200, 3600, rlSalt))) {
    return jsonResp({ ok: false, message: "提交过于频繁，请稍后再试" }, 429);
  }
  if (!(await checkDeviceTierRateLimit(env.DB, checkRateLimit, "wish", ip, installHash, 20, 3600, rlSalt))) {
    return jsonResp({ ok: false, message: "提交过于频繁，请稍后再试" }, 429);
  }

  const deviceInfo = scrubSensitiveText(
    safeScalarStr(parsed.device_info ?? parsed.deviceInfo ?? request.headers.get("User-Agent"), "")
  ).slice(0, 240);
  const appVersion = safeScalarStr(parsed.app_version ?? parsed.appVersion, "unknown").slice(0, 32) || "unknown";
  const now = new Date();
  const nowUnix = Math.floor(now.getTime() / 1000);
  const createdAtIso = now.toISOString();

  await env.DB.prepare(
    `INSERT INTO wishlist_submissions
     (install_id_hash, device_info, client_ip, client_country, app_version, selected_items_json, custom_wishes_json, created_at_unix, created_at_iso)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`
  )
    .bind(
      installHash,
      deviceInfo,
      maskIpAddress(ip).slice(0, 48),
      country.slice(0, 8),
      appVersion,
      JSON.stringify(selectedItems),
      JSON.stringify(customWishes),
      nowUnix,
      createdAtIso
    )
    .run();

  return jsonResp({ ok: true, created_at: createdAtIso });
}

/** 3. GET /api/v1/admin/ticket：作者私有查单接口（滑窗限流、失败熔断与恒定时间鉴权） */
async function handleAdminTicket(request, env, url, { ip, rlSalt }) {
  if (!(await checkRateLimit(env.DB, "adm", ip, 60, 3600, rlSalt))) {
    return jsonResp({ ok: false, message: "请求过于频繁，请稍后再试" }, 429);
  }
  if (await isRateLimitExceeded(env.DB, "adm_fail", ip, 10, rlSalt)) {
    return jsonResp({ ok: false, message: "鉴权失败次数过多，已临时限流" }, 429);
  }
  const authed = await verifyBearerTokenConstantTime(request.headers.get("Authorization") || "", env.ADMIN_QUERY_KEY);
  if (!authed) {
    if (!(await checkRateLimit(env.DB, "adm_fail", ip, 10, 3600, rlSalt))) {
      return jsonResp({ ok: false, message: "鉴权失败次数过多，已临时限流" }, 429);
    }
    return jsonResp({ ok: false, message: "Unauthorized" }, 401);
  }

  const kind = (url.searchParams.get("kind") || "").trim();
  if (kind === "event") return await handleAdminSingleEventQuery(env, url, jsonResp);
  if (kind === "events") return await handleAdminEventsListQuery(env, url, jsonResp);
  if (kind === "device") return await handleAdminDeviceTimelineQuery(env, url, jsonResp);
  if (kind === "wishlist") return await handleAdminWishlistQuery(env, safeScalarStr, jsonResp);
  const ticketId = (url.searchParams.get("id") || "").trim();
  if (ticketId) {
    const row = await env.DB.prepare(
      "SELECT ticket_id, install_id_hash, app_version, bytes_size, client_country, created_at_iso, payload_json FROM feedback_reports WHERE ticket_id = ?"
    ).bind(ticketId).first();
    if (!row) return jsonResp({ ok: false, message: "未找到该排障单号" }, 404);
    let parsedPayload = null;
    try {
      parsedPayload = JSON.parse(row.payload_json || "null");
    } catch {
      parsedPayload = { _corrupted_raw: String(row.payload_json || "").slice(0, 512) };
    }
    return jsonResp({ ok: true, report: { ...row, payload: parsedPayload, payload_json: undefined } });
  }
  if (kind === "growth") {
    const onlineCutoff = Math.floor(Date.now() / 1000) - 35 * 60;
    const todayUtc = new Date().toISOString().slice(0, 10);
    const [totalRow, onlineRow, dauRow, wauRow, mauRow, versionRows, dailyRows] = await Promise.all([
      env.DB.prepare("SELECT COUNT(*) AS cnt FROM device_installs").first(),
      env.DB.prepare("SELECT COUNT(*) AS cnt FROM device_installs WHERE last_seen_unix >= ? AND last_event != 'stop'").bind(onlineCutoff).first(),
      env.DB.prepare("SELECT COUNT(DISTINCT install_id_hash) AS cnt FROM device_daily_activity WHERE day_utc = ?").bind(todayUtc).first(),
      env.DB.prepare("SELECT COUNT(DISTINCT install_id_hash) AS cnt FROM device_daily_activity WHERE day_utc >= date('now', '-6 days')").first(),
      env.DB.prepare("SELECT COUNT(DISTINCT install_id_hash) AS cnt FROM device_daily_activity WHERE day_utc >= date('now', '-29 days')").first(),
      env.DB.prepare("SELECT last_version AS version, COUNT(*) AS cnt FROM device_installs GROUP BY last_version ORDER BY cnt DESC").all(),
      queryGrowthDailyRowsWithFallback(env.DB),
    ]);
    return jsonResp({
      ok: true,
      summary: {
        total_installs: Number(totalRow?.cnt || 0),
        online_35m: Number(onlineRow?.cnt || 0),
        dau_today: Number(dauRow?.cnt || 0),
        wau_7d: Number(wauRow?.cnt || 0),
        mau_30d: Number(mauRow?.cnt || 0),
      },
      versions: versionRows.results || [],
      daily: dailyRows.results || [],
    });
  }

  const list = await env.DB.prepare(
    "SELECT ticket_id, install_id_hash, app_version, bytes_size, client_country, created_at_iso FROM feedback_reports ORDER BY created_at_unix DESC LIMIT 30"
  ).all();
  return jsonResp({ ok: true, items: list.results || [] });
}

async function handleFetch(request, env) {
  const rlSalt = String(env.RATE_LIMIT_SALT || "");
  const url = new URL(request.url);
  const path = url.pathname;
  const ip = resolveClientIp(request);
  const country = request.headers.get("CF-IPCountry") || "";
  const ctx = { ip, country, rlSalt };

  if (request.method === "GET" && path === "/health") {
    return jsonResp({ ok: true, service: "fd-claude-guard-diag", storage: "d1" });
  }
  if (request.method === "POST" && path === "/api/v1/feedback/report") {
    return await handleFeedbackReport(request, env, ctx);
  }
  if (request.method === "POST" && path === "/api/v1/telemetry/batch") {
    return await handleTelemetryBatch(request, env, ctx);
  }
  if (request.method === "POST" && path === "/api/v1/wishlist") {
    return await handleWishlistSubmit(request, env, ctx);
  }
  if (request.method === "POST" && path === "/api/v1/heartbeat") {
    return await handleHeartbeatRequest(request, env, {
      ip,
      country,
      rlSalt,
      checkRateLimit,
      isRateLimitExceeded,
      readJsonWithLimit,
      safeScalarStr,
      jsonResp,
    });
  }
  if (request.method === "GET" && path === "/api/v1/admin/ticket") {
    return await handleAdminTicket(request, env, url, ctx);
  }
  return jsonResp({ ok: false, message: "Not Found" }, 404);
}

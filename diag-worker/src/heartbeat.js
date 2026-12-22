/**
 * 匿名设备活跃心跳写入、标识格式校验与增长查询辅助（含 003_add_preflight_latency.sql 未迁移时的自动降级）
 *
 * 独立拆出以保证 diag-worker/src/index.js 体积收敛，并确保线上 D1 在
 * migrations/003_add_preflight_latency.sql 尚未执行时不会导致所有心跳 500 丢数据。
 */

import {
  isRateLimitExceeded as defaultIsRateLimitExceeded,
  recordBadRequestAndCheckAllowed,
} from "./rate_limit.js";

const INSTALL_ID_HASH_RE = /^[0-9a-f]{8,64}$/;
const CLIENT_EVENT_ID_RE = /^[A-Za-z0-9:._-]{3,96}$/;
const MAX_HEARTBEAT_IP_HITS_PER_HOUR = 120; // 单出口 IP 每小时心跳粗限流（允许同 IP ~30 台真实设备正常 2~3 次/h）
const MAX_HEARTBEAT_NEW_DEVICES_PER_IP_DAY = 30; // 单出口 IP 每日允许新增活跃设备上限（防轮换 install_id_hash 污染 DAU）
const MAX_HEARTBEAT_DEVICE_HITS_PER_HOUR = 20; // 单设备每小时心跳细限流

/**
 * 严格校验匿名设备标识格式（对齐客户端 anonymous_install_short_id 8 位小写 hex，兼容未来 8~64 位 hex）。
 * 非法值（含空串、"anonymous"、非字符串对象、含非十六进制字符）返回空串，供路由在写 rate_limits 前 400 拦截。
 */
export function normalizeValidInstallIdHash(raw) {
  if (typeof raw !== "string") return "";
  const trimmed = raw.trim().toLowerCase();
  return INSTALL_ID_HASH_RE.test(trimmed) ? trimmed : "";
}

/** 严格校验遥测事件幂等键 client_event_id（对齐客户端各前缀格式，防缺失或畸形值触发服务端随机 UUID 灌库） */
export function normalizeValidClientEventId(raw) {
  if (typeof raw !== "string") return "";
  const trimmed = raw.trim();
  return CLIENT_EVENT_ID_RE.test(trimmed) ? trimmed : "";
}

/** 对客户端来源 IP 进行不可逆网段脱敏（IPv4 保留前三段 + .*；IPv6 保留前三组 + ::*） */
export function maskIpAddress(rawIp) {
  const ip = String(rawIp || "").trim();
  if (!ip || ip === "unknown") return "";
  if (ip.includes(".")) {
    const parts = ip.split(".");
    if (parts.length === 4) {
      return `${parts[0]}.${parts[1]}.${parts[2]}.*`;
    }
  }
  if (ip.includes(":")) {
    // 兼容 :: 压缩格式：先展开为完整 8 组再仅保留前 3 组，避免将主机后缀拼入前缀
    const clean = ip.split("%")[0];
    let full = null;
    if (clean.includes("::")) {
      const [leftRaw, rightRaw] = clean.split("::");
      const left = leftRaw ? leftRaw.split(":").filter(Boolean) : [];
      const right = rightRaw ? rightRaw.split(":").filter(Boolean) : [];
      const missing = 8 - left.length - right.length;
      if (missing >= 0) {
        full = [...left, ...Array(missing).fill("0"), ...right];
      }
    } else {
      const parts = clean.split(":");
      if (parts.length === 8) full = parts;
    }
    if (full && full.length === 8) {
      return `${full[0]}:${full[1]}:${full[2]}::*`;
    }
    return "ipv6::*";
  }
  return "";
}

/** 判断 D1/SQLite 异常是否由缺少 003 迁移列（preflight_p50_ms / preflight_p95_ms）导致 */
export function isMissingPreflightLatencyColumnError(err) {
  const msg = String(err?.message || err || "");
  if (!/no such column|has no column named/i.test(msg)) {
    return false;
  }
  return /preflight_p(?:50|95)_ms/i.test(msg);
}

/** 构造含 preflight_p50_ms / preflight_p95_ms 的心跳日活 UPSERT 语句 */
function buildDailyStmtWithLatency(db, params) {
  return db
    .prepare(
      `INSERT INTO device_daily_activity
       (install_id_hash, day_utc, app_version, os_arch, ip_masked, client_country, guard_minutes, claude_minutes, web_minutes, desktop_minutes, cli_minutes, preflight_p50_ms, preflight_p95_ms, heartbeat_count, first_seen_unix, last_seen_unix, last_event)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?)
       ON CONFLICT(install_id_hash, day_utc) DO UPDATE SET
         app_version = excluded.app_version,
         os_arch = excluded.os_arch,
         ip_masked = CASE WHEN excluded.ip_masked != '' THEN excluded.ip_masked ELSE device_daily_activity.ip_masked END,
         client_country = CASE WHEN excluded.client_country != '' THEN excluded.client_country ELSE device_daily_activity.client_country END,
         guard_minutes = MAX(device_daily_activity.guard_minutes, excluded.guard_minutes),
         claude_minutes = MAX(device_daily_activity.claude_minutes, excluded.claude_minutes),
         web_minutes = MAX(device_daily_activity.web_minutes, excluded.web_minutes),
         desktop_minutes = MAX(device_daily_activity.desktop_minutes, excluded.desktop_minutes),
         cli_minutes = MAX(device_daily_activity.cli_minutes, excluded.cli_minutes),
         preflight_p50_ms = CASE WHEN excluded.preflight_p50_ms > 0 THEN excluded.preflight_p50_ms ELSE device_daily_activity.preflight_p50_ms END,
         preflight_p95_ms = CASE WHEN excluded.preflight_p95_ms > 0 THEN excluded.preflight_p95_ms ELSE device_daily_activity.preflight_p95_ms END,
         heartbeat_count = device_daily_activity.heartbeat_count + 1,
         last_seen_unix = excluded.last_seen_unix,
         last_event = excluded.last_event`
    )
    .bind(
      params.installHash,
      params.dayUtc,
      params.appVersion,
      params.osArch,
      params.ipMasked,
      params.countryCode,
      params.guardMinutes,
      params.claudeMinutes,
      params.webMinutes,
      params.desktopMinutes,
      params.cliMinutes,
      params.preflightP50Ms,
      params.preflightP95Ms,
      params.nowUnix,
      params.nowUnix,
      params.event
    );
}

/** 构造不含 preflight_p50_ms / preflight_p95_ms 的兼容心跳日活 UPSERT 语句（003 迁移未执行时降级） */
function buildDailyStmtLegacy(db, params) {
  return db
    .prepare(
      `INSERT INTO device_daily_activity
       (install_id_hash, day_utc, app_version, os_arch, ip_masked, client_country, guard_minutes, claude_minutes, web_minutes, desktop_minutes, cli_minutes, heartbeat_count, first_seen_unix, last_seen_unix, last_event)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?)
       ON CONFLICT(install_id_hash, day_utc) DO UPDATE SET
         app_version = excluded.app_version,
         os_arch = excluded.os_arch,
         ip_masked = CASE WHEN excluded.ip_masked != '' THEN excluded.ip_masked ELSE device_daily_activity.ip_masked END,
         client_country = CASE WHEN excluded.client_country != '' THEN excluded.client_country ELSE device_daily_activity.client_country END,
         guard_minutes = MAX(device_daily_activity.guard_minutes, excluded.guard_minutes),
         claude_minutes = MAX(device_daily_activity.claude_minutes, excluded.claude_minutes),
         web_minutes = MAX(device_daily_activity.web_minutes, excluded.web_minutes),
         desktop_minutes = MAX(device_daily_activity.desktop_minutes, excluded.desktop_minutes),
         cli_minutes = MAX(device_daily_activity.cli_minutes, excluded.cli_minutes),
         heartbeat_count = device_daily_activity.heartbeat_count + 1,
         last_seen_unix = excluded.last_seen_unix,
         last_event = excluded.last_event`
    )
    .bind(
      params.installHash,
      params.dayUtc,
      params.appVersion,
      params.osArch,
      params.ipMasked,
      params.countryCode,
      params.guardMinutes,
      params.claudeMinutes,
      params.webMinutes,
      params.desktopMinutes,
      params.cliMinutes,
      params.nowUnix,
      params.nowUnix,
      params.event
    );
}

function buildInstallStmt(db, params) {
  return db
    .prepare(
      `INSERT INTO device_installs
       (install_id_hash, first_seen_unix, first_seen_iso, last_seen_unix, last_seen_iso, first_version, last_version, os_arch, ip_masked, client_country, last_event, total_heartbeats)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1)
       ON CONFLICT(install_id_hash) DO UPDATE SET
         last_seen_unix = excluded.last_seen_unix,
         last_seen_iso = excluded.last_seen_iso,
         last_version = excluded.last_version,
         os_arch = excluded.os_arch,
         ip_masked = CASE WHEN excluded.ip_masked != '' THEN excluded.ip_masked ELSE device_installs.ip_masked END,
         client_country = CASE WHEN excluded.client_country != '' THEN excluded.client_country ELSE device_installs.client_country END,
         last_event = excluded.last_event,
         total_heartbeats = device_installs.total_heartbeats + 1`
    )
    .bind(
      params.installHash,
      params.nowUnix,
      params.nowIso,
      params.nowUnix,
      params.nowIso,
      params.appVersion,
      params.appVersion,
      params.osArch,
      params.ipMasked,
      params.countryCode,
      params.event
    );
}

/**
 * 写入心跳日活与装机表：优先写完整列；遇到缺少 preflight_p50_ms / preflight_p95_ms 时
 * 记录告警日志并自动回退至不含新列的兼容 INSERT，避免 003 迁移滞后时整批丢数据。
 */
export async function writeHeartbeatWithFallback(db, params) {
  const dailyStmt = buildDailyStmtWithLatency(db, params);
  const installStmt = buildInstallStmt(db, params);
  try {
    await db.batch([dailyStmt, installStmt]);
    return { degraded: false };
  } catch (err) {
    const errMsg = String(err?.message || err || "unknown error");
    if (isMissingPreflightLatencyColumnError(err)) {
      console.warn(
        `[diag-worker] heartbeat fallback to legacy columns (003_add_preflight_latency.sql not applied): ${errMsg}`
      );
      const legacyDailyStmt = buildDailyStmtLegacy(db, params);
      const retryInstallStmt = buildInstallStmt(db, params);
      try {
        await db.batch([legacyDailyStmt, retryInstallStmt]);
        return { degraded: true };
      } catch (fallbackErr) {
        console.error(
          `[diag-worker] heartbeat legacy fallback write failed: ${String(fallbackErr?.message || fallbackErr || "unknown error")}`
        );
        throw fallbackErr;
      }
    }
    console.error(`[diag-worker] heartbeat write failed: ${errMsg}`);
    throw err;
  }
}

/** 查询近 30 天增长明细；缺少 003 迁移列时自动降级查询不含延迟分位数的字段 */
export async function queryGrowthDailyRowsWithFallback(db) {
  try {
    return await db
      .prepare(
        `SELECT day_utc AS day,
                COUNT(DISTINCT install_id_hash) AS dau,
                ROUND(AVG(guard_minutes), 1) AS avg_guard_min,
                ROUND(AVG(claude_minutes), 1) AS avg_claude_min,
                SUM(guard_minutes) AS total_guard_min,
                SUM(claude_minutes) AS total_claude_min,
                SUM(web_minutes) AS total_web_min,
                SUM(desktop_minutes) AS total_desktop_min,
                SUM(cli_minutes) AS total_cli_min,
                ROUND(AVG(CASE WHEN preflight_p50_ms > 0 THEN preflight_p50_ms END), 0) AS avg_preflight_p50_ms,
                ROUND(AVG(CASE WHEN preflight_p95_ms > 0 THEN preflight_p95_ms END), 0) AS avg_preflight_p95_ms
         FROM device_daily_activity
         GROUP BY day_utc
         ORDER BY day_utc DESC
         LIMIT 30`
      )
      .all();
  } catch (err) {
    const errMsg = String(err?.message || err || "unknown error");
    if (!isMissingPreflightLatencyColumnError(err)) {
      console.error(`[diag-worker] growth daily query failed: ${errMsg}`);
      throw err;
    }
    console.warn(
      `[diag-worker] growth query fallback to legacy columns (003_add_preflight_latency.sql not applied): ${errMsg}`
    );
    return await db
      .prepare(
        `SELECT day_utc AS day,
                COUNT(DISTINCT install_id_hash) AS dau,
                ROUND(AVG(guard_minutes), 1) AS avg_guard_min,
                ROUND(AVG(claude_minutes), 1) AS avg_claude_min,
                SUM(guard_minutes) AS total_guard_min,
                SUM(claude_minutes) AS total_claude_min,
                SUM(web_minutes) AS total_web_min,
                SUM(desktop_minutes) AS total_desktop_min,
                SUM(cli_minutes) AS total_cli_min
         FROM device_daily_activity
         GROUP BY day_utc
         ORDER BY day_utc DESC
         LIMIT 30`
      )
      .all();
  }
}

/** 处理 POST /api/v1/heartbeat 完整业务流（前置只读检查 + 畸形包走独立 bad_req_ip 桶，防消耗共享 NAT 业务配额） */
export async function handleHeartbeatRequest(request, env, deps) {
  const {
    ip,
    country,
    rlSalt,
    checkRateLimit,
    isRateLimitExceeded = defaultIsRateLimitExceeded,
    readJsonWithLimit,
    safeScalarStr,
    jsonResp,
  } = deps;

  if (await isRateLimitExceeded(env.DB, "hb_ip", ip, MAX_HEARTBEAT_IP_HITS_PER_HOUR, rlSalt, 3600)) {
    return jsonResp({ ok: false, message: "同出口 IP 心跳频率超限，已静默限流" }, 429);
  }

  const body = await readJsonWithLimit(request, 4 * 1024);
  if (body.error) {
    if (!(await recordBadRequestAndCheckAllowed(env.DB, checkRateLimit, ip, rlSalt))) {
      return jsonResp({ ok: false, message: "同出口 IP 心跳频率超限，已静默限流" }, 429);
    }
    return jsonResp({ ok: false, message: body.error }, body.status);
  }

  const parsed = body.parsed || {};
  // 在写入任何业务 IP 桶、设备级 rate_limits 桶或业务表前先严格校验十六进制格式，非法请求仅计入独立 bad_req_ip 桶
  const installHash = normalizeValidInstallIdHash(parsed.install_id_hash ?? parsed.installIdHash);
  if (!installHash) {
    if (!(await recordBadRequestAndCheckAllowed(env.DB, checkRateLimit, ip, rlSalt))) {
      return jsonResp({ ok: false, message: "同出口 IP 心跳频率超限，已静默限流" }, 429);
    }
    return jsonResp({ ok: false, message: "无效的匿名设备标识格式" }, 400);
  }

  const ipAllowed = await checkRateLimit(
    env.DB,
    "hb_ip",
    ip,
    MAX_HEARTBEAT_IP_HITS_PER_HOUR,
    3600,
    rlSalt
  );
  if (!ipAllowed) {
    return jsonResp({ ok: false, message: "同出口 IP 心跳频率超限，已静默限流" }, 429);
  }

  const now = new Date();
  const nowUnix = Math.floor(now.getTime() / 1000);
  const nowIso = now.toISOString();
  const dayUtc = nowIso.slice(0, 10);

  // 单 IP 每日新增活跃设备限流：仅在当日首次出现该设备时扣减配额，防单 IP 轮换合法 hex 污染 DAU
  const seenToday = await env.DB.prepare(
    "SELECT 1 AS seen FROM device_daily_activity WHERE install_id_hash = ? AND day_utc = ? LIMIT 1"
  )
    .bind(installHash, dayUtc)
    .first();
  if (!seenToday) {
    const dauAllowed = await checkRateLimit(
      env.DB,
      "hb_dau_ip",
      ip,
      MAX_HEARTBEAT_NEW_DEVICES_PER_IP_DAY,
      86400,
      rlSalt
    );
    if (!dauAllowed) {
      return jsonResp({ ok: false, message: "同出口 IP 当日新增设备数超限，已静默限流" }, 429);
    }
  }

  const allowed = await checkRateLimit(
    env.DB,
    "hb",
    `${ip}:${installHash}`,
    MAX_HEARTBEAT_DEVICE_HITS_PER_HOUR,
    3600,
    rlSalt
  );
  if (!allowed) {
    return jsonResp({ ok: false, message: "心跳频率超限，已静默限流" }, 429);
  }

  const appVersion =
    safeScalarStr(parsed.app_version ?? parsed.appVersion, "unknown").trim().slice(0, 32) ||
    "unknown";
  const osArch =
    safeScalarStr(parsed.os_arch ?? parsed.osArch, "windows/x86_64").trim().slice(0, 48) ||
    "windows/x86_64";
  const rawEvent = safeScalarStr(parsed.event, "tick").trim().toLowerCase();
  const event = ["start", "tick", "stop"].includes(rawEvent) ? rawEvent : "tick";

  const clampMins = (v) => {
    if (typeof v !== "number" && typeof v !== "string") return 0;
    const num = Number(v);
    if (!Number.isFinite(num)) return 0;
    return Math.max(0, Math.min(1440, Math.floor(num)));
  };
  const guardMinutes = clampMins(parsed.guard_minutes ?? parsed.guardMinutes);
  const webMinutes = clampMins(parsed.web_minutes ?? parsed.webMinutes);
  const desktopMinutes = clampMins(parsed.desktop_minutes ?? parsed.desktopMinutes);
  const cliMinutes = clampMins(parsed.cli_minutes ?? parsed.cliMinutes);
  const claudeMinutes = Math.max(
    clampMins(parsed.claude_minutes ?? parsed.claudeMinutes),
    webMinutes,
    desktopMinutes,
    cliMinutes
  );

  const clampMs = (v) => {
    if (typeof v !== "number" && typeof v !== "string") return 0;
    const num = Number(v);
    if (!Number.isFinite(num)) return 0;
    return Math.max(0, Math.min(600000, Math.floor(num)));
  };
  const preflightP50Ms = clampMs(parsed.preflight_p50_ms ?? parsed.preflightP50Ms);
  const rawP95Ms = clampMs(parsed.preflight_p95_ms ?? parsed.preflightP95Ms);
  const preflightP95Ms = rawP95Ms > 0 ? Math.max(rawP95Ms, preflightP50Ms) : 0;

  const ipMasked = maskIpAddress(ip).slice(0, 48);
  const countryCode = country.slice(0, 8);

  const { degraded } = await writeHeartbeatWithFallback(env.DB, {
    installHash,
    dayUtc,
    appVersion,
    osArch,
    ipMasked,
    countryCode,
    guardMinutes,
    claudeMinutes,
    webMinutes,
    desktopMinutes,
    cliMinutes,
    preflightP50Ms,
    preflightP95Ms,
    nowUnix,
    nowIso,
    event,
  });

  return jsonResp(degraded ? { ok: true, server_unix: nowUnix, degraded: true } : { ok: true, server_unix: nowUnix });
}

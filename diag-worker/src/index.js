/**
 * FD Claude Guard 脱敏诊断日志与排障工单接收服务（Cloudflare Worker + D1）
 *
 * 100% 对齐客户端 src-tauri/src/telemetry/mod.rs 契约：
 * - POST /api/v1/feedback/report  主动一键上报脱敏诊断，返回唯一工单号 FD-YYYYMMDD-XXXXXXXX
 * - POST /api/v1/telemetry/batch  后台低频 L2 高价值故障事件（熔断/防裸奔/致命报错）
 * - GET  /api/v1/admin/ticket     作者凭 Bearer ADMIN_QUERY_KEY 按工单号或最近列表查单
 * - GET  /health                  健康探针
 */

const MAX_FEEDBACK_BYTES = 512 * 1024; // 单次主动排障上报上限 512 KB
const MAX_BATCH_BYTES = 128 * 1024; // 单次 L2 批量事件上限 128 KB
const MAX_EVENTS_PER_BATCH = 15;
const RETENTION_DAYS = 14;
const ACTIVITY_RETENTION_DAYS = 180;

/** 对客户端来源 IP 进行不可逆网段脱敏（IPv4 保留前三段 + .*；IPv6 保留前三组 + ::*） */
function maskIpAddress(rawIp) {
  const ip = String(rawIp || "").trim();
  if (!ip || ip === "unknown") return "";
  if (ip.includes(".")) {
    const parts = ip.split(".");
    if (parts.length === 4) {
      return `${parts[0]}.${parts[1]}.${parts[2]}.*`;
    }
  }
  if (ip.includes(":")) {
    const groups = ip.split(":").filter(Boolean);
    if (groups.length >= 3) {
      return `${groups[0]}:${groups[1]}:${groups[2]}::*`;
    }
    return "ipv6::*";
  }
  return "";
}

function jsonResp(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store",
    },
  });
}

function generateTicketId(now) {
  const yyyy = now.getUTCFullYear();
  const mm = String(now.getUTCMonth() + 1).padStart(2, "0");
  const dd = String(now.getUTCDate()).padStart(2, "0");
  const buf = new Uint8Array(4);
  crypto.getRandomValues(buf);
  const hex = Array.from(buf, (b) => b.toString(16).padStart(2, "0"))
    .join("")
    .toUpperCase();
  return `FD-${yyyy}${mm}${dd}-${hex}`;
}

/** 服务端兜底二次脱敏（防止旧版或异常客户端漏脱敏敏感串，同时兼容 JSON 双反斜杠与普通单反斜杠路径） */
function scrubSensitiveText(raw) {
  return String(raw || "")
    .replace(/sk-ant-[a-zA-Z0-9_-]{8,}/g, "<REDACTED:SK>")
    .replace(/eyJ[a-zA-Z0-9_-]{10,}\.[a-zA-Z0-9_-]{10,}\.[a-zA-Z0-9_-]{10,}/g, "<REDACTED:JWT>")
    .replace(/[A-Za-z]:\\\\Users\\\\[^\\\s"']+/gi, "<USER_HOME>")
    .replace(/[A-Za-z]:\\Users\\[^\\\s"']+/gi, "<USER_HOME>")
    .replace(/[A-Za-z]:\/Users\/[^/\s"']+/gi, "<USER_HOME>");
}

/** 单 IP 分钟级简易限流（D1 计数，防止恶意刷爆免费库） */
async function checkRateLimit(db, key, maxHits, windowSecs) {
  const now = Math.floor(Date.now() / 1000);
  const row = await db
    .prepare("SELECT hits, expires_at_unix FROM rate_limits WHERE bucket_key = ?")
    .bind(key)
    .first();

  if (!row || row.expires_at_unix <= now) {
    await db
      .prepare(
        "INSERT OR REPLACE INTO rate_limits (bucket_key, hits, expires_at_unix) VALUES (?, 1, ?)"
      )
      .bind(key, now + windowSecs)
      .run();
    return true;
  }

  if (row.hits >= maxHits) {
    return false;
  }

  await db
    .prepare("UPDATE rate_limits SET hits = hits + 1 WHERE bucket_key = ?")
    .bind(key)
    .run();
  return true;
}

async function readJsonWithLimit(request, maxBytes) {
  const raw = await request.text();
  const bytes = new TextEncoder().encode(raw).length;
  if (bytes === 0 || bytes > maxBytes) {
    return { error: `载荷大小超出限制 (${bytes} B / 上限 ${maxBytes} B)`, status: 413 };
  }
  try {
    const cleaned = scrubSensitiveText(raw);
    return { parsed: JSON.parse(cleaned), rawClean: cleaned, bytes };
  } catch {
    return { error: "无效的 JSON 请求体", status: 400 };
  }
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const path = url.pathname;
    const ip = request.headers.get("CF-Connecting-IP") || "unknown";
    const country = request.headers.get("CF-IPCountry") || "";

    if (request.method === "GET" && path === "/health") {
      return jsonResp({ ok: true, service: "fd-claude-guard-diag", storage: "d1" });
    }

    // 1. 主动一键上报脱敏排障单号
    if (request.method === "POST" && path === "/api/v1/feedback/report") {
      const allowed = await checkRateLimit(env.DB, `fb:${ip}`, 10, 3600);
      if (!allowed) {
        return jsonResp({ ok: false, message: "上报过于频繁，请稍后再试" }, 429);
      }

      const body = await readJsonWithLimit(request, MAX_FEEDBACK_BYTES);
      if (body.error) {
        return jsonResp({ ok: false, message: body.error }, body.status);
      }

      const now = new Date();
      const nowUnix = Math.floor(now.getTime() / 1000);
      const createdAtIso = now.toISOString();
      const ticketId = generateTicketId(now);
      const parsed = body.parsed || {};
      const installHash = String(
        parsed.install_id_hash || parsed.installIdHash || "anonymous"
      ).slice(0, 32);
      const appVersion = String(
        parsed.app_version || parsed.appVersion || "unknown"
      ).slice(0, 32);

      await env.DB.prepare(
        `INSERT INTO feedback_reports
         (ticket_id, install_id_hash, app_version, payload_json, bytes_size, client_country, created_at_unix, created_at_iso)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
      )
        .bind(
          ticketId,
          installHash,
          appVersion,
          body.rawClean,
          body.bytes,
          country.slice(0, 8),
          nowUnix,
          createdAtIso
        )
        .run();

      return jsonResp({
        ok: true,
        ticket_id: ticketId,
        created_at: createdAtIso,
        uploaded_bytes: body.bytes,
      });
    }

    // 2. 后台 L2 低频高价值脱敏故障事件批量上报
    if (request.method === "POST" && path === "/api/v1/telemetry/batch") {
      const allowed = await checkRateLimit(env.DB, `tel:${ip}`, 20, 3600);
      if (!allowed) {
        return jsonResp({ ok: false, message: "rate limited" }, 429);
      }

      const body = await readJsonWithLimit(request, MAX_BATCH_BYTES);
      if (body.error) {
        return jsonResp({ ok: false, message: body.error }, body.status);
      }

      const events = Array.isArray(body.parsed?.events) ? body.parsed.events : [];
      if (events.length === 0 || events.length > MAX_EVENTS_PER_BATCH) {
        return jsonResp({ ok: false, message: "事件数组为空或超过单批上限" }, 400);
      }

      const parsed = body.parsed || {};
      const installHash = String(
        parsed.install_id_hash || parsed.installIdHash || "anonymous"
      ).slice(0, 32);
      const appVersion = String(
        parsed.app_version || parsed.appVersion || "unknown"
      ).slice(0, 32);
      const nowUnix = Math.floor(Date.now() / 1000);

      const stmts = events.map((ev) =>
        env.DB.prepare(
          `INSERT INTO telemetry_events
           (client_event_id, install_id_hash, app_version, category, event_type, level, tag, signature, event_json, created_at_unix)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
        ).bind(
          String(ev?.client_event_id || "").slice(0, 96),
          installHash,
          appVersion,
          String(ev?.category || "unknown").slice(0, 32),
          String(ev?.event_type || "unknown").slice(0, 64),
          String(ev?.level || "info").slice(0, 16),
          String(ev?.tag || "").slice(0, 64),
          String(ev?.signature || "").slice(0, 240),
          JSON.stringify(ev),
          nowUnix
        )
      );

      await env.DB.batch(stmts);
      return jsonResp({ ok: true, accepted: events.length });
    }

    // 2.5 AI 工具箱「功能祈愿池」投票与自定义心愿提交（记录设备识别、IP 与提交内容）
    if (request.method === "POST" && path === "/api/v1/wishlist") {
      const allowed = await checkRateLimit(env.DB, `wish:${ip}`, 20, 3600);
      if (!allowed) {
        return jsonResp({ ok: false, message: "提交过于频繁，请稍后再试" }, 429);
      }

      const body = await readJsonWithLimit(request, 16 * 1024);
      if (body.error) {
        return jsonResp({ ok: false, message: body.error }, body.status);
      }

      const parsed = body.parsed || {};
      const selectedItems = Array.isArray(parsed.selected_items || parsed.selectedItems)
        ? (parsed.selected_items || parsed.selectedItems)
            .map((s) => String(s || "").trim().slice(0, 32))
            .filter(Boolean)
            .slice(0, 20)
        : [];
      const customWishes = Array.isArray(parsed.custom_wishes || parsed.customWishes)
        ? (parsed.custom_wishes || parsed.customWishes)
            .map((s) => String(s || "").trim().slice(0, 20))
            .filter(Boolean)
            .slice(0, 10)
        : [];

      if (selectedItems.length === 0 && customWishes.length === 0) {
        return jsonResp({ ok: false, message: "祈愿内容为空" }, 400);
      }

      const installHash = String(
        parsed.install_id_hash || parsed.installIdHash || "anonymous"
      ).slice(0, 64);
      const deviceInfo = String(
        parsed.device_info || parsed.deviceInfo || request.headers.get("User-Agent") || ""
      ).slice(0, 240);
      const appVersion = String(
        parsed.app_version || parsed.appVersion || "unknown"
      ).slice(0, 32);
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

    // 2.6 匿名设备活跃心跳（启动 / 每 30 分钟 / 退出；不落盘明文 IP，仅保留脱敏网段与国家码）
    if (request.method === "POST" && path === "/api/v1/heartbeat") {
      const allowed = await checkRateLimit(env.DB, `hb:${ip}`, 60, 3600);
      if (!allowed) {
        return jsonResp({ ok: false, message: "心跳频率超限，已静默限流" }, 429);
      }

      const body = await readJsonWithLimit(request, 4 * 1024);
      if (body.error) {
        return jsonResp({ ok: false, message: body.error }, body.status);
      }

      const parsed = body.parsed || {};
      const installHash = String(
        parsed.install_id_hash || parsed.installIdHash || ""
      )
        .trim()
        .slice(0, 32);
      if (!installHash || installHash === "anonymous") {
        return jsonResp({ ok: false, message: "缺少有效的匿名设备标识" }, 400);
      }

      const appVersion = String(
        parsed.app_version || parsed.appVersion || "unknown"
      )
        .trim()
        .slice(0, 32);
      const osArch = String(parsed.os_arch || parsed.osArch || "windows/x86_64")
        .trim()
        .slice(0, 48);
      const rawEvent = String(parsed.event || "tick").trim().toLowerCase();
      const event = ["start", "tick", "stop"].includes(rawEvent) ? rawEvent : "tick";

      const clampMins = (v) => {
        const n = Math.floor(Number(v) || 0);
        return Math.max(0, Math.min(1440, n));
      };
      const guardMinutes = clampMins(parsed.guard_minutes ?? parsed.guardMinutes);
      const claudeMinutes = clampMins(parsed.claude_minutes ?? parsed.claudeMinutes);

      const now = new Date();
      const nowUnix = Math.floor(now.getTime() / 1000);
      const nowIso = now.toISOString();
      const dayUtc = nowIso.slice(0, 10);
      const ipMasked = maskIpAddress(ip).slice(0, 48);
      const countryCode = country.slice(0, 8);

      // 写入极简优化：
      // - device_daily_activity 每次仅 1 行 UPSERT（记录日活、实时在线、双维度时长）
      // - device_installs 在 start/stop 更新最新态，tick 仅用 INSERT OR IGNORE 兜底防跨天/冷启漏记
      const dailyStmt = env.DB.prepare(
        `INSERT INTO device_daily_activity
         (install_id_hash, day_utc, app_version, os_arch, ip_masked, client_country, guard_minutes, claude_minutes, heartbeat_count, first_seen_unix, last_seen_unix, last_event)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?)
         ON CONFLICT(install_id_hash, day_utc) DO UPDATE SET
           app_version = excluded.app_version,
           os_arch = excluded.os_arch,
           ip_masked = CASE WHEN excluded.ip_masked != '' THEN excluded.ip_masked ELSE device_daily_activity.ip_masked END,
           client_country = CASE WHEN excluded.client_country != '' THEN excluded.client_country ELSE device_daily_activity.client_country END,
           guard_minutes = MAX(device_daily_activity.guard_minutes, excluded.guard_minutes),
           claude_minutes = MAX(device_daily_activity.claude_minutes, excluded.claude_minutes),
           heartbeat_count = device_daily_activity.heartbeat_count + 1,
           last_seen_unix = excluded.last_seen_unix,
           last_event = excluded.last_event`
      ).bind(
        installHash,
        dayUtc,
        appVersion,
        osArch,
        ipMasked,
        countryCode,
        guardMinutes,
        claudeMinutes,
        nowUnix,
        nowUnix,
        event
      );

      if (event === "start" || event === "stop") {
        const installStmt = env.DB.prepare(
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
        ).bind(
          installHash,
          nowUnix,
          nowIso,
          nowUnix,
          nowIso,
          appVersion,
          appVersion,
          osArch,
          ipMasked,
          countryCode,
          event
        );
        await env.DB.batch([dailyStmt, installStmt]);
      } else {
        const installEnsureStmt = env.DB.prepare(
          `INSERT OR IGNORE INTO device_installs
           (install_id_hash, first_seen_unix, first_seen_iso, last_seen_unix, last_seen_iso, first_version, last_version, os_arch, ip_masked, client_country, last_event, total_heartbeats)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1)`
        ).bind(
          installHash,
          nowUnix,
          nowIso,
          nowUnix,
          nowIso,
          appVersion,
          appVersion,
          osArch,
          ipMasked,
          countryCode,
          event
        );
        await env.DB.batch([dailyStmt, installEnsureStmt]);
      }

      return jsonResp({ ok: true, server_unix: nowUnix });
    }

    // 3. 作者私有查单接口（必须配置 wrangler secret ADMIN_QUERY_KEY）
    if (request.method === "GET" && path === "/api/v1/admin/ticket") {
      const adminKey = env.ADMIN_QUERY_KEY;
      const auth = request.headers.get("Authorization") || "";
      if (!adminKey || auth !== `Bearer ${adminKey}`) {
        return jsonResp({ ok: false, message: "Unauthorized" }, 401);
      }

      const ticketId = (url.searchParams.get("id") || "").trim();
      if (ticketId) {
        const row = await env.DB.prepare(
          "SELECT ticket_id, install_id_hash, app_version, bytes_size, client_country, created_at_iso, payload_json FROM feedback_reports WHERE ticket_id = ?"
        )
          .bind(ticketId)
          .first();
        if (!row) {
          return jsonResp({ ok: false, message: "未找到该排障单号" }, 404);
        }
        return jsonResp({
          ok: true,
          report: { ...row, payload: JSON.parse(row.payload_json), payload_json: undefined },
        });
      }

      const kind = (url.searchParams.get("kind") || "").trim();
      if (kind === "wishlist") {
        const rows = (
          await env.DB.prepare(
            "SELECT id, install_id_hash, device_info, client_ip, client_country, app_version, selected_items_json, custom_wishes_json, created_at_iso FROM wishlist_submissions ORDER BY created_at_unix DESC LIMIT 200"
          ).all()
        ).results || [];

        const itemCounts = {};
        const customCounts = {};
        const uniqueDevices = new Set();
        const uniqueIps = new Set();

        // 同一设备投不同功能全部有效，仅对「同设备 + 同功能项 / 同自定义心愿」去重计票
        const seenItemVote = new Set();
        const seenCustomVote = new Set();
        for (const r of rows) {
          uniqueDevices.add(r.install_id_hash);
          uniqueIps.add(r.client_ip);
          const devKey = r.install_id_hash && r.install_id_hash !== "anonymous" ? r.install_id_hash : `row:${r.id}`;
          try {
            for (const s of JSON.parse(r.selected_items_json || "[]")) {
              const voteKey = `${devKey}\0${s}`;
              if (seenItemVote.has(voteKey)) continue;
              seenItemVote.add(voteKey);
              itemCounts[s] = (itemCounts[s] || 0) + 1;
            }
            for (const c of JSON.parse(r.custom_wishes_json || "[]")) {
              const voteKey = `${devKey}\0${c}`;
              if (seenCustomVote.has(voteKey)) continue;
              seenCustomVote.add(voteKey);
              customCounts[c] = (customCounts[c] || 0) + 1;
            }
          } catch {}
        }

        const ranking = Object.entries(itemCounts)
          .sort((a, b) => b[1] - a[1])
          .map(([name, votes]) => ({ name, votes }));

        return jsonResp({
          ok: true,
          summary: {
            total_submissions: rows.length,
            unique_devices: uniqueDevices.size,
            unique_ips: uniqueIps.size,
            ranking,
            custom_wishes: customCounts,
          },
          recent: rows.slice(0, 50).map((r) => ({
            id: r.id,
            install_id_hash: r.install_id_hash,
            device_info: r.device_info,
            client_ip: r.client_ip,
            client_country: r.client_country,
            app_version: r.app_version,
            selected_items: JSON.parse(r.selected_items_json || "[]"),
            custom_wishes: JSON.parse(r.custom_wishes_json || "[]"),
            created_at_iso: r.created_at_iso,
          })),
        });
      }
      if (kind === "growth") {
        const nowUnix = Math.floor(Date.now() / 1000);
        const onlineCutoff = nowUnix - 35 * 60;
        const todayUtc = new Date().toISOString().slice(0, 10);
        const [totalRow, onlineRow, dauRow, wauRow, mauRow, versionRows, dailyRows] =
          await Promise.all([
            env.DB.prepare("SELECT COUNT(*) AS cnt FROM device_installs").first(),
            env.DB.prepare(
              "SELECT COUNT(DISTINCT install_id_hash) AS cnt FROM device_daily_activity WHERE last_seen_unix >= ?"
            )
              .bind(onlineCutoff)
              .first(),
            env.DB.prepare(
              "SELECT COUNT(DISTINCT install_id_hash) AS cnt FROM device_daily_activity WHERE day_utc = ?"
            )
              .bind(todayUtc)
              .first(),
            env.DB.prepare(
              "SELECT COUNT(DISTINCT install_id_hash) AS cnt FROM device_daily_activity WHERE day_utc >= date('now', '-6 days')"
            ).first(),
            env.DB.prepare(
              "SELECT COUNT(DISTINCT install_id_hash) AS cnt FROM device_daily_activity WHERE day_utc >= date('now', '-29 days')"
            ).first(),
            env.DB.prepare(
              "SELECT last_version AS version, COUNT(*) AS cnt FROM device_installs GROUP BY last_version ORDER BY cnt DESC"
            ).all(),
            env.DB.prepare(
              `SELECT day_utc AS day,
                      COUNT(DISTINCT install_id_hash) AS dau,
                      ROUND(AVG(guard_minutes), 1) AS avg_guard_min,
                      ROUND(AVG(claude_minutes), 1) AS avg_claude_min,
                      SUM(guard_minutes) AS total_guard_min,
                      SUM(claude_minutes) AS total_claude_min
               FROM device_daily_activity
               GROUP BY day_utc
               ORDER BY day_utc DESC
               LIMIT 30`
            ).all(),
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
      if (kind === "events") {
        const evList = await env.DB.prepare(
          "SELECT id, client_event_id, install_id_hash, app_version, category, event_type, level, tag, signature, created_at_unix FROM telemetry_events ORDER BY created_at_unix DESC LIMIT 30"
        ).all();
        return jsonResp({ ok: true, items: evList.results || [] });
      }

      const list = await env.DB.prepare(
        "SELECT ticket_id, install_id_hash, app_version, bytes_size, client_country, created_at_iso FROM feedback_reports ORDER BY created_at_unix DESC LIMIT 30"
      ).all();
      return jsonResp({ ok: true, items: list.results || [] });
    }

    return jsonResp({ ok: false, message: "Not Found" }, 404);
  },

  /** 定时清理超过 14 天的诊断旧记录、过期限流桶及超过 180 天的日活明细（总装机表永久留存） */
  async scheduled(_event, env) {
    const cutoff = Math.floor(Date.now() / 1000) - RETENTION_DAYS * 86400;
    const activityCutoffDay = new Date(Date.now() - ACTIVITY_RETENTION_DAYS * 86400 * 1000)
      .toISOString()
      .slice(0, 10);
    const now = Math.floor(Date.now() / 1000);
    await env.DB.batch([
      env.DB.prepare("DELETE FROM feedback_reports WHERE created_at_unix < ?").bind(cutoff),
      env.DB.prepare("DELETE FROM telemetry_events WHERE created_at_unix < ?").bind(cutoff),
      env.DB.prepare("DELETE FROM wishlist_submissions WHERE created_at_unix < ?").bind(cutoff),
      env.DB.prepare("DELETE FROM rate_limits WHERE expires_at_unix < ?").bind(now),
      env.DB.prepare("DELETE FROM device_daily_activity WHERE day_utc < ?").bind(activityCutoffDay),
    ]);
  },
};

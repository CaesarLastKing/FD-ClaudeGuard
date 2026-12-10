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
// 云端诊断工单、遥测日志、日活明细、总装机表与功能祈愿投票均长期留存不自动删除（定时任务仅清理过期限流桶）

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

/** 安全将外部 JSON 标量值转为字符串（仅接受 string/number/boolean，彻底避免无原型对象 Object.create(null) 触发 String() TypeError 500） */
function safeScalarStr(val, fallback = "") {
  if (typeof val === "string") return val;
  if (typeof val === "number" && Number.isFinite(val)) return String(val);
  if (typeof val === "boolean") return String(val);
  return fallback;
}

/** 服务端兜底二次脱敏（零 O(N^2) 回溯线性正则；同步覆盖 2/3 段 JWT、%3D/%22 后无 \b 边界密钥、URL 编码参数/邮箱、JSON 转义键值与跨平台用户目录） */
function scrubSensitiveText(raw) {
  let out = safeScalarStr(raw, "")
    .replace(/sk-ant-[a-zA-Z0-9_-]{8,}/g, "<REDACTED:SK>")
    .replace(/(^|[^A-Za-z0-9_-]|%[0-9A-Fa-f]{2})(sk-[a-zA-Z0-9_-]{16,})/g, "$1<REDACTED:SK>")
    .replace(/\b(?:ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|AIza[0-9A-Za-z_-]{25,}|AKIA[0-9A-Z]{16}|xox[baprs]-[0-9A-Za-z-]{10,})\b/g, "<REDACTED:SECRET>")
    .replace(/\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{8,}/gi, "$1 <REDACTED:TOKEN>")
    .replace(/(^|[^A-Za-z0-9_-]|%[0-9A-Fa-f]{2})(eyJ[a-zA-Z0-9_-]{10,}\.[a-zA-Z0-9_-]{6,}(?:\.[a-zA-Z0-9_-]{4,})?)/g, "$1<REDACTED:JWT>")
    .replace(/((?:[?&]|%3[fF]|%26)(?:access_token|id_token|refresh_token|api_key|apikey|sub_token|sessionkey|token|key|secret|auth|password|pass|pwd)(?:=|%3[dD]))(?:[^%&\s"'}#\\]|%[^2\s"'}#\\&]|%2[^36\s"'}#\\&])+/gi, "$1<REDACTED:PARAM>")
    .replace(/\b(sessionKey|cf_clearance|__cf_bm|access_token|refresh_token|id_token|ANTHROPIC_API_KEY|ANTHROPIC_AUTH_TOKEN|x-api-key)(\\?["']?\s*[:=]\s*\\?["']?)([^"'\s,;}\\]+)/gi, "$1$2<REDACTED:KV>")
    .replace(/[A-Za-z]:\\\\Users\\\\[^\\/\r\n"'}]+/gi, "<USER_HOME>")
    .replace(/[A-Za-z]:\\Users\\[^\\/\r\n"'}]+/gi, "<USER_HOME>")
    .replace(/[A-Za-z]:\/Users\/[^\\/\r\n"'}]+/gi, "<USER_HOME>")
    .replace(/(\/(?:home|Users)\/)[^/\s"'},;()[\]]+/g, "$1<USER_HOME>");
  // 先做 O(N) 字面量子串短路，再用有界无 `%` 字符类线性匹配邮箱，彻底杜绝 512KB 无 `@` 文本触发 ReDoS 拒绝服务
  if (out.includes("@") || /%40/i.test(out)) {
    out = out.replace(
      /(^|[^A-Za-z0-9._+*-])([A-Za-z0-9._+*-]{1,64}(?:@|%40)[A-Za-z0-9.-]{1,253}\.[A-Za-z]{2,24})/gi,
      (_full, pre, addr) => pre + (addr.includes("***") ? addr : "<REDACTED:EMAIL>")
    );
  }
  return out;
}

/** 递归对已解析 JSON 对象树执行深度脱敏（在 JSON.parse 之后运行，彻底封堵 \uXXXX Unicode 转义与超深嵌套逃逸） */
function scrubSensitiveValue(val, depth = 0) {
  if (depth > 32) return "[TRUNCATED_DEPTH]";
  if (typeof val === "string") {
    return scrubSensitiveText(val);
  }
  if (Array.isArray(val)) {
    return val.map((item) => scrubSensitiveValue(item, depth + 1));
  }
  if (val && typeof val === "object") {
    const out = Object.create(null);
    for (const [k, v] of Object.entries(val)) {
      if (k === "__proto__" || k === "constructor" || k === "prototype") continue;
      out[scrubSensitiveText(k)] = scrubSensitiveValue(v, depth + 1);
    }
    return out;
  }
  return val;
}

/** 只读检查指定限流桶当前是否已达上限（不递增计数，供失败熔断桶前置拦截） */
async function isRateLimitExceeded(db, scope, rawKey, maxHits, salt = "") {
  const now = Math.floor(Date.now() / 1000);
  const bucketKey = await hashRateBucketKey(scope, rawKey, salt);
  const row = await db
    .prepare("SELECT hits, expires_at_unix FROM rate_limits WHERE bucket_key = ?")
    .bind(bucketKey)
    .first();
  if (!row) return false;
  if (Number(row.expires_at_unix || 0) <= now) return false;
  return Number(row.hits || 0) >= maxHits;
}

/** 生成日轮换不可逆限流桶键（支持可选服务端盐 RATE_LIMIT_SALT，绝不在 D1 rate_limits 表落盘明文公网 IP） */
async function hashRateBucketKey(scope, rawKey, salt = "") {
  const dayUtc = new Date().toISOString().slice(0, 10);
  const input = new TextEncoder().encode(`fd-rl:${salt}:${dayUtc}:${scope}:${rawKey}`);
  const digest = await crypto.subtle.digest("SHA-256", input);
  const hex = Array.from(new Uint8Array(digest))
    .slice(0, 12)
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
  return `${scope}:${hex}`;
}

/** 原子 SQL 限流（单条 UPSERT RETURNING hits，消除 SELECT+UPDATE 并发竞态，且不落盘明文 IP） */
async function checkRateLimit(db, scope, rawKey, maxHits, windowSecs, salt = "") {
  const now = Math.floor(Date.now() / 1000);
  const nextExp = now + windowSecs;
  const bucketKey = await hashRateBucketKey(scope, rawKey, salt);
  const row = await db
    .prepare(
      `INSERT INTO rate_limits (bucket_key, hits, expires_at_unix)
       VALUES (?, 1, ?)
       ON CONFLICT(bucket_key) DO UPDATE SET
         hits = CASE WHEN expires_at_unix <= ? THEN 1 ELSE hits + 1 END,
         expires_at_unix = CASE WHEN expires_at_unix <= ? THEN ? ELSE expires_at_unix END
       RETURNING hits`
    )
    .bind(bucketKey, nextExp, now, now, nextExp)
    .first();

  return Number(row?.hits || 1) <= maxHits;
}

/** 恒定时间 Bearer 密钥校验（先 SHA-256 归一定长 32 字节再使用 timingSafeEqual，杜绝长度与逐字符时序侧信道） */
async function verifyBearerTokenConstantTime(authHeader, expectedSecret) {
  if (!expectedSecret || typeof expectedSecret !== "string") return false;
  const expected = `Bearer ${expectedSecret}`;
  const enc = new TextEncoder();
  const [aBuf, bBuf] = await Promise.all([
    crypto.subtle.digest("SHA-256", enc.encode(String(authHeader || ""))),
    crypto.subtle.digest("SHA-256", enc.encode(expected)),
  ]);
  const a = new Uint8Array(aBuf);
  const b = new Uint8Array(bBuf);
  if (typeof crypto.subtle.timingSafeEqual === "function") {
    return crypto.subtle.timingSafeEqual(a, b);
  }
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}

function safeParseJsonArray(raw) {
  try {
    const parsed = JSON.parse(raw || "[]");
    return Array.isArray(parsed) ? parsed : [];
  } catch {
    return [];
  }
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
          try {
            await reader.cancel();
          } catch {}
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
    } catch {
      return jsonResp({ ok: false, message: "服务内部处理异常，请稍后重试" }, 500);
    }
  },

  /** 定时仅清理过期限流桶；云端诊断工单、遥测日志、日活明细、总装机表与功能祈愿池全部长期留存不删除 */
  async scheduled(_event, env) {
    const now = Math.floor(Date.now() / 1000);
    await env.DB.batch([
      env.DB.prepare("DELETE FROM rate_limits WHERE expires_at_unix < ?").bind(now),
    ]);
  },
};

async function handleFetch(request, env) {
    const rlSalt = String(env.RATE_LIMIT_SALT || "");
    const url = new URL(request.url);
    const path = url.pathname;
    const ip = request.headers.get("CF-Connecting-IP") || "unknown";
    const country = request.headers.get("CF-IPCountry") || "";

    if (request.method === "GET" && path === "/health") {
      return jsonResp({ ok: true, service: "fd-claude-guard-diag", storage: "d1" });
    }

    // 1. 主动一键上报脱敏排障单号
    if (request.method === "POST" && path === "/api/v1/feedback/report") {
      const allowed = await checkRateLimit(env.DB, "fb", ip, 10, 3600, rlSalt);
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
      const installHash = safeScalarStr(
        parsed.install_id_hash ?? parsed.installIdHash,
        "anonymous"
      ).slice(0, 32) || "anonymous";
      const appVersion = safeScalarStr(
        parsed.app_version ?? parsed.appVersion,
        "unknown"
      ).slice(0, 32) || "unknown";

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
      const allowed = await checkRateLimit(env.DB, "tel", ip, 20, 3600, rlSalt);
      if (!allowed) {
        return jsonResp({ ok: false, message: "rate limited" }, 429);
      }

      const body = await readJsonWithLimit(request, MAX_BATCH_BYTES);
      if (body.error) {
        return jsonResp({ ok: false, message: body.error }, body.status);
      }

      const rawEvents = Array.isArray(body.parsed?.events) ? body.parsed.events : [];
      if (rawEvents.length === 0 || rawEvents.length > MAX_EVENTS_PER_BATCH) {
        return jsonResp({ ok: false, message: "事件数组为空或超过单批上限" }, 400);
      }
      const events = rawEvents.filter(
        (ev) => ev && typeof ev === "object" && !Array.isArray(ev)
      );
      if (events.length !== rawEvents.length) {
        return jsonResp({ ok: false, message: "事件数组元素必须为 JSON 对象" }, 400);
      }

      const parsed = body.parsed || {};
      const installHash = safeScalarStr(
        parsed.install_id_hash ?? parsed.installIdHash,
        "anonymous"
      ).slice(0, 32) || "anonymous";
      const appVersion = safeScalarStr(
        parsed.app_version ?? parsed.appVersion,
        "unknown"
      ).slice(0, 32) || "unknown";
      const nowUnix = Math.floor(Date.now() / 1000);

      // 服务端原子幂等去重：依靠 (install_id_hash, client_event_id) 唯一索引 + 单条 UPSERT
      // 消除 SELECT+INSERT 并发竞态，并在冲突时累加 repeat_count、刷新 last_seen_at，完整保留用户重试次数信号
      const stmts = events.map((ev) => {
        const rawCid = safeScalarStr(ev?.client_event_id, "").trim().slice(0, 96);
        const cid = rawCid || `srv:${crypto.randomUUID()}`;
        return env.DB.prepare(
          `INSERT INTO telemetry_events
           (client_event_id, install_id_hash, app_version, category, event_type, level, tag, signature, event_json, created_at_unix, repeat_count, last_seen_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?)
           ON CONFLICT(install_id_hash, client_event_id) DO UPDATE SET
             repeat_count = telemetry_events.repeat_count + 1,
             last_seen_at = ?
           RETURNING repeat_count`
        ).bind(
          cid,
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
        );
      });

      const batchResults = await env.DB.batch(stmts);
      let accepted = 0;
      let deduped = 0;
      for (let i = 0; i < events.length; i++) {
        const rep = Number(batchResults?.[i]?.results?.[0]?.repeat_count ?? 1);
        if (rep > 1) {
          deduped += 1;
        } else {
          accepted += 1;
        }
      }
      return jsonResp({
        ok: true,
        accepted,
        deduped,
      });
    }

    // 2.5 AI 工具箱「功能祈愿池」投票与自定义心愿提交（记录设备识别、IP 与提交内容）
    if (request.method === "POST" && path === "/api/v1/wishlist") {
      const allowed = await checkRateLimit(env.DB, "wish", ip, 20, 3600, rlSalt);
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
        return jsonResp({ ok: false, message: "祈愿内容为空" }, 400);
      }

      const installHash = safeScalarStr(
        parsed.install_id_hash ?? parsed.installIdHash,
        "anonymous"
      ).slice(0, 64) || "anonymous";
      const deviceInfo = safeScalarStr(
        parsed.device_info ?? parsed.deviceInfo ?? request.headers.get("User-Agent"),
        ""
      ).slice(0, 240);
      const appVersion = safeScalarStr(
        parsed.app_version ?? parsed.appVersion,
        "unknown"
      ).slice(0, 32) || "unknown";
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
      // P1-12：双层限流防绕过——外层 per-IP 总量上限（300/小时，防随机 install_id_hash 打爆 D1 写配额与投毒统计），
      // 内层按 (ip + installHash) 精细分桶（60/小时，避免共享机场/NAT 出口下正常多设备互相误杀）
      const ipAllowed = await checkRateLimit(env.DB, "hb_ip", ip, 300, 3600, rlSalt);
      if (!ipAllowed) {
        return jsonResp({ ok: false, message: "同出口 IP 心跳频率超限，已静默限流" }, 429);
      }

      const body = await readJsonWithLimit(request, 4 * 1024);
      if (body.error) {
        return jsonResp({ ok: false, message: body.error }, body.status);
      }

      const parsed = body.parsed || {};
      const installHash = safeScalarStr(
        parsed.install_id_hash ?? parsed.installIdHash,
        ""
      )
        .trim()
        .slice(0, 32);
      if (!installHash || installHash === "anonymous") {
        return jsonResp({ ok: false, message: "缺少有效的匿名设备标识" }, 400);
      }

      const allowed = await checkRateLimit(env.DB, "hb", `${ip}:${installHash}`, 60, 3600, rlSalt);
      if (!allowed) {
        return jsonResp({ ok: false, message: "心跳频率超限，已静默限流" }, 429);
      }

      const appVersion = safeScalarStr(
        parsed.app_version ?? parsed.appVersion,
        "unknown"
      )
        .trim()
        .slice(0, 32) || "unknown";
      const osArch = safeScalarStr(parsed.os_arch ?? parsed.osArch, "windows/x86_64")
        .trim()
        .slice(0, 48) || "windows/x86_64";
      const rawEvent = safeScalarStr(parsed.event, "tick").trim().toLowerCase();
      const event = ["start", "tick", "stop"].includes(rawEvent) ? rawEvent : "tick";

      const clampMins = (v) => {
        if (typeof v !== "number" && typeof v !== "string") return 0;
        const num = Number(v);
        if (!Number.isFinite(num)) return 0;
        const n = Math.floor(num);
        return Math.max(0, Math.min(1440, n));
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
        const n = Math.floor(num);
        return Math.max(0, Math.min(600000, n));
      };
      const preflightP50Ms = clampMs(parsed.preflight_p50_ms ?? parsed.preflightP50Ms);
      const preflightP95Ms = clampMs(parsed.preflight_p95_ms ?? parsed.preflightP95Ms);

      const now = new Date();
      const nowUnix = Math.floor(now.getTime() / 1000);
      const nowIso = now.toISOString();
      const dayUtc = nowIso.slice(0, 10);
      const ipMasked = maskIpAddress(ip).slice(0, 48);
      const countryCode = country.slice(0, 8);

      // 写入极简优化：
      // - device_daily_activity 每次仅 1 行 UPSERT（记录日活、总守护、三端独立分钟数与 preflight 耗时 p50/p95）
      // - device_installs 每次同步 UPSERT（保持 last_seen_unix / last_version / last_event / total_heartbeats 实时准确，支持精确在线判定）
      const dailyStmt = env.DB.prepare(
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
      ).bind(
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
        nowUnix,
        event
      );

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

      return jsonResp({ ok: true, server_unix: nowUnix });
    }

    // 3. 作者私有查单接口（必须配置 wrangler secret ADMIN_QUERY_KEY，带每 IP 限流、失败熔断与恒定时间鉴权）
    if (request.method === "GET" && path === "/api/v1/admin/ticket") {
      const admAllowed = await checkRateLimit(env.DB, "adm", ip, 60, 3600, rlSalt);
      if (!admAllowed) {
        return jsonResp({ ok: false, message: "请求过于频繁，请稍后再试" }, 429);
      }
      // 先检查失败防爆破熔断桶（同 IP 连续 10 次鉴权失败后 1 小时内直接 429 拒绝，不再参与鉴权）
      const failBlocked = await isRateLimitExceeded(env.DB, "adm_fail", ip, 10, rlSalt);
      if (failBlocked) {
        return jsonResp({ ok: false, message: "鉴权失败次数过多，已临时限流" }, 429);
      }
      const adminKey = env.ADMIN_QUERY_KEY;
      const auth = request.headers.get("Authorization") || "";
      const authed = await verifyBearerTokenConstantTime(auth, adminKey);
      if (!authed) {
        const failWithinLimit = await checkRateLimit(env.DB, "adm_fail", ip, 10, 3600, rlSalt);
        if (!failWithinLimit) {
          return jsonResp({ ok: false, message: "鉴权失败次数过多，已临时限流" }, 429);
        }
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
        let parsedPayload = null;
        try {
          parsedPayload = JSON.parse(row.payload_json || "null");
        } catch {
          parsedPayload = { _corrupted_raw: String(row.payload_json || "").slice(0, 512) };
        }
        return jsonResp({
          ok: true,
          report: { ...row, payload: parsedPayload, payload_json: undefined },
        });
      }

      const kind = (url.searchParams.get("kind") || "").trim();
      if (kind === "wishlist") {
        const rows = (
          await env.DB.prepare(
            "SELECT id, install_id_hash, device_info, client_ip, client_country, app_version, selected_items_json, custom_wishes_json, created_at_iso FROM wishlist_submissions ORDER BY created_at_unix DESC LIMIT 200"
          ).all()
        ).results || [];

        // 使用无原型空对象 / Map 彻底杜绝外部提交 "toString"/"__proto__"/"constructor" 触发原型链污染
        const itemCounts = new Map();
        const customCounts = new Map();
        const uniqueDevices = new Set();
        const uniqueIps = new Set();

        // 同一设备投不同功能全部有效，仅对「同设备 + 同功能项 / 同自定义心愿」去重计票
        const seenItemVote = new Set();
        const seenCustomVote = new Set();
        for (const r of rows) {
          uniqueDevices.add(r.install_id_hash);
          uniqueIps.add(r.client_ip);
          const devKey = r.install_id_hash && r.install_id_hash !== "anonymous" ? r.install_id_hash : `row:${r.id}`;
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
        }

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
            total_submissions: rows.length,
            unique_devices: uniqueDevices.size,
            unique_ips: uniqueIps.size,
            ranking,
            custom_wishes: customWishesObj,
          },
          recent: rows.slice(0, 50).map((r) => ({
            id: r.id,
            install_id_hash: r.install_id_hash,
            device_info: r.device_info,
            client_ip: r.client_ip,
            client_country: r.client_country,
            app_version: r.app_version,
            selected_items: safeParseJsonArray(r.selected_items_json),
            custom_wishes: safeParseJsonArray(r.custom_wishes_json),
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
              "SELECT COUNT(*) AS cnt FROM device_installs WHERE last_seen_unix >= ? AND last_event != 'stop'"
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
          "SELECT id, client_event_id, install_id_hash, app_version, category, event_type, level, tag, signature, repeat_count, last_seen_at, created_at_unix FROM telemetry_events ORDER BY last_seen_at DESC, created_at_unix DESC LIMIT 30"
        ).all();
        return jsonResp({ ok: true, items: evList.results || [] });
      }

      const list = await env.DB.prepare(
        "SELECT ticket_id, install_id_hash, app_version, bytes_size, client_country, created_at_iso FROM feedback_reports ORDER BY created_at_unix DESC LIMIT 30"
      ).all();
      return jsonResp({ ok: true, items: list.results || [] });
    }

    return jsonResp({ ok: false, message: "Not Found" }, 404);
}

/**
 * diag-worker 滑动窗限流、原子加权预扣与共享 NAT 畸形包隔离防洪模块
 *
 * 零 D1 Schema 变更：100% 复用 `rate_limits(bucket_key, hits, expires_at_unix)`，
 * 通过读取前一时间窗与当前时间窗计算加权滑动窗计数 `prevCount * (1 - elapsedRatio) + curCount`，
 * 消除跨窗整点双倍突发，并以单条条件 UPSERT 原子完成检查与预扣，杜绝并发 TOCTOU。
 */

export const BAD_REQ_IP_LIMIT = 60;
export const BAD_REQ_IP_WINDOW_SECS = 300; // 5 分钟短周期畸形包防洪桶（与正常业务 IP 桶彻底隔离）

/**
 * 基于 `Math.floor(nowUnix / windowSecs) + slotOffset` 的时间窗桶不可逆哈希键（绝不落盘明文 IP）
 */
export async function hashWindowRateBucketKey(
  scope,
  rawKey,
  windowSecs,
  salt = "",
  nowUnix = null,
  slotOffset = 0
) {
  const now = typeof nowUnix === "number" ? nowUnix : Math.floor(Date.now() / 1000);
  const win = Math.max(1, Number(windowSecs) || 3600);
  const slot = Math.floor(now / win) + slotOffset;
  const input = new TextEncoder().encode(`fd-rl-v2:${salt}:${win}:${slot}:${scope}:${rawKey}`);
  const digest = await crypto.subtle.digest("SHA-256", input);
  const hex = Array.from(new Uint8Array(digest))
    .slice(0, 12)
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
  return `${scope}:${hex}`;
}

/** 只读读取单时间窗桶的未过期计数（兼容缺失 expires_at_unix 或 null 的测试替身） */
async function readBucketHits(db, bucketKey, now) {
  const row = await db
    .prepare("SELECT hits, expires_at_unix FROM rate_limits WHERE bucket_key = ?")
    .bind(bucketKey)
    .first();
  if (!row) return 0;
  if (row.expires_at_unix != null && Number(row.expires_at_unix) <= now) return 0;
  return Math.max(0, Number(row.hits || 0));
}

/** 计算滑动窗前一时间窗的衰减权重计数：`prevCount * (1 - elapsedRatio)` */
async function readSlidingPrevWeighted(db, scope, rawKey, win, salt, now) {
  const prevBucketKey = await hashWindowRateBucketKey(scope, rawKey, win, salt, now, -1);
  const prevHits = await readBucketHits(db, prevBucketKey, now);
  if (prevHits <= 0) return 0;
  const elapsedRatio = (((now % win) + win) % win) / win;
  return prevHits * (1 - elapsedRatio);
}

/**
 * 只读滑动窗限流检查（不递增计数，供失败熔断桶与写入接口前置零读体截断使用）：
 * - 当 `projectedWeight === 0` 时，检查当前有效计数是否已 `>= maxHits`；
 * - 当 `projectedWeight > 0` 时，检查 `effective + projectedWeight > maxHits`。
 */
export async function isRateLimitExceeded(
  db,
  scope,
  rawKey,
  maxHits,
  salt = "",
  windowSecs = 3600,
  projectedWeight = 0
) {
  const now = Math.floor(Date.now() / 1000);
  const win = Math.max(1, Number(windowSecs) || 3600);
  const [prevWeighted, curBucketKey] = await Promise.all([
    readSlidingPrevWeighted(db, scope, rawKey, win, salt, now),
    hashWindowRateBucketKey(scope, rawKey, win, salt, now, 0),
  ]);
  const curHits = await readBucketHits(db, curBucketKey, now);
  const effective = prevWeighted + curHits;
  if (projectedWeight > 0) {
    return effective + projectedWeight > maxHits + 1e-9;
  }
  return effective >= maxHits - 1e-9;
}

/**
 * 滑动窗原子计次限流（前/当前两窗加权 + 单条条件 UPSERT 原子检查与递增）：
 * - 当前窗桶 TTL 覆盖至 `(curSlot + 2) * win`，保证下一整个时间窗内 `prevSlot` 可供滑动窗读取；
 * - 超限时 WHERE 条件不成立，既不污染当前窗计数，又杜绝并发 TOCTOU。
 */
export async function checkRateLimit(db, scope, rawKey, maxHits, windowSecs, salt = "") {
  const now = Math.floor(Date.now() / 1000);
  const win = Math.max(1, Number(windowSecs) || 3600);
  const curSlot = Math.floor(now / win);
  const nextExp = (curSlot + 2) * win;
  const [prevWeighted, bucketKey] = await Promise.all([
    readSlidingPrevWeighted(db, scope, rawKey, win, salt, now),
    hashWindowRateBucketKey(scope, rawKey, win, salt, now, 0),
  ]);
  const curLimit = Math.floor(maxHits - prevWeighted + 1e-9);
  if (curLimit < 1) return false;

  const row = await db
    .prepare(
      `INSERT INTO rate_limits (bucket_key, hits, expires_at_unix)
       VALUES (?, 1, ?)
       ON CONFLICT(bucket_key) DO UPDATE SET
         hits = CASE WHEN expires_at_unix <= ? THEN 1 ELSE hits + 1 END,
         expires_at_unix = CASE WHEN expires_at_unix <= ? THEN ? ELSE expires_at_unix END
       WHERE expires_at_unix <= ? OR hits + 1 <= ?
       RETURNING hits`
    )
    .bind(bucketKey, nextExp, now, now, nextExp, now, curLimit)
    .first();

  return Boolean(row) && Number(row.hits || 0) <= curLimit;
}

/**
 * 滑动窗原子加权预扣限流（用于 `fb_bytes_ip` 8 MB/h 与 `tel_ev_ip` 300 条/h）：
 * 将「校验剩余配额」与「累加已用配额」合并为单条原子 SQL 条件 UPSERT，彻底消除并发 TOCTOU 且超限不污染已用桶。
 */
export async function checkWeightedRateLimit(db, scope, rawKey, weight, maxWeight, windowSecs, salt = "") {
  const now = Math.floor(Date.now() / 1000);
  const win = Math.max(1, Number(windowSecs) || 3600);
  const inc = Math.max(1, Math.trunc(Number(weight) || 0));
  const curSlot = Math.floor(now / win);
  const nextExp = (curSlot + 2) * win;
  const [prevWeighted, bucketKey] = await Promise.all([
    readSlidingPrevWeighted(db, scope, rawKey, win, salt, now),
    hashWindowRateBucketKey(scope, rawKey, win, salt, now, 0),
  ]);
  const curLimit = Math.floor(maxWeight - prevWeighted + 1e-9);
  if (curLimit < inc) return false;

  const row = await db
    .prepare(
      `INSERT INTO rate_limits (bucket_key, hits, expires_at_unix)
       VALUES (?, ?, ?)
       ON CONFLICT(bucket_key) DO UPDATE SET
         hits = CASE WHEN expires_at_unix <= ? THEN ? ELSE hits + ? END,
         expires_at_unix = CASE WHEN expires_at_unix <= ? THEN ? ELSE expires_at_unix END
       WHERE expires_at_unix <= ? OR hits + ? <= ?
       RETURNING hits`
    )
    .bind(bucketKey, inc, nextExp, now, inc, inc, now, nextExp, now, inc, curLimit)
    .first();

  return Boolean(row) && Number(row.hits || 0) <= curLimit;
}

/** 记录并限流畸形/非法请求（走独立短周期 `bad_req_ip` 桶，绝不消耗共享 NAT 正常用户的业务配额桶） */
export async function recordBadRequestAndCheckAllowed(db, checkRateLimitFn, ip, salt = "") {
  return await checkRateLimitFn(
    db,
    "bad_req_ip",
    ip,
    BAD_REQ_IP_LIMIT,
    BAD_REQ_IP_WINDOW_SECS,
    salt
  );
}

/**
 * 细粒度设备级限流校验（在业务 IP 粗限流与基础字段校验通过后调用，避免同请求重复扣两次 `*_ip` 桶）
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
 * 写入接口前置只读 IP 粗限流检查 + 受限 JSON 读取：
 * 1) 若业务桶 `${scopePrefix}_ip` 已达上限，在读取请求体前立即返回 429（零读体零 CPU 浪费）；
 * 2) 读体/JSON 解析失败时仅扣减独立 `bad_req_ip` 桶，不消耗共享 NAT 正常用户的 `${scopePrefix}_ip` 业务桶；
 * 3) 调用方完成 `install_id_hash` 等关键字段校验后，再调用 `checkRateLimit(db, `${scopePrefix}_ip`, ...)` 扣减业务桶。
 */
export async function readJsonAfterIpRateLimit(
  request,
  db,
  checkRateLimitFn,
  readJsonWithLimitFn,
  {
    scopePrefix,
    ip,
    ipMaxPerHour = 200,
    windowSecs = 3600,
    salt = "",
    maxBytes,
    rateLimitMessage,
    isRateLimitExceededFn = isRateLimitExceeded,
  }
) {
  if (await isRateLimitExceededFn(db, `${scopePrefix}_ip`, ip, ipMaxPerHour, salt, windowSecs)) {
    return { error: rateLimitMessage, status: 429 };
  }
  const body = await readJsonWithLimitFn(request, maxBytes);
  if (body.error) {
    const badAllowed = await recordBadRequestAndCheckAllowed(db, checkRateLimitFn, ip, salt);
    if (!badAllowed) {
      return { error: rateLimitMessage, status: 429 };
    }
    return body;
  }
  return body;
}

/**
 * 二级限流校验：粗粒度单出口 IP 阈值 + 细粒度 `ip:installHash` 阈值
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

/**
 * 云端故障-恢复配对引擎（DIAG-02 / F3 / P1-2）
 *
 * 核心保证：
 * 1. 按每台独立设备各自的故障生命周期区间 `[created_at_unix, created_at_unix + 7d + 5m]` 合并后物理隔离查询，
 *    彻底杜绝多设备共享分页池（如 19 台历史设备累计 >3,000 条记录挤占第 20 台设备最新回执）；
 * 2. 若单台设备在单个 7 天窗口内超出 `WINDOW_SCAN_LIMIT (500)` 条，自动对未命中的故障执行 `instr(event_json, JSON.stringify(cid))`
 *    精确靶向补查；若精确补查仍未命中且存在无 ID 回执截断可能，诚实返回 `resolved: null, resolution_unknown: true`；
 * 3. `?kind=events`、`?kind=event` 与 `?kind=device` 三端 100% 同源调用，列表与详情逐条严格一致。
 */

export const MAX_INCIDENT_TTL_SECS = 7 * 86400;
export const INCIDENT_MATCH_GRACE_SECS = 300;
/**
 * B2 离线补传最大收件窗口：客户端允许故障在 7 天内恢复、恢复后待发回执再离线保留 7 天补传，
 * 因此服务端按 `created_at_unix` 检索精确回执的窗口上界必须覆盖 `2 * 7d + 5m`，确保列表/详情/设备时间线三端一致。
 */
export const MAX_DELIVERY_WINDOW_SECS = 2 * MAX_INCIDENT_TTL_SECS + INCIDENT_MATCH_GRACE_SECS;
const DEVICE_WINDOW_SCAN_LIMIT = 500;

export function safeParseEventJson(raw) {
  if (!raw || typeof raw !== "string") return null;
  try {
    const obj = JSON.parse(raw);
    return obj && typeof obj === "object" ? obj : null;
  } catch {
    return null;
  }
}

function extractBoundFailureCids(env) {
  const out = [];
  if (typeof env?.failedClientEventId === "string" && env.failedClientEventId.trim()) {
    out.push(env.failedClientEventId.trim());
  }
  if (Array.isArray(env?.failedClientEventIds)) {
    for (const item of env.failedClientEventIds) {
      if (typeof item === "string" && item.trim() && !out.includes(item.trim())) {
        out.push(item.trim());
      }
    }
  }
  return out;
}

/** 从同设备候选 `fix_incident_resolved` 记录中为单条故障匹配恢复终态 */
export function matchResolutionForFailureRow(failureRow, deviceBundle) {
  if (!failureRow || failureRow.event_type === "fix_incident_resolved") {
    return null;
  }
  const resolveRows = Array.isArray(deviceBundle)
    ? deviceBundle
    : deviceBundle?.rows || [];
  const truncatedRanges = Array.isArray(deviceBundle?.truncatedRanges)
    ? deviceBundle.truncatedRanges
    : [];

  const cid = String(failureRow.client_event_id || "");
  const tag = String(failureRow.tag || "");
  const createdUnix = Number(failureRow.created_at_unix || 0);
  const resolveTtlEndUnix = createdUnix + MAX_INCIDENT_TTL_SECS + INCIDENT_MATCH_GRACE_SECS;
  const deliveryWindowEndUnix = createdUnix + MAX_DELIVERY_WINDOW_SECS;

  let matched = null;
  // 第 1 遍：精确 client_event_id <-> env.failedClientEventId / env.failedClientEventIds 配对（B3 支持同事故周期多次尝试共享同一恢复回执）
  if (cid) {
    for (const r of resolveRows) {
      const payload = r._parsed || safeParseEventJson(r.event_json);
      const env = payload && typeof payload.env === "object" ? payload.env : {};
      const boundCids = extractBoundFailureCids(env);
      if (boundCids.includes(cid)) {
        matched = { row: r, env };
        break;
      }
    }
  }

  // 第 2 遍：仅面向未携带精确 failedClientEventId 的回退匹配，严格限制在 7d+5m 恢复窗口内
  if (!matched && tag) {
    const candidates = [];
    for (const r of resolveRows) {
      if (String(r.tag || "") !== tag) continue;
      const rUnix = Number(r.created_at_unix || 0);
      if (rUnix < createdUnix || rUnix > resolveTtlEndUnix) continue;

      const payload = r._parsed || safeParseEventJson(r.event_json);
      const env = payload && typeof payload.env === "object" ? payload.env : {};
      const boundCids = extractBoundFailureCids(env);
      if (boundCids.length > 0 && !boundCids.includes(cid)) continue;

      const hasValidElapsed =
        typeof env?.elapsedSecs === "number" &&
        Number.isFinite(env.elapsedSecs) &&
        env.elapsedSecs >= 0;
      if (hasValidElapsed || rUnix - createdUnix > MAX_INCIDENT_TTL_SECS) {
        const maxBacktrack = Math.max(
          Number(env?.elapsedSecs || 0) + INCIDENT_MATCH_GRACE_SECS,
          INCIDENT_MATCH_GRACE_SECS
        );
        if (createdUnix < rUnix - maxBacktrack) continue;
      }
      candidates.push({ row: r, env, rUnix });
    }
    if (candidates.length > 0) {
      candidates.sort(
        (a, b) => a.rUnix - b.rUnix || Number(a.row.id || 0) - Number(b.row.id || 0)
      );
      matched = { row: candidates[0].row, env: candidates[0].env };
    }
  }

  if (!matched) {
    const affectedByTruncation = truncatedRanges.some(
      (tr) => deliveryWindowEndUnix >= tr.cutoffUnix && createdUnix <= tr.segEnd
    );
    if (affectedByTruncation) {
      return {
        resolved: null,
        resolution_unknown: true,
        truncated: true,
        resolved_by: null,
        resolved_version: null,
        resolved_at_unix: null,
        received_at_unix: null,
        elapsed_secs: null,
      };
    }
    return {
      resolved: false,
      resolved_by: null,
      resolved_version: null,
      resolved_at_unix: null,
      received_at_unix: null,
      elapsed_secs: null,
    };
  }

  const { row, env } = matched;
  const serverReceivedUnix = Number(row.created_at_unix || row.last_seen_at || 0) || null;
  const clientObservedUnix =
    typeof env?.resolvedAtUnix === "number" &&
    Number.isFinite(env.resolvedAtUnix) &&
    env.resolvedAtUnix > 0 &&
    env.resolvedAtUnix >= createdUnix - INCIDENT_MATCH_GRACE_SECS &&
    (!serverReceivedUnix || env.resolvedAtUnix <= serverReceivedUnix + INCIDENT_MATCH_GRACE_SECS)
      ? Math.floor(env.resolvedAtUnix)
      : null;

  const effectiveResolvedUnix = clientObservedUnix ?? serverReceivedUnix;
  const attemptElapsedSecs =
    effectiveResolvedUnix && createdUnix > 0
      ? Math.max(0, effectiveResolvedUnix - createdUnix)
      : null;

  return {
    resolved: true,
    resolved_by: env?.resolvedBy || null,
    resolved_version: env?.resolvedVersion || row.app_version || null,
    resolved_at_unix: effectiveResolvedUnix,
    received_at_unix: serverReceivedUnix,
    elapsed_secs:
      attemptElapsedSecs ??
      (typeof env?.elapsedSecs === "number"
        ? env.elapsedSecs
        : Math.max(0, Number(row.created_at_unix || 0) - createdUnix)),
    incident_elapsed_secs:
      typeof env?.elapsedSecs === "number" ? env.elapsedSecs : attemptElapsedSecs,
    incident_id: env?.incidentId || null,
    resolution_event_id: row.client_event_id || null,
  };
}

function buildMergedDeviceWindows(devFailures) {
  const rawRanges = devFailures
    .map((f) => {
      const ts = Math.max(0, Number(f.created_at_unix || 0));
      return {
        start: ts,
        end: ts + MAX_DELIVERY_WINDOW_SECS,
        failures: [f],
      };
    })
    .sort((a, b) => a.start - b.start || a.end - b.end);

  const merged = [];
  for (const r of rawRanges) {
    const prev = merged[merged.length - 1];
    if (prev && r.start <= prev.end) {
      prev.end = Math.max(prev.end, r.end);
      prev.failures.push(...r.failures);
    } else {
      merged.push(r);
    }
  }
  return merged;
}

/** 按单设备独立合并生命周期区间并行拉取恢复回执，溢出时叠加精确 client_event_id 靶向补查 */
export async function fetchResolutionRowsForFailures(db, failureRows) {
  const byDevFailures = new Map();
  for (const r of failureRows || []) {
    if (!r || r.event_type === "fix_incident_resolved") continue;
    const dev = String(r.install_id_hash || "").trim();
    if (!dev || dev === "anonymous") continue;
    if (!byDevFailures.has(dev)) {
      if (byDevFailures.size >= 100) continue;
      byDevFailures.set(dev, []);
    }
    byDevFailures.get(dev).push(r);
  }
  if (byDevFailures.size === 0) return new Map();

  const outMap = new Map();
  const deviceEntries = Array.from(byDevFailures.entries());

  await Promise.all(
    deviceEntries.map(async ([dev, devFailures]) => {
      const windows = buildMergedDeviceWindows(devFailures);
      const seenRowIds = new Set();
      const collected = [];
      const truncatedRanges = [];

      const pushRow = (r) => {
        const dedupKey = r.id != null ? `id:${r.id}` : `cid:${r.client_event_id}:${r.created_at_unix}`;
        if (seenRowIds.has(dedupKey)) return;
        seenRowIds.add(dedupKey);
        collected.push({ ...r, _parsed: safeParseEventJson(r.event_json) });
      };

      for (const win of windows) {
        const probeLimit = DEVICE_WINDOW_SCAN_LIMIT + 1;
        const res = await db
          .prepare(
            `SELECT id, client_event_id, install_id_hash, app_version, tag, signature, event_json, created_at_unix, last_seen_at
             FROM telemetry_events
             WHERE event_type = ? AND install_id_hash = ?
               AND created_at_unix >= ? AND created_at_unix <= ?
             ORDER BY created_at_unix ASC, id ASC
             LIMIT ?`
          )
          .bind("fix_incident_resolved", dev, win.start, win.end, probeLimit)
          .all();

        const rawList = res?.results || [];
        const isOverflow = rawList.length > DEVICE_WINDOW_SCAN_LIMIT;
        const kept = isOverflow ? rawList.slice(0, DEVICE_WINDOW_SCAN_LIMIT) : rawList;
        for (const r of kept) pushRow(r);

        if (isOverflow) {
          const lastKept = kept[kept.length - 1];
          truncatedRanges.push({
            cutoffUnix: Number(lastKept?.created_at_unix || win.start),
            segEnd: win.end,
          });

          const matchedExactCids = new Set();
          for (const r of collected) {
            for (const bc of extractBoundFailureCids(r._parsed?.env)) {
              matchedExactCids.add(bc);
            }
          }

          for (const f of win.failures) {
            const fCid = String(f.client_event_id || "").trim();
            if (!fCid || matchedExactCids.has(fCid)) continue;
            const fTs = Math.max(0, Number(f.created_at_unix || 0));
            const fEnd = fTs + MAX_DELIVERY_WINDOW_SECS;
            const exactRes = await db
              .prepare(
                `SELECT id, client_event_id, install_id_hash, app_version, tag, signature, event_json, created_at_unix, last_seen_at
                 FROM telemetry_events
                 WHERE event_type = ? AND install_id_hash = ?
                   AND created_at_unix >= ? AND created_at_unix <= ?
                   AND instr(event_json, ?) > 0
                 ORDER BY created_at_unix ASC, id ASC
                 LIMIT 5`
              )
              .bind("fix_incident_resolved", dev, fTs, fEnd, JSON.stringify(fCid))
              .all();
            for (const er of exactRes?.results || []) {
              pushRow(er);
              matchedExactCids.add(fCid);
            }
          }
        }
      }

      outMap.set(dev, { rows: collected, truncatedRanges });
    })
  );

  return outMap;
}

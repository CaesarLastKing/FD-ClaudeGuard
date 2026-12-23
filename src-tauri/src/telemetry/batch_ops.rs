//! F7：L2 遥测单批上限（对齐服务端 diag-worker `MAX_EVENTS_PER_BATCH = 15`）与分批发送确认

use super::{
    commit_reported_events, dedup_store_mutex, dedup_store_path, direct_fallback,
    filter_events_with_quota, incidents, persist_dedup_store_to, telemetry_http_client,
    TelemetryDedupStore,
};
use serde_json::{json, Value};
use std::future::Future;
use std::time::Duration;

/// 客户端 L2 遥测单批最大事件数，与服务端 `diag-worker/src/index.js` 的 `MAX_EVENTS_PER_BATCH = 15` 严格对齐
pub(super) const MAX_EVENTS_PER_BATCH: usize = 15;

/// 生产与单测共用的唯一分批发送内核：
/// - `with_dedup_store`：同步访问去重表并在回调返回时立即释放锁，严格禁止跨 `.await` 持有 `dedup_store` 锁；
/// - `send_batch`：异步发送单批（≤ `MAX_EVENTS_PER_BATCH`），仅返回 `true` 时视为服务端 2xx 接收；
/// - `on_batch_accepted`：仅在 `send_batch` 成功并提交去重表后执行，用于落盘与同步事故账本；
/// - 任一批发送失败立即中止后续批次，确保未发送或失败的事件绝不被标记为已发送。
pub(super) async fn dispatch_filtered_batches_with<
    FStore,
    FSend,
    SendFut,
    FPersist,
    PersistFut,
>(
    candidates: Vec<Value>,
    today: &str,
    now_unix: i64,
    mut with_dedup_store: FStore,
    mut send_batch: FSend,
    mut on_batch_accepted: FPersist,
) -> Vec<Vec<Value>>
where
    FStore: FnMut(&mut dyn FnMut(&mut TelemetryDedupStore)) -> bool,
    FSend: FnMut(Vec<Value>) -> SendFut,
    SendFut: Future<Output = bool>,
    FPersist: FnMut(Option<TelemetryDedupStore>, Vec<Value>) -> PersistFut,
    PersistFut: Future<Output = ()>,
{
    let mut remaining = candidates;
    let mut accepted_batches = Vec::new();

    while !remaining.is_empty() {
        let mut batch = Vec::new();
        let locked_for_filter = with_dedup_store(&mut |store| {
            batch = filter_events_with_quota(store, remaining.clone(), today, now_unix);
        });
        if !locked_for_filter || batch.is_empty() {
            break;
        }

        if !send_batch(batch.clone()).await {
            break;
        }

        let mut store_snapshot = None;
        let locked_for_commit = with_dedup_store(&mut |store| {
            commit_reported_events(store, &batch, today, now_unix);
            store_snapshot = Some(store.clone());
        });
        if !locked_for_commit {
            crate::cmd_obs::note(
                "telemetry",
                "dispatch_filtered_batches_with",
                "dedup_lock_poisoned",
                "提交已发送遥测批次时无法获取去重表锁",
            );
        }

        on_batch_accepted(store_snapshot, batch.clone()).await;

        let sent_cids: std::collections::HashSet<String> = batch
            .iter()
            .filter_map(|ev| ev.get("client_event_id").and_then(|v| v.as_str()))
            .map(ToString::to_string)
            .collect();
        accepted_batches.push(batch);

        remaining.retain(|ev| {
            ev.get("client_event_id")
                .and_then(|v| v.as_str())
                .map(|cid| !sent_cids.contains(cid))
                .unwrap_or(true)
        });
    }

    accepted_batches
}

/// 生产态 L2 遥测分批发送入口：仅负责注入全局去重存储、真实 HTTP 发送与落盘/账本同步回调
pub(super) async fn flush_batches_over_http(
    base: &str,
    valid_install_id: &str,
    tool_diag_on: bool,
    route_state: direct_fallback::ProxyRouteState,
    candidates: Vec<Value>,
    today: &str,
    now_unix: i64,
) {
    let url = format!("{base}/api/v1/telemetry/batch");
    let _sent = dispatch_filtered_batches_with(
        candidates,
        today,
        now_unix,
        |op| {
            let Ok(mut store) = dedup_store_mutex().lock() else {
                return false;
            };
            op(&mut store);
            true
        },
        |batch| {
            let url = url.clone();
            let valid_install_id = valid_install_id.to_string();
            async move {
                let batch_len = batch.len();
                let body = json!({
                    "install_id_hash": valid_install_id,
                    "app_version": env!("CARGO_PKG_VERSION"),
                    "events": batch,
                });
                let started = std::time::Instant::now();
                let outcome = direct_fallback::post_json_with_privacy_state(
                    &url,
                    &body,
                    route_state,
                    Duration::from_secs(5),
                    Some(telemetry_http_client()),
                    Duration::from_secs(2),
                )
                .await;
                direct_fallback::log_l2_batch_outcome(
                    &outcome,
                    batch_len,
                    started.elapsed().as_millis() as u64,
                );
                outcome.accepted
            }
        },
        |store_snapshot, sent_for_ledger| async move {
            let path_opt = dedup_store_path();
            crate::cmd_obs::swallow(
                "telemetry",
                "flush_batches_over_http",
                "spawn_blocking",
                tokio::task::spawn_blocking(move || {
                    if let (Some(snap_store), Some(path)) = (store_snapshot, path_opt) {
                        persist_dedup_store_to(&path, &snap_store);
                    }
                    incidents::sync_ledger_after_batch_2xx(
                        tool_diag_on,
                        &sent_for_ledger,
                        now_unix,
                    );
                })
                .await,
            );
        },
    )
    .await;
}

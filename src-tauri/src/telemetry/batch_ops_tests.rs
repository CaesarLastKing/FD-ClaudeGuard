use super::batch_ops::{dispatch_filtered_batches_with, MAX_EVENTS_PER_BATCH};
use super::*;
use std::sync::{Arc, Mutex as StdMutex};

fn make_mixed_20_candidates() -> Vec<Value> {
    let mut cands = Vec::with_capacity(20);
    for i in 0..10 {
        cands.push(json!({
            "category": "tool_diag",
            "event_type": "fix_item_failed",
            "tag": format!("check_{i}"),
            "client_event_id": format!("fail:item:{i}"),
        }));
    }
    for i in 0..10 {
        cands.push(json!({
            "category": "tool_diag",
            "event_type": "fix_incident_resolved",
            "tag": format!("check_{i}"),
            "client_event_id": format!("resolved:item:{i}"),
        }));
    }
    cands
}

#[test]
fn f7_filter_events_with_quota_caps_single_batch_at_server_limit_15_and_keeps_unsent_unmarked() {
    let mut store = TelemetryDedupStore::default();
    let today = "20261222";
    let now_unix = 1_798_000_000i64;
    let cands = make_mixed_20_candidates();

    // 1. 一次传入 10 条失败 + 10 条恢复（共 20 条）：单批绝不可超过服务端上限 15
    let first_batch = filter_events_with_quota(&mut store, cands.clone(), today, now_unix);
    assert_eq!(
        first_batch.len(),
        MAX_EVENTS_PER_BATCH,
        "单批事件数必须被硬封顶在服务端上限 15 条"
    );

    // 2. 提交第一批 15 条后，未发送的剩余 5 条绝不能被标记为已发送
    commit_reported_events(&mut store, &first_batch, today, now_unix);
    assert_eq!(store.reported.len(), 15);
    for idx in 5..10 {
        let unsent_cid = format!("resolved:item:{idx}");
        assert!(
            !store.reported.contains_key(&unsent_cid),
            "未发送的事件 {unsent_cid} 不得被标记为已发送"
        );
    }

    // 3. 再次调用 filter_events_with_quota 应准确选出剩余 5 条未发事件
    let second_batch = filter_events_with_quota(&mut store, cands, today, now_unix);
    assert_eq!(second_batch.len(), 5, "剩余 5 条未发送事件应在下一批中发出");
}

#[tokio::test]
async fn f7_dispatch_splits_20_events_into_15_and_5_and_leaves_failed_batch_unmarked() {
    let today = "20261222";
    let now_unix = 1_798_000_000i64;

    // 场景 A：两批全部成功（15 + 5），所有 20 条分两批送达且每批 <= 15，落盘回调仅在成功批触发且绝不跨 await 持锁
    let store_ok = Arc::new(StdMutex::new(TelemetryDedupStore::default()));
    let mut observed_sizes = Vec::new();
    let persisted_counts = Arc::new(StdMutex::new(Vec::<(usize, usize)>::new()));
    let sent_ok = dispatch_filtered_batches_with(
        make_mixed_20_candidates(),
        today,
        now_unix,
        {
            let store_ok = Arc::clone(&store_ok);
            move |op| {
                let mut guard = store_ok.lock().unwrap();
                op(&mut guard);
                true
            }
        },
        |batch| {
            observed_sizes.push(batch.len());
            let store_probe = Arc::clone(&store_ok);
            async move {
                assert!(
                    store_probe.try_lock().is_ok(),
                    "异步发送批次期间绝不可跨 await 持有 dedup_store 锁"
                );
                true
            }
        },
        |snap, sent| {
            let store_probe = Arc::clone(&store_ok);
            let persisted_counts = Arc::clone(&persisted_counts);
            async move {
                assert!(
                    store_probe.try_lock().is_ok(),
                    "异步落盘回调期间绝不可跨 await 持有 dedup_store 锁"
                );
                let reported_len = snap.expect("成功批次应附带去重表快照").reported.len();
                persisted_counts.lock().unwrap().push((sent.len(), reported_len));
            }
        },
    )
    .await;
    assert_eq!(observed_sizes, vec![15, 5]);
    assert_eq!(sent_ok.len(), 2);
    assert_eq!(store_ok.lock().unwrap().reported.len(), 20);
    assert_eq!(*persisted_counts.lock().unwrap(), vec![(15, 15), (5, 20)]);

    // 场景 B：第一批（15 条）成功、第二批（5 条）发送失败 → 仅前 15 条标记已发送并落盘，后 5 条未标记且不落盘
    let store_partial = Arc::new(StdMutex::new(TelemetryDedupStore::default()));
    let mut call_idx = 0usize;
    let partial_persisted = Arc::new(StdMutex::new(Vec::<usize>::new()));
    let sent_partial = dispatch_filtered_batches_with(
        make_mixed_20_candidates(),
        today,
        now_unix,
        {
            let store_partial = Arc::clone(&store_partial);
            move |op| {
                let mut guard = store_partial.lock().unwrap();
                op(&mut guard);
                true
            }
        },
        |batch| {
            assert!(batch.len() <= MAX_EVENTS_PER_BATCH);
            call_idx += 1;
            let ok = call_idx == 1;
            let store_probe = Arc::clone(&store_partial);
            async move {
                assert!(store_probe.try_lock().is_ok());
                ok
            }
        },
        |_snap, sent| {
            let partial_persisted = Arc::clone(&partial_persisted);
            async move {
                partial_persisted.lock().unwrap().push(sent.len());
            }
        },
    )
    .await;
    assert_eq!(sent_partial.len(), 1);
    assert_eq!(store_partial.lock().unwrap().reported.len(), 15);
    assert_eq!(*partial_persisted.lock().unwrap(), vec![15]);
    let retry_remaining = {
        let mut guard = store_partial.lock().unwrap();
        filter_events_with_quota(&mut guard, make_mixed_20_candidates(), today, now_unix)
    };
    assert_eq!(
        retry_remaining.len(),
        5,
        "第二批失败的 5 条事件绝不可被标记为已发送，重试时必须全部保留"
    );
}

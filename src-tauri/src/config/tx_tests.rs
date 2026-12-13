use super::*;
use std::cell::RefCell;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

#[test]
fn m06_save_failure_keeps_memory_unchanged_and_skips_broadcast_effects() {
    let lock = RwLock::new(AppConfig::default());
    let effects_called = AtomicBool::new(false);

    let res = commit_config_patch_with_io(
        &lock,
        AppConfigPatch {
            theme: Some("light".into()),
            calm_24h: Some(true),
            ..Default::default()
        },
        "theme=light, calm_24h=true",
        |_| Ok(()),
        |_| Err("simulated disk full".into()),
        |_| {
            effects_called.store(true, Ordering::SeqCst);
        },
    );

    assert!(res.is_err(), "写盘失败必须返回 Err");
    let mem = lock.read().unwrap();
    assert_eq!(mem.theme, "dark", "写盘失败时内存 theme 不得变为未持久化新值");
    assert!(!mem.calm_24h, "写盘失败时内存 calm_24h 不得变为 true");
    assert!(
        !effects_called.load(Ordering::SeqCst),
        "写盘失败时不得执行 HUD / pb_24h / guard://config-changed 副作用"
    );
}

#[test]
fn m06_boot_start_failure_aborts_before_memory_or_disk() {
    let lock = RwLock::new(AppConfig::default());
    let save_called = AtomicBool::new(false);
    let effects_called = AtomicBool::new(false);

    let res = commit_config_patch_with_io(
        &lock,
        AppConfigPatch {
            boot_start: Some(false),
            ..Default::default()
        },
        "boot_start=false",
        |_| Err("schtasks access denied".into()),
        |_| {
            save_called.store(true, Ordering::SeqCst);
            Ok(())
        },
        |_| {
            effects_called.store(true, Ordering::SeqCst);
        },
    );

    assert!(res.is_err());
    assert!(lock.read().unwrap().boot_start);
    assert!(!save_called.load(Ordering::SeqCst));
    assert!(!effects_called.load(Ordering::SeqCst));
}

#[test]
fn m06_save_failure_rolls_back_autostart_and_handles_rollback_error() {
    let lock = RwLock::new(AppConfig::default());
    let auto_calls: RefCell<Vec<bool>> = RefCell::new(Vec::new());

    // 1) 自启变更为 false 成功，但写盘失败 -> 必须回滚调用 autostart(true)
    let res = commit_config_patch_with_io(
        &lock,
        AppConfigPatch {
            boot_start: Some(false),
            ..Default::default()
        },
        "boot_start=false",
        |enable| {
            auto_calls.borrow_mut().push(enable);
            Ok(())
        },
        |_| Err("io permission error".into()),
        |_| panic!("写盘失败不得触发副作用"),
    );

    assert!(res.is_err());
    assert_eq!(*auto_calls.borrow(), vec![false, true], "写盘失败必须反向回滚自启设置");
    assert!(lock.read().unwrap().boot_start, "内存 boot_start 必须保持原值 true");

    // 2) 回滚自身也失败时，不得 panic，正常返回写盘错误并记录日志
    let step = AtomicUsize::new(0);
    let res2 = commit_config_patch_with_io(
        &lock,
        AppConfigPatch {
            boot_start: Some(false),
            ..Default::default()
        },
        "boot_start=false",
        |_| {
            if step.fetch_add(1, Ordering::SeqCst) == 0 {
                Ok(())
            } else {
                Err("rollback schtasks failed".into())
            }
        },
        |_| Err("disk offline".into()),
        |_| panic!("写盘失败不得触发副作用"),
    );
    assert!(res2.is_err());
    assert_eq!(step.load(Ordering::SeqCst), 2);
}

#[test]
fn m06_applies_patch_on_latest_locked_value_and_runs_effects_after_unlock() {
    let initial = AppConfig {
        acked_log_ids: vec!["log-existing-1".into()],
        ..Default::default()
    };
    let lock = RwLock::new(initial);

    // 模拟并发写入方（如 ack_log_events）在 update_config 拿写锁前刚刚追加了一条已读 ID
    {
        let mut g = lock.write().unwrap();
        g.acked_log_ids.push("log-concurrent-2".into());
    }

    let lock_released_during_effects = AtomicBool::new(false);
    let res = commit_config_patch_with_io(
        &lock,
        AppConfigPatch {
            theme: Some("light".into()),
            calm_24h: Some(true),
            ..Default::default()
        },
        "theme=light, calm_24h=true",
        |_| Ok(()),
        |candidate| {
            assert_eq!(
                candidate.acked_log_ids,
                vec!["log-existing-1".to_string(), "log-concurrent-2".to_string()],
                "持久化候选值必须保留并发写入的 acked_log_ids"
            );
            Ok(())
        },
        |committed| {
            // 验证副作用执行时 config 写锁已经彻底释放（此时 try_read 必须成功）
            let rg = lock.try_read().expect("执行副作用时必须已释放 config 写锁");
            assert_eq!(rg.theme, "light");
            assert_eq!(committed.acked_log_ids.len(), 2);
            lock_released_during_effects.store(true, Ordering::SeqCst);
        },
    );

    let updated = res.expect("写盘成功应返回最新配置");
    assert_eq!(updated.theme, "light");
    assert!(updated.calm_24h);
    assert_eq!(
        updated.acked_log_ids,
        vec!["log-existing-1".to_string(), "log-concurrent-2".to_string()]
    );
    assert!(lock_released_during_effects.load(Ordering::SeqCst));
}

#[test]
fn m06_boot_start_same_value_skips_autostart_and_save_failure_does_not_flip() {
    // 1) true -> true 同值幂等提交：即使写盘失败也不得调用 autostart_fn(false) 反向破坏自启
    let lock_true = RwLock::new(AppConfig {
        boot_start: true,
        ..Default::default()
    });
    let calls_true: RefCell<Vec<bool>> = RefCell::new(Vec::new());
    let res_true = commit_config_patch_with_io(
        &lock_true,
        AppConfigPatch {
            boot_start: Some(true),
            theme: Some("light".into()),
            ..Default::default()
        },
        "boot_start=true(same), theme=light",
        |enable| {
            calls_true.borrow_mut().push(enable);
            Ok(())
        },
        |_| Err("simulated save err".into()),
        |_| panic!("写盘失败不得触发副作用"),
    );
    assert!(res_true.is_err());
    assert!(calls_true.borrow().is_empty(), "true -> true 同值提交不得调用 autostart_fn");
    assert!(lock_true.read().unwrap().boot_start);

    // 2) false -> false 同值幂等提交：写盘失败也不得调用 autostart_fn(true)
    let lock_false = RwLock::new(AppConfig {
        boot_start: false,
        ..Default::default()
    });
    let calls_false: RefCell<Vec<bool>> = RefCell::new(Vec::new());
    let res_false = commit_config_patch_with_io(
        &lock_false,
        AppConfigPatch {
            boot_start: Some(false),
            ..Default::default()
        },
        "boot_start=false(same)",
        |enable| {
            calls_false.borrow_mut().push(enable);
            Ok(())
        },
        |_| Err("simulated save err".into()),
        |_| panic!("写盘失败不得触发副作用"),
    );
    assert!(res_false.is_err());
    assert!(calls_false.borrow().is_empty(), "false -> false 同值提交不得调用 autostart_fn");
    assert!(!lock_false.read().unwrap().boot_start);

    // 3) false -> true 翻转后写盘失败：先 autostart(true)，失败后精确回滚至 false，内存保持 false
    let calls_ft: RefCell<Vec<bool>> = RefCell::new(Vec::new());
    let res_ft = commit_config_patch_with_io(
        &lock_false,
        AppConfigPatch {
            boot_start: Some(true),
            ..Default::default()
        },
        "boot_start=false->true",
        |enable| {
            calls_ft.borrow_mut().push(enable);
            Ok(())
        },
        |_| Err("io err".into()),
        |_| panic!("写盘失败不得触发副作用"),
    );
    assert!(res_ft.is_err());
    assert_eq!(*calls_ft.borrow(), vec![true, false]);
    assert!(!lock_false.read().unwrap().boot_start);

    // 4) true -> false 翻转后写盘失败：先 autostart(false)，失败后精确回滚至 true，内存保持 true
    let calls_tf: RefCell<Vec<bool>> = RefCell::new(Vec::new());
    let res_tf = commit_config_patch_with_io(
        &lock_true,
        AppConfigPatch {
            boot_start: Some(false),
            ..Default::default()
        },
        "boot_start=true->false",
        |enable| {
            calls_tf.borrow_mut().push(enable);
            Ok(())
        },
        |_| Err("io err".into()),
        |_| panic!("写盘失败不得触发副作用"),
    );
    assert!(res_tf.is_err());
    assert_eq!(*calls_tf.borrow(), vec![false, true]);
    assert!(lock_true.read().unwrap().boot_start);

    // 5) 回滚自身也失败（false -> true 场景）：不 panic、返回写盘错误且内存保持 false
    let step = AtomicUsize::new(0);
    let res_rb_err = commit_config_patch_with_io(
        &lock_false,
        AppConfigPatch {
            boot_start: Some(true),
            ..Default::default()
        },
        "boot_start=false->true(rb_err)",
        |_| {
            if step.fetch_add(1, Ordering::SeqCst) == 0 {
                Ok(())
            } else {
                Err("rollback denied".into())
            }
        },
        |_| Err("disk offline".into()),
        |_| panic!("写盘失败不得触发副作用"),
    );
    assert_eq!(res_rb_err.unwrap_err(), "disk offline");
    assert_eq!(step.load(Ordering::SeqCst), 2);
    assert!(!lock_false.read().unwrap().boot_start);
}

#[test]
fn acked_log_ids_and_config_patch_interleaved_concurrent_saves_preserve_both() {
    use std::sync::{Arc, Barrier};

    let dir = std::env::temp_dir().join(format!("fd-tx-interleave-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("create temp dir");
    let cfg_path = dir.join("config.json");
    let lock = Arc::new(RwLock::new(AppConfig::default()));
    save_config(&cfg_path, &lock.read().unwrap()).expect("init config");

    // 可控交错：patch 线程与 ack 线程同时起跑，均持 state.config 写锁内合并并经 CONFIG_WRITE_LOCK 原子写盘
    let barrier = Arc::new(Barrier::new(2));
    let lock_a = Arc::clone(&lock);
    let path_a = cfg_path.clone();
    let bar_a = Arc::clone(&barrier);
    let t_patch = std::thread::spawn(move || {
        bar_a.wait();
        commit_config_patch_to_disk(
            &lock_a,
            &path_a,
            AppConfigPatch {
                theme: Some("light".into()),
                calm_24h: Some(true),
                ..Default::default()
            },
            "concurrent patch",
            |_| Ok(()),
        )
        .expect("commit_config_patch_to_disk");
    });

    let lock_b = Arc::clone(&lock);
    let path_b = cfg_path.clone();
    let bar_b = Arc::clone(&barrier);
    let t_ack = std::thread::spawn(move || {
        bar_b.wait();
        append_acked_log_ids_and_save(&lock_b, &path_b, vec!["log-interleave-1".into()])
            .expect("append_acked_log_ids_and_save");
    });

    t_patch.join().expect("patch thread");
    t_ack.join().expect("ack thread");

    let on_disk = crate::config::load_config(&cfg_path);
    assert_eq!(on_disk.theme, "light", "磁盘配置不得被旧克隆覆盖丢失新 theme");
    assert!(on_disk.calm_24h, "磁盘配置不得被旧克隆覆盖丢失 calm_24h");
    assert!(
        on_disk.acked_log_ids.iter().any(|x| x == "log-interleave-1"),
        "磁盘配置必须保留已读日志 ID: {:?}",
        on_disk.acked_log_ids
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn m06_concurrent_boot_start_rollback_is_serialized_so_newer_success_wins() {
    use std::sync::{mpsc, Arc};
    use std::time::Duration;

    fn run_interleave_case(
        initial_boot: bool,
        target_boot: bool,
        rollback_fails: bool,
    ) {
        let dir = std::env::temp_dir().join(format!(
            "fd-m06-rb-serial-{}-{initial_boot}-{target_boot}-{rollback_fails}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).expect("create temp dir");
        let cfg_path = dir.join("config.json");

        let init_cfg = AppConfig {
            boot_start: initial_boot,
            ..Default::default()
        };
        save_config(&cfg_path, &init_cfg).expect("init config");
        let lock = Arc::new(RwLock::new(init_cfg));
        let external_task = Arc::new(AtomicBool::new(initial_boot));

        // 控制 A 的时机：A 写盘失败并进入回滚 autostart_fn(initial_boot) 时发出 entered_rb 信号并短等，
        // 触发并发线程 B 尝试进入 commit_config_patch_to_disk。
        let (entered_rb_tx, entered_rb_rx) = mpsc::channel::<()>();
        let (b_done_tx, b_done_rx) = mpsc::channel::<()>();
        let b_done_tx_for_b = b_done_tx.clone();

        let lock_a = Arc::clone(&lock);
        let task_a = Arc::clone(&external_task);
        let a_calls = Arc::new(std::sync::Mutex::new(Vec::<bool>::new()));
        let a_calls_ref = Arc::clone(&a_calls);
        let t_a = std::thread::spawn(move || {
            let step = AtomicUsize::new(0);
            commit_config_patch_with_io(
                &lock_a,
                AppConfigPatch {
                    boot_start: Some(target_boot),
                    ..Default::default()
                },
                "thread A fails save",
                |enable| {
                    let s = step.fetch_add(1, Ordering::SeqCst);
                    a_calls_ref.lock().unwrap().push(enable);
                    if s == 1 {
                        // 进入回滚分支：通知主线程拉起 B，并等待短暂窗口验证 B 被写锁阻塞、绝不会抢先完成
                        let _ = entered_rb_tx.send(());
                        assert!(
                            b_done_rx.recv_timeout(Duration::from_millis(60)).is_err(),
                            "A 回滚完成前，写锁必须阻塞并发线程 B"
                        );
                        if rollback_fails {
                            return Err("rollback schtasks denied".into());
                        }
                    }
                    task_a.store(enable, Ordering::SeqCst);
                    Ok(())
                },
                |_| Err("disk write failed in A".into()),
                |_| panic!("A 写盘失败不得执行副作用"),
            )
        });

        entered_rb_rx.recv().expect("A must reach rollback");

        let lock_b = Arc::clone(&lock);
        let path_b = cfg_path.clone();
        let task_b = Arc::clone(&external_task);
        let t_b = std::thread::spawn(move || {
            let res = commit_config_patch_to_disk(
                &lock_b,
                &path_b,
                AppConfigPatch {
                    boot_start: Some(target_boot),
                    ..Default::default()
                },
                "thread B succeeds",
                |enable| {
                    task_b.store(enable, Ordering::SeqCst);
                    Ok(())
                },
            );
            let _ = b_done_tx_for_b.send(());
            res
        });

        let res_a = t_a.join().expect("join A");
        let res_b = t_b.join().expect("join B");
        assert!(res_a.is_err());
        assert!(res_b.is_ok(), "B 必须在 A 回滚释放写锁后成功提交: {res_b:?}");
        assert_eq!(*a_calls.lock().unwrap(), vec![target_boot, initial_boot]);

        let on_disk = crate::config::load_config(&cfg_path);
        assert_eq!(external_task.load(Ordering::SeqCst), target_boot, "外部自启状态必须以较新成功提交 B 为准");
        assert_eq!(on_disk.boot_start, target_boot, "磁盘配置必须等于 target_boot");
        assert_eq!(lock.read().unwrap().boot_start, target_boot, "内存配置必须等于 target_boot");

        let _ = std::fs::remove_dir_all(&dir);
    }

    // 正向 + 反向 + 回滚自身失败三组全覆盖
    run_interleave_case(true, false, false);
    run_interleave_case(false, true, false);
    run_interleave_case(true, false, true);
}

#[test]
fn fix04_mutate_config_and_save_preserves_concurrent_fields_and_aborts_on_io_failure() {
    let lock = RwLock::new(AppConfig {
        theme: "dark".into(),
        custom_claude_domains: vec!["foo.example.com".into()],
        acked_log_ids: vec!["id-1".into()],
        ..Default::default()
    });

    // 1. 写盘失败时绝不污染内存字段
    let err_res = mutate_config_and_save_with(
        &lock,
        "test_fail_op",
        |cfg| {
            cfg.custom_claude_domains.push("bar.example.com".into());
            (true, ())
        },
        |_| Err("disk write denied".into()),
    );
    assert!(err_res.is_err());
    assert_eq!(
        lock.read().unwrap().custom_claude_domains,
        vec!["foo.example.com".to_string()],
        "写盘失败时内存自定义域名列表必须保持原值"
    );

    // 2. 模拟跨 await 期间其他线程并发更新了 theme 与 acked_log_ids，
    //    随后局部更新 custom_claude_domains 绝不能用旧整包快照回退并发新字段
    {
        let mut g = lock.write().unwrap();
        g.theme = "light".into();
        g.acked_log_ids.push("id-concurrent-2".into());
    }
    let (saved_opt, count) = mutate_config_and_save_with(
        &lock,
        "manage_custom_claude_domain",
        |cfg| {
            cfg.custom_claude_domains.push("bar.example.com".into());
            (true, cfg.custom_claude_domains.len())
        },
        |candidate| {
            assert_eq!(candidate.theme, "light");
            assert_eq!(candidate.acked_log_ids.len(), 2);
            Ok(())
        },
    )
    .expect("局部写盘应成功");
    let saved = saved_opt.expect("changed=true 应返回更新后配置");
    assert_eq!(count, 2);
    assert_eq!(saved.theme, "light");
    assert_eq!(saved.acked_log_ids, vec!["id-1", "id-concurrent-2"]);
    assert_eq!(
        saved.custom_claude_domains,
        vec!["foo.example.com", "bar.example.com"]
    );

    // 3. changed=false 时不触发磁盘 IO
    let io_called = AtomicBool::new(false);
    let (noop_opt, ()) = mutate_config_and_save_with(
        &lock,
        "noop_op",
        |_| (false, ()),
        |_| {
            io_called.store(true, Ordering::SeqCst);
            Ok(())
        },
    )
    .unwrap();
    assert!(noop_opt.is_none());
    assert!(!io_called.load(Ordering::SeqCst));
}

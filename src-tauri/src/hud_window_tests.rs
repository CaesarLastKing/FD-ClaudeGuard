use super::{
    compute_dock_x_positions, compute_hud_toolwindow_ex_style, compute_undock_persist_position,
    detect_drag_snap_side, detect_outer_edges, infer_auto_dock_side_for_rect,
    interpolate_cubic_ease_out_x, is_hud_toolwindow_ex_style, lookup_text_scale_cache,
    pack_text_scale_cache, pick_nearest_monitor_for_rect, resolve_dock_expanded_on_interrupt,
    resolve_dock_target, validate_hud_position, MonitorRect, TEXT_SCALE_TS48_MASK,
    WIN32_WS_EX_APPWINDOW, WIN32_WS_EX_TOOLWINDOW,
};
use crate::config::WindowPos;

#[test]
fn strips_appwindow_and_sets_toolwindow_while_preserving_other_flags() {
    let observed_live = 0x0004_0118;
    assert!(!is_hud_toolwindow_ex_style(observed_live));

    let updated = compute_hud_toolwindow_ex_style(observed_live);
    assert!(is_hud_toolwindow_ex_style(updated));
    assert_eq!(updated & WIN32_WS_EX_APPWINDOW, 0);
    assert_ne!(updated & WIN32_WS_EX_TOOLWINDOW, 0);
    assert_eq!(updated & 0x0000_0118, 0x0000_0118);
}

#[test]
fn compute_toolwindow_style_is_idempotent() {
    let once = compute_hud_toolwindow_ex_style(0x0004_0008);
    let twice = compute_hud_toolwindow_ex_style(once);
    assert_eq!(once, twice);
    assert!(is_hud_toolwindow_ex_style(twice));
}

#[test]
fn style_predicate_rejects_mixed_tool_and_app_flags() {
    let mixed = WIN32_WS_EX_TOOLWINDOW | WIN32_WS_EX_APPWINDOW;
    assert!(!is_hud_toolwindow_ex_style(mixed));
    assert!(!is_hud_toolwindow_ex_style(0));
}

#[test]
fn cubic_ease_out_interpolates_monotonically_in_both_directions_and_clamps_bounds() {
    // 向左滑出（右边缘 1900 -> 1650）
    assert_eq!(interpolate_cubic_ease_out_x(1900, 1650, -0.5), 1900);
    assert_eq!(interpolate_cubic_ease_out_x(1900, 1650, 0.0), 1900);
    let q1 = interpolate_cubic_ease_out_x(1900, 1650, 0.25);
    let mid = interpolate_cubic_ease_out_x(1900, 1650, 0.5);
    let q3 = interpolate_cubic_ease_out_x(1900, 1650, 0.75);
    assert!(1900 > q1 && q1 > mid && mid > q3 && q3 > 1650);
    // 三次缓出 t=0.5 时已完成 87.5% 位移：1900 - 250 * 0.875 = 1681.25 -> 1681
    assert_eq!(mid, 1681);
    assert_eq!(interpolate_cubic_ease_out_x(1900, 1650, 1.0), 1650);
    assert_eq!(interpolate_cubic_ease_out_x(1900, 1650, 1.5), 1650);

    // 向右滑出（左副屏负坐标 -2154 -> -1920）与零位移边界
    assert_eq!(interpolate_cubic_ease_out_x(-2154, -1920, 0.0), -2154);
    let neg_mid = interpolate_cubic_ease_out_x(-2154, -1920, 0.5);
    assert!(neg_mid > -2154 && neg_mid < -1920);
    assert_eq!(interpolate_cubic_ease_out_x(-2154, -1920, 1.0), -1920);
    assert_eq!(interpolate_cubic_ease_out_x(420, 420, 0.4), 420);
}

#[test]
fn text_scale_cache_expires_after_ttl_and_survives_32bit_and_48bit_wraparound() {
    // 未初始化或非法缩放比例拒绝命中
    assert_eq!(lookup_text_scale_cache(0, 0), None);
    assert_eq!(lookup_text_scale_cache(pack_text_scale_cache(100, 99), 120), None);
    assert_eq!(lookup_text_scale_cache(pack_text_scale_cache(100, 251), 120), None);

    // 常规 3000ms TTL 命中与过期（含 t=0 起点）
    let p0 = pack_text_scale_cache(0, 125);
    assert_eq!(lookup_text_scale_cache(p0, 0), Some(1.25));
    assert_eq!(lookup_text_scale_cache(p0, 2_999), Some(1.25));
    assert_eq!(lookup_text_scale_cache(p0, 3_000), None);

    // 跨越 32 位 49.7 天毫秒边界（u32::MAX -> u32::MAX + N）绝不冻死缓存
    let before_32bit_wrap = u32::MAX as u64 - 500;
    let p32 = pack_text_scale_cache(before_32bit_wrap, 150);
    assert_eq!(lookup_text_scale_cache(p32, u32::MAX as u64 + 1_000), Some(1.5));
    assert_eq!(lookup_text_scale_cache(p32, u32::MAX as u64 + 2_500), None);

    // 跨越 48 位单调毫秒回绕边界同样严格按 wrapping_sub 过期
    let before_48bit_wrap = TEXT_SCALE_TS48_MASK - 500;
    let p48 = pack_text_scale_cache(before_48bit_wrap, 175);
    assert_eq!(
        lookup_text_scale_cache(p48, TEXT_SCALE_TS48_MASK + 1 + 1_000),
        Some(1.75)
    );
    assert_eq!(
        lookup_text_scale_cache(p48, TEXT_SCALE_TS48_MASK + 1 + 2_600),
        None
    );
}

#[test]
fn infer_auto_dock_side_respects_screen_half_and_multi_monitor_outer_edges() {
    let single = MonitorRect { x: 0, y: 0, w: 1920, h: 1080 };
    // 单显示器：窗口中心在左半区停左、右半区或正中停右
    assert_eq!(infer_auto_dock_side_for_rect(single, &[single], 200, 250), "left");
    assert_eq!(infer_auto_dock_side_for_rect(single, &[single], 835, 250), "right");
    assert_eq!(infer_auto_dock_side_for_rect(single, &[single], 1400, 250), "right");

    // 双显示器：左副屏右边界与主屏左边界相邻（交界缝绝不作为自动停靠边）
    let left_screen = MonitorRect { x: -1920, y: 0, w: 1920, h: 1080 };
    let main_screen = MonitorRect { x: 0, y: 0, w: 1920, h: 1080 };
    let dual = [left_screen, main_screen];
    // 即使位于左副屏右半区，因右侧非物理外边缘，必须停向左侧物理外边缘
    assert_eq!(infer_auto_dock_side_for_rect(left_screen, &dual, -400, 250), "left");
    // 即使位于主屏左半区，因左侧紧邻左副屏非物理外边缘，必须停向右侧物理外边缘
    assert_eq!(infer_auto_dock_side_for_rect(main_screen, &dual, 100, 250), "right");
}

#[test]
fn compute_undock_persist_position_saves_open_x_instead_of_offscreen_peek_x() {
    let main_screen = MonitorRect { x: 0, y: 0, w: 1920, h: 1080 };
    let monitors = [(0, 0, 1920u32, 1080u32)];

    // 右侧半隐态时窗口实际在 peek_x=1904（屏幕外，validate_hud_position 会拒绝），取消靠边必须持久化展开坐标 open_x=1670
    assert_eq!(validate_hud_position(WindowPos { x: 1904, y: 180 }, 250, 116, &monitors), None);
    let undocked_right = compute_undock_persist_position(
        main_screen,
        &[main_screen],
        "right",
        false,
        1.0,
        Some(180),
        Some(WindowPos { x: 1904, y: 180 }),
    );
    assert_eq!(undocked_right, Some(WindowPos { x: 1670, y: 180 }));

    // 双屏左副屏负坐标半隐态（peek_x=-2154）取消靠边时，应持久化左副屏展开位 open_x=-1920 并夹紧越界 Y 坐标
    let left_screen = MonitorRect { x: -1920, y: 0, w: 1920, h: 1080 };
    let dual = [left_screen, main_screen];
    let undocked_left = compute_undock_persist_position(
        left_screen,
        &dual,
        "left",
        false,
        1.0,
        Some(1050),
        None,
    );
    assert_eq!(undocked_left, Some(WindowPos { x: -1920, y: 964 }));

    // P2-2：极端复合缩放（如 2.0 DPI × 2.25 文本缩放 = 4.5）必须 clamp 到 4.0 而非跳回 1.0；极小正值 clamp 到 0.5，非正/非有限回退 1.0
    let screen_4k = MonitorRect { x: 0, y: 0, w: 3840, h: 2160 };
    let undocked_clamped_high = compute_undock_persist_position(
        screen_4k,
        &[screen_4k],
        "right",
        false,
        4.5,
        Some(200),
        None,
    );
    let undocked_at_4x = compute_undock_persist_position(
        screen_4k,
        &[screen_4k],
        "right",
        false,
        4.0,
        Some(200),
        None,
    );
    // 250 * 4.0 = 1000px -> open_x = 3840 - 1000 = 2840（若错误回落 1.0 则变成 3590）
    assert_eq!(undocked_clamped_high, Some(WindowPos { x: 2840, y: 200 }));
    assert_eq!(undocked_clamped_high, undocked_at_4x);
    // 0.25 clamp 到 0.5 -> 250 * 0.5 = 125px -> open_x = 3840 - 125 = 3715
    assert_eq!(
        compute_undock_persist_position(screen_4k, &[screen_4k], "right", false, 0.25, Some(200), None),
        Some(WindowPos { x: 3715, y: 200 })
    );
    // NaN / <=0 回退 1.0 -> 250 * 1.0 = 250px -> open_x = 3840 - 250 = 3590
    assert_eq!(
        compute_undock_persist_position(screen_4k, &[screen_4k], "right", false, f64::NAN, Some(200), None),
        Some(WindowPos { x: 3590, y: 200 })
    );
    assert_eq!(
        compute_undock_persist_position(screen_4k, &[screen_4k], "right", false, 0.0, Some(200), None),
        Some(WindowPos { x: 3590, y: 200 })
    );
}

#[test]
fn dock_interrupt_syncs_expanded_state_by_actual_position_to_prevent_halfway_stuck() {
    // 展开动画（peek_x=1904 -> open_x=1670）在半途 1840 被左键轻点打断：不得残留 expanded=true
    assert!(!resolve_dock_expanded_on_interrupt(1904, 1670, 1840, true));
    // 展开动画已抵达距目标 <=8px（1676）时被打断：视为已展开
    assert!(resolve_dock_expanded_on_interrupt(1904, 1670, 1676, true));
    // 收起动画（open_x=1670 -> peek_x=1904）刚起步在 1700 被打断：保持 true 以便悬停监督后续正常收回
    assert!(resolve_dock_expanded_on_interrupt(1670, 1904, 1700, false));
    // 收起动画已接近半隐位（1900）被打断：置为 false
    assert!(!resolve_dock_expanded_on_interrupt(1670, 1904, 1900, false));
}

#[test]
fn dock_target_falls_back_to_outermost_monitor_when_adjacent_screen_exists() {
    let left_screen = MonitorRect { x: -1920, y: 0, w: 1920, h: 1080 };
    let main_screen = MonitorRect { x: 0, y: 0, w: 1920, h: 1080 };
    let dual = [left_screen, main_screen];

    assert_eq!(detect_outer_edges(main_screen, &dual), (false, true));
    assert_eq!(resolve_dock_target(main_screen, &dual, "left"), (left_screen, "left"));
    assert_eq!(resolve_dock_target(left_screen, &dual, "right"), (main_screen, "right"));
    assert_eq!(detect_drag_snap_side(2, 250, main_screen, false, true, 14), None);
    assert_eq!(compute_dock_x_positions(main_screen, 250, 16, 0, "right"), (1670, 1904));
}

#[test]
fn validate_hud_position_accepts_visible_overlap_and_rejects_offscreen() {
    let monitors = vec![(0, 0, 1920, 1080)];
    let ok_pos = WindowPos { x: 1650, y: 64 };
    assert_eq!(validate_hud_position(ok_pos, 250, 116, &monitors), Some(ok_pos));
    assert_eq!(validate_hud_position(WindowPos { x: 2200, y: 64 }, 250, 116, &monitors), None);
}

#[test]
fn atomic_window_pos_packing_preserves_negative_multi_monitor_coordinates() {
    for (x, y) in [(0, 0), (1680, 64), (-1920, -120), (-320, 840)] {
        let packed = crate::state::pack_window_pos(x, y);
        assert_eq!(crate::state::unpack_window_pos(packed), (x, y));
    }
}

#[test]
fn left_docked_card_to_orb_shrink_preserves_secondary_monitor_via_nearest_rect() {
    let left_screen = MonitorRect { x: -1920, y: 0, w: 1920, h: 1080 };
    let main_screen = MonitorRect { x: 0, y: 0, w: 1920, h: 1080 };
    let dual = [left_screen, main_screen];

    // 左副屏卡片半隐态 peek_x = -1920 - 250 + 16 = -2154；切换为 100x100 圆球瞬间若在原地 [-2154, -2054] 0px 重叠，
    // 最近屏幕兜底必须仍锚定左副屏而非跳回主屏
    assert_eq!(
        pick_nearest_monitor_for_rect((-2154, 160, 100, 100), &dual),
        Some(left_screen)
    );
    // 跨两屏交界拖拽时按最大重叠面积归属（主屏重叠 190px > 左副屏重叠 60px）
    assert_eq!(
        pick_nearest_monitor_for_rect((-60, 200, 250, 116), &dual),
        Some(main_screen)
    );
    assert_eq!(pick_nearest_monitor_for_rect((0, 0, 100, 100), &[]), None);
}

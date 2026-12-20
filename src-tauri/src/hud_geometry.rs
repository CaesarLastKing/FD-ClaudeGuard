//! 悬浮窗（HUD）纯几何计算、多显示器外边缘吸附、靠边插值与文本缩放缓存纯函数子模块。

use crate::config::{AppConfig, WindowPos};

pub(crate) const HUD_WIDTH: f64 = 250.0; // 238px 紧凑同心套环卡片 + 两侧 6px 留边
pub(crate) const HUD_EXPANDED_HEIGHT: f64 = 116.0;
pub(crate) const HUD_FOLDED_WIDTH: f64 = 100.0; // 88px 紧凑纯圆玻璃球 + 两侧 6px 留边
pub(crate) const HUD_FOLDED_HEIGHT: f64 = 100.0;
pub(crate) const HUD_SHELL_PADDING: f64 = 6.0;
pub(crate) const HUD_DOCK_OPEN_GAP: f64 = 0.0;
pub(crate) const HUD_CARD_PEEK: f64 = 10.0;
pub(crate) const HUD_ORB_PEEK: f64 = 12.0;
pub(crate) const HUD_SNAP_THRESHOLD: f64 = 14.0;
pub(crate) const HUD_RIGHT_MARGIN: f64 = 16.0;

/// Win32 `WS_EX_TOOLWINDOW` 标志值（避免非 Windows 平台编译缺失常量）。
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) const WIN32_WS_EX_TOOLWINDOW: u32 = 0x0000_0080;
/// Win32 `WS_EX_APPWINDOW` 标志值。
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) const WIN32_WS_EX_APPWINDOW: u32 = 0x0004_0000;

#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) const TEXT_SCALE_TS48_MASK: u64 = 0x0000_FFFF_FFFF_FFFF;
#[cfg_attr(not(windows), allow(dead_code))]
const TEXT_SCALE_CACHE_TTL_MS: u64 = 3_000;

/// 显示器物理矩形
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct MonitorRect {
    pub x: i32,
    pub y: i32,
    pub w: i32,
    pub h: i32,
}

/// 纯函数：计算悬浮窗目标扩展样式（移除 `WS_EX_APPWINDOW`，置位 `WS_EX_TOOLWINDOW`）。
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) fn compute_hud_toolwindow_ex_style(current: u32) -> u32 {
    (current & !WIN32_WS_EX_APPWINDOW) | WIN32_WS_EX_TOOLWINDOW
}

/// 纯函数：判断当前扩展样式是否已满足“无任务栏工具窗”要求。
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) fn is_hud_toolwindow_ex_style(ex_style: u32) -> bool {
    (ex_style & WIN32_WS_EX_TOOLWINDOW) != 0 && (ex_style & WIN32_WS_EX_APPWINDOW) == 0
}

#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) fn pack_text_scale_cache(now_ms: u64, pct: u32) -> u64 {
    ((now_ms & TEXT_SCALE_TS48_MASK) << 16) | ((pct as u64) & 0xFFFF)
}

#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) fn lookup_text_scale_cache(packed: u64, now_ms: u64) -> Option<f64> {
    let cached_pct = (packed & 0xFFFF) as u32;
    if !(100..=250).contains(&cached_pct) {
        return None;
    }
    let cached_ts = (packed >> 16) & TEXT_SCALE_TS48_MASK;
    let now_ts = now_ms & TEXT_SCALE_TS48_MASK;
    let elapsed = now_ts.wrapping_sub(cached_ts) & TEXT_SCALE_TS48_MASK;
    if elapsed < TEXT_SCALE_CACHE_TTL_MS {
        Some((cached_pct as f64) / 100.0)
    } else {
        None
    }
}

/// 探测当前显示器左/右两侧是否为无相邻显示器的物理外边缘
pub(crate) fn detect_outer_edges(current: MonitorRect, all: &[MonitorRect]) -> (bool, bool) {
    let mut left_outer = true;
    let mut right_outer = true;
    let cur_r = current.x + current.w;
    let cur_b = current.y + current.h;

    for &m in all {
        if m == current {
            continue;
        }
        let m_r = m.x + m.w;
        let m_b = m.y + m.h;
        let y_overlap = cur_b.min(m_b) > current.y.max(m.y);
        if !y_overlap {
            continue;
        }
        if m.x < current.x && (m_r - current.x).abs() <= 16 {
            left_outer = false;
        }
        if m_r > cur_r && (m.x - cur_r).abs() <= 16 {
            right_outer = false;
        }
    }
    (left_outer, right_outer)
}

/// 纯函数：为窗口物理矩形匹配最佳所属显示器（优先最大重叠面积；若完全脱离屏幕导致 0 重叠则取欧氏距离最近的显示器，
/// 防止左副屏半隐耳标态缩小尺寸瞬间 `current_monitor()` 返回 `None` 误回退至主屏）。
pub(crate) fn pick_nearest_monitor_for_rect(
    rect: (i32, i32, u32, u32),
    all: &[MonitorRect],
) -> Option<MonitorRect> {
    if all.is_empty() {
        return None;
    }
    let rx1 = rect.0 as i64;
    let ry1 = rect.1 as i64;
    let rx2 = rx1 + (rect.2 as i64).max(1);
    let ry2 = ry1 + (rect.3 as i64).max(1);

    let mut best_overlap_mon: Option<(i64, MonitorRect)> = None;
    let mut best_dist_mon: Option<(i64, MonitorRect)> = None;

    for &m in all {
        let mx1 = m.x as i64;
        let my1 = m.y as i64;
        let mx2 = mx1 + (m.w as i64).max(1);
        let my2 = my1 + (m.h as i64).max(1);

        let ow = (rx2.min(mx2) - rx1.max(mx1)).max(0);
        let oh = (ry2.min(my2) - ry1.max(my1)).max(0);
        let area = ow * oh;
        if area > 0 && best_overlap_mon.is_none_or(|(best_a, _)| area > best_a) {
            best_overlap_mon = Some((area, m));
        }

        let dx = if rx2 < mx1 {
            mx1 - rx2
        } else if rx1 > mx2 {
            rx1 - mx2
        } else {
            0
        };
        let dy = if ry2 < my1 {
            my1 - ry2
        } else if ry1 > my2 {
            ry1 - my2
        } else {
            0
        };
        let dist2 = dx.saturating_mul(dx).saturating_add(dy.saturating_mul(dy));
        if best_dist_mon.is_none_or(|(best_d, _)| dist2 < best_d) {
            best_dist_mon = Some((dist2, m));
        }
    }

    best_overlap_mon.or(best_dist_mon).map(|(_, m)| m)
}

/// 计算靠边展开与半隐露出状态的窗口物理 X 坐标（保持窗口尺寸固定不变）
pub(crate) fn compute_dock_x_positions(
    mon: MonitorRect,
    win_w: i32,
    peek_px: i32,
    open_gap_px: i32,
    side: &str,
) -> (i32, i32) {
    if side == "left" {
        let open_x = mon.x + open_gap_px;
        let peek_x = mon.x - win_w + peek_px;
        (open_x, peek_x)
    } else {
        let open_x = mon.x + mon.w - win_w - open_gap_px;
        let peek_x = mon.x + mon.w - peek_px;
        (open_x, peek_x)
    }
}

/// 判定拖拽松手后是否触发物理外边缘自动吸附（仅限无邻接副屏的外边缘，杜绝双屏交界误吸）
pub(crate) fn detect_drag_snap_side(
    win_x: i32,
    win_w: i32,
    mon: MonitorRect,
    left_outer: bool,
    right_outer: bool,
    threshold_px: i32,
) -> Option<&'static str> {
    let win_r = win_x + win_w;
    let mon_r = mon.x + mon.w;
    let near_right = right_outer && win_r >= mon_r - threshold_px;
    let near_left = left_outer && win_x <= mon.x + threshold_px;
    match (near_left, near_right) {
        (true, false) => Some("left"),
        (false, true) => Some("right"),
        (true, true) => {
            let dl = (win_x - mon.x).abs();
            let dr = (mon_r - win_r).abs();
            if dl <= dr { Some("left") } else { Some("right") }
        }
        (false, false) => None,
    }
}

/// 校验已持久化的悬浮窗坐标在当前多显示器集合中是否可见（支持左副屏负坐标，拔掉外接屏后自动拒绝回退主屏右上角）
pub(crate) fn validate_hud_position(
    pos: WindowPos,
    hud_w: i32,
    hud_h: i32,
    monitor_rects: &[(i32, i32, u32, u32)],
) -> Option<WindowPos> {
    if monitor_rects.is_empty() {
        return Some(pos);
    }
    let hx1 = pos.x as i64;
    let hy1 = pos.y as i64;
    let hx2 = hx1 + hud_w.max(120) as i64;
    let hy2 = hy1 + hud_h.max(80) as i64;
    let visible = monitor_rects.iter().any(|&(mx, my, mw, mh)| {
        let mx1 = mx as i64;
        let my1 = my as i64;
        let mx2 = mx1 + mw as i64;
        let my2 = my1 + mh as i64;
        let overlap_w = hx2.min(mx2) - hx1.max(mx1);
        let overlap_h = hy2.min(my2) - hy1.max(my1);
        overlap_w >= 80 && overlap_h >= 40
    });
    if visible {
        Some(pos)
    } else {
        None
    }
}

pub(crate) fn resolve_dock_target(
    cur: MonitorRect,
    all: &[MonitorRect],
    preferred_side: &str,
) -> (MonitorRect, &'static str) {
    let side = if preferred_side == "left" { "left" } else { "right" };
    let (left_outer, right_outer) = detect_outer_edges(cur, all);
    if (side == "left" && left_outer) || (side == "right" && right_outer) {
        return (cur, side);
    }
    let mut best: Option<MonitorRect> = None;
    for &m in all {
        let y_overlap = (cur.y + cur.h).min(m.y + m.h) > cur.y.max(m.y);
        if !y_overlap {
            continue;
        }
        let (ml, mr) = detect_outer_edges(m, all);
        if side == "right" && mr {
            if best.is_none_or(|b| m.x + m.w > b.x + b.w) {
                best = Some(m);
            }
        } else if side == "left" && ml && best.is_none_or(|b| m.x < b.x) {
            best = Some(m);
        }
    }
    if let Some(m) = best {
        return (m, side);
    }
    if side == "right" && left_outer {
        return (cur, "left");
    }
    if side == "left" && right_outer {
        return (cur, "right");
    }
    (cur, side)
}

/// 纯函数：计算三次缓出插值 X 坐标
pub(crate) fn interpolate_cubic_ease_out_x(start_x: i32, target_x: i32, progress: f64) -> i32 {
    let t = progress.clamp(0.0, 1.0);
    let eased = 1.0 - (1.0 - t).powi(3);
    (start_x as f64 + (target_x - start_x) as f64 * eased).round() as i32
}

/// 纯函数：当靠边滑入/滑出动画被鼠标主键按下打断时，按当前实际坐标与目标位距离校准 `hud_dock_expanded`，
/// 防止展开动画刚起步即被打断却残留 `hud_dock_expanded == true` 导致停在半隐坐标且后续悬停无法补展开。
pub(crate) fn resolve_dock_expanded_on_interrupt(
    start_x: i32,
    target_x: i32,
    actual_x: i32,
    target_expanded: bool,
) -> bool {
    let dist_to_target = (target_x - actual_x).abs();
    if dist_to_target <= 8 {
        return target_expanded;
    }
    if target_expanded {
        false
    } else {
        (actual_x - start_x).abs() < dist_to_target
    }
}

/// 纯函数：根据当前显示器与多屏拓扑及窗口水平中心位置推断默认停靠边
pub(crate) fn infer_auto_dock_side_for_rect(
    cur: MonitorRect,
    all: &[MonitorRect],
    win_x: i32,
    win_w: i32,
) -> &'static str {
    let (left_outer, right_outer) = detect_outer_edges(cur, all);
    let center_x = win_x + win_w / 2;
    let mon_mid_x = cur.x + cur.w / 2;
    if left_outer && (!right_outer || center_x < mon_mid_x) {
        "left"
    } else {
        "right"
    }
}

/// 纯函数：计算取消靠边（`!docked && !keep_pos`）时应持久化的目标展开坐标 `(open_x, clamped_y)` 并做显示器边界校验
pub(crate) fn compute_undock_persist_position(
    cur_mon: MonitorRect,
    all_mons: &[MonitorRect],
    dock_side: &str,
    folded: bool,
    scale: f64,
    current_y: Option<i32>,
    saved_pos: Option<WindowPos>,
) -> Option<WindowPos> {
    let (full_w, full_h) = if folded {
        (HUD_FOLDED_WIDTH, HUD_FOLDED_HEIGHT)
    } else {
        (HUD_WIDTH, HUD_EXPANDED_HEIGHT)
    };
    let safe_scale = if scale.is_finite() && scale > 0.0 { scale.clamp(0.5, 4.0) } else { 1.0 };
    let win_w = (full_w * safe_scale).ceil().max(20.0) as i32;
    let win_h = (full_h * safe_scale).ceil().max(64.0) as i32;
    let mons = if all_mons.is_empty() { std::slice::from_ref(&cur_mon) } else { all_mons };
    let (target_mon, actual_side) = resolve_dock_target(cur_mon, mons, dock_side);
    let raw_y = current_y
        .or_else(|| saved_pos.map(|p| p.y))
        .unwrap_or(target_mon.y + (64.0 * safe_scale) as i32);
    let max_y = target_mon.y + (target_mon.h - win_h).max(0);
    let clamped_y = raw_y.clamp(target_mon.y, max_y);
    let peek_logical = (if folded { HUD_ORB_PEEK } else { HUD_CARD_PEEK }) + HUD_SHELL_PADDING;
    let peek_px = (peek_logical * safe_scale).round() as i32;
    let open_gap_px = (HUD_DOCK_OPEN_GAP * safe_scale).round() as i32;
    let (open_x, _) = compute_dock_x_positions(target_mon, win_w, peek_px, open_gap_px, actual_side);
    let monitor_rects: Vec<(i32, i32, u32, u32)> = mons
        .iter()
        .map(|m| (m.x, m.y, m.w.max(0) as u32, m.h.max(0) as u32))
        .collect();
    validate_hud_position(WindowPos { x: open_x, y: clamped_y }, win_w, win_h, &monitor_rects)
}

pub(crate) struct HudUndockSample {
    pub(crate) cur_mon: MonitorRect,
    pub(crate) all_mons: Vec<MonitorRect>,
    pub(crate) scale: f64,
    pub(crate) current_y: Option<i32>,
}

impl HudUndockSample {
    pub(crate) fn resolve_pos(&self, cfg: &AppConfig) -> Option<WindowPos> {
        compute_undock_persist_position(
            self.cur_mon,
            &self.all_mons,
            &cfg.hud_dock_side,
            cfg.hud_folded,
            self.scale,
            self.current_y,
            cfg.hud_position,
        )
    }
}

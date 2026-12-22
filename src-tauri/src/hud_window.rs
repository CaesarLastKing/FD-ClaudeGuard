//! 桌面悬浮窗（HUD）窗口样式、主线程安全调度、尺寸缩放、靠边动画与显隐辅助模块。
//! - Win32 `WS_EX_TOOLWINDOW` 移除 `WS_EX_APPWINDOW`，阻止悬浮窗进入任务栏与 Alt+Tab。
//! - 所有后台/异步几何与动画操作统一经 `AppHandle::run_on_main_thread` 非阻塞投递，杜绝跨线程 `SendMessageW` 死锁。

#[path = "hud_geometry.rs"]
mod geometry;
pub(crate) use geometry::*;

use crate::config::AppConfig;
use crate::logger;
use crate::state::AppState;
use std::sync::atomic::{AtomicU64, Ordering};
#[cfg(windows)]
use std::sync::atomic::{AtomicIsize, AtomicU32};
use std::time::{Duration, Instant};
use tauri::{AppHandle, Emitter, Manager, PhysicalPosition, PhysicalSize, Size, WebviewWindow};

/// Windows 文本缩放倍率短期原子缓存（高 48 位为刷新单调毫秒戳，低 16 位为百分比整数），
/// 避免高频 resize / hover 检测在 UI 主线程反复打开 HKCU 注册表，消除 32 位 49.7 天回绕冻死风险。
#[cfg(windows)]
static TEXT_SCALE_CACHE: AtomicU64 = AtomicU64::new(0);
#[cfg(windows)]
static TEXT_SCALE_T0: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();
/// 悬浮窗原生 HWND 原子缓存（在 UI 主线程初始化与更新，供后台线程无阻塞执行 Win32 只读查询）
#[cfg(windows)]
static HUD_CACHED_HWND: AtomicIsize = AtomicIsize::new(0);
/// 悬浮窗最近一次有效 Win32 DPI 缓存（96 = 100% 缩放，供 HWND 尚未就绪或跨线程兜底读取）
#[cfg(windows)]
static HUD_CACHED_DPI: AtomicU32 = AtomicU32::new(0);
static UI_MAIN_THREAD_ID: std::sync::OnceLock<std::thread::ThreadId> = std::sync::OnceLock::new();
/// 最近一次靠边动画结束的单调毫秒戳（0=未记录），用于抑制尾帧延迟到达的 WM_MOVE
static HUD_DOCK_ANIM_T0: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();
static LAST_HUD_DOCK_ANIM_END_MS: AtomicU64 = AtomicU64::new(0);

fn hud_dock_anim_now_ms() -> u64 {
    (HUD_DOCK_ANIM_T0.get_or_init(Instant::now).elapsed().as_millis() as u64).max(1)
}
pub(crate) fn record_hud_dock_anim_end() {
    LAST_HUD_DOCK_ANIM_END_MS.store(hud_dock_anim_now_ms(), Ordering::SeqCst);
}
pub(crate) fn is_within_hud_dock_anim_settle(window_ms: u64) -> bool {
    let last = LAST_HUD_DOCK_ANIM_END_MS.load(Ordering::SeqCst);
    last != 0 && hud_dock_anim_now_ms().saturating_sub(last) < window_ms
}

fn mark_current_thread_as_ui_main() {
    UI_MAIN_THREAD_ID.get_or_init(|| std::thread::current().id());
}

fn is_on_ui_main_thread() -> bool {
    UI_MAIN_THREAD_ID.get().is_some_and(|&id| id == std::thread::current().id())
}

/// 在 UI 主线程缓存悬浮窗原生 HWND（并预热窗口 DPI），彻底消除后台线程经 `tao` 同步 `.recv()` 阻塞主线程。
pub(crate) fn cache_hud_hwnd_on_main(hud: &WebviewWindow) {
    mark_current_thread_as_ui_main();
    #[cfg(windows)]
    {
        if let Ok(hwnd) = hud.hwnd() {
            let raw = hwnd.0 as isize;
            if raw != 0 {
                HUD_CACHED_HWND.store(raw, Ordering::Release);
                let dpi = unsafe {
                    windows_sys::Win32::UI::HiDpi::GetDpiForWindow(
                        hwnd.0 as windows_sys::Win32::Foundation::HWND,
                    )
                };
                if dpi >= 48 {
                    HUD_CACHED_DPI.store(dpi, Ordering::Release);
                }
            }
        }
    }
    #[cfg(not(windows))]
    {
        let _ = hud;
    }
}

#[cfg(windows)]
fn cached_hud_hwnd(hud: &WebviewWindow) -> Option<windows_sys::Win32::Foundation::HWND> {
    let raw = HUD_CACHED_HWND.load(Ordering::Acquire);
    if raw != 0 {
        return Some(raw as windows_sys::Win32::Foundation::HWND);
    }
    // 仅在确认位于 UI 主线程时允许懒加载回退，绝不在工作线程触发 `tao` 同步跨线程 `.recv()`
    if is_on_ui_main_thread() {
        cache_hud_hwnd_on_main(hud);
        let refreshed = HUD_CACHED_HWND.load(Ordering::Acquire);
        if refreshed != 0 {
            return Some(refreshed as windows_sys::Win32::Foundation::HWND);
        }
    }
    None
}

/// 将闭包安全投递到 UI 主线程非阻塞执行（避免工作线程同步 `SendMessageW` 与主线程互锁卡死悬浮窗）。
pub(crate) fn dispatch_to_main_thread<F>(app: &AppHandle, caller: &'static str, task: F)
where
    F: FnOnce() + Send + 'static,
{
    if let Err(err) = app.run_on_main_thread(move || {
        mark_current_thread_as_ui_main();
        task();
    }) {
        logger::log_failure(
            "hud_window",
            "dispatch_main_thread_failed",
            "not_ready",
            None,
            format!("投递窗口主线程任务失败 (caller={caller}): {err}"),
            Some(serde_json::json!({ "caller": caller })),
        );
    }
}

/// 为悬浮窗应用工具窗样式并隐藏任务栏入口（Windows 生效，其它平台回退至 `set_skip_taskbar`）。
pub(crate) fn apply_hud_toolwindow_style(hud: &WebviewWindow, caller: &str) {
    cache_hud_hwnd_on_main(hud);
    #[cfg(target_os = "windows")]
    apply_windows_toolwindow_style(hud, caller);

    crate::cmd_obs::swallow("hud_window", caller, "set_skip_taskbar", hud.set_skip_taskbar(true));
}

/// 安全显示悬浮窗：在 `show()` 前确保 `WS_EX_TOOLWINDOW` 生效，并在 `show()` 后复核防任务栏复活。
pub(crate) fn show_hud_window(hud: &WebviewWindow, caller: &str) {
    apply_hud_toolwindow_style(hud, caller);
    crate::cmd_obs::swallow("hud_window", caller, "show", hud.show());
    #[cfg(target_os = "windows")]
    verify_and_repair_after_show(hud, caller);
    crate::cmd_obs::swallow("hud_window", caller, "set_skip_taskbar_post_show", hud.set_skip_taskbar(true));
}

/// 启动定位完成后的统一显隐收口：窗口初始为 `visible: false`，定位及样式就绪后再按配置显示。
pub(crate) fn sync_hud_visibility_on_startup(hud: &WebviewWindow, show_hud: bool) {
    if show_hud {
        show_hud_window(hud, "position_hud_on_startup");
    } else {
        apply_hud_toolwindow_style(hud, "position_hud_on_startup");
        crate::cmd_obs::swallow("hud_window", "position_hud_on_startup", "hide", hud.hide());
    }
}

/// 读取 Windows「辅助功能 → 文本大小」缩放倍率（带 3 秒内存缓存，防止高频窗口事件反复读注册表阻塞 UI 线程）。
#[cfg(windows)]
pub(crate) fn read_windows_text_scale_factor() -> f64 {
    use winreg::enums::HKEY_CURRENT_USER;
    use winreg::RegKey;

    let t0 = TEXT_SCALE_T0.get_or_init(Instant::now);
    let now_ms = t0.elapsed().as_millis() as u64;
    if let Some(hit) = lookup_text_scale_cache(TEXT_SCALE_CACHE.load(Ordering::Relaxed), now_ms) {
        return hit;
    }

    let pct = RegKey::predef(HKEY_CURRENT_USER)
        .open_subkey("Software\\Microsoft\\Accessibility")
        .ok()
        .and_then(|k| k.get_value::<u32, _>("TextScaleFactor").ok())
        .filter(|&p| (100..=250).contains(&p))
        .unwrap_or(100);
    TEXT_SCALE_CACHE.store(pack_text_scale_cache(now_ms, pct), Ordering::Relaxed);
    (pct as f64) / 100.0
}

#[cfg(not(windows))]
pub(crate) fn read_windows_text_scale_factor() -> f64 {
    1.0
}

/// Win32 无阻塞查询悬浮窗显示器 DPI 缩放倍率（优先走原子缓存 HWND + `GetDpiForWindow`，消除工作线程 `hud.scale_factor()` 跨线程阻塞）
#[cfg(windows)]
fn query_hud_display_scale_nonblocking(hud: &WebviewWindow) -> f64 {
    if let Some(hwnd) = cached_hud_hwnd(hud) {
        let dpi = unsafe { windows_sys::Win32::UI::HiDpi::GetDpiForWindow(hwnd) };
        if dpi >= 48 {
            HUD_CACHED_DPI.store(dpi, Ordering::Release);
            let scale = (dpi as f64) / 96.0;
            if scale.is_finite() && (0.5..=4.0).contains(&scale) {
                return scale;
            }
        }
    }
    let cached_dpi = HUD_CACHED_DPI.load(Ordering::Acquire);
    if cached_dpi >= 48 {
        let scale = (cached_dpi as f64) / 96.0;
        if scale.is_finite() && (0.5..=4.0).contains(&scale) {
            return scale;
        }
    }
    if is_on_ui_main_thread() {
        if let Ok(s) = hud.scale_factor() {
            if s.is_finite() && (0.5..=4.0).contains(&s) {
                let dpi = (s * 96.0).round() as u32;
                if dpi >= 48 {
                    HUD_CACHED_DPI.store(dpi, Ordering::Release);
                }
                return s;
            }
        }
    }
    1.0
}

#[cfg(not(windows))]
fn query_hud_display_scale_nonblocking(hud: &WebviewWindow) -> f64 {
    if let Ok(s) = hud.scale_factor() {
        if s.is_finite() && (0.5..=4.0).contains(&s) {
            return s;
        }
    }
    1.0
}

/// 计算悬浮窗真实有效缩放倍率：综合显示器 DPI、Windows 文本大小倍率与前端 devicePixelRatio
pub(crate) fn effective_hud_scale(hud: &WebviewWindow, reported_dpr: Option<f64>) -> f64 {
    let display_scale = query_hud_display_scale_nonblocking(hud);
    let os_combined = display_scale * read_windows_text_scale_factor();
    let dpr = reported_dpr
        .filter(|d| d.is_finite() && *d > 0.5 && *d <= 4.0)
        .unwrap_or(1.0);
    os_combined.max(dpr)
}

/// 高 DPI + Windows 文本缩放安全窗口尺寸设置：已处于目标尺寸（±1px 舍入容差）时直接幂等跳过，杜绝 resize 反馈风暴。
pub(crate) fn set_hud_physical_size(
    hud: &WebviewWindow,
    logical_w: f64,
    logical_h: f64,
    reported_dpr: Option<f64>,
) -> Result<(), String> {
    let scale = effective_hud_scale(hud, reported_dpr);
    let phys_w = (logical_w * scale).ceil().max(20.0) as u32;
    let phys_h = (logical_h * scale).ceil().max(64.0) as u32;
    if let Ok(cur) = hud.outer_size() {
        if cur.width.abs_diff(phys_w) <= 1 && cur.height.abs_diff(phys_h) <= 1 {
            return Ok(());
        }
    }
    hud.set_size(Size::Physical(PhysicalSize::new(phys_w, phys_h)))
        .map_err(|e| crate::cmd_obs::err("set_hud_physical_size", format!("调整悬浮窗物理尺寸失败: {e}")))
}

pub(crate) fn ensure_hud_physical_size_if_needed(
    hud: &WebviewWindow,
    logical_w: f64,
    logical_h: f64,
) -> (i32, i32, f64) {
    let scale = effective_hud_scale(hud, None);
    let target_w = (logical_w * scale).ceil().max(20.0) as u32;
    let target_h = (logical_h * scale).ceil().max(64.0) as u32;
    let needs_resize = match hud.outer_size() {
        Ok(cur) => cur.width.abs_diff(target_w) > 2 || cur.height.abs_diff(target_h) > 2,
        Err(_) => true,
    };
    if needs_resize {
        crate::cmd_obs::swallow(
            "hud_window",
            "ensure_hud_physical_size_if_needed",
            "set_hud_physical_size",
            set_hud_physical_size(hud, logical_w, logical_h, None),
        );
    }
    (target_w as i32, target_h as i32, scale)
}

pub(crate) fn apply_hud_fold_size_on_main(app: &AppHandle, folded: bool) {
    if let Some(hud) = app.get_webview_window("hud") {
        cache_hud_hwnd_on_main(&hud);
        let (width, height) = if folded {
            (HUD_FOLDED_WIDTH, HUD_FOLDED_HEIGHT)
        } else {
            (HUD_WIDTH, HUD_EXPANDED_HEIGHT)
        };
        let scale = effective_hud_scale(&hud, None);
        crate::cmd_obs::swallow(
            "hud_window",
            "apply_hud_fold_size",
            "set_hud_physical_size",
            set_hud_physical_size(&hud, width, height, None),
        );
        logger::log_info(
            "hud",
            format!(
                "应用悬浮窗尺寸: folded={folded}, logical={width:.0}x{height:.0}, effective_scale={scale:.2}"
            ),
        );
    }
}

#[cfg(windows)]
pub(crate) fn is_left_mouse_button_down() -> bool {
    use windows_sys::Win32::UI::WindowsAndMessaging::{GetSystemMetrics, SM_SWAPBUTTON};
    #[link(name = "user32")]
    extern "system" {
        fn GetAsyncKeyState(vkey: i32) -> i16;
    }
    // 兼容右手/左手习惯鼠标主键翻转：SM_SWAPBUTTON != 0 时逻辑主键对应物理右键 VK_RBUTTON(0x02)
    unsafe {
        let primary_vk = if GetSystemMetrics(SM_SWAPBUTTON) != 0 { 0x02 } else { 0x01 };
        GetAsyncKeyState(primary_vk) < 0
    }
}

#[cfg(not(windows))]
pub(crate) fn is_left_mouse_button_down() -> bool {
    false
}

#[cfg(windows)]
pub(crate) fn get_cursor_physical_pos() -> Option<(i32, i32)> {
    use windows_sys::Win32::Foundation::POINT;
    use windows_sys::Win32::UI::WindowsAndMessaging::GetCursorPos;
    let mut pt = POINT { x: 0, y: 0 };
    let ok = unsafe { GetCursorPos(&mut pt) };
    if ok != 0 { Some((pt.x, pt.y)) } else { None }
}

#[cfg(not(windows))]
pub(crate) fn get_cursor_physical_pos() -> Option<(i32, i32)> {
    None
}

/// 使用原子缓存 HWND + Win32 原生非阻塞 `GetWindowRect` 查询悬浮窗物理矩形，彻底消除工作线程经 `tao` `SendMessage`/`.recv()` 阻塞主线程。
#[cfg(windows)]
fn read_hud_rect_nonblocking(hud: &WebviewWindow) -> Option<(i32, i32, u32, u32)> {
    use windows_sys::Win32::Foundation::RECT;
    use windows_sys::Win32::UI::WindowsAndMessaging::GetWindowRect;
    let hwnd = cached_hud_hwnd(hud)?;
    let mut rect = RECT { left: 0, top: 0, right: 0, bottom: 0 };
    let ok = unsafe { GetWindowRect(hwnd, &mut rect) };
    if ok == 0 {
        return None;
    }
    let w = (rect.right - rect.left).max(0) as u32;
    let h = (rect.bottom - rect.top).max(0) as u32;
    Some((rect.left, rect.top, w, h))
}

#[cfg(not(windows))]
fn read_hud_rect_nonblocking(hud: &WebviewWindow) -> Option<(i32, i32, u32, u32)> {
    let pos = hud.outer_position().ok()?;
    let size = hud.outer_size().ok()?;
    Some((pos.x, pos.y, size.width, size.height))
}

/// 使用 Win32 原生非阻塞 `EnumDisplayMonitors` + `GetMonitorInfoW` 枚举全部显示器物理矩形，
/// 彻底替代工作线程对 `hud.available_monitors()` / `current_monitor()` / `primary_monitor()` 的跨线程同步查询。
#[cfg(windows)]
fn enum_windows_monitors_nonblocking() -> (Vec<MonitorRect>, Option<MonitorRect>) {
    use windows_sys::Win32::Foundation::{BOOL, LPARAM, RECT};
    use windows_sys::Win32::Graphics::Gdi::{
        EnumDisplayMonitors, GetMonitorInfoW, HDC, HMONITOR, MONITORINFO,
    };
    const MONITORINFOF_PRIMARY: u32 = 1;

    struct EnumAcc {
        all: Vec<MonitorRect>,
        primary: Option<MonitorRect>,
    }

    unsafe extern "system" fn enum_proc(
        hmon: HMONITOR,
        _hdc: HDC,
        _rect: *mut RECT,
        lparam: LPARAM,
    ) -> BOOL {
        let acc = &mut *(lparam as *mut EnumAcc);
        let mut info: MONITORINFO = std::mem::zeroed();
        info.cbSize = std::mem::size_of::<MONITORINFO>() as u32;
        if GetMonitorInfoW(hmon, &mut info) != 0 {
            let r = info.rcMonitor;
            let mon = MonitorRect {
                x: r.left,
                y: r.top,
                w: (r.right - r.left).max(0),
                h: (r.bottom - r.top).max(0),
            };
            if mon.w > 0 && mon.h > 0 {
                if (info.dwFlags & MONITORINFOF_PRIMARY) != 0 {
                    acc.primary = Some(mon);
                }
                acc.all.push(mon);
            }
        }
        1
    }

    let mut acc = EnumAcc { all: Vec::new(), primary: None };
    let ok = unsafe {
        EnumDisplayMonitors(
            std::ptr::null_mut(),
            std::ptr::null(),
            Some(enum_proc),
            (&mut acc as *mut EnumAcc) as LPARAM,
        )
    };
    if ok == 0 && acc.all.is_empty() {
        return (Vec::new(), None);
    }
    (acc.all, acc.primary)
}

#[cfg(windows)]
pub(crate) fn resolve_hud_monitors(hud: &WebviewWindow) -> Option<(MonitorRect, Vec<MonitorRect>)> {
    let (all, primary) = enum_windows_monitors_nonblocking();
    let cur = read_hud_rect_nonblocking(hud)
        .and_then(|rect| pick_nearest_monitor_for_rect(rect, &all))
        .or(primary)
        .or_else(|| all.first().copied())?;
    let all_list = if all.is_empty() { vec![cur] } else { all };
    Some((cur, all_list))
}

#[cfg(not(windows))]
pub(crate) fn resolve_hud_monitors(hud: &WebviewWindow) -> Option<(MonitorRect, Vec<MonitorRect>)> {
    let all: Vec<MonitorRect> = hud
        .available_monitors()
        .unwrap_or_default()
        .into_iter()
        .map(|m| MonitorRect {
            x: m.position().x,
            y: m.position().y,
            w: m.size().width as i32,
            h: m.size().height as i32,
        })
        .collect();
    let cur = hud
        .current_monitor()
        .ok()
        .flatten()
        .map(|m| MonitorRect {
            x: m.position().x,
            y: m.position().y,
            w: m.size().width as i32,
            h: m.size().height as i32,
        })
        .or_else(|| read_hud_rect_nonblocking(hud).and_then(|rect| pick_nearest_monitor_for_rect(rect, &all)))
        .or_else(|| {
            hud.primary_monitor().ok().flatten().map(|m| MonitorRect {
                x: m.position().x,
                y: m.position().y,
                w: m.size().width as i32,
                h: m.size().height as i32,
            })
        })
        .or_else(|| all.first().copied())?;
    let all_list = if all.is_empty() { vec![cur] } else { all };
    Some((cur, all_list))
}

fn apply_hud_x_instant_on_main(app: &AppHandle, seq: u64, target_x: i32, fixed_y: i32) {
    if let Some(st) = app.try_state::<AppState>() {
        if st.hud_dock_anim_seq.load(Ordering::SeqCst) != seq { return; }
        st.hud_dock_animating.store(true, Ordering::SeqCst);
    }
    if let Some(win) = app.get_webview_window("hud") {
        crate::cmd_obs::swallow("hud_window", "animate_hud_x_to", "set_position", win.set_position(PhysicalPosition::new(target_x, fixed_y)));
        record_hud_dock_anim_end();
    }
    if let Some(st) = app.try_state::<AppState>() {
        if st.hud_dock_anim_seq.load(Ordering::SeqCst) == seq {
            st.hud_dock_animating.store(false, Ordering::SeqCst);
        }
    }
}

fn settle_interrupted_dock_after_mouse_up(app: AppHandle, interrupted_seq: u64) {
    tauri::async_runtime::spawn(async move {
        for _ in 0..75 {
            tokio::time::sleep(Duration::from_millis(40)).await;
            let same_seq = app
                .try_state::<AppState>()
                .is_some_and(|st| st.hud_dock_anim_seq.load(Ordering::SeqCst) == interrupted_seq);
            if !same_seq {
                return;
            }
            if !is_left_mouse_button_down() {
                break;
            }
        }
        if is_left_mouse_button_down() {
            return;
        }
        let ah = app.clone();
        dispatch_to_main_thread(&app, "settle_interrupted_dock", move || {
            let Some(st) = ah.try_state::<AppState>() else { return };
            if st.hud_dock_anim_seq.load(Ordering::SeqCst) != interrupted_seq {
                return;
            }
            let Ok(cfg) = st.config.read().map(|g| g.clone()) else { return };
            if !cfg.hud_edge_docked {
                return;
            }
            let should_expand = ah
                .get_webview_window("hud")
                .and_then(|hud| is_cursor_in_hud_dock_zone(&hud, &cfg.hud_dock_side))
                .unwrap_or(false);
            apply_hud_edge_dock_on_main(&ah, &cfg, true, should_expand, true, false);
            crate::cmd_obs::swallow(
                "hud_window",
                "settle_interrupted_dock",
                "guard://hud-dock-hover",
                ah.emit("guard://hud-dock-hover", should_expand),
            );
        });
    });
}

/// 平滑移动悬浮窗 X 坐标：已在 UI 主线程且 `duration_ms == 0`（或距离 <= 1px）时同步原地定位消除首帧闪现；
/// 动画路径通过 Tokio 异步定时器驱动并将每帧投递回 UI 主线程执行。
pub(crate) fn animate_hud_x_to(
    app: &AppHandle,
    target_x: i32,
    fixed_y: i32,
    duration_ms: u64,
    dock_expanded_goal: Option<bool>,
) {
    let Some(hud) = app.get_webview_window("hud") else {
        return;
    };
    let seq = app
        .try_state::<AppState>()
        .map(|st| st.hud_dock_anim_seq.fetch_add(1, Ordering::SeqCst) + 1)
        .unwrap_or(1);

    let start_x = read_hud_rect_nonblocking(&hud)
        .map(|(x, _, _, _)| x)
        .unwrap_or(target_x);

    if duration_ms == 0 || (target_x - start_x).abs() <= 1 {
        if is_on_ui_main_thread() {
            apply_hud_x_instant_on_main(app, seq, target_x, fixed_y);
        } else {
            let app_snap = app.clone();
            dispatch_to_main_thread(app, "animate_hud_x_to_instant", move || {
                apply_hud_x_instant_on_main(&app_snap, seq, target_x, fixed_y);
            });
        }
        return;
    }

    if let Some(st) = app.try_state::<AppState>() {
        st.hud_dock_animating.store(true, Ordering::SeqCst);
    }

    let app_clone = app.clone();
    tauri::async_runtime::spawn(async move {
        /// P2-1 RAII 守卫：同 seq 复位 animating，仅尾帧完成 set_position（completed=true）时记录动画结束戳。
        struct AnimatingResetGuard { app: AppHandle, seq: u64, completed: bool }
        impl Drop for AnimatingResetGuard {
            fn drop(&mut self) {
                if let Some(st) = self.app.try_state::<AppState>() {
                    if st.hud_dock_anim_seq.load(Ordering::SeqCst) == self.seq {
                        st.hud_dock_animating.store(false, Ordering::SeqCst);
                        if self.completed { record_hud_dock_anim_end(); }
                    }
                }
            }
        }
        let anim_guard = AnimatingResetGuard { app: app_clone.clone(), seq, completed: false };

        let start = Instant::now();
        let total = Duration::from_millis(duration_ms);
        let mut last_sent_x = start_x;
        loop {
            let current_seq = app_clone
                .try_state::<AppState>()
                .map(|st| st.hud_dock_anim_seq.load(Ordering::SeqCst))
                .unwrap_or(seq);
            if current_seq != seq {
                return;
            }
            if is_left_mouse_button_down() {
                let actual_x = app_clone
                    .get_webview_window("hud")
                    .and_then(|w| read_hud_rect_nonblocking(&w).map(|(x, _, _, _)| x))
                    .unwrap_or(last_sent_x);
                if let Some(st) = app_clone.try_state::<AppState>() {
                    if st.hud_dock_anim_seq.load(Ordering::SeqCst) == seq {
                        st.hud_dock_animating.store(false, Ordering::SeqCst);
                        if let Some(goal_exp) = dock_expanded_goal {
                            let synced = resolve_dock_expanded_on_interrupt(start_x, target_x, actual_x, goal_exp);
                            st.hud_dock_expanded.store(synced, Ordering::SeqCst);
                            if synced != goal_exp {
                                crate::cmd_obs::swallow(
                                    "hud_window",
                                    "animate_hud_x_to",
                                    "guard://hud-dock-hover",
                                    app_clone.emit("guard://hud-dock-hover", synced),
                                );
                            }
                        }
                    }
                }
                if dock_expanded_goal.is_some() && (target_x - actual_x).abs() > 8 {
                    settle_interrupted_dock_after_mouse_up(app_clone, seq);
                }
                return;
            }
            let elapsed = start.elapsed();
            let t = (elapsed.as_secs_f64() / total.as_secs_f64()).clamp(0.0, 1.0);
            let cur_x = interpolate_cubic_ease_out_x(start_x, target_x, t);
            if cur_x != last_sent_x {
                last_sent_x = cur_x;
                let ah_frame = app_clone.clone();
                dispatch_to_main_thread(&app_clone, "animate_hud_x_to_frame", move || {
                    if let Some(st) = ah_frame.try_state::<AppState>() {
                        if st.hud_dock_anim_seq.load(Ordering::SeqCst) != seq {
                            return;
                        }
                    }
                    if let Some(win) = ah_frame.get_webview_window("hud") {
                        crate::cmd_obs::swallow(
                            "hud_window",
                            "animate_hud_x_to",
                            "set_position",
                            win.set_position(PhysicalPosition::new(cur_x, fixed_y)),
                        );
                    }
                });
            }
            if t >= 1.0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(14)).await;
        }

        let ah_final = app_clone.clone();
        dispatch_to_main_thread(&app_clone, "animate_hud_x_to_final", move || {
            let mut anim_reset = anim_guard;
            if let Some(st) = ah_final.try_state::<AppState>() {
                if st.hud_dock_anim_seq.load(Ordering::SeqCst) != seq { return; }
            }
            if let Some(win) = ah_final.get_webview_window("hud") {
                crate::cmd_obs::swallow("hud_window", "animate_hud_x_to", "set_position", win.set_position(PhysicalPosition::new(target_x, fixed_y)));
                anim_reset.completed = true;
            }
        });
    });
}

/// 判定物理光标是否仍在靠边悬浮窗热区内（全程使用非阻塞 `GetWindowRect`，含向停靠屏幕物理边缘延伸的桥接带）
pub(crate) fn is_cursor_in_hud_dock_zone(hud: &WebviewWindow, dock_side: &str) -> Option<bool> {
    let (cx, cy) = get_cursor_physical_pos()?;
    let (pos_x, pos_y, width, height) = read_hud_rect_nonblocking(hud)?;
    let pad = 8i32;
    let mut left_bound = pos_x - pad;
    let mut right_bound = pos_x + width as i32 + pad;
    if let Some((cur_mon, all_mons)) = resolve_hud_monitors(hud) {
        let (target_mon, actual_side) = resolve_dock_target(cur_mon, &all_mons, dock_side);
        if actual_side == "left" {
            left_bound = left_bound.min(target_mon.x);
        } else {
            right_bound = right_bound.max(target_mon.x + target_mon.w);
        }
    }
    let inside = cx >= left_bound
        && cx <= right_bound
        && cy >= pos_y - pad
        && cy <= pos_y + height as i32 + pad;
    Some(inside)
}

pub(crate) fn spawn_hud_dock_hover_watcher(app: &AppHandle) {
    let Some(st) = app.try_state::<AppState>() else {
        return;
    };
    if st
        .hud_dock_watcher_active
        .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
        .is_err()
    {
        return;
    }
    let app_clone = app.clone();
    tauri::async_runtime::spawn(async move {
        struct WatcherReset(AppHandle);
        impl Drop for WatcherReset {
            fn drop(&mut self) {
                if let Some(st) = self.0.try_state::<AppState>() {
                    st.hud_dock_watcher_active.store(false, Ordering::SeqCst);
                }
            }
        }
        let mut watcher_reset = Some(WatcherReset(app_clone.clone()));

        let mut outside_since: Option<Instant> = None;
        loop {
            tokio::time::sleep(Duration::from_millis(110)).await;
            let Some(st) = app_clone.try_state::<AppState>() else { break; };
            let Ok(cfg) = st.config.read().map(|g| g.clone()) else { break; };
            if !cfg.hud_edge_docked || !st.hud_dock_expanded.load(Ordering::SeqCst) { break; }
            if st.hud_dock_animating.load(Ordering::SeqCst) || is_left_mouse_button_down() {
                outside_since = None;
                continue;
            }
            let Some(hud) = app_clone.get_webview_window("hud") else { break; };
            let Some(inside) = is_cursor_in_hud_dock_zone(&hud, &cfg.hud_dock_side) else {
                outside_since = None;
                continue;
            };
            if inside {
                outside_since = None;
            } else {
                let first_out = outside_since.get_or_insert_with(Instant::now);
                if first_out.elapsed() >= Duration::from_millis(320) {
                    drop(watcher_reset.take());
                    let ah_dock = app_clone.clone();
                    dispatch_to_main_thread(&app_clone, "hud_dock_hover_collapse", move || {
                        let Some(latest_st) = ah_dock.try_state::<AppState>() else { return };
                        let Ok(latest_cfg) = latest_st.config.read().map(|g| g.clone()) else { return };
                        if !latest_cfg.hud_edge_docked || !latest_st.hud_dock_expanded.load(Ordering::SeqCst) {
                            return;
                        }
                        let cursor_reentered = ah_dock
                            .get_webview_window("hud")
                            .is_some_and(|h| is_cursor_in_hud_dock_zone(&h, &latest_cfg.hud_dock_side) == Some(true));
                        if latest_st.hud_dock_animating.load(Ordering::SeqCst) || is_left_mouse_button_down() || cursor_reentered {
                            spawn_hud_dock_hover_watcher(&ah_dock);
                            return;
                        }
                        apply_hud_edge_dock_on_main(&ah_dock, &latest_cfg, true, false, true, false);
                        crate::cmd_obs::swallow("hud_window", "spawn_hud_dock_hover_watcher", "guard://hud-dock-hover", ah_dock.emit("guard://hud-dock-hover", false));
                    });
                    break;
                }
            }
        }
    });
}

/// 在 UI 主线程执行固定尺寸平滑靠边切换（圆形 & 卡片统一本体滑入/滑出外边缘）
pub(crate) fn apply_hud_edge_dock_on_main(
    app: &AppHandle,
    cfg: &AppConfig,
    docked: bool,
    expanded: bool,
    animate: bool,
    keep_current_pos_on_undock: bool,
) {
    mark_current_thread_as_ui_main();
    let Some(hud) = app.get_webview_window("hud") else {
        return;
    };
    cache_hud_hwnd_on_main(&hud);

    // 先采样当前所属显示器与窗口 Y 坐标，再执行尺寸缩放，防止左侧半隐卡片缩为圆球瞬间脱离屏幕导致误判回主屏
    let Some((cur_mon, all_mons)) = resolve_hud_monitors(&hud) else {
        return;
    };
    let pre_rect_y = read_hud_rect_nonblocking(&hud).map(|(_, y, _, _)| y);

    let (full_w, full_h) = if cfg.hud_folded {
        (HUD_FOLDED_WIDTH, HUD_FOLDED_HEIGHT)
    } else {
        (HUD_WIDTH, HUD_EXPANDED_HEIGHT)
    };
    let (win_w_phys, win_h_phys, scale) = ensure_hud_physical_size_if_needed(&hud, full_w, full_h);
    let (target_mon, actual_side) = resolve_dock_target(cur_mon, &all_mons, &cfg.hud_dock_side);

    let raw_y = pre_rect_y
        .unwrap_or_else(|| cfg.hud_position.map(|p| p.y).unwrap_or(target_mon.y + (64.0 * scale) as i32));
    let max_y = target_mon.y + (target_mon.h - win_h_phys).max(0);
    let clamped_y = raw_y.clamp(target_mon.y, max_y);

    let peek_logical = if cfg.hud_folded { HUD_ORB_PEEK } else { HUD_CARD_PEEK } + HUD_SHELL_PADDING;
    let peek_px = (peek_logical * scale).round() as i32;
    let open_gap_px = (HUD_DOCK_OPEN_GAP * scale).round() as i32;
    let (open_x, peek_x) = compute_dock_x_positions(target_mon, win_w_phys, peek_px, open_gap_px, actual_side);

    if docked {
        if let Some(st) = app.try_state::<AppState>() {
            st.hud_dock_expanded.store(expanded, Ordering::SeqCst);
        }
        let target_x = if expanded { open_x } else { peek_x };
        animate_hud_x_to(app, target_x, clamped_y, if animate { 180 } else { 0 }, Some(expanded));
        if expanded {
            spawn_hud_dock_hover_watcher(app);
        }
    } else {
        LAST_HUD_DOCK_ANIM_END_MS.store(0, Ordering::SeqCst);
        if let Some(st) = app.try_state::<AppState>() {
            st.hud_dock_anim_seq.fetch_add(1, Ordering::SeqCst);
            st.hud_dock_expanded.store(false, Ordering::SeqCst);
            st.hud_dock_animating.store(false, Ordering::SeqCst);
        }
        if !keep_current_pos_on_undock {
            animate_hud_x_to(app, open_x, clamped_y, if animate { 160 } else { 0 }, None);
        }
    }
}

/// 跨线程安全版本：无论调用方位于异步任务、托盘回调还是主线程，均投递至 UI 主线程应用悬浮窗靠边状态。
pub(crate) fn schedule_hud_edge_dock(
    app: &AppHandle,
    cfg: AppConfig,
    docked: bool,
    expanded: bool,
    animate: bool,
    keep_current_pos_on_undock: bool,
) {
    let ah = app.clone();
    dispatch_to_main_thread(app, "schedule_hud_edge_dock", move || {
        apply_hud_edge_dock_on_main(&ah, &cfg, docked, expanded, animate, keep_current_pos_on_undock);
    });
}

/// 检测当前悬浮窗位置是否处于物理外边缘吸附热区内（非阻塞读取窗口矩形）
pub(crate) fn detect_current_hud_snap_side(hud: &WebviewWindow) -> Option<String> {
    let (cur, all) = resolve_hud_monitors(hud)?;
    let (left_outer, right_outer) = detect_outer_edges(cur, &all);
    let (win_x, _, win_w, _) = read_hud_rect_nonblocking(hud)?;
    let scale = effective_hud_scale(hud, None);
    let threshold = (HUD_SNAP_THRESHOLD * scale).round() as i32;
    let side = detect_drag_snap_side(win_x, win_w as i32, cur, left_outer, right_outer, threshold)?;
    Some(side.to_string())
}

/// 自动根据当前悬浮窗在屏幕左/右半区计算默认停靠边
pub(crate) fn infer_hud_auto_dock_side(hud: &WebviewWindow) -> Option<String> {
    let (cur, all) = resolve_hud_monitors(hud)?;
    let (win_x, _, win_w, _) = read_hud_rect_nonblocking(hud).unwrap_or((cur.x, cur.y, 288, 116));
    Some(infer_auto_dock_side_for_rect(cur, &all, win_x, win_w as i32).to_string())
}

pub(crate) fn sample_hud_undock(hud: &WebviewWindow) -> Option<HudUndockSample> {
    let (cur_mon, all_mons) = resolve_hud_monitors(hud)?;
    let scale = effective_hud_scale(hud, None);
    let current_y = read_hud_rect_nonblocking(hud).map(|(_, y, _, _)| y);
    Some(HudUndockSample { cur_mon, all_mons, scale, current_y })
}

#[cfg(target_os = "windows")]
fn apply_windows_toolwindow_style(hud: &WebviewWindow, caller: &str) {
    use windows_sys::Win32::Foundation::SetLastError;
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        GetWindowLongW, SetWindowLongW, SetWindowPos, GWL_EXSTYLE, SWP_FRAMECHANGED,
        SWP_NOACTIVATE, SWP_NOMOVE, SWP_NOSIZE, SWP_NOZORDER,
    };

    let hwnd = match hud.hwnd() {
        Ok(h) => h.0 as windows_sys::Win32::Foundation::HWND,
        Err(err) => {
            logger::log_failure(
                "hud_window",
                "apply_toolwindow_hwnd_missing",
                "not_ready",
                None,
                format!("获取悬浮窗 HWND 失败 (caller={caller}): {err}"),
                Some(serde_json::json!({ "caller": caller })),
            );
            return;
        }
    };

    // SAFETY: `hwnd` 来自有效 Tauri 窗口句柄，仅修改其 32 位 `GWL_EXSTYLE` 标志位并通知框架刷新。
    unsafe {
        let current = GetWindowLongW(hwnd, GWL_EXSTYLE) as u32;
        let target = compute_hud_toolwindow_ex_style(current);
        if target != current {
            SetLastError(0);
            let prev = SetWindowLongW(hwnd, GWL_EXSTYLE, target as i32);
            if prev == 0 {
                let last_err = windows_sys::Win32::Foundation::GetLastError();
                if last_err != 0 {
                    logger::log_failure(
                        "hud_window",
                        "set_toolwindow_style_failed",
                        "io_error",
                        None,
                        format!(
                            "设置悬浮窗 WS_EX_TOOLWINDOW 失败 (caller={caller}, err={last_err}, current=0x{current:X}, target=0x{target:X})"
                        ),
                        Some(serde_json::json!({
                            "caller": caller,
                            "win32Err": last_err,
                            "before": format!("0x{current:X}"),
                            "target": format!("0x{target:X}"),
                        })),
                    );
                    return;
                }
            }
            let swp_ok = SetWindowPos(
                hwnd,
                std::ptr::null_mut(),
                0,
                0,
                0,
                0,
                SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE | SWP_FRAMECHANGED,
            );
            if swp_ok == 0 {
                let last_err = windows_sys::Win32::Foundation::GetLastError();
                logger::log_failure(
                    "hud_window",
                    "set_toolwindow_frame_refresh_failed",
                    "io_error",
                    None,
                    format!("刷新悬浮窗样式帧失败 (caller={caller}, err={last_err})"),
                    Some(serde_json::json!({ "caller": caller, "win32Err": last_err })),
                );
            } else {
                logger::log_event(
                    "INFO",
                    "hud_window",
                    "toolwindow_style_applied",
                    None,
                    format!(
                        "悬浮窗已应用 WS_EX_TOOLWINDOW 隐藏任务栏样式 (caller={caller}, before=0x{current:X}, after=0x{target:X})"
                    ),
                    None,
                );
            }
        }
    }
}

#[cfg(target_os = "windows")]
fn verify_and_repair_after_show(hud: &WebviewWindow, caller: &str) {
    use windows_sys::Win32::UI::WindowsAndMessaging::{GetWindowLongW, GWL_EXSTYLE};

    let hwnd = match hud.hwnd() {
        Ok(h) => h.0 as windows_sys::Win32::Foundation::HWND,
        Err(err) => {
            logger::log_failure(
                "hud_window",
                "verify_post_show_hwnd_missing",
                "not_ready",
                None,
                format!("悬浮窗 show 后读取 HWND 失败 (caller={caller}): {err}"),
                Some(serde_json::json!({ "caller": caller })),
            );
            return;
        }
    };

    // SAFETY: 只读查询已存活窗口的扩展样式位掩码。
    let ex_style = unsafe { GetWindowLongW(hwnd, GWL_EXSTYLE) as u32 };
    if !is_hud_toolwindow_ex_style(ex_style) {
        logger::log_event(
            "WARN",
            "hud_window",
            "toolwindow_style_reverted_after_show",
            None,
            format!(
                "检测到悬浮窗 show 后扩展样式漂移 (caller={caller}, ex_style=0x{ex_style:X})，立即重新应用 WS_EX_TOOLWINDOW"
            ),
            None,
        );
        apply_windows_toolwindow_style(hud, caller);
    }
}

#[cfg(test)]
#[path = "hud_window_tests.rs"]
mod tests;

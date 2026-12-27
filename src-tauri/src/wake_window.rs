use std::time::{Duration, Instant};

/// Instant 在 Windows 跨挂起继续计时。独立采样不含睡眠的系统运行时间，
/// 不依赖 UTC 或 NTP，也不把正常的 IPC 超时算作睡眠。
#[cfg(windows)]
fn awake_time() -> Option<Duration> {
    #[link(name = "kernel32")]
    extern "system" {
        fn QueryUnbiasedInterruptTime(ticks: *mut u64) -> i32;
    }
    let mut ticks = 0;
    // SAFETY: 同步 Win32 调用，仅写入一个有效的 ULONGLONG，单位 100ns。
    if unsafe { QueryUnbiasedInterruptTime(&mut ticks) } != 0 {
        Some(Duration::from_nanos(ticks.saturating_mul(100)))
    } else {
        crate::logger::log_failure(
            "wake_guard",
            "awake_clock_failed",
            "io_error",
            Some(0),
            std::io::Error::last_os_error().to_string(),
            None,
        );
        None
    }
}

#[cfg(not(windows))]
fn awake_time() -> Option<Duration> {
    None
}

pub(super) struct Window {
    pub start: Instant,
    awake: Option<Duration>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Decision {
    Superseded,
    Reprobe,
    Current,
}

pub(super) const MAX_WAKE_REPROBES: u32 = 3;

fn classify(
    owner: u64,
    current: u64,
    elapsed: Duration,
    active: Option<Duration>,
    reprobe_count: u32,
) -> Decision {
    if owner != current {
        return Decision::Superseded;
    }
    // 严格封顶重测次数：防虚拟化/节能时钟偏差导致无限重测与预阻断墙滞留不释放。
    if reprobe_count >= MAX_WAKE_REPROBES {
        return Decision::Current;
    }
    // S0 可能继续累计运行时间。对严重停调度仅在首轮补测一次，避免慢机器永远不执行熔断。
    if active.is_some_and(|d| elapsed.saturating_sub(d) >= Duration::from_secs(1))
        || (reprobe_count == 0 && elapsed >= Duration::from_secs(30))
    {
        return Decision::Reprobe;
    }
    Decision::Current
}

impl Window {
    pub fn new() -> Self {
        let awake = awake_time();
        Self {
            start: Instant::now(),
            awake,
        }
    }

    pub fn decision(&self, owner: u64, reprobe_count: u32) -> Decision {
        let elapsed = self.start.elapsed();
        let active = self
            .awake
            .zip(awake_time())
            .and_then(|(a, b)| b.checked_sub(a));
        classify(
            owner,
            crate::killswitch::current_wake_rule_generation(),
            elapsed,
            active,
            reprobe_count,
        )
    }
}

/// 扫描是探测与执行动作间的阻塞点。前后都检查，过期时不暴露进程数。
pub(super) async fn checked_scan(
    check: impl Fn() -> Decision,
    scan: impl std::future::Future<Output = u32>,
) -> Result<u32, Decision> {
    let before = check();
    if before != Decision::Current {
        return Err(before);
    }
    let count = scan.await;
    match check() {
        Decision::Current => Ok(count),
        other => Err(other),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Decision::*;

    #[test]
    fn stale_scan_cannot_commit_even_when_resume_already_finished() {
        for ms in [800, 15000, 1961974, 9647109, 13755220] {
            assert_eq!(
                classify(7, 8, Duration::from_millis(ms), None, 0),
                Superseded
            );
        }
    }

    #[test]
    fn sleep_discards_success_and_failure_but_reprobes_are_bounded() {
        let secs = Duration::from_secs;
        for ms in [1961974, 9647109, 13755220] {
            let span = Duration::from_millis(ms);
            assert_eq!(classify(7, 7, span, Some(secs(12)), 1), Reprobe);
            assert_eq!(classify(7, 7, span, Some(span), 0), Reprobe);
            assert_eq!(classify(7, 7, span, Some(secs(12)), MAX_WAKE_REPROBES), Current);
        }
        assert_eq!(classify(7, 7, secs(15), Some(secs(14)), 0), Reprobe);
        assert_eq!(classify(7, 7, secs(15), Some(secs(14)), MAX_WAKE_REPROBES), Current);
        assert_eq!(classify(7, 7, secs(15), Some(secs(15)), 0), Current);
        assert_eq!(classify(7, 7, secs(15), None, 0), Current);
        assert_eq!(classify(7, 7, secs(30), None, 0), Reprobe);
        assert_eq!(classify(7, 7, secs(30), None, 1), Current);
    }

    #[tokio::test]
    async fn inject_resume_during_process_scan() {
        use std::cell::Cell;
        for after in [Superseded, Reprobe, Current] {
            let state = Cell::new(Current);
            let result = checked_scan(|| state.get(), async {
                tokio::task::yield_now().await;
                state.set(after);
                5
            })
            .await;
            assert_eq!(result, if after == Current { Ok(5) } else { Err(after) });
        }
        assert_eq!(
            checked_scan(|| Superseded, async { panic!("stale scan") }).await,
            Err(Superseded)
        );
    }

    #[cfg(windows)]
    #[test]
    fn windows_awake_clock_is_available() {
        let window = Window::new();
        assert!(window.awake.is_some());
        assert!(awake_time() >= window.awake);
    }
}

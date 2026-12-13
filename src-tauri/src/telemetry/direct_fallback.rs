//! 遥测外发的“直连回退”单一判定原语与单飞在途标记 RAII 守卫。

use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

/// TELEM-01：当本机 Clash 代理在线时构造走 `127.0.0.1:{port}` 的一次性 HTTP 客户端（隐藏用户家庭宽带真实公网 IP）
pub(super) fn build_proxied_http_client(
    clash_online: bool,
    clash_port: u16,
    timeout: Duration,
) -> Option<reqwest::Client> {
    if !clash_online || clash_port == 0 {
        return None;
    }
    let proxy = reqwest::Proxy::all(format!("http://127.0.0.1:{clash_port}")).map_err(|e| crate::cmd_obs::note("telemetry", "build_proxied_client", "proxy_url", &e.to_string())).ok()?;
    reqwest::Client::builder()
        .proxy(proxy)
        .timeout(timeout)
        .build()
        .map_err(|e| crate::cmd_obs::note("telemetry", "build_proxied_client", "client_build", &e.to_string()))
        .ok()
}

/// 代理请求失败后是否允许回退直连：仅当本机 Clash 不在线时允许；
/// Clash 在线即使代理失败也必须放弃，绝不裸连暴露用户住宅真实公网 IP。
pub(super) fn allow_direct_fallback(clash_online: bool) -> bool {
    !clash_online
}

/// 在途标记守卫：构造时抢占，Drop 时无条件复位（覆盖 future 取消 / panic / 提前 return）。
pub(super) struct InFlightGuard(&'static AtomicBool);

impl InFlightGuard {
    /// 抢占成功返回守卫；已有在途返回 `None`。
    pub(super) fn try_acquire(flag: &'static AtomicBool) -> Option<Self> {
        if flag.swap(true, Ordering::AcqRel) {
            None
        } else {
            Some(Self(flag))
        }
    }

    /// 接管已由 `compare_exchange` 抢占的标记（Drop 时复位）。
    pub(super) fn adopt(flag: &'static AtomicBool) -> Self {
        Self(flag)
    }
}

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clash_online_forbids_direct_fallback_offline_allows() {
        assert!(!allow_direct_fallback(true));
        assert!(allow_direct_fallback(false));
    }

    #[test]
    fn guard_resets_flag_on_drop_and_blocks_second_acquire() {
        static FLAG: AtomicBool = AtomicBool::new(false);
        let g = InFlightGuard::try_acquire(&FLAG).expect("首次抢占");
        assert!(FLAG.load(Ordering::Acquire));
        assert!(InFlightGuard::try_acquire(&FLAG).is_none());
        drop(g);
        assert!(!FLAG.load(Ordering::Acquire));
        assert!(InFlightGuard::try_acquire(&FLAG).is_some());
    }

    #[test]
    fn guard_resets_flag_on_panic_unwind() {
        static FLAG: AtomicBool = AtomicBool::new(false);
        let r = std::panic::catch_unwind(|| {
            let _g = InFlightGuard::try_acquire(&FLAG).unwrap();
            panic!("boom");
        });
        assert!(r.is_err());
        assert!(!FLAG.load(Ordering::Acquire));
    }
}

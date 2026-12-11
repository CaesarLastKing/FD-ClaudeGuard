//! 日志异常 ID 去重集合的有界裁剪：避免超限后丢失窗口内旧异常导致下一拍重复告警。

use std::collections::HashSet;

/// 已见异常 ID 上限，超出后触发裁剪。
pub const SEEN_ANOMALY_CAP: usize = 4096;

/// 合并本拍新增 ID；超过 `cap` 时仅保留“当前窗口内全部异常 ID ∪ 本拍新增”，窗口已滚出的旧 ID 被回收。
pub fn merge_seen_anomaly_ids<'a>(
    seen: HashSet<String>,
    window_ids: impl IntoIterator<Item = &'a String>,
    new_ids: impl IntoIterator<Item = &'a String>,
    cap: usize,
) -> HashSet<String> {
    let new_ids: Vec<&String> = new_ids.into_iter().collect();
    if seen.len() > cap {
        let mut next: HashSet<String> = window_ids.into_iter().cloned().collect();
        next.extend(new_ids.into_iter().cloned());
        next
    } else {
        let mut seen = seen;
        seen.extend(new_ids.into_iter().cloned());
        seen
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ids(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn over_cap_keeps_window_so_next_tick_has_no_new() {
        let seen: HashSet<String> = (0..10).map(|i| format!("old{i}")).collect();
        let window = ids(&["w1", "w2", "w3"]);
        let new_ids = ids(&["w3"]);
        let next = merge_seen_anomaly_ids(seen, window.iter(), new_ids.iter(), 5);
        // 下一拍同一窗口：全部已见，无新增
        assert!(window.iter().all(|w| next.contains(w)));
        // 窗口滚出的旧 ID 被回收
        assert!(!next.contains("old0"));
        assert_eq!(next.len(), 3);
    }

    #[test]
    fn under_cap_accumulates() {
        let seen: HashSet<String> = ids(&["a"]).into_iter().collect();
        let new_ids = ids(&["b"]);
        let next = merge_seen_anomaly_ids(seen, std::iter::empty(), new_ids.iter(), 5);
        assert!(next.contains("a") && next.contains("b"));
    }
}

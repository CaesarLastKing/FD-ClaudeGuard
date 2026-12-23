//! C8：进程树 PPID 展开时的创建时间校验（防 Windows PID 复用误杀无关孤儿进程）。
//!
//! - 若父子进程创建时间均可获取且 `child_create_time < parent_create_time`，判定为 PID 复用并跳过，记录留痕；
//! - 若任一方创建时间无法获取（`None`），保持现有保护逻辑（受保护壳/IDE 永不误杀、常规子进程仍可追踪）并留痕。

use super::{
    is_passthrough_wrapper_shell, is_primary_claude_exe, is_protected_shell_or_ide_exe,
    ClaudeProcessInfo,
};
use std::collections::{HashMap, HashSet};

/// 进程树过滤结果（含 PID 复用跳过与时间缺失留痕统计）
#[derive(Debug, Clone)]
pub struct ProcessTreeFilterOutcome {
    pub targets: Vec<ClaudeProcessInfo>,
    pub skipped_pid_reuse: usize,
    pub time_unavailable_edges: usize,
}

/// 兼容旧签名的无创建时间校验纯过滤（不产生缺失时间日志，供历史单测复用）
pub fn filter_claude_process_tree_for_kill_unchecked(
    entries: &[(u32, u32, String)],
    extra_seed_pids: &HashSet<u32>,
) -> Vec<ClaudeProcessInfo> {
    let mut visited_pids: HashSet<u32> = extra_seed_pids.clone();
    let mut kill_pids: HashSet<u32> = extra_seed_pids.clone();
    for (pid, _ppid, name) in entries {
        if is_primary_claude_exe(name) {
            visited_pids.insert(*pid);
            kill_pids.insert(*pid);
        }
    }
    loop {
        let mut added = false;
        for (pid, ppid, name) in entries {
            if !visited_pids.contains(pid) && visited_pids.contains(ppid) {
                if !is_protected_shell_or_ide_exe(name) {
                    visited_pids.insert(*pid);
                    kill_pids.insert(*pid);
                    added = true;
                } else if is_passthrough_wrapper_shell(name) {
                    visited_pids.insert(*pid);
                    added = true;
                }
            }
        }
        if !added {
            break;
        }
    }
    entries
        .iter()
        .filter(|(pid, _, _)| kill_pids.contains(pid))
        .map(|(pid, _, name)| ClaudeProcessInfo {
            pid: *pid,
            name: name.clone(),
            mem_kb: 0,
        })
        .collect()
}

/// 纯函数：带创建时间校验的强杀进程树展开（惰性查询创建时间并缓存，避免扫描无关进程）
pub fn filter_claude_process_tree_for_kill_with_time_fn<F>(
    entries: &[(u32, u32, String)],
    extra_seed_pids: &HashSet<u32>,
    mut query_create_time: F,
) -> ProcessTreeFilterOutcome
where
    F: FnMut(u32) -> Option<u64>,
{
    let mut visited_pids: HashSet<u32> = extra_seed_pids.clone();
    let mut kill_pids: HashSet<u32> = extra_seed_pids.clone();
    for (pid, _ppid, name) in entries {
        if is_primary_claude_exe(name) {
            visited_pids.insert(*pid);
            kill_pids.insert(*pid);
        }
    }

    let mut time_cache: HashMap<u32, Option<u64>> = HashMap::new();
    let mut checked_edges: HashSet<(u32, u32)> = HashSet::new();
    let mut skipped_pid_reuse = 0usize;
    let mut time_unavailable_edges = 0usize;

    loop {
        let mut added = false;
        for (pid, ppid, name) in entries {
            if visited_pids.contains(pid) || !visited_pids.contains(ppid) {
                continue;
            }
            let can_kill = !is_protected_shell_or_ide_exe(name);
            let can_passthrough = !can_kill && is_passthrough_wrapper_shell(name);
            if !can_kill && !can_passthrough {
                continue;
            }

            if checked_edges.insert((*ppid, *pid)) {
                let parent_ct = *time_cache
                    .entry(*ppid)
                    .or_insert_with(|| query_create_time(*ppid));
                let child_ct = *time_cache
                    .entry(*pid)
                    .or_insert_with(|| query_create_time(*pid));
                match (parent_ct, child_ct) {
                    (Some(pct), Some(cct)) if cct < pct => {
                        skipped_pid_reuse += 1;
                        crate::logger::log_event(
                            "INFO",
                            "process",
                            "pid_reuse_skipped",
                            None,
                            format!(
                                "进程树展开跳过疑似 PID 复用节点: child_pid={pid} ({name}) create_time={cct} < parent_pid={ppid} create_time={pct}"
                            ),
                            Some(serde_json::json!({
                                "childPid": pid,
                                "parentPid": ppid,
                                "childName": name,
                                "childCreateTime": cct,
                                "parentCreateTime": pct,
                            })),
                        );
                        continue;
                    }
                    (Some(_), Some(_)) => {}
                    _ => {
                        time_unavailable_edges += 1;
                    }
                }
            } else {
                // 该边已被校验过且曾因 PID 复用跳过
                continue;
            }

            if can_kill {
                visited_pids.insert(*pid);
                kill_pids.insert(*pid);
                added = true;
            } else if can_passthrough {
                visited_pids.insert(*pid);
                added = true;
            }
        }
        if !added {
            break;
        }
    }

    if time_unavailable_edges > 0 {
        crate::logger::log_event(
            "INFO",
            "process",
            "process_tree_create_time_unavailable",
            None,
            format!(
                "进程树展开有 {time_unavailable_edges} 条父子边未能获取创建时间，已保持既有保护规则"
            ),
            Some(serde_json::json!({
                "timeUnavailableEdges": time_unavailable_edges,
                "skippedPidReuse": skipped_pid_reuse,
            })),
        );
    }

    let targets = entries
        .iter()
        .filter(|(pid, _, _)| kill_pids.contains(pid))
        .map(|(pid, _, name)| ClaudeProcessInfo {
            pid: *pid,
            name: name.clone(),
            mem_kb: 0,
        })
        .collect();

    ProcessTreeFilterOutcome {
        targets,
        skipped_pid_reuse,
        time_unavailable_edges,
    }
}

/// Windows 下读取进程创建时间（Win32 FILETIME 64-bit 100ns 刻度，读取失败返回 None）
#[cfg(windows)]
pub fn query_process_create_time_win32(pid: u32) -> Option<u64> {
    use windows_sys::Win32::Foundation::{CloseHandle, FILETIME};
    use windows_sys::Win32::System::Threading::{
        GetProcessTimes, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
    };

    if pid == 0 {
        return None;
    }
    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if handle.is_null() {
            return None;
        }
        let mut create_ft = FILETIME {
            dwLowDateTime: 0,
            dwHighDateTime: 0,
        };
        let mut exit_ft = create_ft;
        let mut kernel_ft = create_ft;
        let mut user_ft = create_ft;
        let ok = GetProcessTimes(
            handle,
            &mut create_ft,
            &mut exit_ft,
            &mut kernel_ft,
            &mut user_ft,
        ) != 0;
        CloseHandle(handle);
        if !ok {
            return None;
        }
        let val = ((create_ft.dwHighDateTime as u64) << 32) | (create_ft.dwLowDateTime as u64);
        if val == 0 {
            None
        } else {
            Some(val)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn c8_skips_reused_pid_orphan_created_before_parent() {
        // PID 100 是新启动的 claude.exe (t=2000)
        // PID 200 的 PPID 恰好是 100，但创建于 t=1000 < 2000（明显是前任 PID=100 的无关孤儿进程）
        // PID 201 创建于 t=2500 >= 2000（真实子进程）
        // PID 202 创建于 t=2000 == 2000（同一时钟刻度，合法子进程）
        let entries = vec![
            (100, 1, "claude.exe".to_string()),
            (200, 100, "node.exe".to_string()),
            (201, 100, "python.exe".to_string()),
            (202, 100, "uvx.exe".to_string()),
            // PID 200 下挂的子进程 203（虽然 t=2600，但因 200 被排除了，203 也不得被误杀）
            (203, 200, "worker.exe".to_string()),
        ];
        let times: HashMap<u32, u64> = [
            (100, 2000),
            (200, 1000),
            (201, 2500),
            (202, 2000),
            (203, 2600),
        ]
        .into_iter()
        .collect();

        let out = filter_claude_process_tree_for_kill_with_time_fn(
            &entries,
            &HashSet::new(),
            |pid| times.get(&pid).copied(),
        );
        let pids: HashSet<u32> = out.targets.iter().map(|p| p.pid).collect();
        assert!(pids.contains(&100));
        assert!(pids.contains(&201));
        assert!(pids.contains(&202));
        assert!(!pids.contains(&200), "PID 复用孤儿进程绝不可被误杀");
        assert!(!pids.contains(&203), "被排除孤儿的后代也绝不可被误杀");
        assert_eq!(out.skipped_pid_reuse, 1);
        assert_eq!(out.time_unavailable_edges, 0);
    }

    #[test]
    fn c8_checks_create_time_across_passthrough_wrapper_shell() {
        let entries = vec![
            (100, 1, "claude.exe".to_string()),
            // 合法的 cmd.exe 包装壳 (t=2100 >= 2000)
            (110, 100, "cmd.exe".to_string()),
            // 合法 MCP 子进程 (t=2200 >= 2100)
            (111, 110, "node.exe".to_string()),
            // 复用 cmd.exe PID 的旧孤儿 (t=1500 < 2100)
            (112, 110, "python.exe".to_string()),
            // 早于 claude.exe 的旧 cmd.exe (t=500 < 2000)，不得穿透
            (120, 100, "cmd.exe".to_string()),
            (121, 120, "node.exe".to_string()),
        ];
        let times: HashMap<u32, u64> = [
            (100, 2000),
            (110, 2100),
            (111, 2200),
            (112, 1500),
            (120, 500),
            (121, 2300),
        ]
        .into_iter()
        .collect();

        let out = filter_claude_process_tree_for_kill_with_time_fn(
            &entries,
            &HashSet::new(),
            |pid| times.get(&pid).copied(),
        );
        let pids: HashSet<u32> = out.targets.iter().map(|p| p.pid).collect();
        assert!(pids.contains(&100));
        assert!(pids.contains(&111));
        assert!(!pids.contains(&110), "cmd.exe 包装壳自身不入强杀集");
        assert!(!pids.contains(&112), "早于 cmd.exe 的孤儿不得入强杀集");
        assert!(!pids.contains(&121), "早于 claude.exe 的旧 cmd.exe 不可穿透");
        assert_eq!(out.skipped_pid_reuse, 2);
    }

    #[test]
    fn c8_unavailable_create_time_preserves_existing_protection_and_records_count() {
        let entries = vec![
            (100, 1, "claude.exe".to_string()),
            (201, 100, "mcp-helper.exe".to_string()),
            (202, 100, "code.exe".to_string()),
            (203, 100, "orca.exe".to_string()),
        ];
        let out = filter_claude_process_tree_for_kill_with_time_fn(
            &entries,
            &HashSet::new(),
            |_pid| None,
        );
        let pids: HashSet<u32> = out.targets.iter().map(|p| p.pid).collect();
        assert!(pids.contains(&100));
        assert!(pids.contains(&201), "时间取不到时正常子进程保持可清理");
        assert!(!pids.contains(&202), "受保护 IDE 仍绝不误杀");
        assert!(!pids.contains(&203), "受保护 Orca 仍绝不误杀");
        assert_eq!(out.skipped_pid_reuse, 0);
        assert_eq!(out.time_unavailable_edges, 1);
    }
}

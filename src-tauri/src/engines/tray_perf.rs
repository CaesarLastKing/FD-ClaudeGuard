use std::time::Instant;

/// 采集当前进程累计 CPU 时间（100ns 单位，用户态 + 内核态）与常驻工作集内存（字节），零外部进程开销
pub(crate) fn sample_self_cpu_and_memory_raw() -> (u64, u64) {
    #[cfg(windows)]
    {
        use windows_sys::Win32::Foundation::{FILETIME, HANDLE};
        use windows_sys::Win32::System::Threading::{GetCurrentProcess, GetProcessTimes};

        #[repr(C)]
        struct ProcessMemoryCounters {
            cb: u32,
            page_fault_count: u32,
            peak_working_set_size: usize,
            working_set_size: usize,
            quota_peak_paged_pool_usage: usize,
            quota_paged_pool_usage: usize,
            quota_peak_non_paged_pool_usage: usize,
            quota_non_paged_pool_usage: usize,
            pagefile_usage: usize,
            peak_pagefile_usage: usize,
        }

        #[link(name = "kernel32")]
        extern "system" {
            fn K32GetProcessMemoryInfo(
                process: HANDLE,
                ppsmemcounters: *mut ProcessMemoryCounters,
                cb: u32,
            ) -> i32;
        }

        unsafe {
            let proc = GetCurrentProcess();
            let mut creation = FILETIME {
                dwLowDateTime: 0,
                dwHighDateTime: 0,
            };
            let mut exit = FILETIME {
                dwLowDateTime: 0,
                dwHighDateTime: 0,
            };
            let mut kernel = FILETIME {
                dwLowDateTime: 0,
                dwHighDateTime: 0,
            };
            let mut user = FILETIME {
                dwLowDateTime: 0,
                dwHighDateTime: 0,
            };
            let cpu_100ns = if GetProcessTimes(
                proc,
                &mut creation,
                &mut exit,
                &mut kernel,
                &mut user,
            ) != 0
            {
                let k = ((kernel.dwHighDateTime as u64) << 32) | (kernel.dwLowDateTime as u64);
                let u = ((user.dwHighDateTime as u64) << 32) | (user.dwLowDateTime as u64);
                k.saturating_add(u)
            } else {
                // 采样失败回 0（调用方按 0 视为无数据，不会误报高占用），留痕供复盘
                crate::killswitch::obs::failure("tray_perf", "sample_cpu_failed", "win32_error", "", None, format!("GetProcessTimes 失败 win32_err={}", std::io::Error::last_os_error()));
                0
            };

            let mut pmc: ProcessMemoryCounters = std::mem::zeroed();
            pmc.cb = std::mem::size_of::<ProcessMemoryCounters>() as u32;
            let mem_bytes = if K32GetProcessMemoryInfo(proc, &mut pmc, pmc.cb) != 0 {
                pmc.working_set_size as u64
            } else {
                crate::killswitch::obs::failure("tray_perf", "sample_mem_failed", "win32_error", "", None, format!("K32GetProcessMemoryInfo 失败 win32_err={}", std::io::Error::last_os_error()));
                0
            };
            (cpu_100ns, mem_bytes)
        }
    }
    #[cfg(not(windows))]
    {
        (0, 0)
    }
}

/// 托盘右键菜单按需采样器：仅在用户悬停或右键托盘图标时计算本进程单核 CPU% 与内存 MB（0 后台轮询）
pub(crate) struct TrayResourceSampler {
    prev_sample: Option<(Instant, u64)>,
    last_cpu_pct: f64,
}

impl TrayResourceSampler {
    pub fn new(now: Instant, initial_cpu_100ns: u64) -> Self {
        Self {
            prev_sample: Some((now, initial_cpu_100ns)),
            last_cpu_pct: 0.0,
        }
    }

    pub fn update(&mut self, now: Instant, cpu_100ns: u64, mem_bytes: u64) -> String {
        if let Some((prev_ts, prev_cpu)) = self.prev_sample {
            let dt = now.saturating_duration_since(prev_ts).as_secs_f64();
            if dt >= 1.0 {
                let delta_secs = cpu_100ns.saturating_sub(prev_cpu) as f64 / 10_000_000.0;
                self.last_cpu_pct = ((delta_secs / dt) * 100.0).clamp(0.0, 999.9);
                self.prev_sample = Some((now, cpu_100ns));
            }
        } else {
            self.prev_sample = Some((now, cpu_100ns));
        }
        format_tray_resource_label(self.last_cpu_pct, mem_bytes)
    }
}

pub(crate) fn format_tray_resource_label(cpu_pct: f64, mem_bytes: u64) -> String {
    let mem_mb = mem_bytes as f64 / (1024.0 * 1024.0);
    format!("CPU {cpu_pct:.1}% · 内存 {mem_mb:.1} MB")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn tray_resource_sampler_computes_cpu_pct_and_formats_label() {
        let t0 = Instant::now();
        let mut sampler = TrayResourceSampler::new(t0, 1_000_000);

        let label0 = sampler.update(
            t0 + Duration::from_millis(500),
            1_200_000,
            64 * 1024 * 1024,
        );
        assert_eq!(label0, "CPU 0.0% · 内存 64.0 MB");

        let label1 = sampler.update(
            t0 + Duration::from_secs(2),
            1_400_000,
            72 * 1024 * 1024,
        );
        assert_eq!(label1, "CPU 2.0% · 内存 72.0 MB");
    }
}

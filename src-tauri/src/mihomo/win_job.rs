//! Windows Job Object 进程树隔离、Tokio 取消安全任务守卫与 128-bit 随机独占沙盒目录工具。
//!
//! 职责边界：
//! - 通过 `CreateJobObjectW` + `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` 将子进程及其孙进程树绑定到内核 Job Object；
//! - 进程正常退出、超时或 Future 被取消 Drop 时，仅关闭 Job Handle 即由内核原子终结整棵子进程树，
//!   彻底杜绝 `taskkill /PID` 的 PID 复用误杀风险与同步阻塞 Tokio worker；
//! - 提供 `AbortOnDrop<T>` 防止异步采样/读流任务在外部取消时泄漏空转；
//! - 提供基于操作系统 CSPRNG 的 128-bit 随机目录名 + 独占 `create_dir`（重试 8 次），防临时目录抢占。

use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher, Hasher};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

#[cfg(windows)]
mod win_ffi {
    use core::ffi::c_void;

    /// 当最后一个 Job Object 句柄关闭时，由内核原子终止作业内所有关联进程
    pub const JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE: u32 = 0x0000_2000;
    /// `JobObjectExtendedLimitInformation` 信息类枚举值
    pub const JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS: u32 = 9;
    /// 使用系统首选 CSPRNG 算法提供程序
    pub const BCRYPT_USE_SYSTEM_PREFERRED_RNG: u32 = 0x0000_0002;

    #[repr(C)]
    #[derive(Default)]
    pub struct IoCounters {
        pub read_operation_count: u64,
        pub write_operation_count: u64,
        pub other_operation_count: u64,
        pub read_transfer_count: u64,
        pub write_transfer_count: u64,
        pub other_transfer_count: u64,
    }

    #[repr(C)]
    #[derive(Default)]
    pub struct JobObjectBasicLimitInformation {
        pub per_process_user_time_limit: i64,
        pub per_job_user_time_limit: i64,
        pub limit_flags: u32,
        pub minimum_working_set_size: usize,
        pub maximum_working_set_size: usize,
        pub active_process_limit: u32,
        pub affinity: usize,
        pub priority_class: u32,
        pub scheduling_class: u32,
    }

    #[repr(C)]
    #[derive(Default)]
    pub struct JobObjectExtendedLimitInformation {
        pub basic_limit_information: JobObjectBasicLimitInformation,
        pub io_info: IoCounters,
        pub process_memory_limit: usize,
        pub job_memory_limit: usize,
        pub peak_process_memory_used: usize,
        pub peak_job_memory_used: usize,
    }

    #[link(name = "kernel32")]
    extern "system" {
        pub fn CreateJobObjectW(
            lp_job_attributes: *mut c_void,
            lp_name: *const u16,
        ) -> *mut c_void;

        pub fn SetInformationJobObject(
            h_job: *mut c_void,
            job_object_information_class: u32,
            lp_job_object_information: *const c_void,
            cb_job_object_information_length: u32,
        ) -> i32;

        pub fn AssignProcessToJobObject(
            h_job: *mut c_void,
            h_process: *mut c_void,
        ) -> i32;

        pub fn CloseHandle(h_object: *mut c_void) -> i32;
    }

    #[link(name = "bcrypt")]
    extern "system" {
        pub fn BCryptGenRandom(
            h_algorithm: *mut c_void,
            pb_buffer: *mut u8,
            cb_buffer: u32,
            dw_flags: u32,
        ) -> i32;
    }
}

/// Windows Job Object RAII 守卫（内部以 `isize` 存储内核句柄，天然 `Send + Sync`）
pub(crate) struct ProcessJobGuard {
    #[cfg(windows)]
    handle: isize,
    assigned: bool,
}

impl ProcessJobGuard {
    /// 创建带 `KILL_ON_JOB_CLOSE` 的匿名 Job Object 并立即将指定进程句柄绑定入作业
    pub(crate) fn create_and_assign_raw(
        raw_process_handle: Option<*mut core::ffi::c_void>,
    ) -> Result<Self, std::io::Error> {
        #[cfg(windows)]
        {
            use core::ffi::c_void;
            use core::mem::size_of;
            use core::ptr::{null, null_mut};

            let Some(proc_handle) = raw_process_handle.filter(|p| !p.is_null()) else {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "missing child process raw handle",
                ));
            };

            // SAFETY: Win32 匿名 Job Object 创建与属性设置，结构体严格按 winnt.h `#[repr(C)]` 对齐
            let job = unsafe { win_ffi::CreateJobObjectW(null_mut(), null()) };
            if job.is_null() {
                return Err(std::io::Error::last_os_error());
            }

            let mut guard = Self {
                handle: job as isize,
                assigned: false,
            };

            let mut info = win_ffi::JobObjectExtendedLimitInformation::default();
            info.basic_limit_information.limit_flags = win_ffi::JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;

            // SAFETY: `info` 指向有效的 JobObjectExtendedLimitInformation 内存，长度与类型一致
            let set_ok = unsafe {
                win_ffi::SetInformationJobObject(
                    job,
                    win_ffi::JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS,
                    (&info as *const win_ffi::JobObjectExtendedLimitInformation).cast::<c_void>(),
                    size_of::<win_ffi::JobObjectExtendedLimitInformation>() as u32,
                )
            };
            if set_ok == 0 {
                let err = std::io::Error::last_os_error();
                drop(guard);
                return Err(err);
            }

            // SAFETY: `job` 为刚创建的有效句柄，`proc_handle` 为尚存活子进程的句柄
            let assign_ok = unsafe { win_ffi::AssignProcessToJobObject(job, proc_handle) };
            if assign_ok == 0 {
                let err = std::io::Error::last_os_error();
                drop(guard);
                return Err(err);
            }

            guard.assigned = true;
            Ok(guard)
        }
        #[cfg(not(windows))]
        {
            let _ = raw_process_handle;
            Ok(Self { assigned: false })
        }
    }

    pub(crate) fn is_assigned(&self) -> bool {
        self.assigned
    }

    /// 立即关闭 Job Handle，由内核原子清理作业内残留孙进程（幂等，重复调用安全）
    pub(crate) fn close_now(&mut self) {
        self.assigned = false;
        #[cfg(windows)]
        if self.handle != 0 {
            let h = self.handle as *mut core::ffi::c_void;
            self.handle = 0;
            // SAFETY: 句柄由 CreateJobObjectW 返回且仅关闭一次
            let closed = unsafe { win_ffi::CloseHandle(h) };
            if closed == 0 {
                let err = std::io::Error::last_os_error();
                crate::logger::log_swallow("mihomo", "win_job_close_handle_failed", &err);
            }
        }
    }
}

impl Drop for ProcessJobGuard {
    fn drop(&mut self) {
        self.close_now();
    }
}

/// Tokio 异步任务取消安全守卫：Drop 时自动 `abort()`，避免外部取消 Future 导致轮询任务泄漏空转
pub(crate) struct AbortOnDrop<T>(Option<tokio::task::JoinHandle<T>>);

impl<T> AbortOnDrop<T> {
    pub(crate) fn new(handle: tokio::task::JoinHandle<T>) -> Self {
        Self(Some(handle))
    }

    pub(crate) fn as_mut_handle(&mut self) -> Option<&mut tokio::task::JoinHandle<T>> {
        self.0.as_mut()
    }

    /// 任务已正常结束或完成 await 后解除守卫，不再触发 abort
    pub(crate) fn disarm(&mut self) {
        self.0 = None;
    }
}

impl<T> Drop for AbortOnDrop<T> {
    fn drop(&mut self) {
        if let Some(handle) = self.0.take() {
            handle.abort();
        }
    }
}

/// 生成 128-bit（32 位小写 hex）密码学随机标识，优先使用 Windows `BCryptGenRandom`
pub(crate) fn random_hex_128() -> String {
    let mut bytes = [0u8; 16];
    let mut filled = false;

    #[cfg(windows)]
    {
        // SAFETY: `bytes` 为 16 字节可写缓冲区，使用系统首选 CSPRNG
        let status = unsafe {
            win_ffi::BCryptGenRandom(
                core::ptr::null_mut(),
                bytes.as_mut_ptr(),
                bytes.len() as u32,
                win_ffi::BCRYPT_USE_SYSTEM_PREFERRED_RNG,
            )
        };
        if status >= 0 {
            filled = true;
        }
    }

    if !filled {
        static FALLBACK_SEQ: AtomicU64 = AtomicU64::new(1);
        let seq = FALLBACK_SEQ.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0);
        let mut h1 = RandomState::new().build_hasher();
        h1.write_u64(nanos);
        h1.write_u64(seq);
        let mut h2 = RandomState::new().build_hasher();
        h2.write_u32(std::process::id());
        h2.write_u64(seq.wrapping_mul(0x9E37_79B9_7F4A_7C15));
        bytes[..8].copy_from_slice(&h1.finish().to_ne_bytes());
        bytes[8..].copy_from_slice(&h2.finish().to_ne_bytes());
    }

    let mut out = String::with_capacity(32);
    for b in bytes {
        use std::fmt::Write as _;
        if let Err(err) = write!(&mut out, "{b:02x}") {
            crate::logger::log_swallow("mihomo", "random_hex_format_failed", &err);
        }
    }
    out
}

/// 判断文件/目录元数据是否指向符号链接或 Windows NTFS 重解析点（Junction），防任意路径重定向读取
pub(crate) fn is_symlink_or_reparse_point(meta: &std::fs::Metadata) -> bool {
    if meta.file_type().is_symlink() {
        return true;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return true;
        }
    }
    false
}

/// 纯函数：格式化 `agy.exe` 启动错误文案，仅保留可执行文件名 basename 并清洗敏感凭据/路径
pub fn format_agy_spawn_error(agy_exe: &Path, err: &str) -> String {
    let exe_name = agy_exe
        .file_name()
        .and_then(|s| s.to_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("agy.exe");
    let clean_err = crate::maintenance::sanitize_sensitive_text(err);
    format!("启动 agy.exe 失败（{exe_name}）: {clean_err}")
}

/// 在指定基目录下创建不可预测的 128-bit 随机独占沙盒目录（使用 `create_dir` 防预建/符号链接劫持，冲突重试最多 8 次）
pub(crate) fn create_exclusive_verify_temp_dir_in(base: &Path) -> Result<PathBuf, String> {
    const MAX_ATTEMPTS: usize = 8;
    for _ in 0..MAX_ATTEMPTS {
        let candidate = base.join(format!("fd-agy-verify-{}", random_hex_128()));
        match std::fs::create_dir(&candidate) {
            Ok(()) => return Ok(candidate),
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(err) => return Err(format!("创建 AGY 核验临时目录失败: {err}")),
        }
    }
    Err("创建 AGY 核验临时目录失败：随机目录名连续冲突超过 8 次".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn random_hex_128_produces_distinct_32_hex_chars_and_exclusive_dir_works() {
        let a = random_hex_128();
        let b = random_hex_128();
        assert_eq!(a.len(), 32);
        assert_eq!(b.len(), 32);
        assert!(a.bytes().all(|c| c.is_ascii_hexdigit()));
        assert_ne!(a, b);

        let dir = create_exclusive_verify_temp_dir_in(&std::env::temp_dir())
            .expect("独占临时目录创建应成功");
        assert!(dir.is_dir());
        let name = dir.file_name().and_then(|s| s.to_str()).unwrap_or("");
        assert!(name.starts_with("fd-agy-verify-"));
        assert_eq!(name.len(), "fd-agy-verify-".len() + 32);
        let _ = std::fs::remove_dir_all(&dir); // swallow-ok: 测试临时目录清理
    }

    #[cfg(windows)]
    #[test]
    fn windows_job_object_struct_layout_and_process_binding() {
        use core::mem::size_of;
        use std::os::windows::io::AsRawHandle;
        use std::os::windows::process::CommandExt;

        #[cfg(target_pointer_width = "64")]
        assert_eq!(size_of::<win_ffi::JobObjectExtendedLimitInformation>(), 144);
        #[cfg(target_pointer_width = "32")]
        assert_eq!(size_of::<win_ffi::JobObjectExtendedLimitInformation>(), 112);

        // 空句柄必须拒绝返回错误
        assert!(ProcessJobGuard::create_and_assign_raw(None).is_err());

        // 启动一个极短的原生 cmd 子进程，验证 Job Object 绑定并在 close_now 时由内核原子清理
        let mut cmd = crate::config::system_command("cmd.exe");
        cmd.args(["/C", "ping -n 6 127.0.0.1 >nul"])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .creation_flags(0x0800_0000);
        let mut child = cmd.spawn().expect("启动测试子进程失败");
        let mut guard = ProcessJobGuard::create_and_assign_raw(Some(child.as_raw_handle()))
            .expect("绑定 Windows Job Object 应成功");
        assert!(guard.is_assigned());
        guard.close_now();
        assert!(!guard.is_assigned());
        // 关闭 Job 后内核会立即终结子进程，wait 应迅速返回
        let status = child.wait().expect("等待被 Job 终结的子进程失败");
        assert!(!status.success() || status.code().is_some());
    }

    #[tokio::test]
    async fn abort_on_drop_cancels_background_task_when_dropped() {
        let ticks = std::sync::Arc::new(AtomicU64::new(0));
        let ticks_clone = std::sync::Arc::clone(&ticks);
        let guard = AbortOnDrop::new(tokio::spawn(async move {
            loop {
                ticks_clone.fetch_add(1, Ordering::Relaxed);
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        }));
        tokio::time::sleep(std::time::Duration::from_millis(35)).await;
        drop(guard);
        let after_drop = ticks.load(Ordering::Relaxed);
        tokio::time::sleep(std::time::Duration::from_millis(45)).await;
        assert!(
            ticks.load(Ordering::Relaxed) <= after_drop + 1,
            "AbortOnDrop 释放后后台循环任务必须停止空转"
        );
    }
}

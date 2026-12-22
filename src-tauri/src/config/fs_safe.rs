//! 高权限文件安全原语（全仓唯一真源）：
//! - 防符号链接 / Windows NTFS 重解析点（Junction）穿透；
//! - 有界安全文本读取（防 TOCTOU OOM）；
//! - 追加写句柄级硬链接/重解析点/体积复检（Windows `GetFileInformationByHandle`）；
//! - 唯一独占临时文件 + 真原子替换 + 安全删除文件与目录。

use std::fs;
use std::path::{Path, PathBuf};

static CONFIG_TMP_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

/// 全仓唯一有界安全文本读取原语：先校验路径无符号链接/NTFS 重解析点，再按 `max_bytes` 流式封顶读取（防 TOCTOU OOM）
pub fn read_text_bounded_safe(path: &Path, max_bytes: u64) -> Result<String, String> {
    use std::io::Read;
    ensure_no_reparse_point_in_path(path, "读取文件安全校验失败")?;
    let file =
        fs::File::open(path).map_err(|e| format!("打开文件失败 ({}): {e}", path.display()))?;
    let mut buf = Vec::new();
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|e| format!("读取文件失败 ({}): {e}", path.display()))?;
    if buf.len() as u64 > max_bytes {
        return Err(format!(
            "文件体积超过安全上限 ({max_bytes} 字节): {}",
            path.display()
        ));
    }
    String::from_utf8(buf)
        .map_err(|e| format!("文件内容非有效 UTF-8 ({}): {e}", path.display()))
}

/// 校验已打开追加句柄非重解析点/目录、无硬链接（`nNumberOfLinks <= 1`）且当前体积 `<= max_bytes`（防硬链接追加攻击与 TOCTOU）
pub fn is_safe_append_file_handle(file: &std::fs::File, max_bytes: u64) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::Foundation::HANDLE;
        use windows_sys::Win32::Storage::FileSystem::{
            GetFileInformationByHandle, BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_DIRECTORY,
            FILE_ATTRIBUTE_REPARSE_POINT,
        };
        let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
        if unsafe { GetFileInformationByHandle(file.as_raw_handle() as HANDLE, &mut info) } == 0 {
            return false;
        }
        if (info.dwFileAttributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY)) != 0
        {
            return false;
        }
        let size = ((info.nFileSizeHigh as u64) << 32) | (info.nFileSizeLow as u64);
        info.nNumberOfLinks <= 1 && size <= max_bytes
    }
    #[cfg(not(windows))]
    {
        let Ok(meta) = file.metadata() else {
            return false;
        };
        if is_reparse_or_symlink_meta(&meta) || !meta.is_file() {
            return false;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if meta.nlink() > 1 {
                return false;
            }
        }
        meta.len() <= max_bytes
    }
}

/// 统一判断路径元数据是否为符号链接或 Windows NTFS 重解析点（含 Junction）
pub(crate) fn is_reparse_or_symlink_meta(meta: &fs::Metadata) -> bool {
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

/// 全仓统一重解析点（符号链接 / Windows NTFS Junction）安全守卫：
/// - 始终拒绝目标文件自身为 symlink / REPARSE_POINT；
/// - 父目录仅校验项目/业务私有子目录及其下级，
///   不再对 `%USERPROFILE%`、`AppData`、`Temp` 等系统/公共祖先目录一刀切拦截 `0x0400`，避免误杀 OneDrive 云文件与合法迁盘 Junction 用户。
pub(crate) fn ensure_no_reparse_point_in_path(path: &Path, err_prefix: &str) -> Result<(), String> {
    fn normalize_cmp_path(p: &Path) -> String {
        let raw = p.to_string_lossy().replace('/', "\\");
        let stripped = raw.strip_prefix(r"\\?\").unwrap_or(&raw);
        stripped.trim_end_matches('\\').to_ascii_lowercase()
    }

    // P0-8：严禁按单段目录名（如 "local"/"temp"）提前 break 绕过检查！
    // 仅按系统权威绝对路径精确比对公共祖先目录（既放行 OneDrive/迁盘用户的 %USERPROFILE%/%LOCALAPPDATA%/%APPDATA%，又 100% 拦住私有路径下名为 local/temp 的恶意 Junction）
    fn is_public_system_ancestor(dir: &Path) -> bool {
        let cur_norm = normalize_cmp_path(dir);
        if cur_norm.is_empty() {
            return true;
        }
        let mut known_roots: Vec<PathBuf> = Vec::with_capacity(10);
        if let Some(home) = dirs::home_dir() {
            if let Some(users_parent) = home.parent() {
                known_roots.push(users_parent.to_path_buf());
            }
            known_roots.push(home.join("AppData"));
            known_roots.push(home);
        }
        if let Some(local) = dirs::data_local_dir() {
            known_roots.push(local);
        }
        if let Some(roam) = dirs::config_dir() {
            known_roots.push(roam);
        }
        known_roots.push(std::env::temp_dir());
        for env_key in ["SystemRoot", "WINDIR", "ProgramData", "PUBLIC"] {
            if let Ok(val) = std::env::var(env_key) {
                if !val.trim().is_empty() {
                    known_roots.push(PathBuf::from(val));
                }
            }
        }
        known_roots
            .iter()
            .any(|root| normalize_cmp_path(root) == cur_norm)
    }

    // 1. 检查目标文件自身（若已存在）
    if let Ok(meta) = fs::symlink_metadata(path) {
        if is_reparse_or_symlink_meta(&meta) {
            return Err(format!(
                "{err_prefix}（安全拦截：目标路径为符号链接或重解析点，已拒绝覆盖）: {}",
                path.display()
            ));
        }
    }

    // 2. 检查各级私有父目录（到达盘符根或系统公共根目录时停止，绝不误伤迁盘用户与 OneDrive）
    let mut cur = path.parent();
    while let Some(dir) = cur {
        let is_root = dir.parent().is_none() || dir.as_os_str().is_empty();
        if is_root || is_public_system_ancestor(dir) {
            break;
        }
        if let Ok(meta) = fs::symlink_metadata(dir) {
            if is_reparse_or_symlink_meta(&meta) {
                return Err(format!(
                    "{err_prefix}（安全拦截：父目录存在符号链接或 NTFS Junction，已拒绝写入）: {}",
                    dir.display()
                ));
            }
        }
        cur = dir.parent();
    }
    Ok(())
}

/// 全仓统一防重解析点目录清空原语：
/// - 入口强制校验目标目录及全部私有祖先链路无 symlink / NTFS Junction；
/// - 逐层手写递归遍历，遇任何 symlink / REPARSE_POINT 立即跳过绝不进入，彻底取代裸 `fs::remove_dir_all`。
/// - 返回 `(成功删除条目数, 释放文件字节数)`。
pub(crate) fn remove_dir_contents_safe(dir: &Path) -> Result<(usize, u64), String> {
    fn inner(cur: &Path) -> Result<(usize, u64), String> {
        let Ok(dir_meta) = fs::symlink_metadata(cur) else {
            return Ok((0, 0));
        };
        if is_reparse_or_symlink_meta(&dir_meta) || !dir_meta.is_dir() {
            return Ok((0, 0));
        }
        let mut removed = 0usize;
        let mut freed = 0u64;
        let rd = fs::read_dir(cur).map_err(|e| format!("读取目录失败 {}: {e}", cur.display()))?;
        for ent in rd.flatten() {
            let p = ent.path();
            let Ok(meta) = fs::symlink_metadata(&p) else {
                continue;
            };
            if is_reparse_or_symlink_meta(&meta) {
                continue;
            }
            if meta.is_dir() {
                if let Ok((sub_cnt, sub_bytes)) = inner(&p) {
                    removed = removed.saturating_add(sub_cnt);
                    freed = freed.saturating_add(sub_bytes);
                }
                if fs::remove_dir(&p).is_ok() {
                    removed = removed.saturating_add(1);
                }
            } else if meta.is_file() {
                let len = meta.len();
                if fs::remove_file(&p).is_ok() {
                    removed = removed.saturating_add(1);
                    freed = freed.saturating_add(len);
                }
            }
        }
        Ok((removed, freed))
    }

    if !dir.exists() && fs::symlink_metadata(dir).is_err() {
        return Ok((0, 0));
    }
    ensure_no_reparse_point_in_path(dir, "安全清空目录被拦截")?;
    inner(dir)
}

/// 全仓统一不可预测独占临时文件创建原语（用于备份 ZIP / 诊断包等二进制流式写出）
pub(crate) fn create_unique_temp_file_safe(
    dir: &Path,
    file_prefix: &str,
    err_prefix: &str,
) -> Result<(PathBuf, fs::File), String> {
    ensure_no_reparse_point_in_path(dir, err_prefix)?;
    fs::create_dir_all(dir).map_err(|e| format!("{err_prefix}（创建目录失败）: {e}"))?;
    ensure_no_reparse_point_in_path(dir, err_prefix)?;

    let seq = CONFIG_TMP_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let pid = std::process::id();
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.subsec_nanos())
        .unwrap_or(0);
    let tmp_path = dir.join(format!("{file_prefix}.tmp.{pid}.{seq}.{nanos:09x}"));
    ensure_no_reparse_point_in_path(&tmp_path, err_prefix)?;
    let f = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp_path)
        .map_err(|e| format!("{err_prefix}（独占创建临时文件失败）: {e}"))?;
    Ok((tmp_path, f))
}

/// 全仓统一真原子文件提交原语（校验目标无重解析点 + MoveFileExW(REPLACE_EXISTING | WRITE_THROUGH)）
pub(crate) fn atomic_replace_file_safe(
    tmp_path: &Path,
    dst_path: &Path,
    err_prefix: &str,
) -> Result<(), String> {
    if let Err(e) = ensure_no_reparse_point_in_path(dst_path, err_prefix) {
        let _ = fs::remove_file(tmp_path); // swallow-ok: 目标重解析点校验失败时尽力清理临时文件，主错误已随 Err 返回
        return Err(e);
    }
    #[cfg(windows)]
    let win32_move_err: Option<std::io::Error> = {
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::Storage::FileSystem::{
            MoveFileExW, MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH,
        };
        let src_w: Vec<u16> = tmp_path
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let dst_w: Vec<u16> = dst_path
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        if unsafe {
            MoveFileExW(
                src_w.as_ptr(),
                dst_w.as_ptr(),
                MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
            )
        } != 0
        {
            return Ok(());
        }
        Some(std::io::Error::last_os_error())
    };
    #[cfg(not(windows))]
    let win32_move_err: Option<std::io::Error> = None;
    if let Err(rename_err) = fs::rename(tmp_path, dst_path) {
        let _ = fs::remove_file(tmp_path); // swallow-ok: 临时文件清理尽力而为，主错误已随 Err 返回
        return Err(match win32_move_err {
            Some(we) => format!(
                "{err_prefix}（原子替换失败，已取消不安全覆盖；MoveFileExW={we}; rename={rename_err}）"
            ),
            None => format!("{err_prefix}（原子替换失败，已取消不安全覆盖）: {rename_err}"),
        });
    }
    Ok(())
}

/// 全仓统一安全原子落盘工具：重解析点/Junction 防护 + 唯一 `.tmp.{pid}.{seq}` + 委托 `atomic_replace_file_safe`（替换前复检重解析点 + 真原子替换）
pub(crate) fn atomic_write_text_safe(
    path: &Path,
    content: &str,
    err_prefix: &str,
) -> Result<(), String> {
    use std::io::Write;
    ensure_no_reparse_point_in_path(path, err_prefix)?;
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let file_name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "file".to_string());
    let (tmp_path, mut f) = create_unique_temp_file_safe(parent, &file_name, err_prefix)?;
    if let Err(e) = f.write_all(content.as_bytes()).and_then(|_| f.sync_all()) {
        drop(f);
        let _ = remove_file_safe(&tmp_path); // swallow-ok: 写入临时文件失败时尽力清理，主错误已随 Err 返回
        return Err(format!("{err_prefix}（写入临时文件失败）: {e}"));
    }
    drop(f);
    atomic_replace_file_safe(&tmp_path, path, err_prefix)
}

/// 安全独占备份原语：双端防重解析点/悬空符号链接、限源体积、目标已存在非重解析点直接跳过，采用 create_new 独占落盘
pub fn backup_file_safe(src: &Path, dst: &Path, max_bytes: usize) -> Result<(), String> {
    use std::io::{Read, Write};
    ensure_no_reparse_point_in_path(src, "安全备份源文件被拦截")?;
    ensure_no_reparse_point_in_path(dst, "安全备份目标被拦截")?;
    let src_meta = fs::symlink_metadata(src).map_err(|e| format!("读取备份源元数据失败: {e}"))?;
    if is_reparse_or_symlink_meta(&src_meta) || !src_meta.is_file() {
        return Err(format!("备份源非普通文件或为重解析点: {}", src.display()));
    }
    if src_meta.len() > max_bytes as u64 {
        return Err(format!(
            "备份源超过体积上限 ({max_bytes} 字节): {}",
            src.display()
        ));
    }
    if let Ok(dst_meta) = fs::symlink_metadata(dst) {
        if is_reparse_or_symlink_meta(&dst_meta) {
            return Err(format!(
                "备份目标为符号链接或重解析点，已拒绝: {}",
                dst.display()
            ));
        }
        return Ok(());
    }
    let mut buf = Vec::with_capacity(src_meta.len().min(max_bytes as u64) as usize);
    fs::File::open(src)
        .map_err(|e| format!("打开备份源失败: {e}"))?
        .take((max_bytes as u64).saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|e| format!("读取备份源失败: {e}"))?;
    if buf.len() > max_bytes {
        return Err(format!(
            "备份源读取超过体积上限 ({max_bytes} 字节): {}",
            src.display()
        ));
    }
    match fs::OpenOptions::new().write(true).create_new(true).open(dst) {
        Ok(mut f) => {
            if let Err(e) = f.write_all(&buf).and_then(|_| f.sync_all()) {
                drop(f);
                let _ = remove_file_safe(dst); // swallow-ok: 备份写盘失败时尽力清理半成品文件，主错误已随 Err 返回
                return Err(format!("写入备份文件失败: {e}"));
            }
            Ok(())
        }
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            ensure_no_reparse_point_in_path(dst, "安全备份目标并发校验被拦截")
        }
        Err(e) => Err(format!("独占创建备份文件失败: {e}")),
    }
}

/// 安全删除普通文件原语：拒绝符号链接/NTFS 重解析点与目录，不存在视为幂等 Ok(())
pub fn remove_file_safe(path: &Path) -> std::io::Result<()> {
    ensure_no_reparse_point_in_path(path, "安全删除文件被拦截")
        .map_err(|m| std::io::Error::new(std::io::ErrorKind::PermissionDenied, m))?;
    match fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
        Ok(meta) if is_reparse_or_symlink_meta(&meta) || meta.is_dir() => {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!("安全拦截：目标为重解析点或目录，已拒绝删除: {}", path.display()),
            ))
        }
        Ok(_) => {}
    }
    match fs::remove_file(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        other => other,
    }
}

/// 安全删除目录原语：拒绝目录自身或私有父链重解析点，防重解析点遍历清空后再非递归移除空目录
pub fn remove_dir_safe(dir: &Path) -> std::io::Result<()> {
    match fs::symlink_metadata(dir) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
        Ok(meta) if is_reparse_or_symlink_meta(&meta) || !meta.is_dir() => {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!(
                    "安全拦截：目标非普通目录或为重解析点，已拒绝删除: {}",
                    dir.display()
                ),
            ))
        }
        Ok(_) => {}
    }
    ensure_no_reparse_point_in_path(dir, "安全删除目录被拦截")
        .map_err(|m| std::io::Error::new(std::io::ErrorKind::PermissionDenied, m))?;
    remove_dir_contents_safe(dir).map_err(std::io::Error::other)?;
    match fs::remove_dir(dir) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        other => other,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn is_safe_append_file_handle_validates_size_and_hard_links() {
        let dir = tempdir().expect("tempdir");
        let path = dir.path().join("counter.cnt");
        fs::write(&path, b"12345").expect("write");

        let f = fs::OpenOptions::new().append(true).open(&path).expect("open");
        assert!(
            is_safe_append_file_handle(&f, 5),
            "单链接普通文件且体积恰好等于 max_bytes 必须放行"
        );
        assert!(
            !is_safe_append_file_handle(&f, 4),
            "体积超过 max_bytes 的文件句柄必须拒绝"
        );

        let hard_alias = dir.path().join("counter-hardlink.cnt");
        if fs::hard_link(&path, &hard_alias).is_ok() {
            assert!(
                !is_safe_append_file_handle(&f, 1024),
                "存在硬链接（nNumberOfLinks > 1）的文件句柄必须拒绝追加写入"
            );
        }
    }

    #[test]
    fn read_text_bounded_safe_enforces_limit_and_utf8() {
        let dir = tempdir().expect("tempdir");
        let ok_path = dir.path().join("ok.txt");
        fs::write(&ok_path, "hello world").expect("write");
        assert_eq!(
            read_text_bounded_safe(&ok_path, 11).expect("within bound"),
            "hello world"
        );
        let err = read_text_bounded_safe(&ok_path, 10).expect_err("over bound must fail");
        assert!(err.contains("超过安全上限"), "实得错误: {err}");

        let bad_utf8 = dir.path().join("bad.bin");
        fs::write(&bad_utf8, [0xFFu8, 0xFEu8]).expect("write bad utf8");
        let utf8_err = read_text_bounded_safe(&bad_utf8, 64).expect_err("non-utf8 must fail");
        assert!(utf8_err.contains("UTF-8"), "实得错误: {utf8_err}");
    }

    #[test]
    fn remove_file_safe_handles_regular_missing_and_rejects_dir() {
        let dir = tempdir().expect("tempdir");
        let file = dir.path().join("a.log");
        fs::write(&file, "log").expect("write");
        remove_file_safe(&file).expect("remove regular file");
        assert!(!file.exists());
        // 不存在视为幂等 Ok
        remove_file_safe(&file).expect("missing file is idempotent");

        let sub = dir.path().join("sub");
        fs::create_dir(&sub).expect("mkdir");
        let err = remove_file_safe(&sub).expect_err("must reject directory");
        assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied);
        assert!(sub.exists());
    }
}

use crate::maintenance::sanitize_sensitive_text;
use serde_json::Value;
use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, SyncSender};
use std::sync::OnceLock;
use std::time::Duration;

use super::{sanitize_json_value, StructuredLogEntry, DEDUP_WINDOW_SECS, MAX_LOG_FILE_BYTES};

const LOG_CHANNEL_CAPACITY: usize = 2048;

/// 高频同类 WARN/ERROR 折叠槽位（按 (dir, level, module, msg) 分桶，防止多模块交错写日志互相顶掉折叠态）
struct DedupBucket {
    first_ts_secs: i64,
    suppressed: u32,
}

type RepeatDedupKey = (String, String, String, String);
type RepeatDedupMap = HashMap<RepeatDedupKey, DedupBucket>;

pub(super) struct LogRecordPayload {
    pub dir: PathBuf,
    pub level: String,
    pub module: String,
    pub event: String,
    pub duration_ms: Option<u64>,
    pub message: String,
    pub meta: Option<Value>,
}

enum LoggerCommand {
    /// 异步非阻塞落盘（供生产日志热路径使用，绝不阻塞 tokio 工作线程）
    WriteAsync(LogRecordPayload),
    /// 同步等待落盘并返回结果（供 `write_structured_to_dir` 与单测确定性断言复用同一写线程，零文件竞争）
    WriteSync(LogRecordPayload, SyncSender<Result<(), String>>),
    /// 强制刷新缓冲句柄并确认此前所有入队日志均已落盘
    Flush(SyncSender<()>),
}

struct ActiveLogFile {
    dir: PathBuf,
    date_key: String,
    path: PathBuf,
    writer: BufWriter<File>,
    current_bytes: u64,
}

struct LogWriterState {
    active: Option<ActiveLogFile>,
    dedup_map: RepeatDedupMap,
    rotate_backoff_until: Option<std::time::Instant>,
}

impl LogWriterState {
    fn new() -> Self {
        Self {
            active: None,
            dedup_map: HashMap::new(),
            rotate_backoff_until: None,
        }
    }

    fn flush_active(&mut self) -> Result<(), String> {
        if let Some(ref mut active) = self.active {
            if let Err(e) = active.writer.flush() {
                self.active = None;
                return Err(format!("刷新日志缓冲失败: {e}"));
            }
        }
        Ok(())
    }

    fn archive_file(dir: &Path, path: &Path) -> std::io::Result<()> {
        let ts = chrono::Local::now().format("%H%M%S-%3f");
        let stem = path
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("guard-runtime");
        for seq in 0u32..16 {
            let candidate = if seq == 0 {
                dir.join(format!("{stem}-{ts}.jsonl"))
            } else {
                dir.join(format!("{stem}-{ts}-{seq}.jsonl"))
            };
            if candidate.exists() {
                continue;
            }
            return fs::rename(path, candidate);
        }
        Err(std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            "归档日志文件名冲突超过上限",
        ))
    }

    fn try_rotate_file(&mut self, dir: &Path, path: &Path) {
        if self
            .rotate_backoff_until
            .is_some_and(|until| std::time::Instant::now() < until)
        {
            return;
        }
        if Self::archive_file(dir, path).is_err() {
            // Windows 读句柄/杀软瞬时占用导致 rename 失败时退避 5 秒，防每条日志死循环重开句柄
            self.rotate_backoff_until = Some(std::time::Instant::now() + Duration::from_secs(5));
        } else {
            self.rotate_backoff_until = None;
        }
    }

    fn open_or_rotate_active(
        &mut self,
        dir: &Path,
        date_key: &str,
    ) -> Result<&mut ActiveLogFile, String> {
        let need_reopen = match &self.active {
            Some(act) => act.dir != dir || act.date_key != date_key,
            None => true,
        };

        if !need_reopen {
            let can_try_rotate = self
                .rotate_backoff_until
                .map(|until| std::time::Instant::now() >= until)
                .unwrap_or(true);
            let need_rotate = can_try_rotate
                && self
                    .active
                    .as_ref()
                    .map(|a| a.current_bytes >= MAX_LOG_FILE_BYTES)
                    .unwrap_or(false);
            if need_rotate {
                if let Some(mut old) = self.active.take() {
                    let _ = old.writer.flush();
                    let path = old.path;
                    drop(old.writer);
                    self.try_rotate_file(dir, &path);
                }
            } else if let Some(ref mut act) = self.active {
                return Ok(act);
            }
        } else if let Some(mut old) = self.active.take() {
            let _ = old.writer.flush();
        }

        fs::create_dir_all(dir).map_err(|e| format!("创建日志目录失败: {e}"))?;
        let path = dir.join(format!("guard-runtime-{date_key}.jsonl"));
        if let Ok(meta_fs) = fs::metadata(&path) {
            if meta_fs.len() >= MAX_LOG_FILE_BYTES {
                self.try_rotate_file(dir, &path);
            }
        }
        let file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&path)
            .map_err(|e| format!("打开日志文件失败: {e}"))?;
        let current_bytes = file.metadata().map(|m| m.len()).unwrap_or(0);
        self.active = Some(ActiveLogFile {
            dir: dir.to_path_buf(),
            date_key: date_key.to_string(),
            path,
            writer: BufWriter::with_capacity(8192, file),
            current_bytes,
        });
        Ok(self.active.as_mut().expect("active log file initialized"))
    }

    /// 对 10 秒内完全相同的 WARN/ERROR 日志按 `(dir, level, module, msg)` 分桶节流。
    /// 返回 `None` 表示本次被抑制；返回 `Some(flushed_summaries)` 表示需要写出本条及已过期的折叠汇总。
    fn check_and_flush_dedup(
        &mut self,
        dir: &Path,
        level_up: &str,
        clean_module: &str,
        clean_msg: &str,
        now_dt: chrono::DateTime<chrono::Local>,
    ) -> Option<Vec<String>> {
        let mut flushed_summaries = Vec::new();
        if level_up != "WARN" && level_up != "ERROR" {
            return Some(flushed_summaries);
        }
        let now_secs = now_dt.timestamp();
        let dir_str = dir.to_string_lossy().to_string();
        let key = (
            dir_str.clone(),
            level_up.to_string(),
            clean_module.to_string(),
            clean_msg.to_string(),
        );
        if let Some(bucket) = self.dedup_map.get_mut(&key) {
            if now_secs.saturating_sub(bucket.first_ts_secs) < DEDUP_WINDOW_SECS {
                bucket.suppressed = bucket.suppressed.saturating_add(1);
                return None;
            }
        }
        let mut to_remove = Vec::new();
        for (k, b) in self.dedup_map.iter_mut() {
            let expired = now_secs.saturating_sub(b.first_ts_secs) >= DEDUP_WINDOW_SECS;
            let same_dir = k.0 == dir_str;
            // 严禁跨目录串写：仅将同目录（same_dir）的待汇总条目写入当前目录日志文件
            if same_dir && (expired || k != &key) && b.suppressed > 0 {
                let summary_entry = StructuredLogEntry {
                    ts: now_dt.format("%Y-%m-%dT%H:%M:%S%.3f%:z").to_string(),
                    level: k.1.clone(),
                    module: k.2.clone(),
                    event: "log_dedup_summary".into(),
                    duration_ms: None,
                    message: format!("[高频重复日志已合并 ×{}] {}", b.suppressed, k.3),
                    meta: None,
                };
                if let Ok(mut s) = serde_json::to_string(&summary_entry) {
                    s.push('\n');
                    flushed_summaries.push(s);
                }
                b.suppressed = 0;
            }
            if expired {
                to_remove.push(k.clone());
            }
        }
        for k in to_remove {
            self.dedup_map.remove(&k);
        }
        if self.dedup_map.len() >= 64 {
            if let Some(oldest_key) = self
                .dedup_map
                .iter()
                .min_by_key(|(_, b)| b.first_ts_secs)
                .map(|(k, _)| k.clone())
            {
                self.dedup_map.remove(&oldest_key);
            }
        }
        self.dedup_map.insert(
            key,
            DedupBucket {
                first_ts_secs: now_secs,
                suppressed: 0,
            },
        );
        Some(flushed_summaries)
    }

    fn write_record(&mut self, rec: LogRecordPayload) -> Result<(), String> {
        let now_dt = chrono::Local::now();
        let date_key = now_dt.format("%Y%m%d").to_string();

        let level_up = rec.level.to_uppercase();
        let clean_module = sanitize_sensitive_text(&rec.module)
            .replace(['\r', '\n'], " ")
            .chars()
            .take(64)
            .collect::<String>();
        let clean_event = sanitize_sensitive_text(&rec.event)
            .replace(['\r', '\n'], " ")
            .chars()
            .take(64)
            .collect::<String>();
        let clean_msg = sanitize_sensitive_text(&rec.message)
            .replace('\r', "")
            .replace('\n', " | ");

        let Some(flushed_summaries) =
            self.check_and_flush_dedup(&rec.dir, &level_up, &clean_module, &clean_msg, now_dt)
        else {
            return Ok(());
        };

        let entry = StructuredLogEntry {
            ts: now_dt.format("%Y-%m-%dT%H:%M:%S%.3f%:z").to_string(),
            level: level_up,
            module: clean_module,
            event: clean_event,
            duration_ms: rec.duration_ms,
            message: clean_msg,
            meta: rec.meta.map(sanitize_json_value),
        };

        let mut line =
            serde_json::to_string(&entry).map_err(|e| format!("序列化日志失败: {e}"))?;
        line.push('\n');

        let mut bytes_written = 0u64;
        let write_attempt = {
            let active = self.open_or_rotate_active(&rec.dir, &date_key)?;
            let mut res = Ok(());
            for summary_line in &flushed_summaries {
                if let Err(e) = active.writer.write_all(summary_line.as_bytes()) {
                    res = Err(e);
                    break;
                }
                bytes_written = bytes_written.saturating_add(summary_line.len() as u64);
            }
            if res.is_ok() {
                res = active.writer.write_all(line.as_bytes());
                if res.is_ok() {
                    bytes_written = bytes_written.saturating_add(line.len() as u64);
                    active.current_bytes = active.current_bytes.saturating_add(bytes_written);
                }
            }
            res
        };

        if write_attempt.is_err() {
            // 若句柄异常（如外部删除/锁定日志文件），释放旧句柄并重新打开写入一次
            self.active = None;
            let active = self.open_or_rotate_active(&rec.dir, &date_key)?;
            let mut retry_bytes = 0u64;
            for summary_line in &flushed_summaries {
                let _ = active.writer.write_all(summary_line.as_bytes());
                retry_bytes = retry_bytes.saturating_add(summary_line.len() as u64);
            }
            active
                .writer
                .write_all(line.as_bytes())
                .map_err(|e| format!("写入日志失败: {e}"))?;
            retry_bytes = retry_bytes.saturating_add(line.len() as u64);
            active.current_bytes = active.current_bytes.saturating_add(retry_bytes);
        }
        Ok(())
    }
}

static LOGGER_TX: OnceLock<SyncSender<LoggerCommand>> = OnceLock::new();

fn logger_sender() -> &'static SyncSender<LoggerCommand> {
    LOGGER_TX.get_or_init(|| {
        let (tx, rx) = mpsc::sync_channel::<LoggerCommand>(LOG_CHANNEL_CAPACITY);
        let _ = std::thread::Builder::new()
            .name("fd-logger-writer".into())
            .spawn(move || {
                let mut state = LogWriterState::new();
                while let Ok(first_cmd) = rx.recv() {
                    let mut batch_count = 0usize;
                    let mut pending_cmd = Some(first_cmd);
                    while let Some(cmd) = pending_cmd.take() {
                        match cmd {
                            LoggerCommand::WriteAsync(rec) => {
                                let _ = state.write_record(rec);
                            }
                            LoggerCommand::WriteSync(rec, reply) => {
                                let res = state
                                    .write_record(rec)
                                    .and_then(|()| state.flush_active());
                                let _ = reply.send(res);
                            }
                            LoggerCommand::Flush(ack) => {
                                let _ = state.flush_active();
                                let _ = ack.send(());
                            }
                        }
                        batch_count += 1;
                        if batch_count < 64 {
                            if let Ok(next_cmd) = rx.try_recv() {
                                pending_cmd = Some(next_cmd);
                            }
                        }
                    }
                    // 排空一批待写记录后统一 flush，合并多次小写入并保证及时落盘
                    let _ = state.flush_active();
                }
                let _ = state.flush_active();
            });
        tx
    })
}

/// 非阻塞投递一条日志到专用写线程（供生产热路径使用）
#[cfg(not(test))]
pub(super) fn send_async(rec: LogRecordPayload) {
    let _ = logger_sender().try_send(LoggerCommand::WriteAsync(rec));
}

/// 同步投递并等待落盘结果（供 `write_structured_to_dir` 与单测使用）
pub(super) fn send_sync(rec: LogRecordPayload) -> Result<(), String> {
    let (reply_tx, reply_rx) = mpsc::sync_channel::<Result<(), String>>(1);
    logger_sender()
        .send(LoggerCommand::WriteSync(rec, reply_tx))
        .map_err(|_| "日志写线程通道已关闭".to_string())?;
    reply_rx
        .recv_timeout(Duration::from_secs(5))
        .map_err(|_| "等待日志落盘超时".to_string())?
}

/// 刷新后台日志专用写线程，确保此前已提交的异步日志均已落盘（通道瞬满时短退避重试，绝不 0ms 跳过）
pub fn flush_logger() {
    if let Some(tx) = LOGGER_TX.get() {
        let (ack_tx, ack_rx) = mpsc::sync_channel::<()>(1);
        let mut pending = Some(LoggerCommand::Flush(ack_tx));
        let deadline = std::time::Instant::now() + Duration::from_millis(200);
        while let Some(cmd) = pending.take() {
            match tx.try_send(cmd) {
                Ok(()) => {
                    let _ = ack_rx.recv_timeout(Duration::from_millis(300));
                    return;
                }
                Err(mpsc::TrySendError::Full(returned)) => {
                    if std::time::Instant::now() >= deadline {
                        return;
                    }
                    pending = Some(returned);
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(mpsc::TrySendError::Disconnected(_)) => return,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::logger::read_recent_logs_in;
    use tempfile::tempdir;

    #[test]
    fn async_logger_channel_batches_and_flushes_reliably() {
        let dir = tempdir().unwrap();
        for i in 0..10 {
            logger_sender()
                .try_send(LoggerCommand::WriteAsync(LogRecordPayload {
                    dir: dir.path().to_path_buf(),
                    level: "INFO".into(),
                    module: "perf".into(),
                    event: "async_batch".into(),
                    duration_ms: Some(i),
                    message: format!("async entry #{i}"),
                    meta: None,
                }))
                .unwrap();
        }
        flush_logger();
        let lines = read_recent_logs_in(dir.path(), 20);
        assert_eq!(lines.len(), 10);
        assert!(lines[0].contains("async entry #0"));
        assert!(lines[9].contains("async entry #9"));
    }
}

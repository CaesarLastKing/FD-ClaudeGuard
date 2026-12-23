use crate::maintenance::sanitize_sensitive_text;
use serde_json::{json, Value};
use std::collections::{HashMap, VecDeque};
use std::fs::{self, File, OpenOptions};
use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{self, SyncSender};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use super::{
    sanitize_json_value, StructuredLogEntry, DEDUP_WINDOW_SECS, MAX_LOG_FILE_BYTES, RETENTION_DAYS,
};

const LOG_CHANNEL_CAPACITY: usize = 2048;
/// F5：异步日志队列满时的无锁原子丢弃计数，待写线程恢复后补写一条汇总日志
static ASYNC_QUEUE_DROPPED: AtomicU64 = AtomicU64::new(0);
/// F6：按目录记录最近一次跨天清理日期的上限（防长期多目录写入导致内存增长）
const MAX_CLEANUP_DATE_DIRS: usize = 64;
/// P2-02：单目录最多缓存的待落盘去重汇总条数（有界防 OOM）
const MAX_PENDING_SUMMARIES_PER_DIR: usize = 128;
/// P2-02：最多同时维护的待落盘目录桶数量（超出淘汰最老桶，溢出状态仅按原目录隔离保留，严禁跨目录串写）
const MAX_PENDING_SUMMARY_DIRS: usize = 16;
/// FIX-01：被淘汰目录的自身溢出/IO 故障状态隔离缓存上限（仅同目录重开时恢复，绝不污染其他健康目录）
const MAX_EVICTED_DIR_STATES: usize = 64;

/// 高频同类 WARN/ERROR 折叠槽位（按 (dir, level, module, event, msg) 分桶，使用单调 Instant 防墙钟回拨）
struct DedupBucket {
    first_seen: Instant,
    suppressed: u32,
}

/// P2-02：按目录隔离的有界待落盘去重汇总与 IO 故障恢复状态（严禁递归调用 `logger::*`）
struct DirPendingSummaries {
    created_order: u64,
    lines: VecDeque<String>,
    overflow_dropped: u64,
    last_error: Option<String>,
}

enum DedupDecision {
    Suppressed,
    Proceed { inserted_key: Option<RepeatDedupKey> },
}

type RepeatDedupKey = (String, String, String, String, String);
type RepeatDedupMap = HashMap<RepeatDedupKey, DedupBucket>;

/// 去重分桶键引用（避免长参数列表传错 `module`/`event`/`msg` 顺序）
struct DedupKeyRef<'a> {
    level: &'a str,
    module: &'a str,
    event: &'a str,
    msg: &'a str,
}

pub(super) struct LogRecordPayload {
    pub dir: PathBuf,
    pub level: String,
    pub module: String,
    pub event: String,
    pub duration_ms: Option<u64>,
    pub message: String,
    pub meta: Option<Value>,
}

pub(super) enum LoggerCommand {
    /// 异步非阻塞落盘（供生产日志热路径使用，绝不阻塞 tokio 工作线程）
    WriteAsync(LogRecordPayload),
    /// 同步等待落盘并返回结果（供 `write_structured_to_dir` 与单测确定性断言复用同一写线程，零文件竞争）
    WriteSync(LogRecordPayload, SyncSender<Result<(), String>>),
    /// 强制刷新指定目录（`None` 为全目录）的挂起汇总与文件缓冲，避免并发单测跨目录提前腰斩活跃 10s 去重窗口
    Flush(Option<PathBuf>, SyncSender<()>),
}

struct ActiveLogFile {
    dir: PathBuf,
    date_key: String,
    path: PathBuf,
    writer: BufWriter<File>,
    current_bytes: u64,
}

struct EvictedDirState {
    evicted_order: u64,
    overflow_dropped: u64,
    last_error: Option<String>,
}

pub(super) struct LogWriterState {
    active: Option<ActiveLogFile>,
    dedup_map: RepeatDedupMap,
    pending_by_dir: HashMap<String, DirPendingSummaries>,
    evicted_by_dir: HashMap<String, EvictedDirState>,
    last_cleanup_date_by_dir: HashMap<PathBuf, String>,
    dir_order_seq: u64,
    total_evicted_dir_overflow: u64,
    rotate_backoff_until: Option<std::time::Instant>,
}

impl LogWriterState {
    pub(super) fn new() -> Self {
        Self {
            active: None,
            dedup_map: HashMap::new(),
            pending_by_dir: HashMap::new(),
            evicted_by_dir: HashMap::new(),
            last_cleanup_date_by_dir: HashMap::new(),
            dir_order_seq: 0,
            total_evicted_dir_overflow: 0,
            rotate_backoff_until: None,
        }
    }

    pub(super) fn flush_active(&mut self) -> Result<(), String> {
        let flush_err = if let Some(ref mut active) = self.active {
            active.writer.flush().err().map(|e| {
                (
                    active.dir.to_string_lossy().to_string(),
                    format!("刷新日志缓冲失败: {e}"),
                )
            })
        } else {
            None
        };
        if let Some((dir_key, msg)) = flush_err {
            self.active = None;
            self.record_dir_io_error(&dir_key, msg.clone());
            return Err(msg);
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
        self.open_or_rotate_active_at(dir, date_key, chrono::Local::now())
    }

    fn open_or_rotate_active_at(
        &mut self,
        dir: &Path,
        date_key: &str,
        now_dt: chrono::DateTime<chrono::Local>,
    ) -> Result<&mut ActiveLogFile, String> {
        let crossed_day = self
            .active
            .as_ref()
            .is_some_and(|act| act.dir == dir && act.date_key != date_key);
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
                    if let Err(e) = old.writer.flush() {
                        let old_dir = old.dir.to_string_lossy().to_string();
                        self.record_dir_io_error(&old_dir, format!("刷新日志缓冲失败: {e}"));
                    }
                    let path = old.path;
                    drop(old.writer);
                    self.try_rotate_file(dir, &path);
                }
            } else if let Some(ref mut act) = self.active {
                return Ok(act);
            }
        } else if let Some(mut old) = self.active.take() {
            if let Err(e) = old.writer.flush() {
                let old_dir = old.dir.to_string_lossy().to_string();
                self.record_dir_io_error(&old_dir, format!("刷新日志缓冲失败: {e}"));
            }
        }

        fs::create_dir_all(dir).map_err(|e| format!("创建日志目录失败: {e}"))?;

        // F6：长期运行跨天轮转时顺带按保留期清理过期旧日志（同目录每天最多触发一次）
        let mut retention_removed = 0usize;
        if crossed_day
            && self
                .last_cleanup_date_by_dir
                .get(dir)
                .map(String::as_str)
                != Some(date_key)
        {
            retention_removed = super::cleanup_old_logs_in_at(dir, RETENTION_DAYS, now_dt);
            if self.last_cleanup_date_by_dir.len() >= MAX_CLEANUP_DATE_DIRS
                && !self.last_cleanup_date_by_dir.contains_key(dir)
            {
                self.last_cleanup_date_by_dir.clear();
            }
            self.last_cleanup_date_by_dir
                .insert(dir.to_path_buf(), date_key.to_string());
        }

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
        let mut current_bytes = file.metadata().map(|m| m.len()).unwrap_or(0);
        let mut writer = BufWriter::with_capacity(8192, file);

        if retention_removed > 0 {
            let cleanup_entry = StructuredLogEntry {
                ts: now_dt.format("%Y-%m-%dT%H:%M:%S%.3f%:z").to_string(),
                level: "INFO".into(),
                module: "logger".into(),
                event: "log_retention_cleanup".into(),
                duration_ms: None,
                message: format!("跨天轮转自动清理过期历史日志 {retention_removed} 份"),
                meta: Some(json!({
                    "removedCount": retention_removed,
                    "retentionDays": RETENTION_DAYS,
                })),
            };
            if let Ok(mut line) = serde_json::to_string(&cleanup_entry) {
                line.push('\n');
                if writer.write_all(line.as_bytes()).is_ok() {
                    current_bytes = current_bytes.saturating_add(line.len() as u64);
                }
            }
        }

        self.active = Some(ActiveLogFile {
            dir: dir.to_path_buf(),
            date_key: date_key.to_string(),
            path,
            writer,
            current_bytes,
        });
        Ok(self.active.as_mut().expect("active log file initialized"))
    }

    fn ensure_dir_queue_mut(&mut self, dir_key: &str) -> &mut DirPendingSummaries {
        if !self.pending_by_dir.contains_key(dir_key) {
            let restored_evicted = self.evicted_by_dir.remove(dir_key);
            if self.pending_by_dir.len() >= MAX_PENDING_SUMMARY_DIRS {
                if let Some(oldest_dir) = self
                    .pending_by_dir
                    .iter()
                    .min_by_key(|(_, q)| q.created_order)
                    .map(|(k, _)| k.clone())
                {
                    if let Some(evicted) = self.pending_by_dir.remove(&oldest_dir) {
                        let dropped = (evicted.lines.len() as u64)
                            .saturating_add(evicted.overflow_dropped);
                        self.total_evicted_dir_overflow =
                            self.total_evicted_dir_overflow.saturating_add(dropped);
                        if dropped > 0 || evicted.last_error.is_some() {
                            if !self.evicted_by_dir.contains_key(&oldest_dir)
                                && self.evicted_by_dir.len() >= MAX_EVICTED_DIR_STATES
                            {
                                if let Some(oldest_ev_key) = self
                                    .evicted_by_dir
                                    .iter()
                                    .min_by_key(|(_, st)| st.evicted_order)
                                    .map(|(k, _)| k.clone())
                                {
                                    self.evicted_by_dir.remove(&oldest_ev_key);
                                }
                            }
                            self.dir_order_seq = self.dir_order_seq.saturating_add(1);
                            let ev_order = self.dir_order_seq;
                            let entry = self.evicted_by_dir.entry(oldest_dir).or_insert(
                                EvictedDirState {
                                    evicted_order: ev_order,
                                    overflow_dropped: 0,
                                    last_error: None,
                                },
                            );
                            entry.evicted_order = ev_order;
                            entry.overflow_dropped = entry.overflow_dropped.saturating_add(dropped);
                            if evicted.last_error.is_some() {
                                entry.last_error = evicted.last_error;
                            }
                        }
                    }
                }
            }
            self.dir_order_seq = self.dir_order_seq.saturating_add(1);
            let order = self.dir_order_seq;
            let (init_overflow, init_err) = match restored_evicted {
                Some(ev) => (ev.overflow_dropped, ev.last_error),
                None => (0, None),
            };
            self.pending_by_dir.insert(
                dir_key.to_string(),
                DirPendingSummaries {
                    created_order: order,
                    lines: VecDeque::new(),
                    overflow_dropped: init_overflow,
                    last_error: init_err,
                },
            );
        }
        self.pending_by_dir
            .get_mut(dir_key)
            .expect("pending dir bucket initialized")
    }

    fn enqueue_dedup_summary(&mut self, ts: &str, key: &RepeatDedupKey, suppressed: u32) {
        if suppressed == 0 {
            return;
        }
        let (dir_key, level, module, orig_event, msg) = key;
        let summary_entry = StructuredLogEntry {
            ts: ts.to_string(),
            level: level.to_string(),
            module: module.to_string(),
            event: "log_dedup_summary".into(),
            duration_ms: None,
            message: format!("[高频重复日志已合并 ×{suppressed}] {msg}"),
            meta: Some(json!({
                "suppressed": suppressed,
                "origLevel": level,
                "origEvent": orig_event,
                "origMessage": msg,
            })),
        };
        let Ok(mut line) = serde_json::to_string(&summary_entry) else {
            return;
        };
        line.push('\n');
        let q = self.ensure_dir_queue_mut(dir_key);
        if q.lines.len() >= MAX_PENDING_SUMMARIES_PER_DIR {
            q.lines.pop_front();
            q.overflow_dropped = q.overflow_dropped.saturating_add(1);
        }
        q.lines.push_back(line);
    }

    fn record_dir_io_error(&mut self, dir_key: &str, err: String) {
        let q = self.ensure_dir_queue_mut(dir_key);
        q.last_error = Some(err);
    }

    /// 尝试将指定目录待写队列中的去重汇总及故障恢复诊断记录真正落盘并 `flush`；
    /// 仅在 `open_or_rotate_active`、`write_all` 与 `flush` 全部成功后才从队列弹出。
    fn flush_dir_pending_queue(
        &mut self,
        dir: &Path,
        dir_key: &str,
        now_dt: chrono::DateTime<chrono::Local>,
        date_key: &str,
    ) -> Result<(), String> {
        if !self.pending_by_dir.contains_key(dir_key) && self.evicted_by_dir.contains_key(dir_key) {
            let _ = self.ensure_dir_queue_mut(dir_key);
        }
        let (snapshot_lines, last_err, overflow_total) = match self.pending_by_dir.get(dir_key) {
            Some(q) => {
                let ov = q.overflow_dropped;
                if q.lines.is_empty() && q.last_error.is_none() && ov == 0 {
                    return Ok(());
                }
                (
                    q.lines.iter().cloned().collect::<Vec<_>>(),
                    q.last_error.clone(),
                    ov,
                )
            }
            None => return Ok(()),
        };

        let pending_count = snapshot_lines.len();
        let recovery_line = if last_err.is_some() || overflow_total > 0 {
            let rec_entry = StructuredLogEntry {
                ts: now_dt.format("%Y-%m-%dT%H:%M:%S%.3f%:z").to_string(),
                level: "WARN".into(),
                module: "logger".into(),
                event: "log_writer_recovery".into(),
                duration_ms: None,
                message: format!(
                    "日志写线程已从 IO 失败或队列溢出恢复 (recovered_summaries={pending_count}, overflow_dropped={overflow_total})"
                ),
                meta: Some(sanitize_json_value(json!({
                    "recovered_summaries": pending_count,
                    "overflow_dropped": overflow_total,
                    "last_error": last_err.as_deref().unwrap_or(""),
                }))),
            };
            serde_json::to_string(&rec_entry).ok().map(|mut s| {
                s.push('\n');
                s
            })
        } else {
            None
        };

        let mut flushed_lines = 0usize;
        let io_res: Result<u64, String> = (|| {
            let active = self.open_or_rotate_active(dir, date_key)?;
            let mut written = 0u64;
            for line in &snapshot_lines {
                active
                    .writer
                    .write_all(line.as_bytes())
                    .map_err(|e| format!("写入待刷去重汇总失败: {e}"))?;
                active
                    .writer
                    .flush()
                    .map_err(|e| format!("刷新待刷去重汇总缓冲失败: {e}"))?;
                written = written.saturating_add(line.len() as u64);
                active.current_bytes = active.current_bytes.saturating_add(line.len() as u64);
                flushed_lines += 1;
            }
            if let Some(ref rec_line) = recovery_line {
                active
                    .writer
                    .write_all(rec_line.as_bytes())
                    .map_err(|e| format!("写入日志恢复诊断记录失败: {e}"))?;
                active
                    .writer
                    .flush()
                    .map_err(|e| format!("刷新日志恢复诊断缓冲失败: {e}"))?;
                written = written.saturating_add(rec_line.len() as u64);
                active.current_bytes = active.current_bytes.saturating_add(rec_line.len() as u64);
            }
            Ok(written)
        })();

        match io_res {
            Ok(_) => {
                let mut remove_bucket = false;
                if let Some(q) = self.pending_by_dir.get_mut(dir_key) {
                    for _ in 0..flushed_lines {
                        q.lines.pop_front();
                    }
                    q.overflow_dropped = 0;
                    q.last_error = None;
                    remove_bucket = q.lines.is_empty();
                }
                if remove_bucket {
                    self.pending_by_dir.remove(dir_key);
                }
                Ok(())
            }
            Err(err) => {
                if flushed_lines > 0 {
                    if let Some(q) = self.pending_by_dir.get_mut(dir_key) {
                        for _ in 0..flushed_lines {
                            q.lines.pop_front();
                        }
                    }
                }
                self.active = None;
                self.record_dir_io_error(dir_key, err.clone());
                Err(err)
            }
        }
    }

    fn rollback_fresh_dedup_key(&mut self, inserted_key: Option<&RepeatDedupKey>) {
        if let Some(k) = inserted_key {
            if self.dedup_map.get(k).is_some_and(|b| b.suppressed == 0) {
                self.dedup_map.remove(k);
            }
        }
    }

    /// 对 10 秒内完全相同的 WARN/ERROR 日志按 `(dir, level, module, event, msg)` 分桶节流。
    /// 返回 `Suppressed` 表示本次被抑制；返回 `Proceed` 时携带本次新插入的 `inserted_key` 以便写盘失败时原子回滚。
    fn check_and_flush_dedup(
        &mut self,
        dir: &Path,
        key_ref: DedupKeyRef<'_>,
        now_dt: chrono::DateTime<chrono::Local>,
        now_mono: Instant,
    ) -> DedupDecision {
        if key_ref.level != "WARN" && key_ref.level != "ERROR" {
            return DedupDecision::Proceed { inserted_key: None };
        }
        let window = Duration::from_secs(DEDUP_WINDOW_SECS.max(1) as u64);
        let dir_str = dir.to_string_lossy().to_string();
        let ts = now_dt.format("%Y-%m-%dT%H:%M:%S%.3f%:z").to_string();
        let key: RepeatDedupKey = (
            dir_str.clone(),
            key_ref.level.to_string(),
            key_ref.module.to_string(),
            key_ref.event.to_string(),
            key_ref.msg.to_string(),
        );
        if let Some(bucket) = self.dedup_map.get_mut(&key) {
            if now_mono.saturating_duration_since(bucket.first_seen) < window {
                bucket.suppressed = bucket.suppressed.saturating_add(1);
                return DedupDecision::Suppressed;
            }
        }
        let mut to_enqueue: Vec<(RepeatDedupKey, u32)> = Vec::new();
        let mut to_remove = Vec::new();
        for (k, b) in self.dedup_map.iter_mut() {
            let expired = now_mono.saturating_duration_since(b.first_seen) >= window;
            let same_dir = k.0 == dir_str;
            // 同目录到期或切换新消息时将待汇总条目转入该目录专属有界队列（严禁跨目录串写）
            if same_dir && (expired || k != &key) && b.suppressed > 0 {
                to_enqueue.push((k.clone(), b.suppressed));
                b.suppressed = 0;
            }
            // R-P2-1：跨目录过期桶若仍有 suppressed > 0 暂保留，防误丢
            if expired && (same_dir || b.suppressed == 0) {
                to_remove.push(k.clone());
            }
        }
        for (k, sup) in to_enqueue {
            self.enqueue_dedup_summary(&ts, &k, sup);
        }
        for k in to_remove {
            self.dedup_map.remove(&k);
        }
        if self.dedup_map.len() >= 64 {
            let evict_key = self
                .dedup_map
                .iter()
                .filter(|(_, b)| b.suppressed == 0)
                .min_by_key(|(_, b)| b.first_seen)
                .or_else(|| self.dedup_map.iter().min_by_key(|(_, b)| b.first_seen))
                .map(|(k, _)| k.clone());
            if let Some(oldest_key) = evict_key {
                if let Some(evicted_bucket) = self.dedup_map.remove(&oldest_key) {
                    // P2-02：64 桶全满需要淘汰 suppressed > 0 的旧桶时，必须先格式化入队其所属目录待写队列再淘汰
                    if evicted_bucket.suppressed > 0 {
                        self.enqueue_dedup_summary(&ts, &oldest_key, evicted_bucket.suppressed);
                    }
                }
            }
        }
        self.dedup_map.insert(
            key.clone(),
            DedupBucket {
                first_seen: now_mono,
                suppressed: 0,
            },
        );
        DedupDecision::Proceed {
            inserted_key: Some(key),
        }
    }

    /// R-P2-1 + P2-02：在显式 `Flush` 时将各目录挂起的重复日志汇总先转入各目录待写队列，仅落盘并 `flush` 成功后才弹出
    #[cfg(test)]
    fn flush_pending_dedup_summaries(&mut self) {
        self.flush_pending_dedup_summaries_for_dir(None);
    }

    fn flush_pending_dedup_summaries_for_dir(&mut self, only_dir: Option<&Path>) {
        let now_dt = chrono::Local::now();
        let date_key = now_dt.format("%Y%m%d").to_string();
        let ts = now_dt.format("%Y-%m-%dT%H:%M:%S%.3f%:z").to_string();
        let filter_key = only_dir.map(|p| p.to_string_lossy().to_string());
        let mut drained: Vec<(RepeatDedupKey, u32)> = Vec::new();
        for (k, b) in self.dedup_map.iter_mut() {
            if b.suppressed == 0 {
                continue;
            }
            if let Some(ref want) = filter_key {
                if &k.0 != want {
                    continue;
                }
            }
            drained.push((k.clone(), b.suppressed));
            b.suppressed = 0;
        }
        for (k, sup) in drained {
            self.enqueue_dedup_summary(&ts, &k, sup);
        }
        let pending_dirs: Vec<String> = self
            .pending_by_dir
            .keys()
            .filter(|d| filter_key.as_ref().map(|w| w == *d).unwrap_or(true))
            .cloned()
            .collect();
        for dir_str in pending_dirs {
            let _ = self.flush_dir_pending_queue(Path::new(&dir_str), &dir_str, now_dt, &date_key); // swallow-ok: 失败原因已存入该目录 pending_by_dir.last_error 待恢复补写
        }
        if let Some(target_dir) = only_dir
            .map(Path::to_path_buf)
            .or_else(|| self.active.as_ref().map(|a| a.dir.clone()))
        {
            self.flush_async_dropped_summary(&target_dir, &date_key, now_dt, &ASYNC_QUEUE_DROPPED);
        }
    }

    /// F5：异步队列曾满导致丢弃时，在写线程恢复可写后直接落盘一条汇总日志（不递归调用 logger，写失败归还计数）
    pub(super) fn flush_async_dropped_summary(
        &mut self,
        dir: &Path,
        date_key: &str,
        now_dt: chrono::DateTime<chrono::Local>,
        dropped_counter: &AtomicU64,
    ) {
        if dropped_counter.load(Ordering::Relaxed) == 0 {
            return;
        }
        let dropped = dropped_counter.swap(0, Ordering::AcqRel);
        if dropped == 0 {
            return;
        }
        let summary = StructuredLogEntry {
            ts: now_dt.format("%Y-%m-%dT%H:%M:%S%.3f%:z").to_string(),
            level: "WARN".into(),
            module: "logger".into(),
            event: "log_queue_dropped_summary".into(),
            duration_ms: None,
            message: format!("异步日志队列满，期间已丢弃 {dropped} 条日志（已恢复写入）"),
            meta: Some(json!({ "droppedCount": dropped })),
        };
        let Ok(mut line) = serde_json::to_string(&summary) else {
            dropped_counter.fetch_add(dropped, Ordering::Relaxed);
            return;
        };
        line.push('\n');
        let write_ok = (|| -> Result<(), String> {
            let active = self.open_or_rotate_active_at(dir, date_key, now_dt)?;
            active
                .writer
                .write_all(line.as_bytes())
                .map_err(|e| format!("写入队列丢弃汇总失败: {e}"))?;
            active
                .writer
                .flush()
                .map_err(|e| format!("刷新队列丢弃汇总失败: {e}"))?;
            active.current_bytes = active.current_bytes.saturating_add(line.len() as u64);
            Ok(())
        })();
        if write_ok.is_err() {
            // 落盘失败时原子归还计数，待恢复可写后继续补写，绝不丢失或递归写日志
            dropped_counter.fetch_add(dropped, Ordering::Relaxed);
            self.active = None;
        }
    }

    fn write_record(&mut self, rec: LogRecordPayload) -> Result<(), String> {
        self.write_record_with_clock_and_dropped(rec, chrono::Local::now(), &ASYNC_QUEUE_DROPPED)
    }

    pub(super) fn write_record_with_clock_and_dropped(
        &mut self,
        rec: LogRecordPayload,
        now_dt: chrono::DateTime<chrono::Local>,
        dropped_counter: &AtomicU64,
    ) -> Result<(), String> {
        let date_key = now_dt.format("%Y%m%d").to_string();
        let dir_str = rec.dir.to_string_lossy().to_string();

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

        let inserted_key = match self.check_and_flush_dedup(
            &rec.dir,
            DedupKeyRef {
                level: &level_up,
                module: &clean_module,
                event: &clean_event,
                msg: &clean_msg,
            },
            now_dt,
            Instant::now(),
        ) {
            DedupDecision::Suppressed => return Ok(()),
            DedupDecision::Proceed { inserted_key } => inserted_key,
        };

        // 先尝试落盘该目录队列中待刷的去重汇总与恢复记录（若目录不可写则回滚新去重桶并保留队列错误状态）
        if let Err(err) = self.flush_dir_pending_queue(&rec.dir, &dir_str, now_dt, &date_key) {
            self.rollback_fresh_dedup_key(inserted_key.as_ref());
            return Err(err);
        }

        self.flush_async_dropped_summary(&rec.dir, &date_key, now_dt, dropped_counter);

        let entry = StructuredLogEntry {
            ts: now_dt.format("%Y-%m-%dT%H:%M:%S%.3f%:z").to_string(),
            level: level_up,
            module: clean_module,
            event: clean_event,
            duration_ms: rec.duration_ms,
            message: clean_msg,
            meta: rec.meta.map(sanitize_json_value),
        };

        let mut line = match serde_json::to_string(&entry) {
            Ok(s) => s,
            Err(e) => {
                self.rollback_fresh_dedup_key(inserted_key.as_ref());
                return Err(format!("序列化日志失败: {e}"));
            }
        };
        line.push('\n');

        let first_attempt: Result<(), String> = (|| {
            let active = self.open_or_rotate_active_at(&rec.dir, &date_key, now_dt)?;
            active
                .writer
                .write_all(line.as_bytes())
                .map_err(|e| format!("写入日志失败: {e}"))?;
            active.current_bytes = active.current_bytes.saturating_add(line.len() as u64);
            Ok(())
        })();

        if first_attempt.is_err() {
            // 若句柄异常（如外部删除/锁定日志文件），释放旧句柄并重新打开写入一次
            self.active = None;
            let retry_res: Result<(), String> = (|| {
                let active = self.open_or_rotate_active_at(&rec.dir, &date_key, now_dt)?;
                active
                    .writer
                    .write_all(line.as_bytes())
                    .map_err(|e| format!("写入日志失败: {e}"))?;
                active.current_bytes = active.current_bytes.saturating_add(line.len() as u64);
                Ok(())
            })();
            if let Err(err) = retry_res {
                self.rollback_fresh_dedup_key(inserted_key.as_ref());
                self.record_dir_io_error(&dir_str, err.clone());
                return Err(err);
            }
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
                            LoggerCommand::Flush(only_dir, ack) => {
                                state.flush_pending_dedup_summaries_for_dir(only_dir.as_deref());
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

/// F5：非阻塞投递到指定通道；通道满或断开时仅原子累加丢弃计数，绝不阻塞调用方或递归写日志
pub(super) fn try_send_async_on(
    tx: &SyncSender<LoggerCommand>,
    dropped_counter: &AtomicU64,
    rec: LogRecordPayload,
) -> bool {
    match tx.try_send(LoggerCommand::WriteAsync(rec)) {
        Ok(()) => true,
        Err(mpsc::TrySendError::Full(_)) | Err(mpsc::TrySendError::Disconnected(_)) => {
            dropped_counter.fetch_add(1, Ordering::Relaxed);
            false
        }
    }
}

/// 非阻塞投递一条日志到专用写线程（供生产热路径使用）
#[cfg(not(test))]
pub(super) fn send_async(rec: LogRecordPayload) {
    let _enqueued = try_send_async_on(logger_sender(), &ASYNC_QUEUE_DROPPED, rec);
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
        let mut pending = Some(LoggerCommand::Flush(Some(super::guard_logs_dir()), ack_tx));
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
#[path = "writer_tests.rs"]
mod tests;

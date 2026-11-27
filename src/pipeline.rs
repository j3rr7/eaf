use crate::error::{EafError, EafResult};
use crate::format::{
    ArchiveItem, CompressionLevel, EafChunk, ItemChunkRef, MAX_INLINE_SIZE, MetadataLimits,
};
use crate::path_security::SymlinkPolicy;
use std::collections::{BTreeMap, HashMap};
use std::fs::File;
use std::io::{Cursor, Read, Seek, SeekFrom, Write};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, mpsc};

/// Cooperative cancellation token shared with archiving, update, extraction, or verification runs.
#[derive(Debug, Clone, Default)]
pub struct CancellationToken {
    cancelled: Arc<AtomicBool>,
}

impl CancellationToken {
    /// Creates a new active (non-cancelled) token.
    pub fn new() -> Self {
        Self::default()
    }

    /// Requests cancellation of any operation observing this token.
    pub fn cancel(&self) {
        self.cancelled.store(true, Ordering::Release);
    }

    /// Returns `true` if cancellation has been requested.
    pub fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::Acquire)
    }
}

/// High-level operation phase reported in [`ProgressEvent`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ProgressPhase {
    Scanning,
    #[default]
    Archiving,
    Compacting,
    Extracting,
    Verifying,
}

/// Decision returned by a controllable progress callback.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ProgressDecision {
    #[default]
    Continue,
    Cancel,
}

/// Represents progress updates during archiving, updating, extraction, or verification.
#[derive(Debug, Clone)]
pub struct ProgressEvent {
    /// Active phase of the operation.
    pub phase: ProgressPhase,
    /// Path of the file currently being processed.
    pub file_path: PathBuf,
    /// Bytes successfully written or processed so far for this file.
    pub bytes_written: u64,
    /// Total size in bytes of the file being processed.
    pub total_size: u64,
    /// True if the current file has completed processing.
    pub is_completed: bool,
    /// Number of files completed across the entire operation so far.
    pub files_completed: u64,
    /// Total number of files scheduled for this operation.
    pub total_files: u64,
    /// Cumulative uncompressed bytes processed across the entire operation so far.
    pub total_bytes_processed: u64,
    /// Total uncompressed bytes scheduled across the entire operation.
    pub total_bytes: u64,
}

/// Callback function type triggered to report operation progress.
pub type ProgressCallback = Box<dyn Fn(&ProgressEvent) + Send + Sync>;

/// Callback function type that can also cancel an operation by returning [`ProgressDecision::Cancel`].
pub type ProgressControlCallback = Box<dyn Fn(&ProgressEvent) -> ProgressDecision + Send + Sync>;

/// Typed configuration options for archive creation, update, and add operations.
#[derive(Debug, Clone)]
pub struct ArchiveOptions {
    /// Compression algorithm and level.
    pub compression_level: CompressionLevel,
    /// When `true`, strips filesystem timestamps so archives depend solely on paths and contents.
    /// Note: item ordering, chunk order, and chunk index order are always deterministic.
    pub reproducible: bool,
    /// Number of worker threads in the bounded compression pool (`None` = auto, capped at 8).
    pub worker_count: Option<usize>,
    /// Maximum number of chunks/inline jobs allowed in flight at once (bounds peak RAM).
    pub max_in_flight_jobs: usize,
    /// Resource limits enforced on metadata.
    pub metadata_limits: MetadataLimits,
}

impl Default for ArchiveOptions {
    fn default() -> Self {
        Self {
            compression_level: CompressionLevel::Normal,
            reproducible: false,
            worker_count: None,
            max_in_flight_jobs: 64,
            metadata_limits: MetadataLimits::default(),
        }
    }
}

impl ArchiveOptions {
    pub fn effective_workers(&self) -> usize {
        self.worker_count
            .unwrap_or_else(|| {
                std::thread::available_parallelism()
                    .map(|n| n.get())
                    .unwrap_or(4)
                    .min(8)
            })
            .max(1)
    }

    pub fn effective_in_flight(&self) -> usize {
        self.max_in_flight_jobs.max(4)
    }
}

/// Typed configuration options for extraction and integrity verification operations.
#[derive(Debug, Clone)]
pub struct ExtractOptions {
    /// Optional cumulative limit on extracted uncompressed bytes (Zip Bomb defense).
    pub max_extraction_size: Option<u64>,
    /// Policy governing how archive symlinks are validated and restored.
    pub symlink_policy: SymlinkPolicy,
    /// Whether extracting into an existing directory may replace pre-existing regular files
    /// (pre-existing symlinks and reparse points are ALWAYS rejected).
    pub overwrite_existing_files: bool,
    /// Resource limits enforced during header, footer, and metadata decoding.
    pub metadata_limits: MetadataLimits,
}

impl Default for ExtractOptions {
    fn default() -> Self {
        Self {
            max_extraction_size: None,
            symlink_policy: SymlinkPolicy::SafeRelative,
            overwrite_existing_files: false,
            metadata_limits: MetadataLimits::default(),
        }
    }
}

/// Summary report returned by [`crate::archiver::Archiver::verify`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VerificationReport {
    pub items_verified: usize,
    pub files_verified: usize,
    pub folders_verified: usize,
    pub symlinks_verified: usize,
    pub unique_chunks_verified: usize,
    pub total_uncompressed_bytes: u64,
    pub total_compressed_bytes: u64,
}

pub(crate) enum ProgressSink {
    Observer(ProgressCallback),
    Controller(ProgressControlCallback),
}

impl ProgressSink {
    pub(crate) fn report(&self, event: &ProgressEvent) -> ProgressDecision {
        match self {
            ProgressSink::Observer(cb) => {
                cb(event);
                ProgressDecision::Continue
            }
            ProgressSink::Controller(cb) => cb(event),
        }
    }
}

/// Window controller that bounds `produced_seq - committed_seq <= max_in_flight` so the
/// consumer's deterministic reorder buffer never grows unboundedly even under skewed work.
struct BoundedWindow {
    committed_seq: Mutex<u64>,
    cv: Condvar,
    max_in_flight: u64,
}

impl BoundedWindow {
    fn new(max_in_flight: u64) -> Self {
        Self {
            committed_seq: Mutex::new(0),
            cv: Condvar::new(),
            max_in_flight: max_in_flight.max(1),
        }
    }

    fn acquire(&self, seq_id: u64, abort: &AtomicBool, token: &CancellationToken) -> bool {
        let mut guard = self.committed_seq.lock().unwrap_or_else(|e| e.into_inner());
        while seq_id >= *guard + self.max_in_flight {
            if abort.load(Ordering::Acquire) || token.is_cancelled() {
                return false;
            }
            guard = self.cv.wait(guard).unwrap_or_else(|e| e.into_inner());
        }
        !(abort.load(Ordering::Acquire) || token.is_cancelled())
    }

    fn advance(&self, next_seq: u64) {
        let mut guard = self.committed_seq.lock().unwrap_or_else(|e| e.into_inner());
        *guard = next_seq;
        self.cv.notify_all();
    }

    fn notify_abort(&self) {
        let _guard = self.committed_seq.lock().unwrap_or_else(|e| e.into_inner());
        self.cv.notify_all();
    }
}

enum PipelineJob {
    Inline {
        seq_id: u64,
        item_id: i64,
        path: PathBuf,
        data: Vec<u8>,
        content_hash: [u8; 32],
    },
    Chunk {
        seq_id: u64,
        item_id: i64,
        path: PathBuf,
        file_pos: u64,
        uncompressed_size: usize,
        data: Vec<u8>,
    },
    FileDone {
        seq_id: u64,
        item_id: i64,
        path: PathBuf,
        total_size: u64,
        content_hash: [u8; 32],
    },
}

enum PipelineResult {
    Inline {
        seq_id: u64,
        item_id: i64,
        path: PathBuf,
        uncompressed_size: u64,
        compressed: Vec<u8>,
        algorithm: u8,
        content_hash: [u8; 32],
    },
    Chunk {
        seq_id: u64,
        item_id: i64,
        path: PathBuf,
        file_pos: u64,
        uncompressed_size: usize,
        compressed: Vec<u8>,
        hash: String,
        algorithm: u8,
    },
    FileDone {
        seq_id: u64,
        item_id: i64,
        path: PathBuf,
        total_size: u64,
        content_hash: [u8; 32],
    },
}

impl PipelineResult {
    fn seq_id(&self) -> u64 {
        match self {
            PipelineResult::Inline { seq_id, .. }
            | PipelineResult::Chunk { seq_id, .. }
            | PipelineResult::FileDone { seq_id, .. } => *seq_id,
        }
    }
}

/// Runs the bounded, cancellable, deterministic producer/consumer chunking and compression
/// pipeline for `file_tasks` (in exact input order) and writes deduplicated chunks to `out_file`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn run_compression_pipeline(
    final_items: &mut [ArchiveItem],
    chunks_map: &mut HashMap<String, EafChunk>,
    file_tasks: &[(i64, PathBuf)],
    out_file: &mut File,
    options: &ArchiveOptions,
    cancel_token: &CancellationToken,
    progress: Option<&ProgressSink>,
    phase: ProgressPhase,
) -> EafResult<()> {
    if file_tasks.is_empty() {
        return Ok(());
    }
    if cancel_token.is_cancelled() {
        return Err(EafError::Cancelled);
    }

    let mut id_to_idx = HashMap::with_capacity(final_items.len());
    for (idx, item) in final_items.iter().enumerate() {
        if let Some(id) = item.id {
            id_to_idx.insert(id, idx);
        }
    }

    let mut total_bytes = 0u64;
    let mut expected_sizes = HashMap::with_capacity(file_tasks.len());
    for &(item_id, ref path) in file_tasks {
        let len = std::fs::metadata(path)?.len();
        expected_sizes.insert(item_id, len);
        total_bytes = total_bytes.saturating_add(len);
        if let Some(&idx) = id_to_idx.get(&item_id) {
            final_items[idx].payload = None;
            final_items[idx].chunks.clear();
            final_items[idx].compressed_size = 0;
            final_items[idx].content_hash = None;
        }
    }

    let total_files = file_tasks.len() as u64;
    let worker_count = options.effective_workers();
    let max_in_flight = options.effective_in_flight();
    let compression_level = options.compression_level;

    let window = Arc::new(BoundedWindow::new(max_in_flight as u64));
    let abort_flag = Arc::new(AtomicBool::new(false));

    let (job_tx, job_rx) = mpsc::sync_channel::<PipelineJob>(max_in_flight);
    let (res_tx, res_rx) = mpsc::sync_channel::<EafResult<PipelineResult>>(max_in_flight);
    let shared_job_rx = Arc::new(Mutex::new(job_rx));

    let mut write_offset = out_file.seek(SeekFrom::End(0))?;
    let mut first_err: Option<EafError> = None;

    std::thread::scope(|scope| {
        // Producer: reads files in deterministic `file_tasks` order and streams FastCDC chunks.
        {
            let window = Arc::clone(&window);
            let abort_flag = Arc::clone(&abort_flag);
            let res_tx = res_tx.clone();
            let job_tx = job_tx;

            scope.spawn(move || {
                let mut seq_id = 0u64;
                'files: for (item_id, path) in file_tasks {
                    if abort_flag.load(Ordering::Acquire) || cancel_token.is_cancelled() {
                        break;
                    }

                    let mut f = match File::open(path) {
                        Ok(f) => f,
                        Err(e) => {
                            abort_flag.store(true, Ordering::Release);
                            let _ = res_tx.send(Err(EafError::Io(e)));
                            break;
                        }
                    };

                    // Read up to MAX_INLINE_SIZE + 1 bytes to decide inline vs streaming without TOCTOU.
                    let probe_cap = (MAX_INLINE_SIZE as usize) + 1;
                    let mut initial = Vec::with_capacity(probe_cap);
                    let probe_res = (&mut f).take(probe_cap as u64).read_to_end(&mut initial);
                    if let Err(e) = probe_res {
                        abort_flag.store(true, Ordering::Release);
                        let _ = res_tx.send(Err(EafError::Io(e)));
                        break;
                    }

                    if (initial.len() as u64) <= MAX_INLINE_SIZE {
                        if !window.acquire(seq_id, &abort_flag, cancel_token) {
                            break;
                        }
                        let content_hash = *blake3::hash(&initial).as_bytes();
                        let job = PipelineJob::Inline {
                            seq_id,
                            item_id: *item_id,
                            path: path.clone(),
                            data: initial,
                            content_hash,
                        };
                        seq_id += 1;
                        if job_tx.send(job).is_err() {
                            break;
                        }
                        continue;
                    }

                    // Large file (> 4 KiB): chain initial bytes with remaining file and stream FastCDC.
                    let chained = Cursor::new(initial).chain(f);
                    let chunker = fastcdc::v2020::StreamCDC::new(chained, 16384, 65536, 262144);
                    let mut whole_hasher = blake3::Hasher::new();
                    let mut file_bytes = 0u64;

                    for chunk_res in chunker {
                        if abort_flag.load(Ordering::Acquire) || cancel_token.is_cancelled() {
                            break 'files;
                        }
                        let chunk = match chunk_res {
                            Ok(c) => c,
                            Err(e) => {
                                abort_flag.store(true, Ordering::Release);
                                let _ = res_tx.send(Err(EafError::Io(std::io::Error::from(e))));
                                break 'files;
                            }
                        };

                        whole_hasher.update(&chunk.data);
                        file_bytes = chunk.offset.saturating_add(chunk.length as u64);

                        if !window.acquire(seq_id, &abort_flag, cancel_token) {
                            break 'files;
                        }
                        let job = PipelineJob::Chunk {
                            seq_id,
                            item_id: *item_id,
                            path: path.clone(),
                            file_pos: chunk.offset,
                            uncompressed_size: chunk.length,
                            data: chunk.data,
                        };
                        seq_id += 1;
                        if job_tx.send(job).is_err() {
                            break 'files;
                        }
                    }

                    if !window.acquire(seq_id, &abort_flag, cancel_token) {
                        break;
                    }
                    let done_job = PipelineJob::FileDone {
                        seq_id,
                        item_id: *item_id,
                        path: path.clone(),
                        total_size: file_bytes,
                        content_hash: *whole_hasher.finalize().as_bytes(),
                    };
                    seq_id += 1;
                    if job_tx.send(done_job).is_err() {
                        break;
                    }
                }
            });
        }

        // Workers: bounded compression & chunk hashing pool.
        for _ in 0..worker_count {
            let shared_job_rx = Arc::clone(&shared_job_rx);
            let abort_flag = Arc::clone(&abort_flag);
            let res_tx = res_tx.clone();

            scope.spawn(move || {
                let mut zstd_compressor = match compression_level {
                    CompressionLevel::Fast => None,
                    level => match zstd::bulk::Compressor::new(level.to_zstd_level()) {
                        Ok(c) => Some(c),
                        Err(e) => {
                            abort_flag.store(true, Ordering::Release);
                            let _ = res_tx.send(Err(EafError::Compression(e.to_string())));
                            return;
                        }
                    },
                };

                loop {
                    if abort_flag.load(Ordering::Acquire) || cancel_token.is_cancelled() {
                        break;
                    }
                    let next_job = {
                        let guard = shared_job_rx.lock().unwrap_or_else(|e| e.into_inner());
                        guard.recv().ok()
                    };
                    let Some(job) = next_job else {
                        break;
                    };
                    if abort_flag.load(Ordering::Acquire) || cancel_token.is_cancelled() {
                        break;
                    }

                    let out = match job {
                        PipelineJob::Inline {
                            seq_id,
                            item_id,
                            path,
                            data,
                            content_hash,
                        } => {
                            let uncompressed_size = data.len() as u64;
                            match compress_block(&data, compression_level, zstd_compressor.as_mut())
                            {
                                Ok((compressed, algorithm)) => Ok(PipelineResult::Inline {
                                    seq_id,
                                    item_id,
                                    path,
                                    uncompressed_size,
                                    compressed,
                                    algorithm,
                                    content_hash,
                                }),
                                Err(e) => Err(e),
                            }
                        }
                        PipelineJob::Chunk {
                            seq_id,
                            item_id,
                            path,
                            file_pos,
                            uncompressed_size,
                            data,
                        } => {
                            let hash = blake3::hash(&data).to_hex().to_string();
                            match compress_block(&data, compression_level, zstd_compressor.as_mut())
                            {
                                Ok((compressed, algorithm)) => Ok(PipelineResult::Chunk {
                                    seq_id,
                                    item_id,
                                    path,
                                    file_pos,
                                    uncompressed_size,
                                    compressed,
                                    hash,
                                    algorithm,
                                }),
                                Err(e) => Err(e),
                            }
                        }
                        PipelineJob::FileDone {
                            seq_id,
                            item_id,
                            path,
                            total_size,
                            content_hash,
                        } => Ok(PipelineResult::FileDone {
                            seq_id,
                            item_id,
                            path,
                            total_size,
                            content_hash,
                        }),
                    };

                    let failed = out.is_err();
                    if res_tx.send(out).is_err() || failed {
                        if failed {
                            abort_flag.store(true, Ordering::Release);
                        }
                        break;
                    }
                }
            });
        }

        // Drop our copy of `res_tx` so `res_rx` terminates cleanly when all threads finish.
        drop(res_tx);

        // Consumer: deterministic reorder buffer + sequential archive writer.
        let mut next_seq = 0u64;
        let mut reorder: BTreeMap<u64, PipelineResult> = BTreeMap::new();
        let mut files_completed = 0u64;
        let mut total_bytes_processed = 0u64;

        'consume: while let Ok(msg) = res_rx.recv() {
            if cancel_token.is_cancelled() {
                first_err = Some(EafError::Cancelled);
                abort_flag.store(true, Ordering::Release);
                window.notify_abort();
                break;
            }

            let res = match msg {
                Ok(r) => r,
                Err(e) => {
                    first_err = Some(e);
                    abort_flag.store(true, Ordering::Release);
                    window.notify_abort();
                    break;
                }
            };

            reorder.insert(res.seq_id(), res);

            while let Some(ready) = reorder.remove(&next_seq) {
                next_seq += 1;
                window.advance(next_seq);

                match ready {
                    PipelineResult::Inline {
                        item_id,
                        path,
                        uncompressed_size,
                        compressed,
                        algorithm,
                        content_hash,
                        ..
                    } => {
                        if let Some(&idx) = id_to_idx.get(&item_id) {
                            let item = &mut final_items[idx];
                            item.size = uncompressed_size as i64;
                            item.compressed_size = compressed.len() as i64;
                            item.content_hash = Some(content_hash);
                            item.payload = Some(compressed);
                            item.payload_algorithm = algorithm;
                            item.chunks.clear();
                        }
                        files_completed += 1;
                        total_bytes_processed =
                            total_bytes_processed.saturating_add(uncompressed_size);

                        if let Some(sink) = progress {
                            let decision = sink.report(&ProgressEvent {
                                phase,
                                file_path: path,
                                bytes_written: uncompressed_size,
                                total_size: uncompressed_size,
                                is_completed: true,
                                files_completed,
                                total_files,
                                total_bytes_processed,
                                total_bytes,
                            });
                            if decision == ProgressDecision::Cancel {
                                cancel_token.cancel();
                                first_err = Some(EafError::Cancelled);
                                abort_flag.store(true, Ordering::Release);
                                window.notify_abort();
                                break 'consume;
                            }
                        }
                    }
                    PipelineResult::Chunk {
                        item_id,
                        path,
                        file_pos,
                        uncompressed_size,
                        compressed,
                        hash,
                        algorithm,
                        ..
                    } => {
                        let comp_size = compressed.len() as u64;
                        let chunk_comp_size = if let Some(existing) = chunks_map.get(&hash) {
                            existing.compressed_size
                        } else {
                            if let Err(e) = out_file.write_all(&compressed) {
                                first_err = Some(EafError::Io(e));
                                abort_flag.store(true, Ordering::Release);
                                window.notify_abort();
                                break 'consume;
                            }
                            let offset = write_offset;
                            write_offset = match write_offset.checked_add(comp_size) {
                                Some(next) => next,
                                None => {
                                    first_err =
                                        Some(EafError::Format("Archive offset overflow".into()));
                                    abort_flag.store(true, Ordering::Release);
                                    window.notify_abort();
                                    break 'consume;
                                }
                            };
                            chunks_map.insert(
                                hash.clone(),
                                EafChunk {
                                    offset,
                                    compressed_size: comp_size,
                                    uncompressed_size: uncompressed_size as u64,
                                    algorithm,
                                },
                            );
                            comp_size
                        };

                        if let Some(&idx) = id_to_idx.get(&item_id) {
                            let item = &mut final_items[idx];
                            item.chunks.push(ItemChunkRef {
                                hash,
                                file_pos,
                                uncompressed_size: uncompressed_size as u64,
                            });
                            item.compressed_size += chunk_comp_size as i64;
                        }

                        total_bytes_processed =
                            total_bytes_processed.saturating_add(uncompressed_size as u64);

                        if let Some(sink) = progress {
                            let expected_file_size =
                                expected_sizes.get(&item_id).copied().unwrap_or(0);
                            let file_written = file_pos.saturating_add(uncompressed_size as u64);
                            let decision = sink.report(&ProgressEvent {
                                phase,
                                file_path: path,
                                bytes_written: file_written,
                                total_size: expected_file_size.max(file_written),
                                is_completed: false,
                                files_completed,
                                total_files,
                                total_bytes_processed,
                                total_bytes,
                            });
                            if decision == ProgressDecision::Cancel {
                                cancel_token.cancel();
                                first_err = Some(EafError::Cancelled);
                                abort_flag.store(true, Ordering::Release);
                                window.notify_abort();
                                break 'consume;
                            }
                        }
                    }
                    PipelineResult::FileDone {
                        item_id,
                        path,
                        total_size,
                        content_hash,
                        ..
                    } => {
                        if let Some(&idx) = id_to_idx.get(&item_id) {
                            let item = &mut final_items[idx];
                            item.size = total_size as i64;
                            item.content_hash = Some(content_hash);
                        }
                        files_completed += 1;

                        if let Some(sink) = progress {
                            let decision = sink.report(&ProgressEvent {
                                phase,
                                file_path: path,
                                bytes_written: total_size,
                                total_size,
                                is_completed: true,
                                files_completed,
                                total_files,
                                total_bytes_processed,
                                total_bytes,
                            });
                            if decision == ProgressDecision::Cancel {
                                cancel_token.cancel();
                                first_err = Some(EafError::Cancelled);
                                abort_flag.store(true, Ordering::Release);
                                window.notify_abort();
                                break 'consume;
                            }
                        }
                    }
                }
            }
        }

        // Drop `res_rx` before scope exits so blocked workers immediately notice disconnection.
        drop(res_rx);
        abort_flag.store(true, Ordering::Release);
        window.notify_abort();
    });

    if let Some(err) = first_err {
        return Err(err);
    }
    if cancel_token.is_cancelled() {
        return Err(EafError::Cancelled);
    }
    Ok(())
}

fn compress_block(
    data: &[u8],
    level: CompressionLevel,
    zstd_compressor: Option<&mut zstd::bulk::Compressor<'_>>,
) -> EafResult<(Vec<u8>, u8)> {
    match level {
        CompressionLevel::Fast => Ok((lz4_flex::block::compress_prepend_size(data), 1)),
        _ => {
            let compressor = zstd_compressor
                .ok_or_else(|| EafError::Compression("Missing Zstd compressor".into()))?;
            let comp = compressor
                .compress(data)
                .map_err(|e| EafError::Compression(e.to_string()))?;
            Ok((comp, 0))
        }
    }
}

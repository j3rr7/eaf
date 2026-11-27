use crate::error::{EafError, EafResult};
use crate::format::{
    ALGO_LZ4, ALGO_RAW, ALGO_ZSTD, ArchiveItem, ChunkingConfig, ChunkingProfile, CompressionLevel,
    EafChunk, ItemChunkRef, MetadataLimits, format_hex_hash, parse_hex_hash, slice_compressed_size,
};
use crate::path_security::SymlinkPolicy;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::File;
use std::io::{BufWriter, Cursor, Read, Seek, SeekFrom, Write};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, RwLock, mpsc};

const WRITE_BUFFER_BYTES: usize = 4 * 1024 * 1024;
const MIN_CHUNKER_BUFFER_BYTES: usize = 8 * 1024 * 1024;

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
    /// FastCDC chunking sizes and small-file solid block packing configuration.
    pub chunking: ChunkingConfig,
    /// When `true`, calls `File::sync_all()` (and parent directory sync on Unix) before
    /// committing the replaced archive for power-loss durability. Defaults to `false` for
    /// maximum archiving throughput.
    pub durable: bool,
    /// When `true`, strips filesystem timestamps so archives depend solely on paths and contents.
    /// Note: item ordering, chunk order, and chunk index order are always deterministic.
    pub reproducible: bool,
    /// Number of worker threads in the bounded compression pool (`None` = all logical cores).
    pub worker_count: Option<usize>,
    /// Maximum number of chunks/blocks allowed in flight at once (`None` = auto based on workers).
    pub max_in_flight_jobs: Option<usize>,
    /// Resource limits enforced on metadata.
    pub metadata_limits: MetadataLimits,
}

impl Default for ArchiveOptions {
    fn default() -> Self {
        Self {
            compression_level: CompressionLevel::Normal,
            chunking: ChunkingConfig::from_profile(ChunkingProfile::Balanced),
            durable: false,
            reproducible: false,
            worker_count: None,
            max_in_flight_jobs: None,
            metadata_limits: MetadataLimits::default(),
        }
    }
}

impl ArchiveOptions {
    /// Creates options starting from a preset [`ChunkingProfile`].
    pub fn with_profile(mut self, profile: ChunkingProfile) -> Self {
        self.chunking = ChunkingConfig::from_profile(profile);
        self
    }

    /// Sets whether `sync_all()` durability flush is executed before committing archive replacement.
    pub fn durable(mut self, durable: bool) -> Self {
        self.durable = durable;
        self
    }

    pub fn effective_workers(&self) -> usize {
        self.worker_count
            .unwrap_or_else(|| {
                std::thread::available_parallelism()
                    .map(|n| n.get())
                    .unwrap_or(4)
            })
            .max(1)
    }

    pub fn effective_in_flight(&self) -> usize {
        let workers = self.effective_workers();
        self.max_in_flight_jobs
            .unwrap_or_else(|| (workers * 2).max(16))
            .max(4)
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
    /// When `true`, calls `sync_all()` on extracted files before committing. Defaults to `false`.
    pub durable: bool,
    /// Resource limits enforced during header, footer, and metadata decoding.
    pub metadata_limits: MetadataLimits,
}

impl Default for ExtractOptions {
    fn default() -> Self {
        Self {
            max_extraction_size: None,
            symlink_policy: SymlinkPolicy::SafeRelative,
            overwrite_existing_files: false,
            durable: false,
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

/// Zero-copy windowed FastCDC chunker backed by a single reusable >= 8 MiB buffer.
/// Matches whole-file `fastcdc::v2020::FastCDC` boundaries byte-for-byte while avoiding
/// per-chunk `memmove` overhead.
struct WindowedChunker<R: Read> {
    reader: R,
    buf: Vec<u8>,
    pos: usize,
    valid: usize,
    eof: bool,
    file_offset: u64,
    min_size: u32,
    avg_size: u32,
    max_size: u32,
}

impl<R: Read> WindowedChunker<R> {
    fn new(reader: R, min_size: u32, avg_size: u32, max_size: u32) -> Self {
        let cap = (max_size as usize * 2).max(MIN_CHUNKER_BUFFER_BYTES);
        Self {
            reader,
            buf: vec![0u8; cap],
            pos: 0,
            valid: 0,
            eof: false,
            file_offset: 0,
            min_size,
            avg_size,
            max_size,
        }
    }

    fn refill(&mut self) -> std::io::Result<()> {
        if self.eof || (self.valid - self.pos) >= self.max_size as usize {
            return Ok(());
        }
        let unread = self.valid - self.pos;
        if self.pos > 0 && unread > 0 {
            self.buf.copy_within(self.pos..self.valid, 0);
        }
        self.pos = 0;
        self.valid = unread;

        while self.valid < self.buf.len() {
            match self.reader.read(&mut self.buf[self.valid..]) {
                Ok(0) => {
                    self.eof = true;
                    break;
                }
                Ok(n) => self.valid += n,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }

    fn next_chunk(&mut self) -> std::io::Result<Option<(u64, Vec<u8>)>> {
        self.refill()?;
        if self.pos >= self.valid {
            return Ok(None);
        }
        let slice = &self.buf[self.pos..self.valid];
        let cut_len =
            fastcdc::v2020::FastCDC::new(slice, self.min_size, self.avg_size, self.max_size)
                .next()
                .map(|c| c.length)
                .unwrap_or(slice.len());
        let offset = self.file_offset;
        let data = slice[..cut_len].to_vec();
        self.pos += cut_len;
        self.file_offset += cut_len as u64;
        Ok(Some((offset, data)))
    }

    fn is_exhausted(&mut self) -> std::io::Result<bool> {
        if self.pos < self.valid {
            return Ok(false);
        }
        self.refill()?;
        Ok(self.pos >= self.valid)
    }
}

/// Window controller bounding `produced_seq - committed_seq <= max_in_flight` so the
/// consumer's deterministic reorder buffer never grows unboundedly.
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

struct SolidMember {
    item_id: i64,
    path: PathBuf,
    block_offset: u64,
    size: u64,
    content_hash: [u8; 32],
}

enum PipelineJob {
    EmptyFile {
        seq_id: u64,
        item_id: i64,
        path: PathBuf,
    },
    Inline {
        seq_id: u64,
        item_id: i64,
        path: PathBuf,
        data: Vec<u8>,
    },
    SingleChunkFile {
        seq_id: u64,
        item_id: i64,
        path: PathBuf,
        data: Vec<u8>,
    },
    Chunk {
        seq_id: u64,
        item_id: i64,
        path: PathBuf,
        file_pos: u64,
        data: Vec<u8>,
    },
    FileDone {
        seq_id: u64,
        item_id: i64,
        path: PathBuf,
        total_size: u64,
        content_hash: [u8; 32],
    },
    SolidBlock {
        seq_id: u64,
        data: Vec<u8>,
        members: Vec<SolidMember>,
    },
}

enum PipelineResult {
    EmptyFile {
        seq_id: u64,
        item_id: i64,
        path: PathBuf,
    },
    Inline {
        seq_id: u64,
        item_id: i64,
        path: PathBuf,
        uncompressed_size: u64,
        compressed: Vec<u8>,
        algorithm: u8,
        content_hash: [u8; 32],
    },
    SingleChunkFile {
        seq_id: u64,
        item_id: i64,
        path: PathBuf,
        uncompressed_size: u64,
        raw_hash: [u8; 32],
        /// `None` when pre-compression deduplication confirmed the chunk is already committed.
        compressed: Option<(Vec<u8>, u8)>,
    },
    Chunk {
        seq_id: u64,
        item_id: i64,
        path: PathBuf,
        file_pos: u64,
        uncompressed_size: u64,
        raw_hash: [u8; 32],
        compressed: Option<(Vec<u8>, u8)>,
    },
    FileDone {
        seq_id: u64,
        item_id: i64,
        path: PathBuf,
        total_size: u64,
        content_hash: [u8; 32],
    },
    SolidBlock {
        seq_id: u64,
        uncompressed_size: u64,
        raw_hash: [u8; 32],
        compressed: Option<(Vec<u8>, u8)>,
        members: Vec<SolidMember>,
    },
}

impl PipelineResult {
    fn seq_id(&self) -> u64 {
        match self {
            PipelineResult::EmptyFile { seq_id, .. }
            | PipelineResult::Inline { seq_id, .. }
            | PipelineResult::SingleChunkFile { seq_id, .. }
            | PipelineResult::Chunk { seq_id, .. }
            | PipelineResult::FileDone { seq_id, .. }
            | PipelineResult::SolidBlock { seq_id, .. } => *seq_id,
        }
    }
}

/// Runs the bounded, cancellable, deterministic producer/consumer chunking, solid-packing,
/// deduplication, and compression pipeline and writes deduplicated chunks via a 4 MiB buffer.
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
    options.chunking.validate()?;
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
    let chunking = options.chunking;

    // Pre-populate committed_hashes with preserved chunks so workers skip redundant compression.
    let mut initial_committed = HashSet::with_capacity(chunks_map.len());
    for hex in chunks_map.keys() {
        if let Ok(raw) = parse_hex_hash(hex) {
            initial_committed.insert(raw);
        }
    }
    let committed_hashes = Arc::new(RwLock::new(initial_committed));

    let window = Arc::new(BoundedWindow::new(max_in_flight as u64));
    let abort_flag = Arc::new(AtomicBool::new(false));

    let (job_tx, job_rx) = mpsc::sync_channel::<PipelineJob>(max_in_flight);
    let (res_tx, res_rx) = mpsc::sync_channel::<EafResult<PipelineResult>>(max_in_flight);
    let shared_job_rx = Arc::new(Mutex::new(job_rx));

    let mut write_offset = out_file.seek(SeekFrom::End(0))?;
    let mut buffered_out = BufWriter::with_capacity(WRITE_BUFFER_BYTES, out_file);
    let mut first_err: Option<EafError> = None;

    std::thread::scope(|scope| {
        // Producer: reads files in deterministic order, packs small files into solid blocks,
        // and runs the zero-copy windowed FastCDC chunker on larger files.
        {
            let window = Arc::clone(&window);
            let abort_flag = Arc::clone(&abort_flag);
            let res_tx = res_tx.clone();
            let job_tx = job_tx;

            scope.spawn(move || {
                let mut seq_id = 0u64;
                let mut solid_buf: Vec<u8> = Vec::new();
                let mut solid_members: Vec<SolidMember> = Vec::new();

                let probe_limit = if chunking.small_file_threshold > 0 {
                    chunking.small_file_threshold
                } else {
                    chunking.inline_threshold
                };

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

                    // Probe up to `probe_limit + 1` bytes to classify without metadata TOCTOU.
                    let probe_cap = (probe_limit as usize) + 1;
                    let mut initial = Vec::with_capacity(probe_cap.min(64 * 1024 + 1));
                    if let Err(e) = (&mut f).take(probe_cap as u64).read_to_end(&mut initial) {
                        abort_flag.store(true, Ordering::Release);
                        let _ = res_tx.send(Err(EafError::Io(e)));
                        break;
                    }

                    // 1. Empty file (0 bytes)
                    if initial.is_empty() {
                        if chunking.small_file_threshold == 0 && chunking.inline_threshold > 0 {
                            if !window.acquire(seq_id, &abort_flag, cancel_token) {
                                break;
                            }
                            let job = PipelineJob::Inline {
                                seq_id,
                                item_id: *item_id,
                                path: path.clone(),
                                data: initial,
                            };
                            seq_id += 1;
                            if job_tx.send(job).is_err() {
                                break;
                            }
                        } else {
                            if !window.acquire(seq_id, &abort_flag, cancel_token) {
                                break;
                            }
                            let job = PipelineJob::EmptyFile {
                                seq_id,
                                item_id: *item_id,
                                path: path.clone(),
                            };
                            seq_id += 1;
                            if job_tx.send(job).is_err() {
                                break;
                            }
                        }
                        continue;
                    }

                    // 2. Small file packed into shared solid block
                    if chunking.small_file_threshold > 0
                        && (initial.len() as u64) <= chunking.small_file_threshold
                    {
                        if !solid_buf.is_empty()
                            && solid_buf.len() + initial.len() > chunking.solid_block_target_size
                        {
                            if !window.acquire(seq_id, &abort_flag, cancel_token) {
                                break;
                            }
                            let block_data = std::mem::take(&mut solid_buf);
                            let members = std::mem::take(&mut solid_members);
                            let job = PipelineJob::SolidBlock {
                                seq_id,
                                data: block_data,
                                members,
                            };
                            seq_id += 1;
                            if job_tx.send(job).is_err() {
                                break;
                            }
                        }

                        let block_offset = solid_buf.len() as u64;
                        let content_hash = *blake3::hash(&initial).as_bytes();
                        let file_len = initial.len() as u64;
                        solid_buf.extend_from_slice(&initial);
                        solid_members.push(SolidMember {
                            item_id: *item_id,
                            path: path.clone(),
                            block_offset,
                            size: file_len,
                            content_hash,
                        });
                        continue;
                    }

                    // 3. Inline file (when solid packing is disabled and inline_threshold > 0)
                    if chunking.small_file_threshold == 0
                        && chunking.inline_threshold > 0
                        && (initial.len() as u64) <= chunking.inline_threshold
                    {
                        if !window.acquire(seq_id, &abort_flag, cancel_token) {
                            break;
                        }
                        let job = PipelineJob::Inline {
                            seq_id,
                            item_id: *item_id,
                            path: path.clone(),
                            data: initial,
                        };
                        seq_id += 1;
                        if job_tx.send(job).is_err() {
                            break;
                        }
                        continue;
                    }

                    // 4. Regular / large file -> zero-copy WindowedChunker
                    let chained = Cursor::new(initial).chain(f);
                    let mut chunker = WindowedChunker::new(
                        chained,
                        chunking.min_chunk_size,
                        chunking.avg_chunk_size,
                        chunking.max_chunk_size,
                    );

                    let first_chunk = match chunker.next_chunk() {
                        Ok(Some(c)) => c,
                        Ok(None) => continue,
                        Err(e) => {
                            abort_flag.store(true, Ordering::Release);
                            let _ = res_tx.send(Err(EafError::Io(e)));
                            break 'files;
                        }
                    };

                    let is_single = match chunker.is_exhausted() {
                        Ok(done) => done,
                        Err(e) => {
                            abort_flag.store(true, Ordering::Release);
                            let _ = res_tx.send(Err(EafError::Io(e)));
                            break 'files;
                        }
                    };

                    if is_single {
                        // Single-chunk file: skip producer hashing completely; worker hashes ONCE!
                        if !window.acquire(seq_id, &abort_flag, cancel_token) {
                            break 'files;
                        }
                        let job = PipelineJob::SingleChunkFile {
                            seq_id,
                            item_id: *item_id,
                            path: path.clone(),
                            data: first_chunk.1,
                        };
                        seq_id += 1;
                        if job_tx.send(job).is_err() {
                            break 'files;
                        }
                        continue;
                    }

                    // Multi-chunk file: compute whole-file BLAKE3 while streaming chunks
                    let mut whole_hasher = blake3::Hasher::new();
                    let (mut cur_offset, mut cur_data) = first_chunk;
                    let mut file_bytes;

                    loop {
                        if abort_flag.load(Ordering::Acquire) || cancel_token.is_cancelled() {
                            break 'files;
                        }
                        whole_hasher.update(&cur_data);
                        file_bytes = cur_offset.saturating_add(cur_data.len() as u64);

                        if !window.acquire(seq_id, &abort_flag, cancel_token) {
                            break 'files;
                        }
                        let job = PipelineJob::Chunk {
                            seq_id,
                            item_id: *item_id,
                            path: path.clone(),
                            file_pos: cur_offset,
                            data: cur_data,
                        };
                        seq_id += 1;
                        if job_tx.send(job).is_err() {
                            break 'files;
                        }

                        match chunker.next_chunk() {
                            Ok(Some((next_off, next_data))) => {
                                cur_offset = next_off;
                                cur_data = next_data;
                            }
                            Ok(None) => break,
                            Err(e) => {
                                abort_flag.store(true, Ordering::Release);
                                let _ = res_tx.send(Err(EafError::Io(e)));
                                break 'files;
                            }
                        }
                    }

                    if !window.acquire(seq_id, &abort_flag, cancel_token) {
                        break 'files;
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
                        break 'files;
                    }
                }

                // Flush remaining small files solid block if any
                if !solid_buf.is_empty()
                    && !abort_flag.load(Ordering::Acquire)
                    && !cancel_token.is_cancelled()
                    && window.acquire(seq_id, &abort_flag, cancel_token)
                {
                    let _ = job_tx.send(PipelineJob::SolidBlock {
                        seq_id,
                        data: solid_buf,
                        members: solid_members,
                    });
                }
            });
        }

        // Workers: full-core bounded hashing, pre-compression dedup check, and compression pool.
        for _ in 0..worker_count {
            let shared_job_rx = Arc::clone(&shared_job_rx);
            let committed_hashes = Arc::clone(&committed_hashes);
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
                        PipelineJob::EmptyFile {
                            seq_id,
                            item_id,
                            path,
                        } => Ok(PipelineResult::EmptyFile {
                            seq_id,
                            item_id,
                            path,
                        }),
                        PipelineJob::Inline {
                            seq_id,
                            item_id,
                            path,
                            data,
                        } => {
                            let content_hash = *blake3::hash(&data).as_bytes();
                            let uncompressed_size = data.len() as u64;
                            match compress_block_with_raw_bypass(
                                data,
                                compression_level,
                                zstd_compressor.as_mut(),
                            ) {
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
                        PipelineJob::SingleChunkFile {
                            seq_id,
                            item_id,
                            path,
                            data,
                        } => {
                            let uncompressed_size = data.len() as u64;
                            let raw_hash = *blake3::hash(&data).as_bytes();
                            let already = committed_hashes
                                .read()
                                .unwrap_or_else(|e| e.into_inner())
                                .contains(&raw_hash);
                            if already {
                                Ok(PipelineResult::SingleChunkFile {
                                    seq_id,
                                    item_id,
                                    path,
                                    uncompressed_size,
                                    raw_hash,
                                    compressed: None,
                                })
                            } else {
                                match compress_block_with_raw_bypass(
                                    data,
                                    compression_level,
                                    zstd_compressor.as_mut(),
                                ) {
                                    Ok(comp) => Ok(PipelineResult::SingleChunkFile {
                                        seq_id,
                                        item_id,
                                        path,
                                        uncompressed_size,
                                        raw_hash,
                                        compressed: Some(comp),
                                    }),
                                    Err(e) => Err(e),
                                }
                            }
                        }
                        PipelineJob::Chunk {
                            seq_id,
                            item_id,
                            path,
                            file_pos,
                            data,
                        } => {
                            let uncompressed_size = data.len() as u64;
                            let raw_hash = *blake3::hash(&data).as_bytes();
                            let already = committed_hashes
                                .read()
                                .unwrap_or_else(|e| e.into_inner())
                                .contains(&raw_hash);
                            if already {
                                Ok(PipelineResult::Chunk {
                                    seq_id,
                                    item_id,
                                    path,
                                    file_pos,
                                    uncompressed_size,
                                    raw_hash,
                                    compressed: None,
                                })
                            } else {
                                match compress_block_with_raw_bypass(
                                    data,
                                    compression_level,
                                    zstd_compressor.as_mut(),
                                ) {
                                    Ok(comp) => Ok(PipelineResult::Chunk {
                                        seq_id,
                                        item_id,
                                        path,
                                        file_pos,
                                        uncompressed_size,
                                        raw_hash,
                                        compressed: Some(comp),
                                    }),
                                    Err(e) => Err(e),
                                }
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
                        PipelineJob::SolidBlock {
                            seq_id,
                            data,
                            members,
                        } => {
                            let uncompressed_size = data.len() as u64;
                            let raw_hash = *blake3::hash(&data).as_bytes();
                            let already = committed_hashes
                                .read()
                                .unwrap_or_else(|e| e.into_inner())
                                .contains(&raw_hash);
                            if already {
                                Ok(PipelineResult::SolidBlock {
                                    seq_id,
                                    uncompressed_size,
                                    raw_hash,
                                    compressed: None,
                                    members,
                                })
                            } else {
                                match compress_block_with_raw_bypass(
                                    data,
                                    compression_level,
                                    zstd_compressor.as_mut(),
                                ) {
                                    Ok(comp) => Ok(PipelineResult::SolidBlock {
                                        seq_id,
                                        uncompressed_size,
                                        raw_hash,
                                        compressed: Some(comp),
                                        members,
                                    }),
                                    Err(e) => Err(e),
                                }
                            }
                        }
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

        // Drop our copy of `res_tx` so `res_rx` closes when all threads finish.
        drop(res_tx);

        // Consumer: deterministic reorder buffer + 4 MiB buffered sequential writer.
        let mut next_seq = 0u64;
        let mut reorder: BTreeMap<u64, PipelineResult> = BTreeMap::new();
        let mut files_completed = 0u64;
        let mut total_bytes_processed = 0u64;

        let commit_chunk = |raw_hash: [u8; 32],
                            uncompressed_size: u64,
                            compressed: Option<(Vec<u8>, u8)>,
                            chunks_map: &mut HashMap<String, EafChunk>,
                            buffered_out: &mut BufWriter<&mut File>,
                            write_offset: &mut u64|
         -> EafResult<(String, EafChunk)> {
            let hex = format_hex_hash(&raw_hash);
            if let Some(existing) = chunks_map.get(&hex) {
                return Ok((hex, existing.clone()));
            }
            let (bytes, algorithm) = compressed.ok_or_else(|| {
                EafError::Format("Missing compressed bytes for uncommitted chunk".into())
            })?;
            let comp_size = bytes.len() as u64;
            buffered_out.write_all(&bytes)?;
            let offset = *write_offset;
            *write_offset = write_offset
                .checked_add(comp_size)
                .ok_or_else(|| EafError::Format("Archive offset overflow".into()))?;
            let chunk = EafChunk {
                offset,
                compressed_size: comp_size,
                uncompressed_size,
                algorithm,
            };
            chunks_map.insert(hex.clone(), chunk.clone());
            committed_hashes
                .write()
                .unwrap_or_else(|e| e.into_inner())
                .insert(raw_hash);
            Ok((hex, chunk))
        };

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
                    PipelineResult::EmptyFile { item_id, path, .. } => {
                        if let Some(&idx) = id_to_idx.get(&item_id) {
                            let item = &mut final_items[idx];
                            item.size = 0;
                            item.compressed_size = 0;
                            item.content_hash = Some(*blake3::hash(&[]).as_bytes());
                            item.payload = None;
                            item.payload_algorithm = ALGO_RAW;
                            item.chunks.clear();
                        }
                        files_completed += 1;
                        if let Some(sink) = progress {
                            let decision = sink.report(&ProgressEvent {
                                phase,
                                file_path: path,
                                bytes_written: 0,
                                total_size: 0,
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
                    PipelineResult::SingleChunkFile {
                        item_id,
                        path,
                        uncompressed_size,
                        raw_hash,
                        compressed,
                        ..
                    } => {
                        let (hex, chunk) = match commit_chunk(
                            raw_hash,
                            uncompressed_size,
                            compressed,
                            chunks_map,
                            &mut buffered_out,
                            &mut write_offset,
                        ) {
                            Ok(v) => v,
                            Err(e) => {
                                first_err = Some(e);
                                abort_flag.store(true, Ordering::Release);
                                window.notify_abort();
                                break 'consume;
                            }
                        };

                        if let Some(&idx) = id_to_idx.get(&item_id) {
                            let item = &mut final_items[idx];
                            item.size = uncompressed_size as i64;
                            item.compressed_size = chunk.compressed_size as i64;
                            item.content_hash = Some(raw_hash);
                            item.payload = None;
                            item.chunks.push(ItemChunkRef {
                                hash: hex,
                                file_pos: 0,
                                block_offset: 0,
                                uncompressed_size,
                            });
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
                        raw_hash,
                        compressed,
                        ..
                    } => {
                        let (hex, chunk) = match commit_chunk(
                            raw_hash,
                            uncompressed_size,
                            compressed,
                            chunks_map,
                            &mut buffered_out,
                            &mut write_offset,
                        ) {
                            Ok(v) => v,
                            Err(e) => {
                                first_err = Some(e);
                                abort_flag.store(true, Ordering::Release);
                                window.notify_abort();
                                break 'consume;
                            }
                        };

                        if let Some(&idx) = id_to_idx.get(&item_id) {
                            let item = &mut final_items[idx];
                            item.chunks.push(ItemChunkRef {
                                hash: hex,
                                file_pos,
                                block_offset: 0,
                                uncompressed_size,
                            });
                            item.compressed_size += chunk.compressed_size as i64;
                        }

                        total_bytes_processed =
                            total_bytes_processed.saturating_add(uncompressed_size);

                        if let Some(sink) = progress {
                            let expected_file_size =
                                expected_sizes.get(&item_id).copied().unwrap_or(0);
                            let file_written = file_pos.saturating_add(uncompressed_size);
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
                    PipelineResult::SolidBlock {
                        uncompressed_size,
                        raw_hash,
                        compressed,
                        members,
                        ..
                    } => {
                        let (hex, chunk) = match commit_chunk(
                            raw_hash,
                            uncompressed_size,
                            compressed,
                            chunks_map,
                            &mut buffered_out,
                            &mut write_offset,
                        ) {
                            Ok(v) => v,
                            Err(e) => {
                                first_err = Some(e);
                                abort_flag.store(true, Ordering::Release);
                                window.notify_abort();
                                break 'consume;
                            }
                        };

                        for member in members {
                            if let Some(&idx) = id_to_idx.get(&member.item_id) {
                                let item = &mut final_items[idx];
                                item.size = member.size as i64;
                                item.compressed_size =
                                    slice_compressed_size(&chunk, member.size) as i64;
                                item.content_hash = Some(member.content_hash);
                                item.payload = None;
                                item.chunks.push(ItemChunkRef {
                                    hash: hex.clone(),
                                    file_pos: 0,
                                    block_offset: member.block_offset,
                                    uncompressed_size: member.size,
                                });
                            }
                            files_completed += 1;
                            total_bytes_processed =
                                total_bytes_processed.saturating_add(member.size);

                            if let Some(sink) = progress {
                                let decision = sink.report(&ProgressEvent {
                                    phase,
                                    file_path: member.path,
                                    bytes_written: member.size,
                                    total_size: member.size,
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
        }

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
    buffered_out.flush()?;
    Ok(())
}

/// Compresses `data` using `level`, automatically falling back to `ALGO_RAW` (uncompressed)
/// when compression does not reduce size (prevents expansion on incompressible data and skips
/// decompression CPU during extraction/verification).
fn compress_block_with_raw_bypass(
    data: Vec<u8>,
    level: CompressionLevel,
    zstd_compressor: Option<&mut zstd::bulk::Compressor<'_>>,
) -> EafResult<(Vec<u8>, u8)> {
    if data.is_empty() {
        return Ok((data, ALGO_RAW));
    }
    let (comp, algo) = match level {
        CompressionLevel::Fast => (lz4_flex::block::compress_prepend_size(&data), ALGO_LZ4),
        _ => {
            let compressor = zstd_compressor
                .ok_or_else(|| EafError::Compression("Missing Zstd compressor".into()))?;
            let comp = compressor
                .compress(&data)
                .map_err(|e| EafError::Compression(e.to_string()))?;
            (comp, ALGO_ZSTD)
        }
    };
    if comp.len() >= data.len() {
        Ok((data, ALGO_RAW))
    } else {
        Ok((comp, algo))
    }
}

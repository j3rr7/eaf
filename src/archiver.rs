use crate::error::{EafError, EafResult};
use crate::format::{
    ALGO_LZ4, ALGO_RAW, ALGO_ZSTD, ArchiveIndex, ArchiveItem, ChunkingConfig, ChunkingProfile,
    CompressionLevel, EafChunk, EafMetadata, HEADER_SIZE, ItemKind, MAX_CHUNK_SIZE,
    MAX_COMPRESSED_CHUNK_SIZE, MAX_INLINE_SIZE, MetadataLimits, parse_hex_hash,
    read_metadata_with_limits, write_metadata_with_limits,
};
use crate::path_security::{
    AtomicFile, StagingDir, SymlinkPolicy, is_reparse_or_symlink, set_dir_timestamps_nofollow,
    set_file_timestamps, validate_entry_name, validate_symlink_target,
};
use crate::pipeline::{
    ArchiveOptions, CancellationToken, ExtractOptions, ProgressDecision, ProgressEvent,
    ProgressPhase, ProgressSink, VerificationReport, run_compression_pipeline,
};
use crate::traversal::ScannedItem;
use log::{debug, info};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::{self, File};
use std::io::{BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Component, Path, PathBuf};

const COPY_WRITE_BUFFER_BYTES: usize = 4 * 1024 * 1024;

/// 1-entry cache of the most recently decoded & BLAKE3-verified chunk/solid block.
/// Eliminates redundant seeks, decompression, and hashing when extracting or verifying
/// multiple small files packed into the same shared solid block.
struct DecodedBlockCache {
    hash: [u8; 32],
    data: Vec<u8>,
}

/// The main pipeline coordinator responsible for creating archives, incrementally updating them,
/// adding items, verifying integrity, and safely extracting contents.
pub struct Archiver {
    archive_path: PathBuf,
    archive_options: ArchiveOptions,
    extract_options: ExtractOptions,
    cancel_token: CancellationToken,
    progress_sink: Option<ProgressSink>,
}

impl Archiver {
    /// Creates a new `Archiver` instance associated with an archive file path.
    pub fn new(archive_path: &Path) -> Self {
        Self {
            archive_path: archive_path.to_path_buf(),
            archive_options: ArchiveOptions::default(),
            extract_options: ExtractOptions::default(),
            cancel_token: CancellationToken::new(),
            progress_sink: None,
        }
    }

    /// Sets the compression level (`Fast` / `Normal` / `Hard` / `Ultra` / `Zstd(level)`).
    pub fn with_compression(mut self, level: CompressionLevel) -> Self {
        self.archive_options.compression_level = level;
        self
    }

    /// Manual Zstandard compression level override (`1..=22`).
    pub fn with_zstd_level(mut self, level: i32) -> Self {
        self.archive_options.compression_level = CompressionLevel::Zstd(level);
        self
    }

    /// Selects a preset [`ChunkingProfile`] (`Balanced`, `Dedup`, or `Archive`).
    pub fn with_profile(mut self, profile: ChunkingProfile) -> Self {
        self.archive_options.chunking = ChunkingConfig::from_profile(profile);
        self
    }

    /// Replaces the full [`ChunkingConfig`] with custom parameters.
    pub fn with_chunking(mut self, config: ChunkingConfig) -> Self {
        self.archive_options.chunking = config;
        self
    }

    /// Manual override for FastCDC `(min, avg, max)` chunk sizes in bytes.
    pub fn with_chunk_sizes(mut self, min: u32, avg: u32, max: u32) -> Self {
        self.archive_options.chunking.min_chunk_size = min;
        self.archive_options.chunking.avg_chunk_size = avg;
        self.archive_options.chunking.max_chunk_size = max;
        self
    }

    /// Manual override for the small-file solid-block threshold in bytes (`0` disables solid packing).
    pub fn with_small_file_threshold(mut self, bytes: u64) -> Self {
        self.archive_options.chunking.small_file_threshold = bytes;
        self
    }

    /// Manual override for the target uncompressed size of shared solid blocks in bytes.
    pub fn with_solid_block_size(mut self, bytes: usize) -> Self {
        self.archive_options.chunking.solid_block_target_size = bytes;
        self
    }

    /// Manual override for inline payload threshold (used when `small_file_threshold == 0`).
    pub fn with_inline_threshold(mut self, bytes: u64) -> Self {
        self.archive_options.chunking.inline_threshold = bytes;
        self
    }

    /// Opts into (`true`) or out of (`false`, default) `File::sync_all()` durability flushes
    /// before committing archive replacements and single-file extractions.
    pub fn with_durable(mut self, durable: bool) -> Self {
        self.archive_options.durable = durable;
        self.extract_options.durable = durable;
        self
    }

    /// Replaces the full [`ArchiveOptions`] configuration.
    pub fn with_archive_options(mut self, options: ArchiveOptions) -> Self {
        self.archive_options = options;
        self
    }

    /// Replaces the full [`ExtractOptions`] configuration.
    pub fn with_extract_options(mut self, options: ExtractOptions) -> Self {
        self.extract_options = options;
        self
    }

    /// Enables or disables timestamp-stripped reproducible archive output.
    pub fn with_reproducible(mut self, reproducible: bool) -> Self {
        self.archive_options.reproducible = reproducible;
        self
    }

    /// Configures the bounded worker count for the compression pipeline.
    pub fn with_worker_count(mut self, workers: usize) -> Self {
        self.archive_options.worker_count = Some(workers.max(1));
        self
    }

    /// Configures the maximum number of in-flight chunks/blocks in the compression pipeline.
    pub fn with_max_in_flight_jobs(mut self, jobs: usize) -> Self {
        self.archive_options.max_in_flight_jobs = Some(jobs.max(4));
        self
    }

    /// Attaches an observer progress callback function to listen to operation progress events.
    pub fn with_progress<F>(mut self, callback: F) -> Self
    where
        F: Fn(&ProgressEvent) + Send + Sync + 'static,
    {
        self.progress_sink = Some(ProgressSink::Observer(Box::new(callback)));
        self
    }

    /// Attaches a controllable progress callback that may return [`ProgressDecision::Cancel`].
    pub fn with_progress_control<F>(mut self, callback: F) -> Self
    where
        F: Fn(&ProgressEvent) -> ProgressDecision + Send + Sync + 'static,
    {
        self.progress_sink = Some(ProgressSink::Controller(Box::new(callback)));
        self
    }

    /// Attaches a shared [`CancellationToken`] to cooperatively cancel long-running operations.
    pub fn with_cancellation_token(mut self, token: CancellationToken) -> Self {
        self.cancel_token = token;
        self
    }

    /// Sets a maximum limit on the total cumulative bytes that can be extracted to prevent Zip Bomb/DoS attacks.
    pub fn with_max_extraction_size(mut self, limit: Option<u64>) -> Self {
        self.extract_options.max_extraction_size = limit;
        self
    }

    /// Configures the [`SymlinkPolicy`] applied during extraction.
    pub fn with_symlink_policy(mut self, policy: SymlinkPolicy) -> Self {
        self.extract_options.symlink_policy = policy;
        self
    }

    /// Configures whether extraction into an existing directory may replace pre-existing regular files.
    /// Pre-existing symlinks and reparse points are always rejected regardless of this setting.
    pub fn with_overwrite_existing(mut self, overwrite: bool) -> Self {
        self.extract_options.overwrite_existing_files = overwrite;
        self
    }

    /// Sets custom [`MetadataLimits`] for both reading and writing archive metadata.
    pub fn with_metadata_limits(mut self, limits: MetadataLimits) -> Self {
        self.archive_options.metadata_limits = limits.clone();
        self.extract_options.metadata_limits = limits;
        self
    }

    /// Archives a list of scanned items into the container deterministically and atomically.
    pub fn archive(&mut self, items: &[ScannedItem]) -> EafResult<()> {
        self.archive_options.chunking.validate()?;
        if self.cancel_token.is_cancelled() {
            return Err(EafError::Cancelled);
        }

        let mut normalized: Vec<(Vec<String>, &ScannedItem)> = Vec::with_capacity(items.len());
        for item in items {
            let comps = normalize_rel_components(&item.relative_path)?;
            normalized.push((comps, item));
        }
        normalized.sort_by(|a, b| a.0.cmp(&b.0));

        let mut path_to_id: HashMap<Vec<String>, i64> =
            HashMap::with_capacity(normalized.len() + 1);
        path_to_id.insert(Vec::new(), 0);

        let mut final_items = Vec::with_capacity(normalized.len());
        let mut file_tasks = Vec::new();

        for (item_id, (comps, scanned)) in (1i64..).zip(normalized) {
            if path_to_id.contains_key(&comps) {
                return Err(EafError::Format(format!(
                    "Duplicate relative path in input: '{}'",
                    comps.join("/")
                )));
            }
            let parent_comps = &comps[..comps.len() - 1];
            let parent_id = *path_to_id.get(parent_comps).unwrap_or(&0i64);
            path_to_id.insert(comps.clone(), item_id);

            let mut meta = scanned.metadata.clone();
            meta.id = Some(item_id);
            meta.parent_id = parent_id;
            meta.name = comps.last().cloned().unwrap_or_default();
            if self.archive_options.reproducible {
                clear_timestamps(&mut meta);
            }

            if meta.kind == ItemKind::File {
                file_tasks.push((item_id, scanned.full_path.clone()));
            } else {
                meta.size = 0;
                meta.compressed_size = 0;
                meta.content_hash = None;
                meta.payload = None;
                meta.chunks.clear();
            }

            final_items.push(meta);
        }

        let mut atomic = AtomicFile::create(&self.archive_path)?;
        atomic.file_mut().write_all(&[0u8; HEADER_SIZE as usize])?;

        let mut metadata = EafMetadata::default();
        run_compression_pipeline(
            &mut final_items,
            &mut metadata.chunks,
            &file_tasks,
            atomic.file_mut(),
            &self.archive_options,
            &self.cancel_token,
            self.progress_sink.as_ref(),
            ProgressPhase::Archiving,
        )?;

        metadata.items = final_items;
        write_metadata_with_limits(
            atomic.file_mut(),
            &metadata,
            &self.archive_options.metadata_limits,
        )?;
        atomic.commit(self.archive_options.durable)?;
        Ok(())
    }

    /// Performs a content-aware incremental update on the archive.
    ///
    /// Uses streaming BLAKE3 content digests (not just timestamps) to detect changes, including
    /// same-size edits with unchanged mtimes, kind changes, renames, and deletions. Unchanged
    /// chunks and fully live solid blocks are compacted via zero-decompression copy in
    /// deterministic order; partially dead solid blocks are cleanly repacked.
    pub fn update(&mut self, items: &[ScannedItem]) -> EafResult<()> {
        info!("Performing content-aware incremental update...");
        self.archive_options.chunking.validate()?;
        if self.cancel_token.is_cancelled() {
            return Err(EafError::Cancelled);
        }
        if !self.archive_path.exists() {
            return self.archive(items);
        }

        let mut old_file = File::open(&self.archive_path)?;
        let old_metadata =
            read_metadata_with_limits(&mut old_file, self.archive_options.metadata_limits.clone())?;
        let existing_by_path = index_existing_items_by_path(&old_metadata.items)?;

        let mut scanned_sorted: Vec<(Vec<String>, &ScannedItem)> = Vec::with_capacity(items.len());
        for item in items {
            let comps = normalize_rel_components(&item.relative_path)?;
            scanned_sorted.push((comps, item));
        }
        scanned_sorted.sort_by(|a, b| a.0.cmp(&b.0));

        let mut entries: BTreeMap<Vec<String>, MergedEntry> = BTreeMap::new();
        let mut live_bytes_per_chunk: HashMap<String, u64> = HashMap::new();
        let mut scanned_by_path: HashMap<Vec<String>, &ScannedItem> =
            HashMap::with_capacity(scanned_sorted.len());

        for (comps, scanned) in scanned_sorted {
            if self.cancel_token.is_cancelled() {
                return Err(EafError::Cancelled);
            }
            if entries.contains_key(&comps) {
                return Err(EafError::Format(format!(
                    "Duplicate relative path in update input: '{}'",
                    comps.join("/")
                )));
            }
            scanned_by_path.insert(comps.clone(), scanned);

            if let Some(existing) = existing_by_path.get(&comps)
                && existing.kind == scanned.metadata.kind
            {
                match scanned.metadata.kind {
                    ItemKind::File => {
                        let (disk_size, disk_hash) =
                            hash_file_streaming(&scanned.full_path, &self.cancel_token)?;
                        if existing.size as u64 == disk_size
                            && existing.content_hash == Some(disk_hash)
                        {
                            let mut preserved = existing.clone();
                            if self.archive_options.reproducible {
                                clear_timestamps(&mut preserved);
                            } else {
                                preserved.created_at = scanned.metadata.created_at;
                                preserved.modified_at = scanned.metadata.modified_at;
                                preserved.accessed_at = scanned.metadata.accessed_at;
                            }
                            if preserved.payload.is_none() {
                                for r in &preserved.chunks {
                                    *live_bytes_per_chunk.entry(r.hash.clone()).or_insert(0) +=
                                        r.uncompressed_size;
                                }
                            }
                            entries.insert(comps, MergedEntry::Preserved(preserved));
                            continue;
                        }
                    }
                    ItemKind::Folder => {
                        let mut preserved = existing.clone();
                        if self.archive_options.reproducible {
                            clear_timestamps(&mut preserved);
                        } else {
                            preserved.created_at = scanned.metadata.created_at;
                            preserved.modified_at = scanned.metadata.modified_at;
                            preserved.accessed_at = scanned.metadata.accessed_at;
                        }
                        entries.insert(comps, MergedEntry::Preserved(preserved));
                        continue;
                    }
                    ItemKind::Symlink => {
                        let mut meta = scanned.metadata.clone();
                        if self.archive_options.reproducible {
                            clear_timestamps(&mut meta);
                        }
                        entries.insert(comps, MergedEntry::Preserved(meta));
                        continue;
                    }
                }
            }

            entries.insert(comps, MergedEntry::Fresh(scanned.clone()));
        }

        // Repack preserved small files whose shared solid block lost members (avoids dead space).
        let mut to_repack = Vec::new();
        for (comps, entry) in &entries {
            if let MergedEntry::Preserved(item) = entry
                && item.kind == ItemKind::File
                && item.payload.is_none()
            {
                let has_dead_solid = item.chunks.iter().any(|r| {
                    if let Some(chunk) = old_metadata.chunks.get(&r.hash) {
                        let is_solid_slice =
                            r.block_offset > 0 || r.uncompressed_size < chunk.uncompressed_size;
                        if is_solid_slice {
                            let live = live_bytes_per_chunk.get(&r.hash).copied().unwrap_or(0);
                            return live < chunk.uncompressed_size;
                        }
                    }
                    false
                });
                if has_dead_solid {
                    to_repack.push(comps.clone());
                }
            }
        }
        for comps in to_repack {
            if let Some(&scanned) = scanned_by_path.get(&comps) {
                entries.insert(comps, MergedEntry::Fresh(scanned.clone()));
            }
        }

        self.rebuild_from_merged(old_file, &old_metadata, entries)
    }

    /// Adds new items or updates existing items in the archive (additive merge), preserving
    /// untouched entries and writing a deterministic, atomically replaced archive.
    pub fn add(&mut self, items: &[ScannedItem]) -> EafResult<()> {
        self.archive_options.chunking.validate()?;
        if self.cancel_token.is_cancelled() {
            return Err(EafError::Cancelled);
        }
        if !self.archive_path.exists() {
            return self.archive(items);
        }

        let mut old_file = File::open(&self.archive_path)?;
        let old_metadata =
            read_metadata_with_limits(&mut old_file, self.archive_options.metadata_limits.clone())?;
        let existing_by_path = index_existing_items_by_path(&old_metadata.items)?;

        let mut entries: BTreeMap<Vec<String>, MergedEntry> = existing_by_path
            .iter()
            .map(|(comps, item)| {
                let mut preserved = item.clone();
                if self.archive_options.reproducible {
                    clear_timestamps(&mut preserved);
                }
                (comps.clone(), MergedEntry::Preserved(preserved))
            })
            .collect();

        let mut scanned_sorted: Vec<(Vec<String>, &ScannedItem)> = Vec::with_capacity(items.len());
        for item in items {
            let comps = normalize_rel_components(&item.relative_path)?;
            scanned_sorted.push((comps, item));
        }
        scanned_sorted.sort_by(|a, b| a.0.cmp(&b.0));

        for (comps, scanned) in scanned_sorted {
            if self.cancel_token.is_cancelled() {
                return Err(EafError::Cancelled);
            }
            if let Some(existing) = existing_by_path.get(&comps) {
                if existing.kind == ItemKind::File && scanned.metadata.kind == ItemKind::File {
                    let (disk_size, disk_hash) =
                        hash_file_streaming(&scanned.full_path, &self.cancel_token)?;
                    if existing.size as u64 == disk_size && existing.content_hash == Some(disk_hash)
                    {
                        let mut preserved = existing.clone();
                        if self.archive_options.reproducible {
                            clear_timestamps(&mut preserved);
                        } else {
                            preserved.created_at = scanned.metadata.created_at;
                            preserved.modified_at = scanned.metadata.modified_at;
                            preserved.accessed_at = scanned.metadata.accessed_at;
                        }
                        entries.insert(comps, MergedEntry::Preserved(preserved));
                        continue;
                    }
                } else if existing.kind == ItemKind::Folder
                    && scanned.metadata.kind == ItemKind::Folder
                {
                    let mut preserved = existing.clone();
                    if self.archive_options.reproducible {
                        clear_timestamps(&mut preserved);
                    } else {
                        preserved.created_at = scanned.metadata.created_at;
                        preserved.modified_at = scanned.metadata.modified_at;
                        preserved.accessed_at = scanned.metadata.accessed_at;
                    }
                    entries.insert(comps, MergedEntry::Preserved(preserved));
                    continue;
                }
            }
            entries.insert(comps, MergedEntry::Fresh(scanned.clone()));
        }

        self.rebuild_from_merged(old_file, &old_metadata, entries)
    }

    fn rebuild_from_merged(
        &self,
        mut old_file: File,
        old_metadata: &EafMetadata,
        entries: BTreeMap<Vec<String>, MergedEntry>,
    ) -> EafResult<()> {
        let mut path_to_id: HashMap<Vec<String>, i64> = HashMap::with_capacity(entries.len() + 1);
        path_to_id.insert(Vec::new(), 0);

        let mut final_items = Vec::with_capacity(entries.len());
        let mut file_tasks = Vec::new();
        let mut preserved_chunk_order: Vec<String> = Vec::new();

        for (item_id, (comps, entry)) in (1i64..).zip(entries) {
            let parent_comps = &comps[..comps.len() - 1];
            let parent_id = *path_to_id.get(parent_comps).unwrap_or(&0i64);
            path_to_id.insert(comps.clone(), item_id);

            match entry {
                MergedEntry::Preserved(mut item) => {
                    item.id = Some(item_id);
                    item.parent_id = parent_id;
                    item.name = comps.last().cloned().unwrap_or_default();
                    if item.kind == ItemKind::File && item.payload.is_none() {
                        for chunk_ref in &item.chunks {
                            preserved_chunk_order.push(chunk_ref.hash.clone());
                        }
                    }
                    final_items.push(item);
                }
                MergedEntry::Fresh(scanned) => {
                    let mut meta = scanned.metadata;
                    meta.id = Some(item_id);
                    meta.parent_id = parent_id;
                    meta.name = comps.last().cloned().unwrap_or_default();
                    if self.archive_options.reproducible {
                        clear_timestamps(&mut meta);
                    }
                    if meta.kind == ItemKind::File {
                        file_tasks.push((item_id, scanned.full_path));
                    } else {
                        meta.size = 0;
                        meta.compressed_size = 0;
                        meta.content_hash = None;
                        meta.payload = None;
                        meta.chunks.clear();
                    }
                    final_items.push(meta);
                }
            }
        }

        let mut atomic = AtomicFile::create(&self.archive_path)?;
        atomic.file_mut().write_all(&[0u8; HEADER_SIZE as usize])?;
        let mut write_offset = HEADER_SIZE;

        let mut new_metadata = EafMetadata::default();
        let mut copy_buf = Vec::new();

        // Zero-decompression copy compaction for preserved chunks using a 4 MiB write buffer.
        {
            let mut buffered_copy =
                BufWriter::with_capacity(COPY_WRITE_BUFFER_BYTES, atomic.file_mut());
            for hash in preserved_chunk_order {
                if self.cancel_token.is_cancelled() {
                    return Err(EafError::Cancelled);
                }
                if new_metadata.chunks.contains_key(&hash) {
                    continue;
                }
                let old_chunk = old_metadata.chunks.get(&hash).ok_or_else(|| {
                    EafError::Format(format!("Preserved chunk {} missing from old archive", hash))
                })?;
                if old_chunk.compressed_size > MAX_COMPRESSED_CHUNK_SIZE {
                    return Err(EafError::LimitExceeded(
                        "Preserved chunk compressed size exceeds limit".into(),
                    ));
                }
                old_file.seek(SeekFrom::Start(old_chunk.offset))?;
                copy_buf.resize(old_chunk.compressed_size as usize, 0);
                old_file.read_exact(&mut copy_buf)?;

                buffered_copy.write_all(&copy_buf)?;
                let new_offset = write_offset;
                write_offset = write_offset
                    .checked_add(old_chunk.compressed_size)
                    .ok_or_else(|| EafError::Format("Compacted archive offset overflow".into()))?;

                new_metadata.chunks.insert(
                    hash,
                    EafChunk {
                        offset: new_offset,
                        compressed_size: old_chunk.compressed_size,
                        uncompressed_size: old_chunk.uncompressed_size,
                        algorithm: old_chunk.algorithm,
                    },
                );
            }
            buffered_copy.flush()?;
        }

        // Run bounded deterministic compression pipeline for fresh/modified files.
        run_compression_pipeline(
            &mut final_items,
            &mut new_metadata.chunks,
            &file_tasks,
            atomic.file_mut(),
            &self.archive_options,
            &self.cancel_token,
            self.progress_sink.as_ref(),
            ProgressPhase::Compacting,
        )?;

        new_metadata.items = final_items;
        write_metadata_with_limits(
            atomic.file_mut(),
            &new_metadata,
            &self.archive_options.metadata_limits,
        )?;

        // Explicitly close old_file BEFORE renaming on Windows so the target file isn't locked.
        drop(old_file);
        atomic.commit(self.archive_options.durable)?;
        Ok(())
    }

    /// Verifies the full cryptographic and structural integrity of the archive:
    /// header, footer digest, section digests, metadata invariants, every unique chunk/solid
    /// block's decompressed size and BLAKE3 hash, and every file's whole-file BLAKE3 content hash.
    pub fn verify(&self) -> EafResult<VerificationReport> {
        if self.cancel_token.is_cancelled() {
            return Err(EafError::Cancelled);
        }

        let mut file = File::open(&self.archive_path)?;
        let metadata =
            read_metadata_with_limits(&mut file, self.extract_options.metadata_limits.clone())?;

        let mut report = VerificationReport {
            items_verified: metadata.items.len(),
            ..VerificationReport::default()
        };

        let total_files = metadata
            .items
            .iter()
            .filter(|i| i.kind == ItemKind::File)
            .count() as u64;
        let total_bytes: u64 = metadata
            .items
            .iter()
            .filter(|i| i.kind == ItemKind::File)
            .map(|i| i.size as u64)
            .sum();

        // 1. Verify every unique chunk/solid block stored in the archive payload region.
        let mut compressed_buf = Vec::new();
        let mut sorted_chunks: Vec<(&String, &EafChunk)> = metadata.chunks.iter().collect();
        sorted_chunks.sort_by_key(|(_, c)| c.offset);

        for (hash_hex, chunk) in sorted_chunks {
            if self.cancel_token.is_cancelled() {
                return Err(EafError::Cancelled);
            }
            let expected_hash = parse_hex_hash(hash_hex)?;
            file.seek(SeekFrom::Start(chunk.offset))?;
            compressed_buf.resize(chunk.compressed_size as usize, 0);
            file.read_exact(&mut compressed_buf)?;

            let _decoded = decode_and_verify_chunk_bytes(
                &compressed_buf,
                chunk.algorithm,
                chunk.uncompressed_size,
                MAX_CHUNK_SIZE,
                Some(&expected_hash),
            )?;

            report.unique_chunks_verified += 1;
            report.total_compressed_bytes = report
                .total_compressed_bytes
                .saturating_add(chunk.compressed_size);
        }

        // 2. Verify every item and every file's whole-file BLAKE3 content hash (with 1-block cache).
        let mut block_cache: Option<DecodedBlockCache> = None;
        let mut files_completed = 0u64;
        let mut bytes_verified = 0u64;

        for item in &metadata.items {
            if self.cancel_token.is_cancelled() {
                return Err(EafError::Cancelled);
            }
            match item.kind {
                ItemKind::Folder => {
                    report.folders_verified += 1;
                }
                ItemKind::Symlink => {
                    report.symlinks_verified += 1;
                }
                ItemKind::File => {
                    let expected_content_hash = item
                        .content_hash
                        .ok_or_else(|| EafError::Format("File item missing content hash".into()))?;
                    let mut whole_hasher = blake3::Hasher::new();

                    if let Some(ref payload) = item.payload {
                        let decoded = decode_and_verify_chunk_bytes(
                            payload,
                            item.payload_algorithm,
                            item.size as u64,
                            MAX_INLINE_SIZE,
                            None,
                        )?;
                        whole_hasher.update(&decoded);
                        report.total_compressed_bytes = report
                            .total_compressed_bytes
                            .saturating_add(payload.len() as u64);
                    } else {
                        for chunk_ref in &item.chunks {
                            if self.cancel_token.is_cancelled() {
                                return Err(EafError::Cancelled);
                            }
                            let chunk = metadata.chunks.get(&chunk_ref.hash).ok_or_else(|| {
                                EafError::Format(format!(
                                    "Missing chunk {} during verify",
                                    chunk_ref.hash
                                ))
                            })?;
                            let expected_chunk_hash = parse_hex_hash(&chunk_ref.hash)?;
                            let slice = load_verified_slice(
                                &mut file,
                                chunk,
                                expected_chunk_hash,
                                chunk_ref.block_offset,
                                chunk_ref.uncompressed_size,
                                &mut compressed_buf,
                                &mut block_cache,
                            )?;
                            whole_hasher.update(slice);
                        }
                    }

                    if whole_hasher.finalize().as_bytes() != &expected_content_hash {
                        return Err(EafError::Integrity(format!(
                            "Whole-file BLAKE3 content hash mismatch for '{}'",
                            item.name
                        )));
                    }

                    report.files_verified += 1;
                    report.total_uncompressed_bytes = report
                        .total_uncompressed_bytes
                        .saturating_add(item.size as u64);
                    files_completed += 1;
                    bytes_verified = bytes_verified.saturating_add(item.size as u64);

                    if let Some(ref sink) = self.progress_sink {
                        let decision = sink.report(&ProgressEvent {
                            phase: ProgressPhase::Verifying,
                            file_path: PathBuf::from(&item.name),
                            bytes_written: item.size as u64,
                            total_size: item.size as u64,
                            is_completed: true,
                            files_completed,
                            total_files,
                            total_bytes_processed: bytes_verified,
                            total_bytes,
                        });
                        if decision == ProgressDecision::Cancel {
                            self.cancel_token.cancel();
                            return Err(EafError::Cancelled);
                        }
                    }
                }
            }
        }

        Ok(report)
    }

    /// Extracts all items from the archive safely using private staging, no-follow operations,
    /// BLAKE3 hash verification, solid-block caching, and atomic publication into `output_dir`.
    pub fn extract_all(&self, output_dir: &Path) -> EafResult<()> {
        info!("Extracting all items to {}", output_dir.display());
        if self.cancel_token.is_cancelled() {
            return Err(EafError::Cancelled);
        }

        let mut file = File::open(&self.archive_path)?;
        let metadata =
            read_metadata_with_limits(&mut file, self.extract_options.metadata_limits.clone())?;

        let mut id_to_item: HashMap<i64, &ArchiveItem> =
            HashMap::with_capacity(metadata.items.len());
        for item in &metadata.items {
            if let Some(id) = item.id {
                id_to_item.insert(id, item);
            }
        }

        let mut item_paths: Vec<(Vec<String>, &ArchiveItem)> =
            Vec::with_capacity(metadata.items.len());
        let mut symlink_paths: HashSet<Vec<String>> = HashSet::new();
        let mut folder_paths: HashSet<Vec<String>> = HashSet::new();
        let mut total_declared_bytes = 0u64;
        let mut total_files = 0u64;

        for item in &metadata.items {
            let comps = compute_item_components(item, &id_to_item)?;
            match item.kind {
                ItemKind::Symlink => {
                    if self.extract_options.symlink_policy == SymlinkPolicy::Reject {
                        return Err(EafError::UnsafePath(format!(
                            "Symlink '{}' blocked by SymlinkPolicy::Reject",
                            comps.join("/")
                        )));
                    }
                    symlink_paths.insert(comps.clone());
                }
                ItemKind::Folder => {
                    folder_paths.insert(comps.clone());
                }
                ItemKind::File => {
                    total_files += 1;
                    total_declared_bytes = total_declared_bytes
                        .checked_add(item.size as u64)
                        .ok_or_else(|| EafError::Format("Extraction size overflow".into()))?;
                    if let Some(limit) = self.extract_options.max_extraction_size
                        && total_declared_bytes > limit
                    {
                        return Err(EafError::LimitExceeded(
                            "Extraction size limit exceeded (potential Zip Bomb)".into(),
                        ));
                    }
                }
            }
            item_paths.push((comps, item));
        }

        // Pre-validate all symlink targets against chained-symlink traversal.
        if self.extract_options.symlink_policy == SymlinkPolicy::SafeRelative {
            for (comps, item) in &item_paths {
                if item.kind == ItemKind::Symlink {
                    let parent_refs: Vec<&str> = comps[..comps.len() - 1]
                        .iter()
                        .map(|s| s.as_str())
                        .collect();
                    let target = item
                        .symlink_target
                        .as_deref()
                        .ok_or_else(|| EafError::Format("Symlink missing target".into()))?;
                    let resolved = validate_symlink_target(&parent_refs, target)?;
                    for prefix_len in 1..resolved.len() {
                        if symlink_paths.contains(&resolved[..prefix_len]) {
                            return Err(EafError::UnsafePath(format!(
                                "Chained symlink target '{}' traverses another symlink",
                                target
                            )));
                        }
                    }
                }
            }
        }

        // Sort deterministically by (depth, path) so parents are always created before children.
        item_paths.sort_by(|a, b| a.0.len().cmp(&b.0.len()).then_with(|| a.0.cmp(&b.0)));

        let mut staging = StagingDir::create(output_dir)?;
        let mut created_folders: Vec<(PathBuf, &ArchiveItem)> = Vec::new();
        let mut symlinks_to_create: Vec<(Vec<String>, &ArchiveItem)> = Vec::new();
        let mut files_completed = 0u64;
        let mut total_extracted_bytes = 0u64;
        let mut compressed_buf = Vec::new();
        let mut block_cache: Option<DecodedBlockCache> = None;

        // Pass 1: create all directories first.
        for (comps, item) in &item_paths {
            if self.cancel_token.is_cancelled() {
                return Err(EafError::Cancelled);
            }
            if item.kind == ItemKind::Folder {
                let comp_refs: Vec<&str> = comps.iter().map(|s| s.as_str()).collect();
                debug!("Creating staged folder: {}", comps.join("/"));
                let staged_path = staging.create_dir(&comp_refs)?;
                created_folders.push((staged_path, item));
            } else if item.kind == ItemKind::Symlink {
                symlinks_to_create.push((comps.clone(), item));
            }
        }

        // Pass 2: create and verify all regular files inside the private staging directory.
        // Group extraction in chunk-offset order so files sharing a solid block hit `block_cache`!
        let mut file_indices: Vec<usize> = item_paths
            .iter()
            .enumerate()
            .filter_map(|(idx, (_, item))| (item.kind == ItemKind::File).then_some(idx))
            .collect();
        file_indices.sort_by_key(|&idx| {
            let item = item_paths[idx].1;
            item.chunks
                .first()
                .and_then(|r| {
                    metadata
                        .chunks
                        .get(&r.hash)
                        .map(|c| (c.offset, r.block_offset))
                })
                .unwrap_or((u64::MAX, 0))
        });

        for idx in file_indices {
            if self.cancel_token.is_cancelled() {
                return Err(EafError::Cancelled);
            }
            let (ref comps, item) = item_paths[idx];
            let comp_refs: Vec<&str> = comps.iter().map(|s| s.as_str()).collect();
            debug!("Extracting staged file: {}", comps.join("/"));

            let (out_file, staged_path) = staging.create_file(&comp_refs)?;
            let mut writer = BufWriter::new(out_file);

            let expected_content_hash = item
                .content_hash
                .ok_or_else(|| EafError::Format("File item missing content hash".into()))?;
            let mut whole_hasher = blake3::Hasher::new();

            if let Some(ref compressed_data) = item.payload {
                total_extracted_bytes = check_add_extraction_limit(
                    total_extracted_bytes,
                    item.size as u64,
                    self.extract_options.max_extraction_size,
                )?;
                let decoded = decode_and_verify_chunk_bytes(
                    compressed_data,
                    item.payload_algorithm,
                    item.size as u64,
                    MAX_INLINE_SIZE,
                    None,
                )?;
                whole_hasher.update(&decoded);
                writer.write_all(&decoded)?;
            } else {
                let mut file_bytes_written = 0u64;
                for chunk_ref in &item.chunks {
                    if self.cancel_token.is_cancelled() {
                        return Err(EafError::Cancelled);
                    }
                    let chunk = metadata.chunks.get(&chunk_ref.hash).ok_or_else(|| {
                        EafError::Format(format!(
                            "Chunk hash {} not found in metadata",
                            chunk_ref.hash
                        ))
                    })?;
                    let expected_chunk_hash = parse_hex_hash(&chunk_ref.hash)?;

                    total_extracted_bytes = check_add_extraction_limit(
                        total_extracted_bytes,
                        chunk_ref.uncompressed_size,
                        self.extract_options.max_extraction_size,
                    )?;

                    let slice = load_verified_slice(
                        &mut file,
                        chunk,
                        expected_chunk_hash,
                        chunk_ref.block_offset,
                        chunk_ref.uncompressed_size,
                        &mut compressed_buf,
                        &mut block_cache,
                    )?;
                    whole_hasher.update(slice);
                    writer.write_all(slice)?;

                    file_bytes_written += chunk_ref.uncompressed_size;
                    if let Some(ref sink) = self.progress_sink {
                        let decision = sink.report(&ProgressEvent {
                            phase: ProgressPhase::Extracting,
                            file_path: staged_path.clone(),
                            bytes_written: file_bytes_written,
                            total_size: item.size as u64,
                            is_completed: false,
                            files_completed,
                            total_files,
                            total_bytes_processed: total_extracted_bytes,
                            total_bytes: total_declared_bytes,
                        });
                        if decision == ProgressDecision::Cancel {
                            self.cancel_token.cancel();
                            return Err(EafError::Cancelled);
                        }
                    }
                }
            }

            if whole_hasher.finalize().as_bytes() != &expected_content_hash {
                return Err(EafError::Integrity(format!(
                    "Whole-file BLAKE3 content hash mismatch for '{}'",
                    comps.join("/")
                )));
            }

            writer.flush()?;
            let out_file = writer
                .into_inner()
                .map_err(|e| EafError::Io(e.into_error()))?;
            let _ = set_file_timestamps(&out_file, item.modified_at, item.accessed_at);
            drop(out_file);

            files_completed += 1;
            if let Some(ref sink) = self.progress_sink {
                let decision = sink.report(&ProgressEvent {
                    phase: ProgressPhase::Extracting,
                    file_path: staged_path,
                    bytes_written: item.size as u64,
                    total_size: item.size as u64,
                    is_completed: true,
                    files_completed,
                    total_files,
                    total_bytes_processed: total_extracted_bytes,
                    total_bytes: total_declared_bytes,
                });
                if decision == ProgressDecision::Cancel {
                    self.cancel_token.cancel();
                    return Err(EafError::Cancelled);
                }
            }
        }

        // Pass 3: create validated relative symlinks strictly AFTER all folders and files exist.
        if self.extract_options.symlink_policy == SymlinkPolicy::SafeRelative {
            for (comps, item) in symlinks_to_create {
                if self.cancel_token.is_cancelled() {
                    return Err(EafError::Cancelled);
                }
                let target = item
                    .symlink_target
                    .as_deref()
                    .ok_or_else(|| EafError::Format("Symlink missing target".into()))?;
                let comp_refs: Vec<&str> = comps.iter().map(|s| s.as_str()).collect();
                let resolved = validate_symlink_target(&comp_refs[..comp_refs.len() - 1], target)?;
                let target_is_dir = folder_paths.contains(&resolved);
                staging.create_symlink(&comp_refs, target, target_is_dir)?;
            }
        }

        // Pass 4: restore folder timestamps deepest-first so child creation doesn't clobber parent mtimes.
        for (folder_path, item) in created_folders.into_iter().rev() {
            let _ = set_dir_timestamps_nofollow(&folder_path, item.modified_at, item.accessed_at);
        }

        // Pass 5: atomically publish staged tree into output_dir.
        staging.publish(self.extract_options.overwrite_existing_files)?;
        Ok(())
    }

    /// Extracts a single file by its ID to `output_dir` using the seekable chunk index,
    /// BLAKE3 integrity verification, and atomic file publication.
    pub fn extract_single(&self, item_id: i64, output_dir: &Path) -> EafResult<()> {
        if self.cancel_token.is_cancelled() {
            return Err(EafError::Cancelled);
        }

        let mut file = File::open(&self.archive_path)?;
        let index = ArchiveIndex::open(&mut file, self.extract_options.metadata_limits.clone())?;
        let item = index
            .find_item_by_id(&mut file, item_id)?
            .ok_or_else(|| EafError::Other(format!("Item ID {} not found", item_id)))?;

        if item.kind != ItemKind::File {
            return Err(EafError::Other(
                "Only files can be extracted individually".into(),
            ));
        }
        validate_entry_name(&item.name)?;

        if let Some(limit) = self.extract_options.max_extraction_size
            && item.size as u64 > limit
        {
            return Err(EafError::LimitExceeded(
                "Extraction size limit exceeded (potential Zip Bomb)".into(),
            ));
        }

        if !output_dir.exists() {
            fs::create_dir_all(output_dir)?;
        }
        let out_meta = fs::symlink_metadata(output_dir)?;
        if is_reparse_or_symlink(&out_meta) || !out_meta.is_dir() {
            return Err(EafError::UnsafePath(format!(
                "Extraction directory '{}' is a symlink or not a directory",
                output_dir.display()
            )));
        }

        let target_path = output_dir.join(&item.name);
        if let Ok(existing) = fs::symlink_metadata(&target_path) {
            if is_reparse_or_symlink(&existing) {
                return Err(EafError::UnsafePath(format!(
                    "Refusing to overwrite symlink or reparse point '{}'",
                    target_path.display()
                )));
            }
            if !self.extract_options.overwrite_existing_files {
                return Err(EafError::UnsafePath(format!(
                    "Destination file '{}' already exists",
                    target_path.display()
                )));
            }
        }

        info!("Extracting single file: {}", target_path.display());
        let mut atomic = AtomicFile::create(&target_path)?;
        {
            let mut writer = BufWriter::new(atomic.file_mut());
            self.stream_verified_item_data(
                &index,
                &item,
                &mut file,
                &mut writer,
                Some(target_path.clone()),
            )?;
            writer.flush()?;
        }
        let _ = set_file_timestamps(atomic.file(), item.modified_at, item.accessed_at);
        atomic.commit(self.extract_options.durable)?;
        Ok(())
    }

    /// Extracts a single file's contents by its ID directly to a writer using the seekable
    /// chunk index, enforcing `max_extraction_size` and verifying BLAKE3 hashes.
    pub fn extract_single_to_writer<W: Write>(&self, item_id: i64, mut writer: W) -> EafResult<()> {
        if self.cancel_token.is_cancelled() {
            return Err(EafError::Cancelled);
        }

        let mut file = File::open(&self.archive_path)?;
        let index = ArchiveIndex::open(&mut file, self.extract_options.metadata_limits.clone())?;
        let item = index
            .find_item_by_id(&mut file, item_id)?
            .ok_or_else(|| EafError::Other(format!("Item ID {} not found", item_id)))?;

        if item.kind != ItemKind::File {
            return Err(EafError::Other(
                "Only files can be extracted individually".into(),
            ));
        }

        self.stream_verified_item_data(&index, &item, &mut file, &mut writer, None)
    }

    fn stream_verified_item_data<W: Write>(
        &self,
        index: &ArchiveIndex,
        item: &ArchiveItem,
        archive_file: &mut File,
        writer: &mut W,
        report_path: Option<PathBuf>,
    ) -> EafResult<()> {
        let total_size = item.size as u64;
        if let Some(limit) = self.extract_options.max_extraction_size
            && total_size > limit
        {
            return Err(EafError::LimitExceeded(
                "Extraction size limit exceeded (potential Zip Bomb)".into(),
            ));
        }

        let expected_content_hash = item
            .content_hash
            .ok_or_else(|| EafError::Format("File item missing content hash".into()))?;
        let mut whole_hasher = blake3::Hasher::new();

        if let Some(ref compressed_data) = item.payload {
            let decoded = decode_and_verify_chunk_bytes(
                compressed_data,
                item.payload_algorithm,
                total_size,
                MAX_INLINE_SIZE,
                None,
            )?;
            whole_hasher.update(&decoded);
            if whole_hasher.finalize().as_bytes() != &expected_content_hash {
                return Err(EafError::Integrity(format!(
                    "Inline file BLAKE3 content hash mismatch for '{}'",
                    item.name
                )));
            }
            writer.write_all(&decoded)?;

            if let Some(ref sink) = self.progress_sink {
                let decision = sink.report(&ProgressEvent {
                    phase: ProgressPhase::Extracting,
                    file_path: report_path.unwrap_or_default(),
                    bytes_written: total_size,
                    total_size,
                    is_completed: true,
                    files_completed: 1,
                    total_files: 1,
                    total_bytes_processed: total_size,
                    total_bytes: total_size,
                });
                if decision == ProgressDecision::Cancel {
                    self.cancel_token.cancel();
                    return Err(EafError::Cancelled);
                }
            }
            return Ok(());
        }

        let mut bytes_written = 0u64;
        let mut expected_pos = 0u64;
        let mut compressed_buf = Vec::new();
        let mut block_cache: Option<DecodedBlockCache> = None;

        for chunk_ref in &item.chunks {
            if self.cancel_token.is_cancelled() {
                return Err(EafError::Cancelled);
            }
            if chunk_ref.file_pos != expected_pos {
                return Err(EafError::Format("Invalid chunk sequence".into()));
            }
            let expected_chunk_hash = parse_hex_hash(&chunk_ref.hash)?;
            let chunk = index
                .lookup_chunk(archive_file, &expected_chunk_hash)?
                .ok_or_else(|| {
                    EafError::Format(format!(
                        "Chunk hash {} not found in chunk index",
                        chunk_ref.hash
                    ))
                })?;

            bytes_written = check_add_extraction_limit(
                bytes_written,
                chunk_ref.uncompressed_size,
                self.extract_options.max_extraction_size,
            )?;

            let slice = load_verified_slice(
                archive_file,
                &chunk,
                expected_chunk_hash,
                chunk_ref.block_offset,
                chunk_ref.uncompressed_size,
                &mut compressed_buf,
                &mut block_cache,
            )?;
            whole_hasher.update(slice);
            writer.write_all(slice)?;

            expected_pos = bytes_written;

            if let Some(ref sink) = self.progress_sink {
                let decision = sink.report(&ProgressEvent {
                    phase: ProgressPhase::Extracting,
                    file_path: report_path.clone().unwrap_or_default(),
                    bytes_written,
                    total_size,
                    is_completed: bytes_written >= total_size,
                    files_completed: u64::from(bytes_written >= total_size),
                    total_files: 1,
                    total_bytes_processed: bytes_written,
                    total_bytes: total_size,
                });
                if decision == ProgressDecision::Cancel {
                    self.cancel_token.cancel();
                    return Err(EafError::Cancelled);
                }
            }
        }

        if bytes_written != total_size {
            return Err(EafError::Format(
                "Extracted chunk bytes do not match declared file size".into(),
            ));
        }
        if whole_hasher.finalize().as_bytes() != &expected_content_hash {
            return Err(EafError::Integrity(format!(
                "Whole-file BLAKE3 content hash mismatch for '{}'",
                item.name
            )));
        }

        Ok(())
    }
}

enum MergedEntry {
    Preserved(ArchiveItem),
    Fresh(ScannedItem),
}

fn clear_timestamps(item: &mut ArchiveItem) {
    item.created_at = None;
    item.modified_at = None;
    item.accessed_at = None;
}

fn normalize_rel_components(path: &Path) -> EafResult<Vec<String>> {
    let mut comps = Vec::new();
    for c in path.components() {
        match c {
            Component::Normal(os) => {
                let s = os
                    .to_str()
                    .ok_or_else(|| EafError::InvalidPath(path.to_path_buf()))?;
                validate_entry_name(s)?;
                comps.push(s.to_string());
            }
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(EafError::UnsafePath(format!(
                    "Non-relative or traversal component in '{}'",
                    path.display()
                )));
            }
        }
    }
    if comps.is_empty() {
        return Err(EafError::InvalidPath(path.to_path_buf()));
    }
    Ok(comps)
}

fn compute_item_components(
    item: &ArchiveItem,
    id_to_item: &HashMap<i64, &ArchiveItem>,
) -> EafResult<Vec<String>> {
    let mut components = vec![item.name.clone()];
    let mut current_parent = item.parent_id;
    let mut visited = HashSet::new();
    if let Some(id) = item.id {
        visited.insert(id);
    }

    while current_parent != 0 {
        if !visited.insert(current_parent) {
            return Err(EafError::Format("Cyclic item parent graph".into()));
        }
        let parent = id_to_item
            .get(&current_parent)
            .ok_or_else(|| EafError::Format(format!("Parent ID {} not found", current_parent)))?;
        components.push(parent.name.clone());
        current_parent = parent.parent_id;
    }

    components.reverse();
    for c in &components {
        validate_entry_name(c)?;
    }
    Ok(components)
}

fn index_existing_items_by_path(
    items: &[ArchiveItem],
) -> EafResult<BTreeMap<Vec<String>, ArchiveItem>> {
    let mut id_to_item = HashMap::with_capacity(items.len());
    for item in items {
        let id = item
            .id
            .ok_or_else(|| EafError::Format("Item lacks an ID".into()))?;
        id_to_item.insert(id, item);
    }
    let mut out = BTreeMap::new();
    for item in items {
        let comps = compute_item_components(item, &id_to_item)?;
        out.insert(comps, item.clone());
    }
    Ok(out)
}

fn hash_file_streaming(path: &Path, cancel: &CancellationToken) -> EafResult<(u64, [u8; 32])> {
    let mut f = File::open(path)?;
    let mut hasher = blake3::Hasher::new();
    let mut buf = [0u8; 64 * 1024];
    let mut total = 0u64;
    loop {
        if cancel.is_cancelled() {
            return Err(EafError::Cancelled);
        }
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        total = total
            .checked_add(n as u64)
            .ok_or_else(|| EafError::Format("File size overflow".into()))?;
    }
    Ok((total, *hasher.finalize().as_bytes()))
}

fn check_add_extraction_limit(current: u64, add: u64, limit: Option<u64>) -> EafResult<u64> {
    let next = current
        .checked_add(add)
        .ok_or_else(|| EafError::Format("Extraction size overflow".into()))?;
    if let Some(max) = limit
        && next > max
    {
        return Err(EafError::LimitExceeded(
            "Extraction size limit exceeded (potential Zip Bomb)".into(),
        ));
    }
    Ok(next)
}

fn load_verified_slice<'a>(
    file: &mut File,
    chunk: &EafChunk,
    expected_hash: [u8; 32],
    block_offset: u64,
    slice_len: u64,
    compressed_buf: &mut Vec<u8>,
    cache: &'a mut Option<DecodedBlockCache>,
) -> EafResult<&'a [u8]> {
    let hit = cache.as_ref().is_some_and(|c| c.hash == expected_hash);
    if !hit {
        file.seek(SeekFrom::Start(chunk.offset))?;
        compressed_buf.resize(chunk.compressed_size as usize, 0);
        file.read_exact(compressed_buf)?;

        let decoded = decode_and_verify_chunk_bytes(
            compressed_buf,
            chunk.algorithm,
            chunk.uncompressed_size,
            MAX_CHUNK_SIZE,
            Some(&expected_hash),
        )?;
        *cache = Some(DecodedBlockCache {
            hash: expected_hash,
            data: decoded,
        });
    }

    let data = &cache.as_ref().expect("cache populated").data;
    let start = usize::try_from(block_offset)
        .map_err(|_| EafError::Format("Chunk slice offset overflow".into()))?;
    let len = usize::try_from(slice_len)
        .map_err(|_| EafError::Format("Chunk slice length overflow".into()))?;
    let end = start
        .checked_add(len)
        .ok_or_else(|| EafError::Format("Chunk slice end overflow".into()))?;
    data.get(start..end)
        .ok_or_else(|| EafError::Format("Chunk slice extends past decoded block".into()))
}

/// Decodes a compressed or raw block, strictly enforcing compressed and uncompressed size bounds,
/// exact decoded size, and optional BLAKE3 chunk hash verification.
pub(crate) fn decode_and_verify_chunk_bytes(
    compressed: &[u8],
    algorithm: u8,
    expected_size: u64,
    max_uncompressed_size: u64,
    expected_chunk_hash: Option<&[u8; 32]>,
) -> EafResult<Vec<u8>> {
    if compressed.len() as u64 > MAX_COMPRESSED_CHUNK_SIZE {
        return Err(EafError::LimitExceeded(
            "Compressed block exceeds maximum allowed size".into(),
        ));
    }
    if expected_size > max_uncompressed_size {
        return Err(EafError::LimitExceeded(format!(
            "Declared decoded size {} exceeds block limit {}",
            expected_size, max_uncompressed_size
        )));
    }
    let expected = usize::try_from(expected_size)
        .map_err(|_| EafError::LimitExceeded("Decoded size exceeds addressable memory".into()))?;

    let uncompressed = match algorithm {
        ALGO_RAW => {
            if compressed.len() != expected {
                return Err(EafError::Format("Raw block size mismatch".into()));
            }
            compressed.to_vec()
        }
        ALGO_LZ4 => {
            let prefix: [u8; 4] = compressed
                .get(..4)
                .ok_or_else(|| EafError::Format("Missing LZ4 size prefix".into()))?
                .try_into()
                .map_err(|_| EafError::Format("Invalid LZ4 size prefix".into()))?;
            if u32::from_le_bytes(prefix) as u64 != expected_size {
                return Err(EafError::Format("LZ4 decoded size mismatch".into()));
            }
            lz4_flex::block::decompress(&compressed[4..], expected)
                .map_err(|e| EafError::Compression(e.to_string()))?
        }
        ALGO_ZSTD => {
            let decoder = zstd::stream::read::Decoder::new(compressed)
                .map_err(|e| EafError::Compression(e.to_string()))?;
            let mut data = Vec::with_capacity(expected);
            decoder
                .take(expected_size + 1)
                .read_to_end(&mut data)
                .map_err(|e| EafError::Compression(e.to_string()))?;
            data
        }
        _ => return Err(EafError::Format("Invalid compression algorithm".into())),
    };

    if uncompressed.len() != expected {
        return Err(EafError::Format("Decoded size mismatch".into()));
    }

    if let Some(expected_hash) = expected_chunk_hash {
        let actual_hash = blake3::hash(&uncompressed);
        if actual_hash.as_bytes() != expected_hash {
            return Err(EafError::Integrity("Chunk BLAKE3 hash mismatch".into()));
        }
    }

    Ok(uncompressed)
}

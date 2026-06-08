use crate::{
    ArchiveItem, CompressionLevel, EafChunk, EafBlock, EafError, EafMetadata, EafResult, ItemChunkRef,
    ItemKind, ProgressCallback, ProgressEvent, read_metadata_from_file, traversal::ScannedItem,
    write_metadata_to_file, EafMetrics,
};
use log::{debug, info};
use rayon::prelude::*;
use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::{BufWriter, Read, Seek, Write};
use std::path::{Path, PathBuf};
use std::sync::mpsc;

struct RawChunk {
    item_id: i64,
    file_pos: u64,
    hash: [u8; 32],
    data: Vec<u8>,
}

struct BlockCache {
    block_index: u32,
    data: Vec<u8>,
}

fn compress_block(data: &[u8], level: CompressionLevel) -> EafResult<(Vec<u8>, u8)> {
    match level {
        CompressionLevel::Fast => {
            let comp = lz4_flex::block::compress_prepend_size(data);
            Ok((comp, 1))
        }
        level => {
            let mut compressor = zstd::bulk::Compressor::new(level.to_zstd_level())
                .map_err(|e| EafError::Compression(e.to_string()))?;
            let comp = compressor
                .compress(data)
                .map_err(|e| EafError::Compression(e.to_string()))?;
            Ok((comp, 0))
        }
    }
}

fn decompress_block(compressed: &[u8], algorithm: u8) -> EafResult<Vec<u8>> {
    if algorithm == 1 {
        lz4_flex::block::decompress_size_prepended(compressed)
            .map_err(|e| EafError::Compression(e.to_string()))
    } else {
        let mut decompressed = Vec::new();
        zstd::stream::copy_decode(compressed, &mut decompressed)
            .map_err(|e| EafError::Compression(e.to_string()))?;
        Ok(decompressed)
    }
}

/// The main pipeline coordinator responsible for creating archives, incrementally updating them,
/// adding items, and safely extracting contents.
pub struct Archiver {
    archive_path: PathBuf,
    compression_level: CompressionLevel,
    progress_callback: Option<ProgressCallback>,
    max_extraction_size: Option<u64>,
    pub metrics: std::sync::Mutex<crate::EafMetrics>,
}

impl Archiver {
    /// Creates a new `Archiver` instance associated with an archive file path.
    pub fn new(archive_path: &Path) -> Self {
        Self {
            archive_path: archive_path.to_path_buf(),
            compression_level: CompressionLevel::Normal,
            progress_callback: None,
            max_extraction_size: None,
            metrics: std::sync::Mutex::new(crate::EafMetrics::default()),
        }
    }

    /// Sets the compression level (Fast/Normal/Hard) used when writing file payloads.
    pub fn with_compression(mut self, level: CompressionLevel) -> Self {
        self.compression_level = level;
        self
    }

    /// Attaches a progress callback function to listen to archiving and extraction progress events.
    pub fn with_progress<F>(mut self, callback: F) -> Self
    where
        F: Fn(&ProgressEvent) + Send + Sync + 'static,
    {
        self.progress_callback = Some(Box::new(callback));
        self
    }

    /// Sets a maximum limit on the total cumulative bytes that can be extracted to prevent Zip Bomb/DoS attacks.
    pub fn with_max_extraction_size(mut self, limit: Option<u64>) -> Self {
        self.max_extraction_size = limit;
        self
    }

    /// Archives a list of scanned items into the container. This performs a complete clean archive.
    pub fn archive(&mut self, items: &[ScannedItem]) -> EafResult<()> {
        *self.metrics.lock().unwrap() = EafMetrics::default();
        let mut path_to_id = HashMap::new();
        path_to_id.insert(PathBuf::new(), 0i64);

        // Sort items by relative path to ensure parents are inserted before children
        let mut sorted_items = items.to_vec();
        sorted_items.sort_by(|a, b| a.relative_path.cmp(&b.relative_path));

        let mut final_items = Vec::new();
        let mut file_tasks = Vec::new();
        let mut next_id = 1i64;

        for item in &sorted_items {
            let parent_path = item.relative_path.parent().unwrap_or(Path::new(""));
            let parent_id = *path_to_id.get(parent_path).unwrap_or(&0i64);

            let item_id = next_id;
            next_id += 1;
            path_to_id.insert(item.relative_path.clone(), item_id);

            let mut meta = item.metadata.clone();
            meta.id = Some(item_id);
            meta.parent_id = parent_id;

            if meta.kind == ItemKind::File {
                file_tasks.push((item_id, item.full_path.clone()));
            }

            final_items.push(meta);
        }

        let temp_path = self.archive_path.with_extension("eaf.tmp");
        let mut file = File::create(&temp_path)?;
        // Write dummy header (20 bytes)
        file.write_all(&[0u8; 20])?;

        let mut metadata = EafMetadata::default();
        self.process_and_write(
            &mut final_items,
            &mut metadata.chunks,
            &mut metadata.blocks,
            &mut metadata.dictionaries,
            file_tasks,
            &mut file,
        )?;

        metadata.items = final_items;

        write_metadata_to_file(&mut file, &metadata)?;
        drop(file);

        std::fs::rename(&temp_path, &self.archive_path)?;
        Ok(())
    }

    /// Performs an incremental update on the archive. It scans existing metadata,
    /// identifies files that are new, modified (based on modification timestamps), or deleted,
    /// executes deletions, updates modified metadata, inserts new items, and cleans up orphaned chunks.
    pub fn update(&mut self, items: &[ScannedItem]) -> EafResult<()> {
        *self.metrics.lock().unwrap() = EafMetrics::default();
        info!("Performing incremental update...");
        if !self.archive_path.exists() {
            return self.archive(items);
        }

        let mut old_file = File::open(&self.archive_path)?;
        let old_metadata = read_metadata_from_file(&mut old_file)?;

        let mut id_to_item = HashMap::new();
        for item in &old_metadata.items {
            let id = item
                .id
                .ok_or_else(|| EafError::Other("Item lacks an ID".into()))?;
            id_to_item.insert(id, item.clone());
        }

        let mut existing_path_to_item = HashMap::new();
        for item in &old_metadata.items {
            let id = item
                .id
                .ok_or_else(|| EafError::Other("Item lacks an ID".into()))?;
            let path = self.compute_relative_path(id, &id_to_item);
            existing_path_to_item.insert(path, item.clone());
        }

        let mut preserved_items = Vec::new();
        let mut new_items = Vec::new();
        let mut modified_tasks = Vec::new();
        let mut deleted_ids = HashSet::new();
        let mut modified_ids = HashSet::new();

        let scanned_paths: HashSet<_> = items.iter().map(|it| it.relative_path.clone()).collect();

        // Detect deleted
        for (path, item) in &existing_path_to_item {
            if !scanned_paths.contains(path) {
                let id = item
                    .id
                    .ok_or_else(|| EafError::Other("Item lacks an ID".into()))?;
                deleted_ids.insert(id);
            }
        }

        // Detect new and modified
        for scanned in items {
            if let Some(existing) = existing_path_to_item.get(&scanned.relative_path) {
                if scanned.metadata.kind == ItemKind::File
                    && scanned.metadata.modified_at != existing.modified_at
                {
                    let id = existing
                        .id
                        .ok_or_else(|| EafError::Other("Existing item lacks an ID".into()))?;
                    modified_ids.insert(id);
                    modified_tasks.push((id, scanned.clone()));
                } else {
                    preserved_items.push(existing.clone());
                }
            } else {
                new_items.push(scanned.clone());
            }
        }

        info!(
            "Update summary: {} new, {} modified, {} deleted",
            new_items.len(),
            modified_tasks.len(),
            deleted_ids.len()
        );

        let temp_path = self.archive_path.with_extension("eaf.tmp");
        let mut new_file = File::create(&temp_path)?;
        new_file.write_all(&[0u8; 20])?;

        let mut new_metadata = EafMetadata::default();

        let mut old_block_to_new_block_index = HashMap::new();

        // Copy preserved blocks directly (Zero-decompression Copy Compaction)
        for item in &preserved_items {
            if item.kind == ItemKind::File && item.payload.is_none() {
                for chunk_ref in &item.chunks {
                    if let Some(old_chunk) = old_metadata.chunks.get(&chunk_ref.hash) {
                        let old_block_idx = old_chunk.block_index;
                        if !old_block_to_new_block_index.contains_key(&old_block_idx) {
                            if let Some(old_block) = old_metadata.blocks.get(old_block_idx as usize) {
                                old_file.seek(std::io::SeekFrom::Start(old_block.offset))?;
                                let mut buffer = vec![0u8; old_block.compressed_size as usize];
                                old_file.read_exact(&mut buffer)?;

                                let new_offset = new_file.seek(std::io::SeekFrom::End(0))?;
                                new_file.write_all(&buffer)?;

                                let new_block_idx = new_metadata.blocks.len() as u32;
                                new_metadata.blocks.push(EafBlock {
                                    offset: new_offset,
                                    compressed_size: old_block.compressed_size,
                                    uncompressed_size: old_block.uncompressed_size,
                                    algorithm: old_block.algorithm,
                                });
                                old_block_to_new_block_index.insert(old_block_idx, new_block_idx);
                            }
                        }
                    }
                }
            }
        }

        // Map chunks to new blocks
        for item in &preserved_items {
            if item.kind == ItemKind::File && item.payload.is_none() {
                for chunk_ref in &item.chunks {
                    if !new_metadata.chunks.contains_key(&chunk_ref.hash) {
                        if let Some(old_chunk) = old_metadata.chunks.get(&chunk_ref.hash) {
                            if let Some(&new_block_idx) = old_block_to_new_block_index.get(&old_chunk.block_index) {
                                new_metadata.chunks.insert(
                                    chunk_ref.hash,
                                    EafChunk {
                                        block_index: new_block_idx,
                                        block_offset: old_chunk.block_offset,
                                        uncompressed_size: old_chunk.uncompressed_size,
                                    },
                                );
                            }
                        }
                    }
                }
            }
        }

        let mut final_items = preserved_items;
        let mut file_tasks = Vec::new();
        let mut next_id = old_metadata
            .items
            .iter()
            .map(|i| i.id.unwrap_or(0))
            .max()
            .unwrap_or(0)
            + 1;

        // Add modified tasks
        for (id, scanned) in modified_tasks {
            let mut meta = scanned.metadata.clone();
            meta.id = Some(id);
            // Parent remains the same, but find it in existing items
            if let Some(existing) = id_to_item.get(&id) {
                meta.parent_id = existing.parent_id;
            }
            file_tasks.push((id, scanned.full_path.clone()));
            final_items.push(meta);
        }

        // Add new items
        let mut path_to_id = HashMap::new();
        path_to_id.insert(PathBuf::new(), 0i64);
        for item in &final_items {
            if let Some(id) = item.id {
                let path = self.compute_relative_path(id, &id_to_item);
                path_to_id.insert(path, id);
            }
        }

        let mut sorted_new = new_items;
        sorted_new.sort_by(|a, b| a.relative_path.cmp(&b.relative_path));

        for item in sorted_new {
            let parent_path = item.relative_path.parent().unwrap_or(Path::new(""));
            let parent_id = *path_to_id.get(parent_path).unwrap_or(&0i64);

            let item_id = next_id;
            next_id += 1;
            path_to_id.insert(item.relative_path.clone(), item_id);

            let mut meta = item.metadata.clone();
            meta.id = Some(item_id);
            meta.parent_id = parent_id;

            if meta.kind == ItemKind::File {
                file_tasks.push((item_id, item.full_path.clone()));
            }

            final_items.push(meta);
        }

        // Run archiving pipeline for new/modified file payloads
        self.process_and_write(
            &mut final_items,
            &mut new_metadata.chunks,
            &mut new_metadata.blocks,
            &mut new_metadata.dictionaries,
            file_tasks,
            &mut new_file,
        )?;

        new_metadata.items = final_items;

        write_metadata_to_file(&mut new_file, &new_metadata)?;
        drop(new_file);
        drop(old_file);

        std::fs::rename(&temp_path, &self.archive_path)?;
        Ok(())
    }

    /// Adds new items or overwrites/updates existing file items in the archive.
    /// This is an additive merge operation, leaving other items untouched.
    pub fn add(&mut self, items: &[ScannedItem]) -> EafResult<()> {
        *self.metrics.lock().unwrap() = EafMetrics::default();
        if !self.archive_path.exists() {
            return self.archive(items);
        }

        let mut old_file = File::open(&self.archive_path)?;
        let old_metadata = read_metadata_from_file(&mut old_file)?;

        let mut id_to_item = HashMap::new();
        for item in &old_metadata.items {
            let id = item
                .id
                .ok_or_else(|| EafError::Other("Item lacks an ID".into()))?;
            id_to_item.insert(id, item.clone());
        }

        let mut existing_path_to_item = HashMap::new();
        for item in &old_metadata.items {
            let id = item
                .id
                .ok_or_else(|| EafError::Other("Item lacks an ID".into()))?;
            let path = self.compute_relative_path(id, &id_to_item);
            existing_path_to_item.insert(path, item.clone());
        }

        let mut preserved_items = Vec::new();
        let mut new_items = Vec::new();
        let mut modified_tasks = Vec::new();
        let mut modified_ids = HashSet::new();

        let scanned_paths: HashSet<_> = items.iter().map(|it| it.relative_path.clone()).collect();

        // Non-overwritten files are preserved
        for (path, item) in &existing_path_to_item {
            if !scanned_paths.contains(path) {
                preserved_items.push(item.clone());
            }
        }

        // Detect additions and overwrites
        for scanned in items {
            if let Some(existing) = existing_path_to_item.get(&scanned.relative_path) {
                if scanned.metadata.kind == ItemKind::File {
                    let id = existing
                        .id
                        .ok_or_else(|| EafError::Other("Existing item lacks an ID".into()))?;
                    modified_ids.insert(id);
                    modified_tasks.push((id, scanned.clone()));
                } else {
                    preserved_items.push(existing.clone());
                }
            } else {
                new_items.push(scanned.clone());
            }
        }

        let temp_path = self.archive_path.with_extension("eaf.tmp");
        let mut new_file = File::create(&temp_path)?;
        new_file.write_all(&[0u8; 20])?;

        let mut new_metadata = EafMetadata::default();

        let mut old_block_to_new_block_index = HashMap::new();

        // Copy preserved blocks directly
        for item in &preserved_items {
            if item.kind == ItemKind::File && item.payload.is_none() {
                for chunk_ref in &item.chunks {
                    if let Some(old_chunk) = old_metadata.chunks.get(&chunk_ref.hash) {
                        let old_block_idx = old_chunk.block_index;
                        if !old_block_to_new_block_index.contains_key(&old_block_idx) {
                            if let Some(old_block) = old_metadata.blocks.get(old_block_idx as usize) {
                                old_file.seek(std::io::SeekFrom::Start(old_block.offset))?;
                                let mut buffer = vec![0u8; old_block.compressed_size as usize];
                                old_file.read_exact(&mut buffer)?;

                                let new_offset = new_file.seek(std::io::SeekFrom::End(0))?;
                                new_file.write_all(&buffer)?;

                                let new_block_idx = new_metadata.blocks.len() as u32;
                                new_metadata.blocks.push(EafBlock {
                                    offset: new_offset,
                                    compressed_size: old_block.compressed_size,
                                    uncompressed_size: old_block.uncompressed_size,
                                    algorithm: old_block.algorithm,
                                });
                                old_block_to_new_block_index.insert(old_block_idx, new_block_idx);
                            }
                        }
                    }
                }
            }
        }

        // Map chunks to new blocks
        for item in &preserved_items {
            if item.kind == ItemKind::File && item.payload.is_none() {
                for chunk_ref in &item.chunks {
                    if !new_metadata.chunks.contains_key(&chunk_ref.hash) {
                        if let Some(old_chunk) = old_metadata.chunks.get(&chunk_ref.hash) {
                            if let Some(&new_block_idx) = old_block_to_new_block_index.get(&old_chunk.block_index) {
                                new_metadata.chunks.insert(
                                    chunk_ref.hash,
                                    EafChunk {
                                        block_index: new_block_idx,
                                        block_offset: old_chunk.block_offset,
                                        uncompressed_size: old_chunk.uncompressed_size,
                                    },
                                );
                            }
                        }
                    }
                }
            }
        }

        let mut final_items = preserved_items;
        let mut file_tasks = Vec::new();
        let mut next_id = old_metadata
            .items
            .iter()
            .map(|i| i.id.unwrap_or(0))
            .max()
            .unwrap_or(0)
            + 1;

        // Add modified tasks
        for (id, scanned) in modified_tasks {
            let mut meta = scanned.metadata.clone();
            meta.id = Some(id);
            if let Some(existing) = id_to_item.get(&id) {
                meta.parent_id = existing.parent_id;
            }
            file_tasks.push((id, scanned.full_path.clone()));
            final_items.push(meta);
        }

        // Add new items
        let mut path_to_id = HashMap::new();
        path_to_id.insert(PathBuf::new(), 0i64);
        for item in &final_items {
            if let Some(id) = item.id {
                let path = self.compute_relative_path(id, &id_to_item);
                path_to_id.insert(path, id);
            }
        }

        let mut sorted_new = new_items;
        sorted_new.sort_by(|a, b| a.relative_path.cmp(&b.relative_path));

        for item in sorted_new {
            let parent_path = item.relative_path.parent().unwrap_or(Path::new(""));
            let parent_id = *path_to_id.get(parent_path).unwrap_or(&0i64);

            let item_id = next_id;
            next_id += 1;
            path_to_id.insert(item.relative_path.clone(), item_id);

            let mut meta = item.metadata.clone();
            meta.id = Some(item_id);
            meta.parent_id = parent_id;

            if meta.kind == ItemKind::File {
                file_tasks.push((item_id, item.full_path.clone()));
            }

            final_items.push(meta);
        }

        // Run archiving pipeline
        self.process_and_write(
            &mut final_items,
            &mut new_metadata.chunks,
            &mut new_metadata.blocks,
            &mut new_metadata.dictionaries,
            file_tasks,
            &mut new_file,
        )?;

        new_metadata.items = final_items;

        write_metadata_to_file(&mut new_file, &new_metadata)?;
        drop(new_file);
        drop(old_file);

        std::fs::rename(&temp_path, &self.archive_path)?;
        Ok(())
    }

    fn compute_relative_path(&self, id: i64, id_to_item: &HashMap<i64, ArchiveItem>) -> PathBuf {
        let mut components = Vec::new();
        let mut current_id = id;

        while current_id != 0 {
            if let Some(item) = id_to_item.get(&current_id) {
                components.push(item.name.as_str());
                current_id = item.parent_id;
            } else {
                break;
            }
        }

        components.reverse();
        let mut path = PathBuf::new();
        for comp in components {
            path.push(comp);
        }
        path
    }

    fn process_and_write(
        &self,
        final_items: &mut [ArchiveItem],
        new_chunks: &mut HashMap<[u8; 32], EafChunk>,
        new_blocks: &mut Vec<EafBlock>,
        _dictionaries: &mut HashMap<i64, Vec<u8>>,
        file_tasks: Vec<(i64, PathBuf)>,
        file: &mut File,
    ) -> EafResult<()> {
        if file_tasks.is_empty() {
            return Ok(());
        }

        let mut file_info = HashMap::new();
        let mut regular_tasks = Vec::new();

        for &(item_id, ref path) in &file_tasks {
            if let Ok(meta) = std::fs::metadata(path) {
                let size = meta.len();
                file_info.insert(item_id, (path.clone(), size));
                regular_tasks.push((item_id, path.clone()));
            }
        }

        // For all newly processed files, ensure payload fields are None (Phase 3 fragment packing)
        for &(item_id, _) in &regular_tasks {
            if let Some(item) = final_items.iter_mut().find(|it| it.id == Some(item_id)) {
                item.payload = None;
                item.payload_algorithm = 0;
                item.dictionary_id = None;
                item.chunks.clear();
            }
        }

        // Compress regular files in parallel via channel
        let (tx_sender, rx_receiver) = mpsc::sync_channel::<EafResult<RawChunk>>(64);

        if !regular_tasks.is_empty() {
            let regular_tasks_spawn = regular_tasks.clone();
            std::thread::spawn(move || {
                regular_tasks_spawn
                    .into_par_iter()
                    .for_each(|(item_id, path)| {
                        let res = (|| -> EafResult<()> {
                            let mut f = File::open(&path)?;
                            let size = f.metadata()?.len();

                            if size == 0 {
                                return Ok(());
                            } else if size <= 16384 {
                                let mut data = Vec::new();
                                f.read_to_end(&mut data)?;
                                let hash = *blake3::hash(&data).as_bytes();
                                tx_sender.send(Ok(RawChunk {
                                    item_id,
                                    file_pos: 0,
                                    hash,
                                    data,
                                })).map_err(|_| EafError::Other("Channel send failed".into()))?;
                            } else {
                                let mut buffer = vec![0u8; 8 * 1024 * 1024]; // 8MB buffer
                                let mut absolute_offset = 0u64;

                                loop {
                                    let mut bytes_read = 0;
                                    while bytes_read < buffer.len() {
                                        let n = f.read(&mut buffer[bytes_read..])?;
                                        if n == 0 {
                                            break;
                                        }
                                        bytes_read += n;
                                    }

                                    if bytes_read == 0 {
                                        break;
                                    }

                                    let block_data = &buffer[..bytes_read];
                                    let chunker =
                                        fastcdc::v2020::FastCDC::new(block_data, 16384, 65536, 262144);
                                    for chunk in chunker {
                                        let chunk_start = chunk.offset;
                                        let chunk_len = chunk.length;
                                        let data = &block_data[chunk_start..chunk_start + chunk_len];
                                        let hash = *blake3::hash(data).as_bytes();

                                        tx_sender
                                            .send(Ok(RawChunk {
                                                item_id,
                                                file_pos: absolute_offset + chunk_start as u64,
                                                hash,
                                                data: data.to_vec(),
                                            }))
                                            .map_err(|_| {
                                                EafError::Other("Channel send failed".into())
                                            })?;
                                    }

                                    absolute_offset += bytes_read as u64;
                                    if bytes_read < buffer.len() {
                                        break;
                                    }
                                }
                            }
                            Ok(())
                        })();

                        if let Err(e) = res {
                            let _ = tx_sender.send(Err(e));
                        }
                    });
            });
        }

        // Dual-queue block packing
        let mut regular_active_buffer = Vec::new();
        let mut regular_active_chunks = Vec::new();

        let mut fragment_active_buffer = Vec::new();
        let mut fragment_active_chunks = Vec::new();

        let mut active_hashes = HashSet::new();

        let mut fragment_files_count = 0;
        let mut fragment_uncompressed_bytes = 0;

        for &(item_id, _) in &regular_tasks {
            if let Some((_, size)) = file_info.get(&item_id) {
                if *size <= 16384 {
                    fragment_files_count += 1;
                    fragment_uncompressed_bytes += *size;
                }
            }
        }

        if !regular_tasks.is_empty() {
            while let Ok(res) = rx_receiver.recv() {
                let chunk = res?;

                let exists = new_chunks.contains_key(&chunk.hash) || active_hashes.contains(&chunk.hash);
                if !exists {
                    active_hashes.insert(chunk.hash);
                    let is_fragment = chunk.data.len() < 16384;

                    if is_fragment {
                        let offset = fragment_active_buffer.len() as u32;
                        fragment_active_buffer.extend_from_slice(&chunk.data);
                        fragment_active_chunks.push((chunk.hash, offset, chunk.data.len() as u32));

                        if fragment_active_buffer.len() >= 128 * 1024 {
                            self.write_block_helper(
                                &mut fragment_active_buffer,
                                &mut fragment_active_chunks,
                                new_blocks,
                                new_chunks,
                                &mut active_hashes,
                                file,
                            )?;
                        }
                    } else {
                        let offset = regular_active_buffer.len() as u32;
                        regular_active_buffer.extend_from_slice(&chunk.data);
                        regular_active_chunks.push((chunk.hash, offset, chunk.data.len() as u32));

                        if regular_active_buffer.len() >= 2 * 1024 * 1024 {
                            self.write_block_helper(
                                &mut regular_active_buffer,
                                &mut regular_active_chunks,
                                new_blocks,
                                new_chunks,
                                &mut active_hashes,
                                file,
                            )?;
                        }
                    }
                }

                if let Some(item) = final_items
                    .iter_mut()
                    .find(|it| it.id == Some(chunk.item_id))
                {
                    item.chunks.push(ItemChunkRef {
                        hash: chunk.hash,
                        file_pos: chunk.file_pos,
                        uncompressed_size: chunk.data.len() as u64,
                    });
                }

                if let Some(ref cb) = self.progress_callback {
                    if let Some((path, total_size)) = file_info.get(&chunk.item_id) {
                        cb(&ProgressEvent {
                            file_path: path.clone(),
                            bytes_written: chunk.file_pos + chunk.data.len() as u64,
                            total_size: *total_size,
                            is_completed: chunk.file_pos + chunk.data.len() as u64
                                >= *total_size,
                        });
                    }
                }
            }
        }

        // Flush remaining active blocks
        self.write_block_helper(
            &mut fragment_active_buffer,
            &mut fragment_active_chunks,
            new_blocks,
            new_chunks,
            &mut active_hashes,
            file,
        )?;

        self.write_block_helper(
            &mut regular_active_buffer,
            &mut regular_active_chunks,
            new_blocks,
            new_chunks,
            &mut active_hashes,
            file,
        )?;

        // Calculate and save compressed_size for all files (proportional estimation)
        for item_id in file_info.keys() {
            if let Some(item) = final_items.iter_mut().find(|it| it.id == Some(*item_id)) {
                let mut comp_sz = 0.0f64;
                for chunk_ref in &item.chunks {
                    if let Some(c) = new_chunks.get(&chunk_ref.hash) {
                        if let Some(block) = new_blocks.get(c.block_index as usize) {
                            if block.uncompressed_size > 0 {
                                let ratio = block.compressed_size as f64 / block.uncompressed_size as f64;
                                comp_sz += c.uncompressed_size as f64 * ratio;
                            }
                        }
                    }
                }
                item.compressed_size = comp_sz.round() as i64;
            }
        }

        // Populate metrics
        if let Ok(mut m) = self.metrics.lock() {
            m.total_files = file_tasks.len();
            m.inline_files_count = fragment_files_count;
            m.inline_uncompressed_bytes = fragment_uncompressed_bytes as u64;
            m.dictionary_trained = false;
            m.dictionary_training_time_ms = 0;
            m.dictionary_size_bytes = 0;
            m.inline_compressed_bytes_with_dict = 0;
            m.inline_compressed_bytes_no_dict = 0;

            // Accumulate total uncompressed & compressed bytes for processed files
            for &(item_id, _) in &file_tasks {
                if let Some(item) = final_items.iter().find(|it| it.id == Some(item_id)) {
                    m.total_uncompressed_bytes += item.size as u64;
                    m.total_compressed_bytes += item.compressed_size as u64;
                }
            }
        }

        Ok(())
    }

    fn validate_safe_path(base_dir: &Path, target_path: &Path) -> EafResult<()> {
        let canonical_base = std::fs::canonicalize(base_dir).map_err(EafError::Io)?;

        // Lexically normalize target_path to resolve any ".." or "."
        let mut resolved = PathBuf::new();
        for component in target_path.components() {
            match component {
                std::path::Component::Prefix(p) => {
                    resolved.push(std::path::Component::Prefix(p).as_os_str());
                }
                std::path::Component::RootDir => {
                    resolved.push(std::path::Component::RootDir.as_os_str());
                }
                std::path::Component::CurDir => {}
                std::path::Component::ParentDir => {
                    if !resolved.pop() {
                        return Err(EafError::Other(
                            "Path traversal attempt detected (escaped root)".into(),
                        ));
                    }
                }
                std::path::Component::Normal(c) => {
                    resolved.push(c);
                }
            }
        }

        // Now, ensure resolved path starts with canonical_base
        if !resolved.starts_with(&canonical_base) {
            return Err(EafError::Other("Path traversal attempt detected!".into()));
        }

        Ok(())
    }

    fn decompress_payload(
        &self,
        compressed: &[u8],
        algorithm: i32,
        dictionary_id: Option<i64>,
        metadata: &EafMetadata,
        expected_size: usize,
        mut writer: impl std::io::Write,
    ) -> EafResult<()> {
        let start = std::time::Instant::now();
        let decomp_res = (|| -> EafResult<()> {
            if algorithm == 1 {
                let uncompressed = lz4_flex::block::decompress_size_prepended(compressed)
                    .map_err(|e| EafError::Compression(e.to_string()))?;
                writer.write_all(&uncompressed)?;
            } else if algorithm == 2 {
                let dict_id = dictionary_id.ok_or_else(|| {
                    EafError::Compression("Dictionary ID missing for algorithm 2 payload".into())
                })?;
                let dict_data = metadata.dictionaries.get(&dict_id).ok_or_else(|| {
                    EafError::Compression(format!("Dictionary ID {} not found in metadata", dict_id))
                })?;
                let mut decompressor = zstd::bulk::Decompressor::with_dictionary(dict_data)
                    .map_err(|e| EafError::Compression(e.to_string()))?;
                let decompressed = decompressor.decompress(compressed, expected_size)
                    .map_err(|e| EafError::Compression(e.to_string()))?;
                writer.write_all(&decompressed)?;
            } else {
                zstd::stream::copy_decode(compressed, &mut writer)
                    .map_err(|e| EafError::Compression(e.to_string()))?;
            }
            Ok(())
        })();

        if decomp_res.is_err() {
            if let Ok(mut m) = self.metrics.lock() {
                m.failed_decodes += 1;
            }
        } else {
            let elapsed = start.elapsed().as_micros();
            if let Ok(mut m) = self.metrics.lock() {
                m.decompression_latency_micro += elapsed;
            }
        }
        decomp_res
    }

    /// Extracts all items from the archive container to the specified destination directory.
    pub fn extract_all(&self, output_dir: &Path) -> EafResult<()> {
        if let Ok(mut m) = self.metrics.lock() {
            *m = EafMetrics::default();
        }
        info!("Extracting all items to {}", output_dir.display());
        std::fs::create_dir_all(output_dir)?;
        let canonical_output_dir = std::fs::canonicalize(output_dir)?;

        let mut file = File::open(&self.archive_path)?;
        let mut magic = [0u8; 16];
        let n = file.read(&mut magic).unwrap_or(0);

        if n >= 16
            && &magic[0..4] == b"Pack"
            && magic[4] == 0x00
            && magic[5] == 0x20
            && magic[6..16] == [0u8; 10]
        {
            // Legacy FPC Pack Format
            let temp_dir = std::env::temp_dir();
            let temp_path = temp_dir.join(format!(
                "eaf_legacy_{}.db",
                std::time::UNIX_EPOCH.elapsed().unwrap().as_nanos()
            ));

            // Copy file and replace the header with SQLite format 3\x00
            {
                let mut temp_file = std::fs::File::create(&temp_path)?;
                use std::io::{Seek, Write};
                temp_file.write_all(b"SQLite format 3\x00")?;
                file.seek(std::io::SeekFrom::Start(16))?;
                std::io::copy(&mut file, &mut temp_file)?;
            }

            let res = (|| -> EafResult<()> {
                let conn = rusqlite::Connection::open(&temp_path)?;
                self.extract_all_fpc_pack(&conn, &canonical_output_dir)
            })();

            let _ = std::fs::remove_file(&temp_path);
            return res;
        }

        // Default custom binary EAF format
        let metadata = read_metadata_from_file(&mut file)?;

        let mut id_to_path = HashMap::new();
        id_to_path.insert(0i64, canonical_output_dir.clone());

        let mut sorted_items = metadata.items.clone();
        sorted_items.sort_by_key(|item| item.id);

        let mut total_extracted_bytes = 0u64;
        let mut cache = None;

        for item in sorted_items {
            let parent_path = id_to_path.get(&item.parent_id).ok_or_else(|| {
                EafError::Other(format!("Parent ID {} not found", item.parent_id))
            })?;
            let current_path = parent_path.join(&item.name);

            // Validate that current_path is safely within output_dir
            Self::validate_safe_path(&canonical_output_dir, &current_path)?;

            match item.kind {
                ItemKind::Folder => {
                    debug!("Creating folder: {}", current_path.display());
                    std::fs::create_dir_all(&current_path)?;
                }
                ItemKind::File => {
                    debug!("Extracting file: {}", current_path.display());
                    if let Some(limit) = self.max_extraction_size {
                        total_extracted_bytes += item.size as u64;
                        if total_extracted_bytes > limit {
                            return Err(EafError::Other(
                                "Extraction size limit exceeded (potential Zip Bomb)".into(),
                            ));
                        }
                    }
                    self.extract_file_internal(&item, &metadata, &mut file, &current_path, &mut cache)?;
                }
                ItemKind::Symlink => {
                    debug!("Restoring symlink: {}", current_path.display());
                    if let Some(target) = &item.symlink_target {
                        let target_path = Path::new(target);
                        if target_path.is_absolute() {
                            return Err(EafError::Other(format!(
                                "Absolute symlink target '{}' blocked for security reasons",
                                target
                            )));
                        }
                        let symlink_parent = current_path.parent().unwrap_or(&canonical_output_dir);
                        let resolved_target = symlink_parent.join(target_path);
                        Self::validate_safe_path(&canonical_output_dir, &resolved_target)?;

                        #[cfg(windows)]
                        let _ = std::os::windows::fs::symlink_file(target, &current_path);
                        #[cfg(unix)]
                        let _ = std::os::unix::fs::symlink(target, &current_path);
                    }
                }
            }

            let item_id = item
                .id
                .ok_or_else(|| EafError::Other("Item ID missing".into()))?;
            id_to_path.insert(item_id, current_path.clone());
            let _ = self.restore_timestamps(&current_path, &item);
        }

        Ok(())
    }

    /// Extracts a single file by its database ID to the specified target directory.
    pub fn extract_single(&self, item_id: i64, output_dir: &Path) -> EafResult<()> {
        if let Ok(mut m) = self.metrics.lock() {
            *m = EafMetrics::default();
        }
        let mut file = File::open(&self.archive_path)?;
        let mut magic = [0u8; 16];
        let n = file.read(&mut magic).unwrap_or(0);

        if n >= 16
            && &magic[0..4] == b"Pack"
            && magic[4] == 0x00
            && magic[5] == 0x20
            && magic[6..16] == [0u8; 10]
        {
            // Legacy FPC Pack Format
            let temp_dir = std::env::temp_dir();
            let temp_path = temp_dir.join(format!(
                "eaf_legacy_{}.db",
                std::time::UNIX_EPOCH.elapsed().unwrap().as_nanos()
            ));

            // Copy file and replace the header with SQLite format 3\x00
            {
                let mut temp_file = std::fs::File::create(&temp_path)?;
                use std::io::{Seek, Write};
                temp_file.write_all(b"SQLite format 3\x00")?;
                file.seek(std::io::SeekFrom::Start(16))?;
                std::io::copy(&mut file, &mut temp_file)?;
            }

            let res = (|| -> EafResult<()> {
                let conn = rusqlite::Connection::open(&temp_path)?;
                self.extract_single_fpc_pack(&conn, item_id, output_dir)
            })();

            let _ = std::fs::remove_file(&temp_path);
            return res;
        }

        // Default custom binary EAF format
        let metadata = read_metadata_from_file(&mut file)?;

        let item = metadata
            .items
            .iter()
            .find(|i| i.id == Some(item_id))
            .ok_or_else(|| EafError::Other(format!("Item ID {} not found", item_id)))?;

        if item.kind != ItemKind::File {
            return Err(EafError::Other(
                "Only files can be extracted individually".into(),
            ));
        }

        if let Some(limit) = self.max_extraction_size {
            if item.size as u64 > limit {
                return Err(EafError::Other(
                    "Extraction size limit exceeded (potential Zip Bomb)".into(),
                ));
            }
        }

        std::fs::create_dir_all(output_dir)?;
        let canonical_output_dir = std::fs::canonicalize(output_dir)?;

        let current_path = canonical_output_dir.join(&item.name);
        Self::validate_safe_path(&canonical_output_dir, &current_path)?;

        info!("Extracting single file: {}", current_path.display());
        let mut cache = None;
        self.extract_file_internal(item, &metadata, &mut file, &current_path, &mut cache)?;
        self.restore_timestamps(&current_path, item)?;

        Ok(())
    }

    /// Extracts a single file's contents by its ID directly to a writer.
    pub fn extract_single_to_writer<W: std::io::Write>(
        &self,
        item_id: i64,
        mut writer: W,
    ) -> EafResult<()> {
        let mut cache = None;
        self.extract_file_data(item_id, &mut writer, &mut cache)
    }

    fn extract_file_data(&self, item_id: i64, writer: &mut dyn std::io::Write, cache: &mut Option<BlockCache>) -> EafResult<()> {
        let mut file = File::open(&self.archive_path)?;
        let mut magic = [0u8; 16];
        let n = file.read(&mut magic).unwrap_or(0);

        if n >= 16
            && &magic[0..4] == b"Pack"
            && magic[4] == 0x00
            && magic[5] == 0x20
            && magic[6..16] == [0u8; 10]
        {
            // Legacy FPC Pack Format
            let temp_dir = std::env::temp_dir();
            let temp_path = temp_dir.join(format!(
                "eaf_legacy_{}.db",
                std::time::UNIX_EPOCH.elapsed().unwrap().as_nanos()
            ));

            // Copy file and replace the header with SQLite format 3\x00
            {
                let mut temp_file = std::fs::File::create(&temp_path)?;
                use std::io::{Seek, Write};
                temp_file.write_all(b"SQLite format 3\x00")?;
                file.seek(std::io::SeekFrom::Start(16))?;
                std::io::copy(&mut file, &mut temp_file)?;
            }

            let res = (|| -> EafResult<()> {
                let conn = rusqlite::Connection::open(&temp_path)?;
                self.extract_file_data_fpc_pack(&conn, item_id, writer)
            })();

            let _ = std::fs::remove_file(&temp_path);
            res
        } else {
            // EAF custom binary
            let metadata = read_metadata_from_file(&mut file)?;

            let item = metadata
                .items
                .iter()
                .find(|i| i.id == Some(item_id))
                .ok_or_else(|| EafError::Other(format!("Item ID {} not found", item_id)))?;

            if let Some(ref compressed_data) = item.payload {
                self.decompress_payload(
                    &compressed_data[..],
                    item.payload_algorithm as i32,
                    item.dictionary_id,
                    &metadata,
                    item.size as usize,
                    &mut *writer,
                )?;
                if let Some(ref cb) = self.progress_callback {
                    cb(&ProgressEvent {
                        file_path: PathBuf::new(),
                        bytes_written: item.size as u64,
                        total_size: item.size as u64,
                        is_completed: true,
                    });
                }
                return Ok(());
            }

            let mut bytes_written = 0u64;
            let total_size = item.size as u64;

            for chunk_ref in &item.chunks {
                let chunk = metadata.chunks.get(&chunk_ref.hash).ok_or_else(|| {
                    EafError::Format(format!(
                        "Chunk hash {:?} not found in metadata",
                        chunk_ref.hash
                    ))
                })?;

                let block_index = chunk.block_index;
                let need_load = match cache {
                    Some(c) => c.block_index != block_index,
                    None => true,
                };

                if need_load {
                    let block = metadata.blocks.get(block_index as usize).ok_or_else(|| {
                        EafError::Format(format!("Block index {} not found in metadata", block_index))
                    })?;

                    file.seek(std::io::SeekFrom::Start(block.offset))?;
                    let mut compressed_data = vec![0u8; block.compressed_size as usize];
                    file.read_exact(&mut compressed_data)?;

                    let decompressed_data = decompress_block(&compressed_data, block.algorithm)?;
                    *cache = Some(BlockCache {
                        block_index,
                        data: decompressed_data,
                    });
                }

                let cache_ref = cache.as_ref().unwrap();
                let start = chunk.block_offset as usize;
                let end = start + chunk.uncompressed_size as usize;
                if end > cache_ref.data.len() {
                    return Err(EafError::Format(format!(
                        "Chunk offset/size {}/{} exceeds decompressed block size {}",
                        start, chunk.uncompressed_size, cache_ref.data.len()
                    )));
                }

                writer.write_all(&cache_ref.data[start..end])?;

                bytes_written += chunk_ref.uncompressed_size;

                if let Some(ref cb) = self.progress_callback {
                    cb(&ProgressEvent {
                        file_path: PathBuf::new(),
                        bytes_written,
                        total_size,
                        is_completed: bytes_written >= total_size,
                    });
                }
            }
            Ok(())
        }
    }

    fn extract_all_fpc_pack(
        &self,
        conn: &rusqlite::Connection,
        output_dir: &Path,
    ) -> EafResult<()> {
        let canonical_output_dir = std::fs::canonicalize(output_dir)?;

        let mut stmt = conn.prepare(
            "SELECT
                i.ID,
                i.Parent,
                i.Kind,
                i.Name,
                COALESCE((SELECT SUM(Size) FROM ItemContent WHERE Item = i.ID), 0) AS Size
             FROM Item i",
        )?;

        let item_iter = stmt.query_map([], |row| {
            Ok(ArchiveItem {
                id: Some(row.get(0)?),
                parent_id: row.get(1)?,
                kind: ItemKind::from(row.get::<_, i32>(2)?),
                name: row.get(3)?,
                symlink_target: None,
                created_at: None,
                modified_at: None,
                accessed_at: None,
                size: row.get(4)?,
                compressed_size: row.get(4)?,
                payload: None,
                payload_algorithm: 0,
                dictionary_id: None,
                chunks: Vec::new(),
            })
        })?;

        let mut items = Vec::new();
        for item in item_iter {
            items.push(item?);
        }

        let mut id_to_path = HashMap::new();
        id_to_path.insert(0i64, canonical_output_dir.clone());

        let mut sorted_items = items;
        sorted_items.sort_by_key(|item| item.id);

        let mut total_extracted_bytes = 0u64;

        for item in sorted_items {
            let parent_path = id_to_path.get(&item.parent_id).ok_or_else(|| {
                EafError::Other(format!("Parent ID {} not found", item.parent_id))
            })?;
            let current_path = parent_path.join(&item.name);

            Self::validate_safe_path(&canonical_output_dir, &current_path)?;

            match item.kind {
                ItemKind::Folder => {
                    debug!("Creating folder: {}", current_path.display());
                    std::fs::create_dir_all(&current_path)?;
                }
                ItemKind::File => {
                    debug!("Extracting legacy file: {}", current_path.display());
                    if let Some(limit) = self.max_extraction_size {
                        total_extracted_bytes += item.size as u64;
                        if total_extracted_bytes > limit {
                            return Err(EafError::Other(
                                "Extraction size limit exceeded (potential Zip Bomb)".into(),
                            ));
                        }
                    }

                    let output_file = File::create(&current_path)?;
                    let mut writer = BufWriter::new(output_file);
                    self.extract_file_data_fpc_pack(conn, item.id.unwrap(), &mut writer)?;
                    writer.flush()?;
                }
                ItemKind::Symlink => {}
            }

            let item_id = item
                .id
                .ok_or_else(|| EafError::Other("Item ID missing".into()))?;
            id_to_path.insert(item_id, current_path.clone());
        }

        Ok(())
    }

    fn extract_single_fpc_pack(
        &self,
        conn: &rusqlite::Connection,
        item_id: i64,
        output_dir: &Path,
    ) -> EafResult<()> {
        let mut stmt = conn.prepare("SELECT ID, Parent, Kind, Name FROM Item WHERE ID = ?1")?;

        let item = stmt.query_row(rusqlite::params![item_id], |row| {
            Ok(ArchiveItem {
                id: Some(row.get(0)?),
                parent_id: row.get(1)?,
                kind: ItemKind::from(row.get::<_, i32>(2)?),
                name: row.get(3)?,
                symlink_target: None,
                created_at: None,
                modified_at: None,
                accessed_at: None,
                size: 0,
                compressed_size: 0,
                payload: None,
                payload_algorithm: 0,
                dictionary_id: None,
                chunks: Vec::new(),
            })
        })?;

        if item.kind != ItemKind::File {
            return Err(EafError::Other(
                "Only files can be extracted individually".into(),
            ));
        }

        std::fs::create_dir_all(output_dir)?;
        let canonical_output_dir = std::fs::canonicalize(output_dir)?;

        let current_path = canonical_output_dir.join(&item.name);
        Self::validate_safe_path(&canonical_output_dir, &current_path)?;

        // Query size
        let size: i64 = conn
            .query_row(
                "SELECT COALESCE(SUM(Size), 0) FROM ItemContent WHERE Item = ?1",
                rusqlite::params![item_id],
                |row| row.get(0),
            )
            .unwrap_or(0);

        if let Some(limit) = self.max_extraction_size {
            if size as u64 > limit {
                return Err(EafError::Other(
                    "Extraction size limit exceeded (potential Zip Bomb)".into(),
                ));
            }
        }

        info!("Extracting single legacy file: {}", current_path.display());
        let output_file = File::create(&current_path)?;
        let mut writer = BufWriter::new(output_file);
        self.extract_file_data_fpc_pack(conn, item_id, &mut writer)?;
        writer.flush()?;

        Ok(())
    }

    fn extract_file_data_fpc_pack(
        &self,
        conn: &rusqlite::Connection,
        item_id: i64,
        writer: &mut dyn std::io::Write,
    ) -> EafResult<()> {
        let size: i64 = conn
            .query_row(
                "SELECT COALESCE(SUM(Size), 0) FROM ItemContent WHERE Item = ?1",
                rusqlite::params![item_id],
                |row| row.get(0),
            )
            .unwrap_or(0);

        let mut stmt = conn.prepare(
            "SELECT c.Value, ic.ItemPosition, ic.ContentPosition, ic.Size FROM Content c
             JOIN ItemContent ic ON ic.Content = c.ID
             WHERE ic.Item = ?1
             ORDER BY ic.ItemPosition",
        )?;

        let mut bytes_written = 0u64;
        let mut rows = stmt.query(rusqlite::params![item_id])?;

        while let Some(row) = rows.next()? {
            let compressed_data: Vec<u8> = row.get(0)?;
            let _item_pos: i64 = row.get(1)?;
            let content_pos: i64 = row.get(2)?;
            let chunk_size: i64 = row.get(3)?;

            // Zstd frame check
            let is_zstd =
                compressed_data.len() >= 4 && compressed_data[0..4] == [0x28, 0xB5, 0x2F, 0xFD];
            let decompressed_data = if is_zstd {
                zstd::decode_all(&compressed_data[..])
                    .map_err(|e| EafError::Compression(e.to_string()))?
            } else {
                compressed_data
            };

            let start = content_pos as usize;
            let end = (content_pos + chunk_size) as usize;
            if end > decompressed_data.len() {
                return Err(EafError::Format(
                    "ItemContent size exceeds decompressed content size".into(),
                ));
            }

            writer.write_all(&decompressed_data[start..end])?;

            bytes_written += chunk_size as u64;

            if let Some(ref cb) = self.progress_callback {
                cb(&ProgressEvent {
                    file_path: PathBuf::new(),
                    bytes_written,
                    total_size: size as u64,
                    is_completed: bytes_written >= size as u64,
                });
            }
        }

        Ok(())
    }

    fn extract_file_internal(
        &self,
        item: &ArchiveItem,
        metadata: &EafMetadata,
        file_reader: &mut File,
        path: &Path,
        cache: &mut Option<BlockCache>,
    ) -> EafResult<()> {
        if let Some(ref compressed_data) = item.payload {
            let output_file = File::create(path)?;
            let mut writer = BufWriter::new(output_file);

            self.decompress_payload(
                &compressed_data[..],
                item.payload_algorithm as i32,
                item.dictionary_id,
                metadata,
                item.size as usize,
                &mut writer,
            )?;
            writer.flush()?;

            if let Some(ref cb) = self.progress_callback {
                cb(&ProgressEvent {
                    file_path: path.to_path_buf(),
                    bytes_written: item.size as u64,
                    total_size: item.size as u64,
                    is_completed: true,
                });
            }
            return Ok(());
        }

        let output_file = File::create(path)?;
        let mut writer = BufWriter::new(output_file);

        let mut bytes_written = 0u64;
        let total_size = item.size as u64;

        for chunk_ref in &item.chunks {
            let chunk = metadata.chunks.get(&chunk_ref.hash).ok_or_else(|| {
                EafError::Format(format!(
                    "Chunk hash {:?} not found in metadata",
                    chunk_ref.hash
                ))
            })?;

            let block_index = chunk.block_index;
            let need_load = match cache {
                Some(c) => c.block_index != block_index,
                None => true,
            };

            if need_load {
                let block = metadata.blocks.get(block_index as usize).ok_or_else(|| {
                    EafError::Format(format!("Block index {} not found in metadata", block_index))
                })?;

                file_reader.seek(std::io::SeekFrom::Start(block.offset))?;
                let mut compressed_data = vec![0u8; block.compressed_size as usize];
                file_reader.read_exact(&mut compressed_data)?;

                let start_decomp = std::time::Instant::now();
                let decompressed_data = decompress_block(&compressed_data, block.algorithm)?;
                let elapsed = start_decomp.elapsed().as_micros();
                if let Ok(mut m) = self.metrics.lock() {
                    m.decompression_latency_micro += elapsed;
                }
                *cache = Some(BlockCache {
                    block_index,
                    data: decompressed_data,
                });
            }

            let cache_ref = cache.as_ref().unwrap();
            let start = chunk.block_offset as usize;
            let end = start + chunk.uncompressed_size as usize;
            if end > cache_ref.data.len() {
                return Err(EafError::Format(format!(
                    "Chunk offset/size {}/{} exceeds decompressed block size {}",
                    start, chunk.uncompressed_size, cache_ref.data.len()
                )));
            }

            writer.write_all(&cache_ref.data[start..end])?;

            bytes_written += chunk_ref.uncompressed_size;

            if let Some(ref cb) = self.progress_callback {
                cb(&ProgressEvent {
                    file_path: path.to_path_buf(),
                    bytes_written,
                    total_size,
                    is_completed: bytes_written >= total_size,
                });
            }
        }

        writer.flush()?;
        Ok(())
    }

    fn restore_timestamps(&self, path: &Path, item: &crate::ArchiveItem) -> EafResult<()> {
        use filetime::{FileTime, set_file_times};

        let mtime = item.modified_at.map(|t| FileTime::from_unix_time(t, 0));
        let atime = item.accessed_at.map(|t| FileTime::from_unix_time(t, 0));

        if let (Some(m), Some(a)) = (mtime, atime) {
            set_file_times(path, a, m).map_err(EafError::Io)?;
        }

        Ok(())
    }

    fn write_block_helper(
        &self,
        active_buffer: &mut Vec<u8>,
        active_chunks: &mut Vec<([u8; 32], u32, u32)>,
        new_blocks: &mut Vec<EafBlock>,
        new_chunks: &mut HashMap<[u8; 32], EafChunk>,
        active_hashes: &mut HashSet<[u8; 32]>,
        file: &mut File,
    ) -> EafResult<()> {
        if active_buffer.is_empty() {
            debug_assert!(active_chunks.is_empty(), "active_chunks must be empty if active_buffer is empty");
            return Ok(());
        }
        let (compressed_data, algo) = compress_block(active_buffer, self.compression_level)?;
        let offset = file.seek(std::io::SeekFrom::End(0))?;
        file.write_all(&compressed_data)?;
        let compressed_size = compressed_data.len() as u64;

        let block_index = new_blocks.len() as u32;
        new_blocks.push(EafBlock {
            offset,
            compressed_size,
            uncompressed_size: active_buffer.len() as u64,
            algorithm: algo,
        });

        for &(hash, offset, size) in active_chunks.iter() {
            new_chunks.insert(
                hash,
                EafChunk {
                    block_index,
                    block_offset: offset,
                    uncompressed_size: size,
                },
            );
            active_hashes.remove(&hash);
        }

        active_buffer.clear();
        active_chunks.clear();
        Ok(())
    }
}

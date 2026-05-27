use crate::{
    ArchiveItem, CompressionLevel, EafChunk, EafError, EafMetadata, EafResult, ItemChunkRef,
    ItemKind, ProgressCallback, ProgressEvent, read_metadata_from_file, traversal::ScannedItem,
    write_metadata_to_file,
};
use log::{debug, info};
use rayon::prelude::*;
use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::{BufWriter, Read, Seek, Write};
use std::path::{Path, PathBuf};
use std::sync::mpsc;

struct CompressedChunk {
    item_id: i64,
    file_pos: i64,
    data: Vec<u8>,
    uncompressed_size: usize,
    hash: String,
    algorithm: i32,
}

/// The main pipeline coordinator responsible for creating archives, incrementally updating them,
/// adding items, and safely extracting contents.
pub struct Archiver {
    archive_path: PathBuf,
    compression_level: CompressionLevel,
    progress_callback: Option<ProgressCallback>,
    max_extraction_size: Option<u64>,
}

impl Archiver {
    /// Creates a new `Archiver` instance associated with an archive file path.
    pub fn new(archive_path: &Path) -> Self {
        Self {
            archive_path: archive_path.to_path_buf(),
            compression_level: CompressionLevel::Normal,
            progress_callback: None,
            max_extraction_size: None,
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

        // Copy preserved chunks directly (Zero-decompression Copy Compaction)
        for item in &preserved_items {
            if item.kind == ItemKind::File && item.payload.is_none() {
                for chunk_ref in &item.chunks {
                    if !new_metadata.chunks.contains_key(&chunk_ref.hash) {
                        if let Some(old_chunk) = old_metadata.chunks.get(&chunk_ref.hash) {
                            old_file.seek(std::io::SeekFrom::Start(old_chunk.offset))?;
                            let mut buffer = vec![0u8; old_chunk.compressed_size as usize];
                            old_file.read_exact(&mut buffer)?;

                            let new_offset = new_file.seek(std::io::SeekFrom::End(0))?;
                            new_file.write_all(&buffer)?;

                            new_metadata.chunks.insert(
                                chunk_ref.hash.clone(),
                                EafChunk {
                                    offset: new_offset,
                                    compressed_size: old_chunk.compressed_size,
                                    uncompressed_size: old_chunk.uncompressed_size,
                                    algorithm: old_chunk.algorithm,
                                },
                            );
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

        // Copy preserved chunks directly
        for item in &preserved_items {
            if item.kind == ItemKind::File && item.payload.is_none() {
                for chunk_ref in &item.chunks {
                    if !new_metadata.chunks.contains_key(&chunk_ref.hash) {
                        if let Some(old_chunk) = old_metadata.chunks.get(&chunk_ref.hash) {
                            old_file.seek(std::io::SeekFrom::Start(old_chunk.offset))?;
                            let mut buffer = vec![0u8; old_chunk.compressed_size as usize];
                            old_file.read_exact(&mut buffer)?;

                            let new_offset = new_file.seek(std::io::SeekFrom::End(0))?;
                            new_file.write_all(&buffer)?;

                            new_metadata.chunks.insert(
                                chunk_ref.hash.clone(),
                                EafChunk {
                                    offset: new_offset,
                                    compressed_size: old_chunk.compressed_size,
                                    uncompressed_size: old_chunk.uncompressed_size,
                                    algorithm: old_chunk.algorithm,
                                },
                            );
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
        new_chunks: &mut HashMap<String, EafChunk>,
        file_tasks: Vec<(i64, PathBuf)>,
        file: &mut File,
    ) -> EafResult<()> {
        if file_tasks.is_empty() {
            return Ok(());
        }

        let mut file_info = HashMap::new();
        let mut inline_tasks = Vec::new();
        let mut regular_tasks = Vec::new();

        for &(item_id, ref path) in &file_tasks {
            if let Ok(meta) = std::fs::metadata(path) {
                let size = meta.len();
                file_info.insert(item_id, (path.clone(), size));
                if size <= 4096 {
                    inline_tasks.push((item_id, path.clone()));
                } else {
                    regular_tasks.push((item_id, path.clone()));
                }
            }
        }

        let compression_lvl = self.compression_level;

        // Process inline files (parallel compression using Rayon)
        let compressed_inlines: Vec<EafResult<(i64, Vec<u8>, i32)>> = inline_tasks
            .into_par_iter()
            .map(|(item_id, path)| {
                let mut f = File::open(&path)?;
                let mut buffer = Vec::new();
                f.read_to_end(&mut buffer)?;

                let (compressed_data, algo) = match compression_lvl {
                    CompressionLevel::Fast => {
                        let comp = lz4_flex::block::compress_prepend_size(&buffer);
                        (comp, 1i32)
                    }
                    level => {
                        let mut compressor = zstd::bulk::Compressor::new(level.to_zstd_level())
                            .map_err(|e| EafError::Compression(e.to_string()))?;
                        let comp = compressor
                            .compress(&buffer)
                            .map_err(|e| EafError::Compression(e.to_string()))?;
                        (comp, 0i32)
                    }
                };

                Ok((item_id, compressed_data, algo))
            })
            .collect();

        let compressed_inlines: Vec<(i64, Vec<u8>, i32)> = compressed_inlines
            .into_iter()
            .collect::<EafResult<Vec<_>>>()?;

        // Compress regular files in parallel via channel
        let (tx_sender, rx_receiver) = mpsc::sync_channel::<EafResult<CompressedChunk>>(64);

        if !regular_tasks.is_empty() {
            let regular_tasks_spawn = regular_tasks.clone();
            std::thread::spawn(move || {
                regular_tasks_spawn
                    .into_par_iter()
                    .for_each(|(item_id, path)| {
                        let res = (|| -> EafResult<()> {
                            let mut f = File::open(&path)?;
                            let mut buffer = vec![0u8; 8 * 1024 * 1024]; // 8MB buffer
                            let mut absolute_offset = 0i64;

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
                                    let hash_str = blake3::hash(data).to_hex().to_string();

                                    let (compressed_data, algo) = match compression_lvl {
                                        CompressionLevel::Fast => {
                                            let comp = lz4_flex::block::compress_prepend_size(data);
                                            (comp, 1i32)
                                        }
                                        level => {
                                            let mut compressor =
                                                zstd::bulk::Compressor::new(level.to_zstd_level())
                                                    .map_err(|e| {
                                                        EafError::Compression(e.to_string())
                                                    })?;
                                            let comp = compressor.compress(data).map_err(|e| {
                                                EafError::Compression(e.to_string())
                                            })?;
                                            (comp, 0i32)
                                        }
                                    };

                                    tx_sender
                                        .send(Ok(CompressedChunk {
                                            item_id,
                                            file_pos: absolute_offset + chunk_start as i64,
                                            data: compressed_data,
                                            uncompressed_size: chunk_len,
                                            hash: hash_str,
                                            algorithm: algo,
                                        }))
                                        .map_err(|_| {
                                            EafError::Other("Channel send failed".into())
                                        })?;
                                }

                                absolute_offset += bytes_read as i64;
                                if bytes_read < buffer.len() {
                                    break;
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

        // Store inline payloads in metadata
        for (item_id, compressed_payload, payload_algo) in compressed_inlines {
            if let Some(item) = final_items.iter_mut().find(|it| it.id == Some(item_id)) {
                item.payload = Some(compressed_payload.clone());
                item.payload_algorithm = payload_algo as u8;
                item.compressed_size = compressed_payload.len() as i64;
                item.chunks.clear(); // Inline files do not use chunks
            }

            if let Some(ref cb) = self.progress_callback {
                if let Some((path, size)) = file_info.get(&item_id) {
                    cb(&ProgressEvent {
                        file_path: path.clone(),
                        bytes_written: *size,
                        total_size: *size,
                        is_completed: true,
                    });
                }
            }
        }

        // For regular files, ensure Payload column is set to None
        for &(item_id, _) in &regular_tasks {
            if let Some(item) = final_items.iter_mut().find(|it| it.id == Some(item_id)) {
                item.payload = None;
                item.chunks.clear();
            }
        }

        // Write regular file chunks
        if !regular_tasks.is_empty() {
            while let Ok(res) = rx_receiver.recv() {
                let chunk = res?;

                let exists = new_chunks.contains_key(&chunk.hash);
                if !exists {
                    let offset = file.seek(std::io::SeekFrom::End(0))?;
                    file.write_all(&chunk.data)?;
                    let comp_size = chunk.data.len() as u64;

                    new_chunks.insert(
                        chunk.hash.clone(),
                        EafChunk {
                            offset,
                            compressed_size: comp_size,
                            uncompressed_size: chunk.uncompressed_size as u64,
                            algorithm: chunk.algorithm as u8,
                        },
                    );
                }

                if let Some(item) = final_items
                    .iter_mut()
                    .find(|it| it.id == Some(chunk.item_id))
                {
                    item.chunks.push(ItemChunkRef {
                        hash: chunk.hash.clone(),
                        file_pos: chunk.file_pos as u64,
                        uncompressed_size: chunk.uncompressed_size as u64,
                    });
                }

                if let Some(ref cb) = self.progress_callback {
                    if let Some((path, total_size)) = file_info.get(&chunk.item_id) {
                        cb(&ProgressEvent {
                            file_path: path.clone(),
                            bytes_written: (chunk.file_pos + chunk.uncompressed_size as i64) as u64,
                            total_size: *total_size,
                            is_completed: (chunk.file_pos + chunk.uncompressed_size as i64) as u64
                                >= *total_size,
                        });
                    }
                }
            }
        }

        // Calculate and save compressed_size for large files
        for item_id in file_info.keys() {
            if let Some(item) = final_items.iter_mut().find(|it| it.id == Some(*item_id)) {
                if item.payload.is_none() {
                    let mut comp_sz = 0u64;
                    for chunk_ref in &item.chunks {
                        if let Some(c) = new_chunks.get(&chunk_ref.hash) {
                            comp_sz += c.compressed_size;
                        }
                    }
                    item.compressed_size = comp_sz as i64;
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
        mut writer: impl std::io::Write,
    ) -> EafResult<()> {
        if algorithm == 1 {
            let uncompressed = lz4_flex::block::decompress_size_prepended(compressed)
                .map_err(|e| EafError::Compression(e.to_string()))?;
            writer.write_all(&uncompressed)?;
        } else {
            zstd::stream::copy_decode(compressed, &mut writer)
                .map_err(|e| EafError::Compression(e.to_string()))?;
        }
        Ok(())
    }

    /// Extracts all items from the archive container to the specified destination directory.
    pub fn extract_all(&self, output_dir: &Path) -> EafResult<()> {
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
                    self.extract_file_internal(&item, &metadata, &mut file, &current_path)?;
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
        self.extract_file_internal(item, &metadata, &mut file, &current_path)?;
        self.restore_timestamps(&current_path, item)?;

        Ok(())
    }

    /// Extracts a single file's contents by its ID directly to a writer.
    pub fn extract_single_to_writer<W: std::io::Write>(
        &self,
        item_id: i64,
        mut writer: W,
    ) -> EafResult<()> {
        self.extract_file_data(item_id, &mut writer)
    }

    fn extract_file_data(&self, item_id: i64, writer: &mut dyn std::io::Write) -> EafResult<()> {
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
                        "Chunk hash {} not found in metadata",
                        chunk_ref.hash
                    ))
                })?;

                file.seek(std::io::SeekFrom::Start(chunk.offset))?;
                let mut compressed_data = vec![0u8; chunk.compressed_size as usize];
                file.read_exact(&mut compressed_data)?;

                self.decompress_payload(
                    &compressed_data[..],
                    chunk.algorithm as i32,
                    &mut *writer,
                )?;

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
    ) -> EafResult<()> {
        if let Some(ref compressed_data) = item.payload {
            let output_file = File::create(path)?;
            let mut writer = BufWriter::new(output_file);

            self.decompress_payload(
                &compressed_data[..],
                item.payload_algorithm as i32,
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
                    "Chunk hash {} not found in metadata",
                    chunk_ref.hash
                ))
            })?;

            file_reader.seek(std::io::SeekFrom::Start(chunk.offset))?;
            let mut compressed_data = vec![0u8; chunk.compressed_size as usize];
            file_reader.read_exact(&mut compressed_data)?;

            self.decompress_payload(&compressed_data[..], chunk.algorithm as i32, &mut writer)?;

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
}

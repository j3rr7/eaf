//! # EAF Core Library
//! High-performance `.eaf` archive format with content-defined chunking (FastCDC),
//! BLAKE3 hashing, and Zstd/LZ4 compression. Features:
//! - Deduplication via chunk hashing (single-instance storage).
//! - Small files (≤4 KB) inlined in metadata.
//! - Parallel processing for chunking/compression.

pub mod archiver;
pub mod traversal;

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::io::Read;
use std::path::{Path, PathBuf};
use thiserror::Error;

/// Error types returned by the EAF Core operations.
#[derive(Error, Debug)]
pub enum EafError {
    /// Error originating from metadata serialization/deserialization.
    #[error("Serialization error: {0}")]
    Serialization(#[from] bincode::Error),
    /// Error originating from OS file systems or standard IO.
    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),
    /// Error originating from SQLite database operations.
    #[error("Database error: {0}")]
    Database(#[from] rusqlite::Error),
    /// Compression or decompression execution failure.
    #[error("Compression error: {0}")]
    Compression(String),
    /// Path provided was invalid or cannot be resolved.
    #[error("Invalid path: {0}")]
    InvalidPath(PathBuf),
    /// Invalid format error.
    #[error("Format error: {0}")]
    Format(String),
    /// Other miscellaneous error strings.
    #[error("Other error: {0}")]
    Other(String),
}

/// A specialized Result type for EAF operations.
pub type EafResult<T> = std::result::Result<T, EafError>;

/// Represents progress updates during archiving or extraction.
#[derive(Debug, Clone)]
pub struct ProgressEvent {
    /// Path of the file currently being processed.
    pub file_path: PathBuf,
    /// Bytes successfully written or processed so far for this file.
    pub bytes_written: u64,
    /// Total size in bytes of the file being processed.
    pub total_size: u64,
    /// True if the current file has completed processing.
    pub is_completed: bool,
}

/// Callback function type triggered to report operation progress.
pub type ProgressCallback = Box<dyn Fn(&ProgressEvent) + Send + Sync>;

/// Configures SQLite performance-critical parameters - Kept for compatibility as no-op.
pub fn configure_connection(_path: &Path) -> EafResult<()> {
    Ok(())
}

/// The kind of node stored in the archive.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ItemKind {
    /// Standard file payload.
    File = 0,
    /// Standard directory.
    Folder = 1,
    /// Symbolic link pointing to a target path.
    Symlink = 2,
}

impl From<i32> for ItemKind {
    fn from(value: i32) -> Self {
        match value {
            1 => ItemKind::Folder,
            2 => ItemKind::Symlink,
            _ => ItemKind::File,
        }
    }
}

/// The compression level utilized for compressing payloads.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CompressionLevel {
    /// Extremely fast compression using LZ4 block format.
    Fast,
    /// Balanced standard compression using Zstandard (level 3).
    #[default]
    Normal,
    /// Maximum strength compression using Zstandard (level 19).
    Hard,
}

impl CompressionLevel {
    /// Maps the CompressionLevel enum to its corresponding Zstd compression level value.
    pub fn to_zstd_level(&self) -> i32 {
        match self {
            CompressionLevel::Fast => 1,
            CompressionLevel::Normal => 3,
            CompressionLevel::Hard => 19,
        }
    }
}

/// Comprehensive performance metrics tracking compression and decompression.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct EafMetrics {
    pub total_files: usize,
    pub total_uncompressed_bytes: u64,
    pub total_compressed_bytes: u64,

    pub inline_files_count: usize,
    pub inline_uncompressed_bytes: u64,
    pub inline_compressed_bytes_no_dict: u64,
    pub inline_compressed_bytes_with_dict: u64,

    pub dictionary_trained: bool,
    pub dictionary_training_time_ms: u128,
    pub dictionary_size_bytes: usize,

    pub decompression_latency_micro: u128,
    pub failed_decodes: usize,
}

/// Represents the metadata record for an item in the archive.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ArchiveItem {
    /// The unique identifier in the archive, or None if not yet saved.
    pub id: Option<i64>,
    /// The ID of the parent folder, or 0 if located at the archive root.
    pub parent_id: i64,
    /// The type of item (File, Folder, or Symlink).
    pub kind: ItemKind,
    /// The base name of the item.
    pub name: String,
    /// The path target if the item is a Symlink, otherwise None.
    pub symlink_target: Option<String>,
    /// Creation timestamp (Unix Epoch seconds), if available.
    pub created_at: Option<i64>,
    /// Modification timestamp (Unix Epoch seconds), if available.
    pub modified_at: Option<i64>,
    /// Access timestamp (Unix Epoch seconds), if available.
    pub accessed_at: Option<i64>,
    /// Uncompressed size of the file in bytes, or 0 for directories/symlinks.
    pub size: i64,
    /// Pre-calculated compressed size.
    pub compressed_size: i64,
    /// Inlined compressed payload if <= 4KB.
    pub payload: Option<Vec<u8>>,
    /// Payload algorithm: 0 = Zstd, 1 = LZ4, 2 = Zstd with Dict.
    pub payload_algorithm: u8,
    /// Associated dictionary ID for decoding, if payload_algorithm = 2 (Zstd with dict)
    #[serde(default)]
    pub dictionary_id: Option<i64>,
    /// Ordered list of chunks making up a large file.
    pub chunks: Vec<ItemChunkRef>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ItemChunkRef {
    /// The 32-byte binary hash of the unique chunk.
    pub hash: [u8; 32],
    /// Position within the uncompressed file.
    pub file_pos: u64,
    /// Size of this uncompressed chunk.
    pub uncompressed_size: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EafChunk {
    /// Index of the block containing this chunk.
    pub block_index: u32,
    /// Offset of the chunk in the decompressed block.
    pub block_offset: u32,
    /// Size of this uncompressed chunk.
    pub uncompressed_size: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EafBlock {
    /// Position of the compressed block in the archive file.
    pub offset: u64,
    /// Size of the compressed block.
    pub compressed_size: u64,
    /// Size of the uncompressed block data.
    pub uncompressed_size: u64,
    /// Compression algorithm: 0 = Zstd, 1 = LZ4.
    pub algorithm: u8,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct EafMetadata {
    pub items: Vec<ArchiveItem>,
    pub chunks: HashMap<[u8; 32], EafChunk>,
    pub blocks: Vec<EafBlock>,
    /// Maps dictionary ID to dictionary data
    #[serde(default)]
    pub dictionaries: HashMap<i64, Vec<u8>>,
}

/// Initializes database tables - Kept for compatibility as no-op.
pub fn initialize_db(_path: &Path) -> EafResult<()> {
    Ok(())
}

/// Initializes database with page size - Kept for compatibility as no-op.
pub fn initialize_db_with_page_size(_path: &Path, _page_size: u32) -> EafResult<()> {
    Ok(())
}

/// Helper to read metadata from an EAF file.
pub fn read_metadata_from_file<R: std::io::Read + std::io::Seek>(
    reader: &mut R,
) -> EafResult<EafMetadata> {
    use std::io::SeekFrom;

    // Read header (20 bytes)
    let mut header = [0u8; 20];
    reader.seek(SeekFrom::Start(0))?;
    reader.read_exact(&mut header)?;

    let is_v4 = &header[0..4] == b"EAF\x04";
    let is_v3 = &header[0..4] == b"EAF\x03";

    if !is_v4 && !is_v3 {
        return Err(EafError::Format("Invalid EAF magic header".into()));
    }

    let metadata_offset = u64::from_le_bytes(header[4..12].try_into().unwrap());
    let metadata_len = u64::from_le_bytes(header[12..20].try_into().unwrap());

    // Seek to metadata offset
    reader.seek(SeekFrom::Start(metadata_offset))?;
    let mut compressed_metadata = vec![0u8; metadata_len as usize];
    reader.read_exact(&mut compressed_metadata)?;

    // Decompress with Zstd
    let decompressed_metadata = zstd::bulk::decompress(&compressed_metadata, 100 * 1024 * 1024)
        .map_err(|e| EafError::Compression(format!("Failed to decompress metadata: {}", e)))?;

    if is_v3 {
        // Deserialize legacy Bincode format
        let metadata: EafMetadata = bincode::deserialize(&decompressed_metadata)
            .map_err(|e| EafError::Serialization(e))?;
        return Ok(metadata);
    }

    // SQLite Metadata v4 processing
    let temp_dir = std::env::temp_dir();
    let temp_path = temp_dir.join(format!(
        "eaf_meta_read_{}.db",
        std::time::UNIX_EPOCH.elapsed().unwrap().as_nanos()
    ));

    std::fs::write(&temp_path, &decompressed_metadata)?;

    let res = (|| -> EafResult<EafMetadata> {
        let conn = rusqlite::Connection::open(&temp_path)?;
        let mut metadata = EafMetadata::default();

        // Load blocks
        let mut stmt_block = conn.prepare(
            "SELECT id, file_offset, compressed_size, uncompressed_size, algorithm FROM blocks ORDER BY id"
        )?;
        let block_iter = stmt_block.query_map([], |row| {
            Ok(EafBlock {
                offset: row.get::<_, i64>(1)? as u64,
                compressed_size: row.get::<_, i64>(2)? as u64,
                uncompressed_size: row.get::<_, i64>(3)? as u64,
                algorithm: row.get::<_, i32>(4)? as u8,
            })
        })?;
        for block in block_iter {
            metadata.blocks.push(block?);
        }

        // Load chunks
        let mut stmt_chunks = conn.prepare(
            "SELECT hash, block_index, block_offset, uncompressed_size FROM chunks"
        )?;
        let chunk_iter = stmt_chunks.query_map([], |row| {
            let hash_vec: Vec<u8> = row.get(0)?;
            let mut hash = [0u8; 32];
            hash.copy_from_slice(&hash_vec[..32]);
            Ok((hash, EafChunk {
                block_index: row.get::<_, i64>(1)? as u32,
                block_offset: row.get::<_, i64>(2)? as u32,
                uncompressed_size: row.get::<_, i64>(3)? as u32,
            }))
        })?;
        for chunk in chunk_iter {
            let (hash, eaf_chunk) = chunk?;
            metadata.chunks.insert(hash, eaf_chunk);
        }

        // Load dictionaries
        let mut stmt_dict = conn.prepare("SELECT id, data FROM dictionaries")?;
        let dict_iter = stmt_dict.query_map([], |row| {
            let id: i64 = row.get(0)?;
            let data: Vec<u8> = row.get(1)?;
            Ok((id, data))
        })?;
        for dict in dict_iter {
            let (id, data) = dict?;
            metadata.dictionaries.insert(id, data);
        }

        // Load items and their chunks
        let mut stmt_items = conn.prepare(
            "SELECT id, parent_id, kind, name, symlink_target, created_at, modified_at, accessed_at, size, compressed_size, payload, payload_algorithm, dictionary_id FROM items"
        )?;
        let item_iter = stmt_items.query_map([], |row| {
            let id: i64 = row.get(0)?;
            Ok(ArchiveItem {
                id: Some(id),
                parent_id: row.get(1)?,
                kind: ItemKind::from(row.get::<_, i32>(2)?),
                name: row.get(3)?,
                symlink_target: row.get(4)?,
                created_at: row.get(5)?,
                modified_at: row.get(6)?,
                accessed_at: row.get(7)?,
                size: row.get(8)?,
                compressed_size: row.get(9)?,
                payload: row.get(10)?,
                payload_algorithm: row.get::<_, i32>(11)? as u8,
                dictionary_id: row.get(12)?,
                chunks: Vec::new(),
            })
        })?;

        let mut items = Vec::new();
        for item_res in item_iter {
            let mut item = item_res?;
            let item_id = item.id.unwrap();

            // Load item chunks
            let mut stmt_item_chunks = conn.prepare(
                "SELECT hash, file_pos, uncompressed_size FROM item_chunks WHERE item_id = ?1 ORDER BY position"
            )?;
            let item_chunk_iter = stmt_item_chunks.query_map(rusqlite::params![item_id], |row| {
                let hash_vec: Vec<u8> = row.get(0)?;
                let mut hash = [0u8; 32];
                hash.copy_from_slice(&hash_vec[..32]);
                Ok(ItemChunkRef {
                    hash,
                    file_pos: row.get::<_, i64>(1)? as u64,
                    uncompressed_size: row.get::<_, i64>(2)? as u64,
                })
            })?;
            for item_chunk in item_chunk_iter {
                item.chunks.push(item_chunk?);
            }
            items.push(item);
        }

        metadata.items = items;
        Ok(metadata)
    })();

    let _ = std::fs::remove_file(&temp_path);
    res
}

/// Helper to write metadata to an EAF file.
pub fn write_metadata_to_file<W: std::io::Write + std::io::Seek>(
    writer: &mut W,
    metadata: &EafMetadata,
) -> EafResult<()> {
    use std::io::SeekFrom;

    // Get current offset for metadata
    let metadata_offset = writer.seek(SeekFrom::End(0))?;

    let temp_dir = std::env::temp_dir();
    let temp_path = temp_dir.join(format!(
        "eaf_meta_write_{}.db",
        std::time::UNIX_EPOCH.elapsed().unwrap().as_nanos()
    ));

    let res = (|| -> EafResult<Vec<u8>> {
        let conn = rusqlite::Connection::open(&temp_path)?;
        conn.execute_batch(
            "PRAGMA journal_mode = OFF;
             PRAGMA synchronous = OFF;
             CREATE TABLE items (
                 id INTEGER PRIMARY KEY,
                 parent_id INTEGER NOT NULL,
                 kind INTEGER NOT NULL,
                 name TEXT NOT NULL,
                 symlink_target TEXT,
                 created_at INTEGER,
                 modified_at INTEGER,
                 accessed_at INTEGER,
                 size INTEGER NOT NULL,
                 compressed_size INTEGER NOT NULL,
                 payload BLOB,
                 payload_algorithm INTEGER NOT NULL,
                 dictionary_id INTEGER
             );
             CREATE INDEX idx_items_parent ON items(parent_id);

             CREATE TABLE item_chunks (
                 item_id INTEGER NOT NULL,
                 position INTEGER NOT NULL,
                 hash BLOB NOT NULL,
                 file_pos INTEGER NOT NULL,
                 uncompressed_size INTEGER NOT NULL,
                 PRIMARY KEY (item_id, position)
             );

             CREATE TABLE chunks (
                 hash BLOB PRIMARY KEY,
                 block_index INTEGER NOT NULL,
                 block_offset INTEGER NOT NULL,
                 uncompressed_size INTEGER NOT NULL
             );

             CREATE TABLE blocks (
                 id INTEGER PRIMARY KEY,
                 file_offset INTEGER NOT NULL,
                 compressed_size INTEGER NOT NULL,
                 uncompressed_size INTEGER NOT NULL,
                 algorithm INTEGER NOT NULL
             );

             CREATE TABLE dictionaries (
                 id INTEGER PRIMARY KEY,
                 data BLOB NOT NULL
             );"
        )?;

        conn.execute("BEGIN TRANSACTION;", [])?;

        // Insert items and their chunks
        let mut stmt_item = conn.prepare(
            "INSERT INTO items (id, parent_id, kind, name, symlink_target, created_at, modified_at, accessed_at, size, compressed_size, payload, payload_algorithm, dictionary_id)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)"
        )?;
        let mut stmt_item_chunk = conn.prepare(
            "INSERT INTO item_chunks (item_id, position, hash, file_pos, uncompressed_size)
             VALUES (?1, ?2, ?3, ?4, ?5)"
        )?;

        for item in &metadata.items {
            stmt_item.execute(rusqlite::params![
                item.id,
                item.parent_id,
                item.kind as i32,
                item.name,
                item.symlink_target,
                item.created_at,
                item.modified_at,
                item.accessed_at,
                item.size,
                item.compressed_size,
                item.payload,
                item.payload_algorithm as i32,
                item.dictionary_id
            ])?;

            for (pos, chunk) in item.chunks.iter().enumerate() {
                stmt_item_chunk.execute(rusqlite::params![
                    item.id,
                    pos as i64,
                    chunk.hash.as_ref(),
                    chunk.file_pos as i64,
                    chunk.uncompressed_size as i64
                ])?;
            }
        }

        // Insert chunks
        let mut stmt_chunk = conn.prepare(
            "INSERT INTO chunks (hash, block_index, block_offset, uncompressed_size)
             VALUES (?1, ?2, ?3, ?4)"
        )?;
        for (hash, chunk) in &metadata.chunks {
            stmt_chunk.execute(rusqlite::params![
                hash.as_ref(),
                chunk.block_index as i64,
                chunk.block_offset as i64,
                chunk.uncompressed_size as i64
            ])?;
        }

        // Insert blocks
        let mut stmt_block = conn.prepare(
            "INSERT INTO blocks (id, file_offset, compressed_size, uncompressed_size, algorithm)
             VALUES (?1, ?2, ?3, ?4, ?5)"
        )?;
        for (idx, block) in metadata.blocks.iter().enumerate() {
            stmt_block.execute(rusqlite::params![
                idx as i64,
                block.offset as i64,
                block.compressed_size as i64,
                block.uncompressed_size as i64,
                block.algorithm as i32
            ])?;
        }

        // Insert dictionaries
        let mut stmt_dict = conn.prepare(
            "INSERT INTO dictionaries (id, data) VALUES (?1, ?2)"
        )?;
        for (id, dict) in &metadata.dictionaries {
            stmt_dict.execute(rusqlite::params![
                id,
                dict
            ])?;
        }

        conn.execute("COMMIT TRANSACTION;", [])?;

        let db_bytes = std::fs::read(&temp_path)?;
        Ok(db_bytes)
    })();

    let _ = std::fs::remove_file(&temp_path);
    let db_bytes = res?;

    // Compress database bytes with Zstd (compression level 3)
    let compressed = zstd::bulk::compress(&db_bytes, 3)
        .map_err(|e| EafError::Compression(format!("Failed to compress metadata database: {}", e)))?;

    let metadata_len = compressed.len() as u64;

    // Write compressed metadata to the end of the file
    writer.write_all(&compressed)?;

    // Go back to start and write header
    writer.seek(SeekFrom::Start(0))?;
    writer.write_all(b"EAF\x04")?;
    writer.write_all(&metadata_offset.to_le_bytes())?;
    writer.write_all(&metadata_len.to_le_bytes())?;

    Ok(())
}

fn list_items_fpc_pack(conn: &rusqlite::Connection) -> EafResult<Vec<ArchiveItem>> {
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
    Ok(items)
}

/// Lists all items stored in the archive.
pub fn list_items(archive_path: &Path) -> EafResult<Vec<ArchiveItem>> {
    let mut file = std::fs::File::open(archive_path)?;
    let mut magic = [0u8; 16];
    let n = file.read(&mut magic).unwrap_or(0);

    if n >= 16
        && &magic[0..4] == b"Pack"
        && magic[4] == 0x00
        && magic[5] == 0x20
        && magic[6..16] == [0u8; 10]
    {
        // Legacy FPC Pack format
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

        let res = (|| -> EafResult<Vec<ArchiveItem>> {
            let conn = rusqlite::Connection::open(&temp_path)?;
            list_items_fpc_pack(&conn)
        })();

        let _ = std::fs::remove_file(&temp_path);
        res
    } else {
        // Default custom binary EAF format
        let metadata = read_metadata_from_file(&mut file)?;
        Ok(metadata.items)
    }
}

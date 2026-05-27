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
    Serialization(#[from] serde_json::Error),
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
    /// Payload algorithm: 0 = Zstd, 1 = LZ4.
    pub payload_algorithm: u8,
    /// Ordered list of chunks making up a large file.
    pub chunks: Vec<ItemChunkRef>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ItemChunkRef {
    /// The hash of the unique chunk.
    pub hash: String,
    /// Position within the uncompressed file.
    pub file_pos: u64,
    /// Size of this uncompressed chunk.
    pub uncompressed_size: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EafChunk {
    /// Offset in the archive file.
    pub offset: u64,
    /// Size of the compressed data in the archive.
    pub compressed_size: u64,
    /// Size of the uncompressed data.
    pub uncompressed_size: u64,
    /// Compression algorithm: 0 = Zstd, 1 = LZ4.
    pub algorithm: u8,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct EafMetadata {
    pub items: Vec<ArchiveItem>,
    pub chunks: HashMap<String, EafChunk>,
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

    if &header[0..4] != b"EAF\x02" {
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

    // Deserialize JSON
    let metadata: EafMetadata = serde_json::from_slice(&decompressed_metadata)?;
    Ok(metadata)
}

/// Helper to write metadata to an EAF file.
pub fn write_metadata_to_file<W: std::io::Write + std::io::Seek>(
    writer: &mut W,
    metadata: &EafMetadata,
) -> EafResult<()> {
    use std::io::SeekFrom;

    // Get current offset for metadata
    let metadata_offset = writer.seek(SeekFrom::End(0))?;

    // Serialize to JSON
    let serialized = serde_json::to_vec(metadata)?;

    // Compress with Zstd
    let compressed = zstd::bulk::compress(&serialized, 3)
        .map_err(|e| EafError::Compression(format!("Failed to compress metadata: {}", e)))?;

    let metadata_len = compressed.len() as u64;

    // Write compressed metadata
    writer.write_all(&compressed)?;

    // Go back to start and write header
    writer.seek(SeekFrom::Start(0))?;
    writer.write_all(b"EAF\x02")?;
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

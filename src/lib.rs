//! # EAF Core Library
//! High-performance `.eaf` archive format with streaming content-defined chunking (FastCDC),
//! BLAKE3 deduplication and integrity verification, Zstd/LZ4 compression, seekable sorted
//! chunk indexing, race-free staged extraction, and atomic publication.

pub mod archiver;
pub mod error;
pub mod format;
pub mod path_security;
pub mod pipeline;
pub mod traversal;

pub use error::{EafError, EafResult};
pub use format::{
    ArchiveFooter, ArchiveIndex, ArchiveItem, CHUNK_INDEX_ENTRY_SIZE, ChunkIndexEntry,
    CompressionLevel, EafChunk, EafMetadata, FOOTER_MAGIC, FOOTER_SIZE, FORMAT_VERSION,
    HEADER_MAGIC, HEADER_SIZE, ItemChunkRef, ItemKind, MAX_CHUNK_SIZE, MAX_COMPRESSED_CHUNK_SIZE,
    MAX_INLINE_SIZE, MetadataLimits, decode_item_record, format_hex_hash, parse_hex_hash,
    read_metadata_from_file, read_metadata_with_limits, validate_metadata_with_limits,
    write_metadata_to_file, write_metadata_with_limits,
};
pub use path_security::{
    SymlinkPolicy, is_windows_reserved_name, validate_entry_name, validate_symlink_target,
};
pub use pipeline::{
    ArchiveOptions, CancellationToken, ExtractOptions, ProgressCallback, ProgressControlCallback,
    ProgressDecision, ProgressEvent, ProgressPhase, VerificationReport,
};

use std::path::Path;

/// Streams and returns all items stored in a next-generation archive without loading the
/// chunk index table into memory.
pub fn list_items(archive_path: &Path) -> EafResult<Vec<ArchiveItem>> {
    list_items_with_limits(archive_path, MetadataLimits::default())
}

/// Streams and returns all items stored in an archive using custom [`MetadataLimits`].
pub fn list_items_with_limits(
    archive_path: &Path,
    limits: MetadataLimits,
) -> EafResult<Vec<ArchiveItem>> {
    let mut file = std::fs::File::open(archive_path)?;
    let index = ArchiveIndex::open(&mut file, limits)?;
    let mut items = Vec::with_capacity(index.footer.items_count.min(4096) as usize);
    index.stream_items(&mut file, |item| {
        items.push(item);
        Ok(())
    })?;
    Ok(items)
}

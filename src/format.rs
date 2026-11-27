use crate::error::{EafError, EafResult};
use crate::path_security::{validate_entry_name, validate_symlink_target};
use serde::de::{self, DeserializeSeed, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt;
use std::io::{Read, Seek, SeekFrom, Write};

/// Archive header size in bytes (`EAF\x03` + 16 reserved zero bytes).
pub const HEADER_SIZE: u64 = 20;
/// Archive footer size in bytes (versioned sectioned footer with BLAKE3 digests).
pub const FOOTER_SIZE: u64 = 160;
/// Fixed size in bytes of each record in the sorted seekable chunk index.
pub const CHUNK_INDEX_ENTRY_SIZE: u64 = 64;
/// Container header magic bytes.
pub const HEADER_MAGIC: &[u8; 4] = b"EAF\x03";
/// Metadata/index footer magic bytes.
pub const FOOTER_MAGIC: &[u8; 8] = b"EAFIDX03";
/// Current sectioned index format schema version (v3: compressed items, `u32` chunk indices,
/// solid-block slices, and Raw/Stored bypass).
pub const FORMAT_VERSION: u32 = 3;
/// Footer flag indicating the items section is Zstd-compressed on disk.
pub const FLAG_ITEMS_COMPRESSED: u32 = 1 << 0;

/// Compression algorithm ID: Zstandard.
pub const ALGO_ZSTD: u8 = 0;
/// Compression algorithm ID: LZ4 block (with 4-byte LE uncompressed size prefix).
pub const ALGO_LZ4: u8 = 1;
/// Compression algorithm ID: Raw / Stored (uncompressed bypass for incompressible blocks).
pub const ALGO_RAW: u8 = 2;

/// Maximum uncompressed size of an inline file payload stored directly inside item metadata.
pub const MAX_INLINE_SIZE: u64 = 64 * 1024;
/// Maximum uncompressed size of a single FastCDC chunk or shared solid block (8 MiB).
pub const MAX_CHUNK_SIZE: u64 = 8 * 1024 * 1024;
/// Maximum compressed size of a single chunk or inline payload.
pub const MAX_COMPRESSED_CHUNK_SIZE: u64 = MAX_CHUNK_SIZE + 65_536;
/// Maximum number of bytes accepted in a single length-prefixed item record by default.
pub const DEFAULT_MAX_ITEM_RECORD_BYTES: usize = 4 * 1024 * 1024;
/// Maximum uncompressed size of the items section by default (100 MiB).
pub const DEFAULT_MAX_ITEMS_SECTION_BYTES: u64 = 100 * 1024 * 1024;
/// Maximum size of the chunk index section by default (256 MiB = 4,194,304 chunks).
pub const DEFAULT_MAX_CHUNKS_SECTION_BYTES: u64 = 256 * 1024 * 1024;

/// Configurable resource bounds enforced during archive header, footer, and metadata decoding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MetadataLimits {
    /// Maximum total bytes allowed in the items section (both on-disk and decompressed).
    pub max_items_section_bytes: u64,
    /// Maximum total bytes allowed in the fixed-record chunk index section.
    pub max_chunks_section_bytes: u64,
    /// Maximum number of archive items.
    pub max_items: usize,
    /// Maximum number of unique chunks in the chunk index.
    pub max_chunks: usize,
    /// Maximum encoded byte length of a single item record.
    pub max_item_record_bytes: usize,
    /// Maximum number of chunk references allowed on a single file item.
    pub max_chunks_per_item: usize,
    /// Maximum cumulative chunk references across all items.
    pub max_total_chunk_refs: usize,
    /// Maximum byte length of a single item name.
    pub max_name_bytes: usize,
    /// Maximum byte length of a symlink target string.
    pub max_symlink_target_bytes: usize,
    /// Maximum directory tree nesting depth.
    pub max_path_depth: usize,
}

impl Default for MetadataLimits {
    fn default() -> Self {
        Self {
            max_items_section_bytes: DEFAULT_MAX_ITEMS_SECTION_BYTES,
            max_chunks_section_bytes: DEFAULT_MAX_CHUNKS_SECTION_BYTES,
            max_items: 1_000_000,
            max_chunks: 4_000_000,
            max_item_record_bytes: DEFAULT_MAX_ITEM_RECORD_BYTES,
            max_chunks_per_item: 1_000_000,
            max_total_chunk_refs: 4_000_000,
            max_name_bytes: 4096,
            max_symlink_target_bytes: 4096,
            max_path_depth: 256,
        }
    }
}

/// High-level preset profiles balancing compression ratio, throughput, and dedup granularity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ChunkingProfile {
    /// Default all-around profile: 256 KiB min / 1 MiB avg / 4 MiB max FastCDC chunks,
    /// packing files <= 64 KiB into 2 MiB shared solid blocks.
    #[default]
    Balanced,
    /// Fine-grained deduplication profile (backup-style): 16 KiB min / 64 KiB avg /
    /// 256 KiB max FastCDC chunks, with 4 KiB inline payloads.
    Dedup,
    /// High compression ratio profile: 512 KiB min / 2 MiB avg / 4 MiB max FastCDC chunks,
    /// packing files <= 256 KiB into 4 MiB shared solid blocks.
    Archive,
}

/// Detailed FastCDC chunking and small-file packing parameters.
///
/// Created from a [`ChunkingProfile`] preset and individually overridable via manual settings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChunkingConfig {
    /// FastCDC minimum chunk size in bytes (`>= 64`, `<= avg_chunk_size`).
    pub min_chunk_size: u32,
    /// FastCDC target average chunk size in bytes (`>= min_chunk_size`, `<= max_chunk_size`).
    pub avg_chunk_size: u32,
    /// FastCDC maximum chunk size in bytes (`>= avg_chunk_size`, `<= MAX_CHUNK_SIZE`).
    pub max_chunk_size: u32,
    /// Files with size `<= small_file_threshold` are grouped into shared solid blocks for
    /// cross-file compression. Set to `0` to disable solid packing.
    pub small_file_threshold: u64,
    /// Target uncompressed size of each shared solid block (`<= MAX_CHUNK_SIZE`).
    pub solid_block_target_size: usize,
    /// When solid packing is disabled (or for files smaller than this when `small_file_threshold == 0`),
    /// files `<= inline_threshold` are stored inline in item metadata (`<= MAX_INLINE_SIZE`).
    pub inline_threshold: u64,
}

impl Default for ChunkingConfig {
    fn default() -> Self {
        Self::from_profile(ChunkingProfile::Balanced)
    }
}

impl ChunkingConfig {
    /// Builds a [`ChunkingConfig`] from a preset [`ChunkingProfile`].
    pub const fn from_profile(profile: ChunkingProfile) -> Self {
        match profile {
            ChunkingProfile::Balanced => Self {
                min_chunk_size: 256 * 1024,
                avg_chunk_size: 1024 * 1024,
                max_chunk_size: 4 * 1024 * 1024,
                small_file_threshold: 64 * 1024,
                solid_block_target_size: 2 * 1024 * 1024,
                inline_threshold: 0,
            },
            ChunkingProfile::Dedup => Self {
                min_chunk_size: 16 * 1024,
                avg_chunk_size: 64 * 1024,
                max_chunk_size: 256 * 1024,
                small_file_threshold: 0,
                solid_block_target_size: 256 * 1024,
                inline_threshold: 4096,
            },
            ChunkingProfile::Archive => Self {
                min_chunk_size: 512 * 1024,
                avg_chunk_size: 2 * 1024 * 1024,
                max_chunk_size: 4 * 1024 * 1024,
                small_file_threshold: 256 * 1024,
                solid_block_target_size: 4 * 1024 * 1024,
                inline_threshold: 0,
            },
        }
    }

    /// Validates all chunking and solid-packing parameters against format bounds.
    pub fn validate(&self) -> EafResult<()> {
        if self.min_chunk_size < 64
            || self.min_chunk_size > self.avg_chunk_size
            || self.avg_chunk_size > self.max_chunk_size
            || (self.max_chunk_size as u64) > MAX_CHUNK_SIZE
        {
            return Err(EafError::Format(format!(
                "Invalid FastCDC chunk sizes (min={}, avg={}, max={}, limit={})",
                self.min_chunk_size, self.avg_chunk_size, self.max_chunk_size, MAX_CHUNK_SIZE
            )));
        }
        if self.small_file_threshold > 0
            && (self.solid_block_target_size == 0
                || (self.solid_block_target_size as u64) > MAX_CHUNK_SIZE
                || self.small_file_threshold > self.solid_block_target_size as u64)
        {
            return Err(EafError::Format(format!(
                "Invalid solid block config (small_file_threshold={}, solid_block_target_size={}, limit={})",
                self.small_file_threshold, self.solid_block_target_size, MAX_CHUNK_SIZE
            )));
        }
        if self.inline_threshold > MAX_INLINE_SIZE {
            return Err(EafError::Format(format!(
                "Inline threshold {} exceeds maximum {}",
                self.inline_threshold, MAX_INLINE_SIZE
            )));
        }
        Ok(())
    }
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

/// The compression level utilized for compressing payloads.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CompressionLevel {
    /// Extremely fast compression using LZ4 block format.
    Fast,
    /// Balanced standard compression using Zstandard (level 3).
    #[default]
    Normal,
    /// High-ratio compression using Zstandard (level 9 — fast strong compression).
    Hard,
    /// Maximum compression using Zstandard (level 19 — slowest, smallest output).
    Ultra,
    /// Explicit manual Zstandard compression level override (clamped to `1..=22`).
    Zstd(i32),
}

impl CompressionLevel {
    /// Maps the CompressionLevel enum to its corresponding Zstd compression level value.
    pub fn to_zstd_level(&self) -> i32 {
        match *self {
            CompressionLevel::Fast => 1,
            CompressionLevel::Normal => 3,
            CompressionLevel::Hard => 9,
            CompressionLevel::Ultra => 19,
            CompressionLevel::Zstd(lvl) => lvl.clamp(1, 22),
        }
    }
}

/// Represents the metadata record for an item in the archive.
#[derive(Debug, Clone, PartialEq, Eq)]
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
    /// Pre-calculated compressed size (proportional for slices of shared solid blocks).
    pub compressed_size: i64,
    /// BLAKE3 digest of the full uncompressed file content (`Some` for files, `None` otherwise).
    pub content_hash: Option<[u8; 32]>,
    /// Inlined compressed payload (used when inline mode is enabled).
    pub payload: Option<Vec<u8>>,
    /// Payload algorithm: 0 = Zstd, 1 = LZ4, 2 = Raw.
    pub payload_algorithm: u8,
    /// Ordered list of chunk/solid-block slices making up a file.
    pub chunks: Vec<ItemChunkRef>,
}

/// Reference to a deduplicated chunk or slice inside a shared solid block belonging to a file item.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ItemChunkRef {
    /// Lowercase hex BLAKE3 hash of the unique chunk or solid block.
    pub hash: String,
    /// Position within the uncompressed file.
    pub file_pos: u64,
    /// Byte offset inside the decompressed chunk/block (`0` for dedicated chunks;
    /// `>= 0` for small files packed inside a shared solid block).
    pub block_offset: u64,
    /// Size of this slice in uncompressed bytes.
    pub uncompressed_size: u64,
}

/// Compact on-wire chunk reference storing a `u32` index into the sorted chunk index table
/// instead of a 64-byte hex string and redundant `file_pos`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
struct ItemChunkRefWire {
    chunk_idx: u32,
    block_offset: u64,
    uncompressed_size: u64,
}

#[derive(Serialize)]
struct ArchiveItemWireRef<'a> {
    id: Option<i64>,
    parent_id: i64,
    kind: ItemKind,
    name: &'a str,
    symlink_target: Option<&'a str>,
    created_at: Option<i64>,
    modified_at: Option<i64>,
    accessed_at: Option<i64>,
    size: i64,
    compressed_size: i64,
    content_hash: Option<[u8; 32]>,
    payload: Option<&'a [u8]>,
    payload_algorithm: u8,
    chunks: Vec<ItemChunkRefWire>,
}

#[derive(Debug, Clone)]
struct ArchiveItemWireOwned {
    id: Option<i64>,
    parent_id: i64,
    kind: ItemKind,
    name: String,
    symlink_target: Option<String>,
    created_at: Option<i64>,
    modified_at: Option<i64>,
    accessed_at: Option<i64>,
    size: i64,
    compressed_size: i64,
    content_hash: Option<[u8; 32]>,
    payload: Option<Vec<u8>>,
    payload_algorithm: u8,
    chunks: Vec<ItemChunkRefWire>,
}

/// Location and compression metadata for a unique chunk or solid block in the archive payload region.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EafChunk {
    /// Offset in the archive file.
    pub offset: u64,
    /// Size of the stored data in the archive.
    pub compressed_size: u64,
    /// Size of the uncompressed data.
    pub uncompressed_size: u64,
    /// Compression algorithm: 0 = Zstd, 1 = LZ4, 2 = Raw.
    pub algorithm: u8,
}

/// Computes the deterministic compressed size attributed to a slice of `chunk`.
pub fn slice_compressed_size(chunk: &EafChunk, slice_uncompressed: u64) -> u64 {
    if slice_uncompressed == 0 || chunk.uncompressed_size == 0 {
        return 0;
    }
    if slice_uncompressed == chunk.uncompressed_size {
        chunk.compressed_size
    } else {
        ((chunk.compressed_size as u128 * slice_uncompressed as u128)
            .div_ceil(chunk.uncompressed_size as u128)) as u64
    }
}

/// Full in-memory representation of archive items and chunk table.
#[derive(Debug, Clone, Default)]
pub struct EafMetadata {
    pub items: Vec<ArchiveItem>,
    pub chunks: HashMap<String, EafChunk>,
}

/// Fixed 64-byte record stored in the sorted seekable chunk index.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChunkIndexEntry {
    pub hash: [u8; 32],
    pub offset: u64,
    pub compressed_size: u64,
    pub uncompressed_size: u64,
    pub algorithm: u8,
}

impl ChunkIndexEntry {
    pub fn to_bytes(&self) -> [u8; 64] {
        let mut out = [0u8; 64];
        out[0..32].copy_from_slice(&self.hash);
        out[32..40].copy_from_slice(&self.offset.to_le_bytes());
        out[40..48].copy_from_slice(&self.compressed_size.to_le_bytes());
        out[48..56].copy_from_slice(&self.uncompressed_size.to_le_bytes());
        out[56] = self.algorithm;
        out
    }

    pub fn from_bytes(bytes: &[u8; 64]) -> EafResult<Self> {
        if bytes[57..64].iter().any(|&b| b != 0) {
            return Err(EafError::Format(
                "Non-zero reserved bytes in chunk index record".into(),
            ));
        }
        let mut hash = [0u8; 32];
        hash.copy_from_slice(&bytes[0..32]);
        let offset = read_u64_le(&bytes[32..40])?;
        let compressed_size = read_u64_le(&bytes[40..48])?;
        let uncompressed_size = read_u64_le(&bytes[48..56])?;
        let algorithm = bytes[56];
        Ok(Self {
            hash,
            offset,
            compressed_size,
            uncompressed_size,
            algorithm,
        })
    }

    pub fn validate(&self, items_offset: u64) -> EafResult<u64> {
        let end = self
            .offset
            .checked_add(self.compressed_size)
            .ok_or_else(|| EafError::Format("Chunk bounds overflow".into()))?;
        if self.algorithm > ALGO_RAW
            || self.compressed_size == 0
            || self.uncompressed_size == 0
            || self.compressed_size > MAX_COMPRESSED_CHUNK_SIZE
            || self.uncompressed_size > MAX_CHUNK_SIZE
            || (self.algorithm == ALGO_RAW && self.compressed_size != self.uncompressed_size)
            || self.offset < HEADER_SIZE
            || end > items_offset
        {
            return Err(EafError::Format(
                "Invalid chunk bounds, size, or algorithm".into(),
            ));
        }
        Ok(end)
    }

    pub fn to_eaf_chunk(&self) -> EafChunk {
        EafChunk {
            offset: self.offset,
            compressed_size: self.compressed_size,
            uncompressed_size: self.uncompressed_size,
            algorithm: self.algorithm,
        }
    }
}

/// Parsed and validated 160-byte archive footer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArchiveFooter {
    pub version: u32,
    pub flags: u32,
    pub items_offset: u64,
    pub items_len: u64,
    pub items_count: u64,
    pub chunks_offset: u64,
    pub chunks_len: u64,
    pub chunks_count: u64,
    pub items_digest: [u8; 32],
    pub chunks_digest: [u8; 32],
}

impl ArchiveFooter {
    pub fn to_bytes(&self) -> [u8; 160] {
        let mut buf = [0u8; 160];
        buf[0..8].copy_from_slice(FOOTER_MAGIC);
        buf[8..12].copy_from_slice(&self.version.to_le_bytes());
        buf[12..16].copy_from_slice(&self.flags.to_le_bytes());
        buf[16..24].copy_from_slice(&self.items_offset.to_le_bytes());
        buf[24..32].copy_from_slice(&self.items_len.to_le_bytes());
        buf[32..40].copy_from_slice(&self.items_count.to_le_bytes());
        buf[40..48].copy_from_slice(&self.chunks_offset.to_le_bytes());
        buf[48..56].copy_from_slice(&self.chunks_len.to_le_bytes());
        buf[56..64].copy_from_slice(&self.chunks_count.to_le_bytes());
        buf[64..96].copy_from_slice(&self.items_digest);
        buf[96..128].copy_from_slice(&self.chunks_digest);
        let footer_digest = blake3::hash(&buf[0..128]);
        buf[128..160].copy_from_slice(footer_digest.as_bytes());
        buf
    }

    pub fn parse(buf: &[u8; 160], file_len: u64, limits: &MetadataLimits) -> EafResult<Self> {
        if &buf[0..8] != FOOTER_MAGIC {
            return Err(EafError::Format("Invalid metadata footer".into()));
        }
        let expected_footer_digest = blake3::hash(&buf[0..128]);
        if expected_footer_digest.as_bytes() != &buf[128..160] {
            return Err(EafError::Integrity("Footer checksum mismatch".into()));
        }
        let version = read_u32_le(&buf[8..12])?;
        let flags = read_u32_le(&buf[12..16])?;
        if version != FORMAT_VERSION || (flags & !FLAG_ITEMS_COMPRESSED) != 0 {
            return Err(EafError::Format(
                "Unsupported metadata version or flags".into(),
            ));
        }
        let items_offset = read_u64_le(&buf[16..24])?;
        let items_len = read_u64_le(&buf[24..32])?;
        let items_count = read_u64_le(&buf[32..40])?;
        let chunks_offset = read_u64_le(&buf[40..48])?;
        let chunks_len = read_u64_le(&buf[48..56])?;
        let chunks_count = read_u64_le(&buf[56..64])?;
        let mut items_digest = [0u8; 32];
        items_digest.copy_from_slice(&buf[64..96]);
        let mut chunks_digest = [0u8; 32];
        chunks_digest.copy_from_slice(&buf[96..128]);

        let footer_start = file_len
            .checked_sub(FOOTER_SIZE)
            .ok_or_else(|| EafError::Format("Archive shorter than footer".into()))?;

        if items_offset < HEADER_SIZE
            || items_offset.checked_add(items_len) != Some(chunks_offset)
            || chunks_offset.checked_add(chunks_len) != Some(footer_start)
            || chunks_count.checked_mul(CHUNK_INDEX_ENTRY_SIZE) != Some(chunks_len)
        {
            return Err(EafError::Format("Invalid metadata bounds or size".into()));
        }

        if items_len > limits.max_items_section_bytes {
            return Err(EafError::LimitExceeded(format!(
                "Items section length {} exceeds limit {}",
                items_len, limits.max_items_section_bytes
            )));
        }
        if chunks_len > limits.max_chunks_section_bytes {
            return Err(EafError::LimitExceeded(format!(
                "Chunk index section length {} exceeds limit {}",
                chunks_len, limits.max_chunks_section_bytes
            )));
        }
        if items_count > limits.max_items as u64 {
            return Err(EafError::LimitExceeded(format!(
                "Item count {} exceeds limit {}",
                items_count, limits.max_items
            )));
        }
        if chunks_count > limits.max_chunks as u64 {
            return Err(EafError::LimitExceeded(format!(
                "Chunk count {} exceeds limit {}",
                chunks_count, limits.max_chunks
            )));
        }

        Ok(Self {
            version,
            flags,
            items_offset,
            items_len,
            items_count,
            chunks_offset,
            chunks_len,
            chunks_count,
            items_digest,
            chunks_digest,
        })
    }

    pub fn items_compressed(&self) -> bool {
        (self.flags & FLAG_ITEMS_COMPRESSED) != 0
    }
}

/// Seekable reader handle for an archive's validated header and footer.
/// Allows streaming items and O(log N) / O(1) on-disk chunk index lookups without loading
/// the entire metadata object into memory.
#[derive(Debug, Clone)]
pub struct ArchiveIndex {
    pub footer: ArchiveFooter,
    pub limits: MetadataLimits,
}

impl ArchiveIndex {
    /// Validates the 20-byte archive header and 160-byte checksummed footer without
    /// loading the item table or chunk index into memory.
    pub fn open<R: Read + Seek>(reader: &mut R, limits: MetadataLimits) -> EafResult<Self> {
        let file_len = reader.seek(SeekFrom::End(0))?;
        if file_len < HEADER_SIZE + FOOTER_SIZE {
            return Err(EafError::Format(
                "Archive is shorter than its header and footer".into(),
            ));
        }

        let mut header = [0u8; 20];
        reader.seek(SeekFrom::Start(0))?;
        reader.read_exact(&mut header)?;
        if &header[0..4] != HEADER_MAGIC {
            return Err(EafError::Format("Invalid EAF magic header".into()));
        }
        if header[4..].iter().any(|&b| b != 0) {
            return Err(EafError::Format("Unsupported header flags".into()));
        }

        let mut footer_bytes = [0u8; 160];
        reader.seek(SeekFrom::End(-(FOOTER_SIZE as i64)))?;
        reader.read_exact(&mut footer_bytes)?;
        let footer = ArchiveFooter::parse(&footer_bytes, file_len, &limits)?;
        Ok(Self { footer, limits })
    }

    /// Reads the `idx`-th 64-byte record from the chunk index section in O(1) seek time.
    pub fn read_chunk_entry_at<R: Read + Seek>(
        &self,
        reader: &mut R,
        idx: u64,
    ) -> EafResult<ChunkIndexEntry> {
        if idx >= self.footer.chunks_count {
            return Err(EafError::Format("Chunk index out of bounds".into()));
        }
        let pos = self.footer.chunks_offset + idx * CHUNK_INDEX_ENTRY_SIZE;
        reader.seek(SeekFrom::Start(pos))?;
        let mut rec = [0u8; 64];
        reader.read_exact(&mut rec)?;
        let entry = ChunkIndexEntry::from_bytes(&rec)?;
        entry.validate(self.footer.items_offset)?;
        Ok(entry)
    }

    /// Performs an O(log N) binary search directly on disk in the sorted 64-byte chunk index.
    pub fn lookup_chunk<R: Read + Seek>(
        &self,
        reader: &mut R,
        hash: &[u8; 32],
    ) -> EafResult<Option<EafChunk>> {
        let mut lo = 0u64;
        let mut hi = self.footer.chunks_count;
        let mut rec = [0u8; 64];

        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            let pos = self.footer.chunks_offset + mid * CHUNK_INDEX_ENTRY_SIZE;
            reader.seek(SeekFrom::Start(pos))?;
            reader.read_exact(&mut rec)?;
            let entry = ChunkIndexEntry::from_bytes(&rec)?;
            match entry.hash.cmp(hash) {
                std::cmp::Ordering::Equal => {
                    entry.validate(self.footer.items_offset)?;
                    return Ok(Some(entry.to_eaf_chunk()));
                }
                std::cmp::Ordering::Less => lo = mid + 1,
                std::cmp::Ordering::Greater => hi = mid,
            }
        }
        Ok(None)
    }

    /// Streams each length-prefixed item wire record while verifying `items_digest` on the
    /// on-disk bytes and bounding decompressed output to `limits.max_items_section_bytes`.
    fn stream_items_wire<R: Read + Seek, F>(&self, reader: &mut R, mut on_wire: F) -> EafResult<()>
    where
        F: FnMut(ArchiveItemWireOwned) -> EafResult<()>,
    {
        reader.seek(SeekFrom::Start(self.footer.items_offset))?;
        let mut raw_stream = HashLimitedReader {
            inner: reader,
            remaining: self.footer.items_len,
            hasher: blake3::Hasher::new(),
        };

        if self.footer.items_compressed() {
            let mut decoder = zstd::stream::read::Decoder::new(&mut raw_stream)
                .map_err(|e| EafError::Compression(e.to_string()))?;
            read_wire_records_from_stream(
                &mut decoder,
                self.footer.items_count,
                self.footer.chunks_count,
                &self.limits,
                &mut on_wire,
            )?;
            // Ensure no trailing uncompressed bytes exist inside the Zstd stream.
            let mut extra = [0u8; 1];
            if decoder
                .read(&mut extra)
                .map_err(|e| EafError::Compression(e.to_string()))?
                != 0
            {
                return Err(EafError::Format(
                    "Trailing uncompressed bytes in items section".into(),
                ));
            }
            drop(decoder);
            // Ensure no trailing compressed bytes exist past the Zstd frame.
            if raw_stream.remaining != 0 {
                return Err(EafError::Format(
                    "Trailing compressed bytes in items section".into(),
                ));
            }
        } else {
            read_wire_records_from_stream(
                &mut raw_stream,
                self.footer.items_count,
                self.footer.chunks_count,
                &self.limits,
                &mut on_wire,
            )?;
            if raw_stream.remaining != 0 {
                return Err(EafError::Format("Trailing bytes in items section".into()));
            }
        }

        if raw_stream.hasher.finalize().as_bytes() != &self.footer.items_digest {
            return Err(EafError::Integrity(
                "Items section checksum mismatch".into(),
            ));
        }
        Ok(())
    }

    /// Streams each item from disk, resolving chunk hashes without loading the full chunk map.
    pub fn stream_items<R: Read + Seek, F>(&self, reader: &mut R, mut on_item: F) -> EafResult<()>
    where
        F: FnMut(ArchiveItem) -> EafResult<()>,
    {
        // Read just the 32-byte hashes from the chunk index if chunks exist (32 B/chunk).
        let chunk_hashes = if self.footer.chunks_count > 0 {
            self.read_chunk_hashes_verified(reader)?
        } else {
            Vec::new()
        };

        self.stream_items_wire(reader, |wire| {
            let item = materialize_item(wire, |idx| {
                chunk_hashes
                    .get(idx as usize)
                    .copied()
                    .ok_or_else(|| EafError::Format("Chunk index out of bounds".into()))
            })?;
            on_item(item)
        })
    }

    /// Streams and verifies the chunk index section digest, strict sort order, and bounds.
    pub fn verify_chunk_index_stream<R: Read + Seek>(&self, reader: &mut R) -> EafResult<()> {
        reader.seek(SeekFrom::Start(self.footer.chunks_offset))?;
        let mut hasher = blake3::Hasher::new();
        let mut prev_hash: Option<[u8; 32]> = None;
        let mut ranges = Vec::with_capacity(self.footer.chunks_count.min(4096) as usize);
        let mut rec = [0u8; 64];

        for _ in 0..self.footer.chunks_count {
            reader.read_exact(&mut rec)?;
            hasher.update(&rec);
            let entry = ChunkIndexEntry::from_bytes(&rec)?;
            if let Some(prev) = prev_hash
                && entry.hash <= prev
            {
                return Err(EafError::Format(
                    "Chunk index is not strictly sorted by hash".into(),
                ));
            }
            prev_hash = Some(entry.hash);
            let end = entry.validate(self.footer.items_offset)?;
            ranges.push((entry.offset, end));
        }

        if hasher.finalize().as_bytes() != &self.footer.chunks_digest {
            return Err(EafError::Integrity(
                "Chunk index section checksum mismatch".into(),
            ));
        }
        ranges.sort_unstable();
        if ranges.windows(2).any(|pair| pair[0].1 > pair[1].0) {
            return Err(EafError::Format("Overlapping chunk ranges".into()));
        }
        Ok(())
    }

    fn read_chunk_hashes_verified<R: Read + Seek>(
        &self,
        reader: &mut R,
    ) -> EafResult<Vec<[u8; 32]>> {
        reader.seek(SeekFrom::Start(self.footer.chunks_offset))?;
        let mut hasher = blake3::Hasher::new();
        let mut prev_hash: Option<[u8; 32]> = None;
        let mut hashes = Vec::with_capacity(self.footer.chunks_count.min(4096) as usize);
        let mut rec = [0u8; 64];

        for _ in 0..self.footer.chunks_count {
            reader.read_exact(&mut rec)?;
            hasher.update(&rec);
            let entry = ChunkIndexEntry::from_bytes(&rec)?;
            if let Some(prev) = prev_hash
                && entry.hash <= prev
            {
                return Err(EafError::Format(
                    "Chunk index is not strictly sorted by hash".into(),
                ));
            }
            prev_hash = Some(entry.hash);
            entry.validate(self.footer.items_offset)?;
            hashes.push(entry.hash);
        }

        if hasher.finalize().as_bytes() != &self.footer.chunks_digest {
            return Err(EafError::Integrity(
                "Chunk index section checksum mismatch".into(),
            ));
        }
        Ok(hashes)
    }

    /// Finds a single item by ID by streaming the items section (verifying both section digests)
    /// and resolving only that item's chunk references via O(1) index lookups.
    pub fn find_item_by_id<R: Read + Seek>(
        &self,
        reader: &mut R,
        target_id: i64,
    ) -> EafResult<Option<ArchiveItem>> {
        if target_id <= 0 {
            return Ok(None);
        }
        let mut found_wire = None;
        self.stream_items_wire(reader, |wire| {
            if wire.id == Some(target_id) {
                if found_wire.is_some() {
                    return Err(EafError::Format("Duplicate item ID".into()));
                }
                found_wire = Some(wire);
            }
            Ok(())
        })?;
        self.verify_chunk_index_stream(reader)?;
        let Some(wire) = found_wire else {
            return Ok(None);
        };
        let item = materialize_item(wire, |idx| {
            let entry = self.read_chunk_entry_at(reader, idx as u64)?;
            Ok(entry.hash)
        })?;
        validate_single_item_basics(&item, &self.limits)?;
        Ok(Some(item))
    }

    /// Reads and validates the full `EafMetadata` into memory using the configured limits.
    pub fn read_all_metadata<R: Read + Seek>(&self, reader: &mut R) -> EafResult<EafMetadata> {
        reader.seek(SeekFrom::Start(self.footer.chunks_offset))?;
        let mut hasher = blake3::Hasher::new();
        let mut chunks = HashMap::with_capacity(self.footer.chunks_count.min(4096) as usize);
        let mut chunk_hashes = Vec::with_capacity(self.footer.chunks_count.min(4096) as usize);
        let mut prev_hash: Option<[u8; 32]> = None;
        let mut rec = [0u8; 64];

        for _ in 0..self.footer.chunks_count {
            reader.read_exact(&mut rec)?;
            hasher.update(&rec);
            let entry = ChunkIndexEntry::from_bytes(&rec)?;
            if let Some(prev) = prev_hash
                && entry.hash <= prev
            {
                return Err(EafError::Format(
                    "Chunk index is not strictly sorted by hash".into(),
                ));
            }
            prev_hash = Some(entry.hash);
            entry.validate(self.footer.items_offset)?;
            chunk_hashes.push(entry.hash);
            chunks.insert(format_hex_hash(&entry.hash), entry.to_eaf_chunk());
        }

        if hasher.finalize().as_bytes() != &self.footer.chunks_digest {
            return Err(EafError::Integrity(
                "Chunk index section checksum mismatch".into(),
            ));
        }

        let mut items = Vec::with_capacity(self.footer.items_count.min(4096) as usize);
        self.stream_items_wire(reader, |wire| {
            let item = materialize_item(wire, |idx| {
                chunk_hashes
                    .get(idx as usize)
                    .copied()
                    .ok_or_else(|| EafError::Format("Chunk index out of bounds".into()))
            })?;
            items.push(item);
            Ok(())
        })?;

        let metadata = EafMetadata { items, chunks };
        validate_metadata_with_limits(&metadata, self.footer.items_offset, &self.limits)?;
        Ok(metadata)
    }
}

fn materialize_item<F>(wire: ArchiveItemWireOwned, mut resolve_hash: F) -> EafResult<ArchiveItem>
where
    F: FnMut(u32) -> EafResult<[u8; 32]>,
{
    let mut chunks = Vec::with_capacity(wire.chunks.len());
    let mut file_pos = 0u64;
    for r in wire.chunks {
        let hash_bytes = resolve_hash(r.chunk_idx)?;
        chunks.push(ItemChunkRef {
            hash: format_hex_hash(&hash_bytes),
            file_pos,
            block_offset: r.block_offset,
            uncompressed_size: r.uncompressed_size,
        });
        file_pos = file_pos
            .checked_add(r.uncompressed_size)
            .ok_or_else(|| EafError::Format("File size overflow".into()))?;
    }
    Ok(ArchiveItem {
        id: wire.id,
        parent_id: wire.parent_id,
        kind: wire.kind,
        name: wire.name,
        symlink_target: wire.symlink_target,
        created_at: wire.created_at,
        modified_at: wire.modified_at,
        accessed_at: wire.accessed_at,
        size: wire.size,
        compressed_size: wire.compressed_size,
        content_hash: wire.content_hash,
        payload: wire.payload,
        payload_algorithm: wire.payload_algorithm,
        chunks,
    })
}

fn read_wire_records_from_stream<R: Read, F>(
    stream: &mut R,
    items_count: u64,
    chunks_count: u64,
    limits: &MetadataLimits,
    on_wire: &mut F,
) -> EafResult<()>
where
    F: FnMut(ArchiveItemWireOwned) -> EafResult<()>,
{
    let mut uncompressed_consumed = 0u64;
    let mut total_chunk_refs = 0usize;
    let mut record_buf = Vec::new();

    for _ in 0..items_count {
        let mut len_bytes = [0u8; 4];
        stream.read_exact(&mut len_bytes).map_err(|e| {
            if e.kind() == std::io::ErrorKind::UnexpectedEof {
                EafError::Format("Truncated item length prefix".into())
            } else {
                EafError::Io(e)
            }
        })?;
        uncompressed_consumed = uncompressed_consumed
            .checked_add(4)
            .ok_or_else(|| EafError::LimitExceeded("Items section size overflow".into()))?;
        if uncompressed_consumed > limits.max_items_section_bytes {
            return Err(EafError::LimitExceeded(
                "Decompressed items section exceeds limit".into(),
            ));
        }

        let record_len = u32::from_le_bytes(len_bytes) as usize;
        if record_len == 0 {
            return Err(EafError::Format("Empty item record".into()));
        }
        if record_len > limits.max_item_record_bytes {
            return Err(EafError::LimitExceeded(format!(
                "Item record length {} exceeds limit {}",
                record_len, limits.max_item_record_bytes
            )));
        }
        uncompressed_consumed = uncompressed_consumed
            .checked_add(record_len as u64)
            .ok_or_else(|| EafError::LimitExceeded("Items section size overflow".into()))?;
        if uncompressed_consumed > limits.max_items_section_bytes {
            return Err(EafError::LimitExceeded(
                "Decompressed items section exceeds limit".into(),
            ));
        }

        record_buf.resize(record_len, 0);
        stream.read_exact(&mut record_buf).map_err(|e| {
            if e.kind() == std::io::ErrorKind::UnexpectedEof {
                EafError::Format("Truncated item record".into())
            } else {
                EafError::Io(e)
            }
        })?;

        let wire = decode_item_wire_record(&record_buf, limits, chunks_count)?;
        total_chunk_refs = total_chunk_refs
            .checked_add(wire.chunks.len())
            .ok_or_else(|| EafError::LimitExceeded("Total chunk ref count overflow".into()))?;
        if total_chunk_refs > limits.max_total_chunk_refs {
            return Err(EafError::LimitExceeded(format!(
                "Total chunk refs {} exceeds limit {}",
                total_chunk_refs, limits.max_total_chunk_refs
            )));
        }
        on_wire(wire)?;
    }

    Ok(())
}

struct HashLimitedReader<'a, R: Read> {
    inner: &'a mut R,
    remaining: u64,
    hasher: blake3::Hasher,
}

impl<R: Read> Read for HashLimitedReader<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.remaining == 0 {
            return Ok(0);
        }
        let max_read = (buf.len() as u64).min(self.remaining) as usize;
        let n = self.inner.read(&mut buf[..max_read])?;
        if n > 0 {
            self.hasher.update(&buf[..n]);
            self.remaining -= n as u64;
        }
        Ok(n)
    }
}

struct HashCountingWriter<'a, W: Write> {
    inner: &'a mut W,
    bytes_written: u64,
    limit: u64,
    hasher: blake3::Hasher,
}

impl<W: Write> Write for HashCountingWriter<'_, W> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let next = self
            .bytes_written
            .checked_add(buf.len() as u64)
            .ok_or_else(|| std::io::Error::other("Items section byte count overflow"))?;
        if next > self.limit {
            return Err(std::io::Error::other(
                "Compressed items section exceeds metadata limit",
            ));
        }
        self.inner.write_all(buf)?;
        self.hasher.update(buf);
        self.bytes_written = next;
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

/// Converts a 64-character lowercase hexadecimal string into a 32-byte digest.
pub fn parse_hex_hash(hex: &str) -> EafResult<[u8; 32]> {
    if hex.len() != 64 {
        return Err(EafError::Format("Invalid chunk hash length".into()));
    }
    let bytes = hex.as_bytes();
    let mut out = [0u8; 32];
    for i in 0..32 {
        let hi = decode_hex_nibble(bytes[i * 2])?;
        let lo = decode_hex_nibble(bytes[i * 2 + 1])?;
        out[i] = (hi << 4) | lo;
    }
    Ok(out)
}

/// Formats a 32-byte digest as a 64-character lowercase hexadecimal string.
pub fn format_hex_hash(bytes: &[u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn decode_hex_nibble(b: u8) -> EafResult<u8> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        _ => Err(EafError::Format("Invalid lowercase hex character".into())),
    }
}

fn read_u32_le(slice: &[u8]) -> EafResult<u32> {
    let arr: [u8; 4] = slice
        .try_into()
        .map_err(|_| EafError::Format("Invalid u32 slice".into()))?;
    Ok(u32::from_le_bytes(arr))
}

fn read_u64_le(slice: &[u8]) -> EafResult<u64> {
    let arr: [u8; 8] = slice
        .try_into()
        .map_err(|_| EafError::Format("Invalid u64 slice".into()))?;
    Ok(u64::from_le_bytes(arr))
}

// ============================================================================
// Bounded serde deserialization for hostile postcard inputs
// ============================================================================

struct BoundedStringSeed {
    max_len: usize,
}

impl<'de> DeserializeSeed<'de> for BoundedStringSeed {
    type Value = String;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
        struct BoundedStringVisitor(usize);
        impl<'de> Visitor<'de> for BoundedStringVisitor {
            type Value = String;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "a UTF-8 string of at most {} bytes", self.0)
            }
            fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
                if v.len() > self.0 {
                    return Err(E::custom("string exceeds bounded allocation limit"));
                }
                Ok(v.to_owned())
            }
            fn visit_string<E: de::Error>(self, v: String) -> Result<Self::Value, E> {
                if v.len() > self.0 {
                    return Err(E::custom("string exceeds bounded allocation limit"));
                }
                Ok(v)
            }
        }
        deserializer.deserialize_str(BoundedStringVisitor(self.max_len))
    }
}

struct BoundedOptionStringSeed {
    max_len: usize,
}

impl<'de> DeserializeSeed<'de> for BoundedOptionStringSeed {
    type Value = Option<String>;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
        struct OptVisitor(usize);
        impl<'de> Visitor<'de> for OptVisitor {
            type Value = Option<String>;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "an optional bounded string")
            }
            fn visit_none<E: de::Error>(self) -> Result<Self::Value, E> {
                Ok(None)
            }
            fn visit_some<D: Deserializer<'de>>(self, d: D) -> Result<Self::Value, D::Error> {
                BoundedStringSeed { max_len: self.0 }
                    .deserialize(d)
                    .map(Some)
            }
        }
        deserializer.deserialize_option(OptVisitor(self.max_len))
    }
}

struct BoundedBytesSeed {
    max_len: usize,
}

impl<'de> DeserializeSeed<'de> for BoundedBytesSeed {
    type Value = Vec<u8>;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
        struct BoundedBytesVisitor(usize);
        impl<'de> Visitor<'de> for BoundedBytesVisitor {
            type Value = Vec<u8>;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "a byte sequence of at most {} bytes", self.0)
            }
            fn visit_bytes<E: de::Error>(self, v: &[u8]) -> Result<Self::Value, E> {
                if v.len() > self.0 {
                    return Err(E::custom("byte slice exceeds bounded allocation limit"));
                }
                Ok(v.to_vec())
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                if let Some(hint) = seq.size_hint()
                    && hint > self.0
                {
                    return Err(de::Error::custom(
                        "byte sequence length hint exceeds bounded allocation limit",
                    ));
                }
                let cap = seq.size_hint().unwrap_or(0).min(self.0).min(4096);
                let mut out = Vec::with_capacity(cap);
                while let Some(b) = seq.next_element::<u8>()? {
                    if out.len() >= self.0 {
                        return Err(de::Error::custom(
                            "byte sequence exceeds bounded allocation limit",
                        ));
                    }
                    out.push(b);
                }
                Ok(out)
            }
        }
        deserializer.deserialize_seq(BoundedBytesVisitor(self.max_len))
    }
}

struct BoundedOptionBytesSeed {
    max_len: usize,
}

impl<'de> DeserializeSeed<'de> for BoundedOptionBytesSeed {
    type Value = Option<Vec<u8>>;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
        struct OptVisitor(usize);
        impl<'de> Visitor<'de> for OptVisitor {
            type Value = Option<Vec<u8>>;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "an optional bounded byte buffer")
            }
            fn visit_none<E: de::Error>(self) -> Result<Self::Value, E> {
                Ok(None)
            }
            fn visit_some<D: Deserializer<'de>>(self, d: D) -> Result<Self::Value, D::Error> {
                BoundedBytesSeed { max_len: self.0 }
                    .deserialize(d)
                    .map(Some)
            }
        }
        deserializer.deserialize_option(OptVisitor(self.max_len))
    }
}

struct BoundedChunkRefWireSeed {
    chunks_count: u64,
}

impl<'de> DeserializeSeed<'de> for BoundedChunkRefWireSeed {
    type Value = ItemChunkRefWire;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
        struct RefVisitor(u64);
        impl<'de> Visitor<'de> for RefVisitor {
            type Value = ItemChunkRefWire;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "ItemChunkRefWire tuple")
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                let chunk_idx = seq
                    .next_element::<u32>()?
                    .ok_or_else(|| de::Error::invalid_length(0, &self))?;
                if (chunk_idx as u64) >= self.0 {
                    return Err(de::Error::custom("chunk index out of bounds"));
                }
                let block_offset = seq
                    .next_element::<u64>()?
                    .ok_or_else(|| de::Error::invalid_length(1, &self))?;
                let uncompressed_size = seq
                    .next_element::<u64>()?
                    .ok_or_else(|| de::Error::invalid_length(2, &self))?;
                Ok(ItemChunkRefWire {
                    chunk_idx,
                    block_offset,
                    uncompressed_size,
                })
            }
        }
        deserializer.deserialize_struct(
            "ItemChunkRefWire",
            &["chunk_idx", "block_offset", "uncompressed_size"],
            RefVisitor(self.chunks_count),
        )
    }
}

struct BoundedChunkRefsWireSeed {
    max_len: usize,
    chunks_count: u64,
}

impl<'de> DeserializeSeed<'de> for BoundedChunkRefsWireSeed {
    type Value = Vec<ItemChunkRefWire>;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
        struct VecVisitor {
            max_len: usize,
            chunks_count: u64,
        }
        impl<'de> Visitor<'de> for VecVisitor {
            type Value = Vec<ItemChunkRefWire>;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "a sequence of at most {} chunk references", self.max_len)
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                if let Some(hint) = seq.size_hint()
                    && hint > self.max_len
                {
                    return Err(de::Error::custom(
                        "chunk ref count exceeds bounded allocation limit",
                    ));
                }
                let cap = seq.size_hint().unwrap_or(0).min(self.max_len).min(256);
                let mut out = Vec::with_capacity(cap);
                while let Some(elem) = seq.next_element_seed(BoundedChunkRefWireSeed {
                    chunks_count: self.chunks_count,
                })? {
                    if out.len() >= self.max_len {
                        return Err(de::Error::custom(
                            "chunk ref count exceeds bounded allocation limit",
                        ));
                    }
                    out.push(elem);
                }
                Ok(out)
            }
        }
        deserializer.deserialize_seq(VecVisitor {
            max_len: self.max_len,
            chunks_count: self.chunks_count,
        })
    }
}

struct BoundedArchiveItemWireSeed<'a> {
    limits: &'a MetadataLimits,
    chunks_count: u64,
}

impl<'de> DeserializeSeed<'de> for BoundedArchiveItemWireSeed<'_> {
    type Value = ArchiveItemWireOwned;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
        struct ItemVisitor<'a> {
            limits: &'a MetadataLimits,
            chunks_count: u64,
        }
        impl<'de> Visitor<'de> for ItemVisitor<'_> {
            type Value = ArchiveItemWireOwned;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "ArchiveItemWire record")
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                let id = seq
                    .next_element::<Option<i64>>()?
                    .ok_or_else(|| de::Error::invalid_length(0, &self))?;
                let parent_id = seq
                    .next_element::<i64>()?
                    .ok_or_else(|| de::Error::invalid_length(1, &self))?;
                let kind = seq
                    .next_element::<ItemKind>()?
                    .ok_or_else(|| de::Error::invalid_length(2, &self))?;
                let name = seq
                    .next_element_seed(BoundedStringSeed {
                        max_len: self.limits.max_name_bytes,
                    })?
                    .ok_or_else(|| de::Error::invalid_length(3, &self))?;
                let symlink_target = seq
                    .next_element_seed(BoundedOptionStringSeed {
                        max_len: self.limits.max_symlink_target_bytes,
                    })?
                    .ok_or_else(|| de::Error::invalid_length(4, &self))?;
                let created_at = seq
                    .next_element::<Option<i64>>()?
                    .ok_or_else(|| de::Error::invalid_length(5, &self))?;
                let modified_at = seq
                    .next_element::<Option<i64>>()?
                    .ok_or_else(|| de::Error::invalid_length(6, &self))?;
                let accessed_at = seq
                    .next_element::<Option<i64>>()?
                    .ok_or_else(|| de::Error::invalid_length(7, &self))?;
                let size = seq
                    .next_element::<i64>()?
                    .ok_or_else(|| de::Error::invalid_length(8, &self))?;
                let compressed_size = seq
                    .next_element::<i64>()?
                    .ok_or_else(|| de::Error::invalid_length(9, &self))?;
                let content_hash = seq
                    .next_element::<Option<[u8; 32]>>()?
                    .ok_or_else(|| de::Error::invalid_length(10, &self))?;
                let payload = seq
                    .next_element_seed(BoundedOptionBytesSeed {
                        max_len: MAX_COMPRESSED_CHUNK_SIZE as usize,
                    })?
                    .ok_or_else(|| de::Error::invalid_length(11, &self))?;
                let payload_algorithm = seq
                    .next_element::<u8>()?
                    .ok_or_else(|| de::Error::invalid_length(12, &self))?;
                let chunks = seq
                    .next_element_seed(BoundedChunkRefsWireSeed {
                        max_len: self.limits.max_chunks_per_item,
                        chunks_count: self.chunks_count,
                    })?
                    .ok_or_else(|| de::Error::invalid_length(13, &self))?;

                Ok(ArchiveItemWireOwned {
                    id,
                    parent_id,
                    kind,
                    name,
                    symlink_target,
                    created_at,
                    modified_at,
                    accessed_at,
                    size,
                    compressed_size,
                    content_hash,
                    payload,
                    payload_algorithm,
                    chunks,
                })
            }
        }
        deserializer.deserialize_struct(
            "ArchiveItemWire",
            &[
                "id",
                "parent_id",
                "kind",
                "name",
                "symlink_target",
                "created_at",
                "modified_at",
                "accessed_at",
                "size",
                "compressed_size",
                "content_hash",
                "payload",
                "payload_algorithm",
                "chunks",
            ],
            ItemVisitor {
                limits: self.limits,
                chunks_count: self.chunks_count,
            },
        )
    }
}

fn decode_item_wire_record(
    bytes: &[u8],
    limits: &MetadataLimits,
    chunks_count: u64,
) -> EafResult<ArchiveItemWireOwned> {
    if bytes.len() > limits.max_item_record_bytes {
        return Err(EafError::LimitExceeded(format!(
            "Item record length {} exceeds limit {}",
            bytes.len(),
            limits.max_item_record_bytes
        )));
    }
    let mut deserializer = postcard::Deserializer::from_bytes(bytes);
    let item = BoundedArchiveItemWireSeed {
        limits,
        chunks_count,
    }
    .deserialize(&mut deserializer)
    .map_err(|e| {
        let msg = e.to_string();
        if msg.contains("bounded allocation limit") {
            EafError::LimitExceeded(msg)
        } else {
            EafError::Serialization(e)
        }
    })?;
    let remainder = deserializer.finalize()?;
    if !remainder.is_empty() {
        return Err(EafError::Format("Trailing bytes in item record".into()));
    }
    Ok(item)
}

/// Decodes a single postcard-encoded item wire record using bounded allocation visitors and
/// rejects trailing bytes. Intended for fuzzing and standalone record validation.
pub fn decode_item_record(bytes: &[u8], limits: &MetadataLimits) -> EafResult<ArchiveItem> {
    let wire = decode_item_wire_record(bytes, limits, limits.max_chunks as u64)?;
    materialize_item(wire, |idx| {
        let mut h = [0u8; 32];
        h[0..4].copy_from_slice(&idx.to_le_bytes());
        Ok(h)
    })
}

fn validate_single_item_basics(item: &ArchiveItem, limits: &MetadataLimits) -> EafResult<()> {
    let invalid = |msg: &str| EafError::Format(msg.into());
    if item.id.is_none_or(|id| id <= 0) {
        return Err(invalid("Invalid item ID"));
    }
    if item.parent_id < 0 || item.size < 0 || item.compressed_size < 0 {
        return Err(invalid("Negative item size or parent ID"));
    }
    if item.name.len() > limits.max_name_bytes {
        return Err(EafError::LimitExceeded("Item name length exceeded".into()));
    }
    validate_entry_name(&item.name)?;
    if item.payload_algorithm > ALGO_RAW {
        return Err(invalid("Invalid payload algorithm"));
    }
    if item.kind != ItemKind::File {
        if item.size != 0
            || item.compressed_size != 0
            || item.content_hash.is_some()
            || item.payload.is_some()
            || !item.chunks.is_empty()
            || (item.kind == ItemKind::Symlink) != item.symlink_target.is_some()
        {
            return Err(invalid("Invalid non-file metadata"));
        }
        if let Some(ref target) = item.symlink_target
            && target.len() > limits.max_symlink_target_bytes
        {
            return Err(EafError::LimitExceeded(
                "Symlink target length exceeded".into(),
            ));
        }
        return Ok(());
    }
    if item.symlink_target.is_some() {
        return Err(invalid("File has a symlink target"));
    }
    if item.content_hash.is_none() {
        return Err(invalid("File item is missing content hash"));
    }
    if item.chunks.len() > limits.max_chunks_per_item {
        return Err(EafError::LimitExceeded(
            "Chunk references per item limit exceeded".into(),
        ));
    }
    if let Some(ref payload) = item.payload
        && (!item.chunks.is_empty()
            || item.size as u64 > MAX_INLINE_SIZE
            || payload.len() as u64 > MAX_COMPRESSED_CHUNK_SIZE
            || payload.len() as u64 != item.compressed_size as u64
            || (item.payload_algorithm == ALGO_RAW && payload.len() as u64 != item.size as u64))
    {
        return Err(invalid("Invalid inline payload metadata"));
    }
    Ok(())
}

/// Validates all structural, bounds, graph, chunk, slice, and path invariants of an `EafMetadata`.
pub fn validate_metadata_with_limits(
    metadata: &EafMetadata,
    items_offset: u64,
    limits: &MetadataLimits,
) -> EafResult<()> {
    let invalid = |message: &str| EafError::Format(message.into());

    if metadata.items.len() > limits.max_items {
        return Err(EafError::LimitExceeded("Item count limit exceeded".into()));
    }
    if metadata.chunks.len() > limits.max_chunks {
        return Err(EafError::LimitExceeded("Chunk count limit exceeded".into()));
    }

    let mut ids = HashMap::with_capacity(metadata.items.len());
    let mut names = HashSet::with_capacity(metadata.items.len());
    let mut total_chunk_refs = 0usize;

    for item in &metadata.items {
        validate_single_item_basics(item, limits)?;
        let id = item
            .id
            .filter(|id| *id > 0)
            .ok_or_else(|| invalid("Invalid item ID"))?;
        if ids.insert(id, item).is_some() || !names.insert((item.parent_id, item.name.as_str())) {
            return Err(invalid("Duplicate item ID or sibling name"));
        }
        total_chunk_refs = total_chunk_refs
            .checked_add(item.chunks.len())
            .ok_or_else(|| EafError::LimitExceeded("Total chunk ref count overflow".into()))?;
        if total_chunk_refs > limits.max_total_chunk_refs {
            return Err(EafError::LimitExceeded(
                "Total chunk ref count limit exceeded".into(),
            ));
        }
    }

    // Validate acyclicity, folder parent types, and max path depth
    let mut complete = HashSet::with_capacity(ids.len());
    for &id in ids.keys() {
        let mut chain = Vec::new();
        let mut visiting = HashSet::new();
        let mut current = id;
        let mut depth = 0usize;
        while current != 0 && !complete.contains(&current) {
            depth += 1;
            if depth > limits.max_path_depth {
                return Err(EafError::LimitExceeded(
                    "Path nesting depth exceeded".into(),
                ));
            }
            if !visiting.insert(current) {
                return Err(invalid("Cyclic item graph"));
            }
            let item = ids
                .get(&current)
                .ok_or_else(|| invalid("Missing parent item"))?;
            if item.parent_id != 0 {
                let parent = ids
                    .get(&item.parent_id)
                    .ok_or_else(|| invalid("Missing parent item"))?;
                if parent.kind != ItemKind::Folder {
                    return Err(invalid("Item parent is not a folder"));
                }
            }
            chain.push(current);
            current = item.parent_id;
        }
        let mut total_depth = 0usize;
        let mut walk = id;
        while walk != 0 {
            total_depth += 1;
            if total_depth > limits.max_path_depth {
                return Err(EafError::LimitExceeded(
                    "Path nesting depth exceeded".into(),
                ));
            }
            walk = ids[&walk].parent_id;
        }
        complete.extend(chain);
    }

    // Validate chunks and check non-overlapping payload ranges
    let mut ranges = Vec::with_capacity(metadata.chunks.len());
    for (hash, chunk) in &metadata.chunks {
        let raw_hash = parse_hex_hash(hash)?;
        let entry = ChunkIndexEntry {
            hash: raw_hash,
            offset: chunk.offset,
            compressed_size: chunk.compressed_size,
            uncompressed_size: chunk.uncompressed_size,
            algorithm: chunk.algorithm,
        };
        let end = entry.validate(items_offset)?;
        ranges.push((chunk.offset, end));
    }
    ranges.sort_unstable();
    if ranges.windows(2).any(|pair| pair[0].1 > pair[1].0) {
        return Err(invalid("Overlapping chunk ranges"));
    }

    // Validate chunk references, solid-block slice bounds, and symlink targets
    for item in &metadata.items {
        if item.kind == ItemKind::Symlink {
            let mut parent_components = Vec::new();
            let mut walk = item.parent_id;
            while walk != 0 {
                let parent = ids[&walk];
                parent_components.push(parent.name.as_str());
                walk = parent.parent_id;
            }
            parent_components.reverse();
            let target = item
                .symlink_target
                .as_deref()
                .ok_or_else(|| invalid("Symlink missing target"))?;
            validate_symlink_target(&parent_components, target)?;
        }

        if item.kind == ItemKind::File && item.payload.is_none() {
            let mut position = 0u64;
            let mut compressed = 0u64;
            for reference in &item.chunks {
                let chunk = metadata
                    .chunks
                    .get(&reference.hash)
                    .ok_or_else(|| invalid("Missing referenced chunk"))?;
                let slice_end = reference
                    .block_offset
                    .checked_add(reference.uncompressed_size)
                    .ok_or_else(|| invalid("Chunk slice offset overflow"))?;
                if reference.file_pos != position
                    || reference.uncompressed_size == 0
                    || slice_end > chunk.uncompressed_size
                {
                    return Err(invalid("Invalid chunk sequence or solid slice bounds"));
                }
                position = position
                    .checked_add(reference.uncompressed_size)
                    .ok_or_else(|| invalid("File size overflow"))?;
                compressed = compressed
                    .checked_add(slice_compressed_size(chunk, reference.uncompressed_size))
                    .ok_or_else(|| invalid("Compressed size overflow"))?;
            }
            if position != item.size as u64 || compressed != item.compressed_size as u64 {
                return Err(invalid("File size does not match its chunks"));
            }
        }
    }

    Ok(())
}

/// Reads and validates metadata from an EAF archive reader using default `MetadataLimits`.
pub fn read_metadata_from_file<R: Read + Seek>(reader: &mut R) -> EafResult<EafMetadata> {
    read_metadata_with_limits(reader, MetadataLimits::default())
}

/// Reads and validates metadata from an EAF archive reader using custom `MetadataLimits`.
pub fn read_metadata_with_limits<R: Read + Seek>(
    reader: &mut R,
    limits: MetadataLimits,
) -> EafResult<EafMetadata> {
    let index = ArchiveIndex::open(reader, limits)?;
    index.read_all_metadata(reader)
}

/// Writes Zstd-compressed length-prefixed items (with `u32` chunk indices), the sorted
/// fixed-record 64-byte chunk index, the 160-byte checksummed footer, and the 20-byte header.
pub fn write_metadata_to_file<W: Write + Seek>(
    writer: &mut W,
    metadata: &EafMetadata,
) -> EafResult<()> {
    write_metadata_with_limits(writer, metadata, &MetadataLimits::default())
}

/// Writes metadata and sorted chunk index enforcing the given `MetadataLimits`.
pub fn write_metadata_with_limits<W: Write + Seek>(
    writer: &mut W,
    metadata: &EafMetadata,
    limits: &MetadataLimits,
) -> EafResult<()> {
    let items_offset = writer.seek(SeekFrom::End(0))?;
    if items_offset < HEADER_SIZE {
        return Err(EafError::Format(
            "Archive header has not been reserved".into(),
        ));
    }

    if metadata.items.len() > limits.max_items {
        return Err(EafError::LimitExceeded("Item count limit exceeded".into()));
    }
    if metadata.chunks.len() > limits.max_chunks {
        return Err(EafError::LimitExceeded("Chunk count limit exceeded".into()));
    }

    // 1. Sort all chunks first so every chunk hash has a deterministic `u32` index.
    let mut sorted_chunks: BTreeMap<[u8; 32], ChunkIndexEntry> = BTreeMap::new();
    for (hex, chunk) in &metadata.chunks {
        let raw_hash = parse_hex_hash(hex)?;
        let entry = ChunkIndexEntry {
            hash: raw_hash,
            offset: chunk.offset,
            compressed_size: chunk.compressed_size,
            uncompressed_size: chunk.uncompressed_size,
            algorithm: chunk.algorithm,
        };
        if sorted_chunks.insert(raw_hash, entry).is_some() {
            return Err(EafError::Format("Duplicate chunk hash".into()));
        }
    }

    let chunks_count = sorted_chunks.len() as u64;
    let chunks_len = chunks_count
        .checked_mul(CHUNK_INDEX_ENTRY_SIZE)
        .ok_or_else(|| EafError::LimitExceeded("Chunk index size overflow".into()))?;
    if chunks_len > limits.max_chunks_section_bytes {
        return Err(EafError::LimitExceeded(
            "Chunk index section size limit exceeded".into(),
        ));
    }

    let mut hash_to_idx: HashMap<&str, u32> = HashMap::with_capacity(sorted_chunks.len());
    let mut raw_to_idx: HashMap<[u8; 32], u32> = HashMap::with_capacity(sorted_chunks.len());
    for (idx, &raw_hash) in sorted_chunks.keys().enumerate() {
        let idx_u32 = u32::try_from(idx)
            .map_err(|_| EafError::LimitExceeded("Chunk index exceeds u32::MAX".into()))?;
        raw_to_idx.insert(raw_hash, idx_u32);
    }
    for hex in metadata.chunks.keys() {
        let raw = parse_hex_hash(hex)?;
        hash_to_idx.insert(hex.as_str(), raw_to_idx[&raw]);
    }

    // 2. Write Zstd-compressed length-prefixed items section (compact `u32` chunk indices).
    let mut items_writer = HashCountingWriter {
        inner: writer,
        bytes_written: 0,
        limit: limits.max_items_section_bytes,
        hasher: blake3::Hasher::new(),
    };
    let mut zstd_enc = zstd::stream::write::Encoder::new(&mut items_writer, 3)
        .map_err(|e| EafError::Compression(e.to_string()))?;

    let mut uncompressed_items_len = 0u64;
    for item in &metadata.items {
        let mut wire_chunks = Vec::with_capacity(item.chunks.len());
        for c in &item.chunks {
            let chunk_idx = *hash_to_idx.get(c.hash.as_str()).ok_or_else(|| {
                EafError::Format(format!("Missing chunk '{}' while writing metadata", c.hash))
            })?;
            wire_chunks.push(ItemChunkRefWire {
                chunk_idx,
                block_offset: c.block_offset,
                uncompressed_size: c.uncompressed_size,
            });
        }
        let wire = ArchiveItemWireRef {
            id: item.id,
            parent_id: item.parent_id,
            kind: item.kind,
            name: &item.name,
            symlink_target: item.symlink_target.as_deref(),
            created_at: item.created_at,
            modified_at: item.modified_at,
            accessed_at: item.accessed_at,
            size: item.size,
            compressed_size: item.compressed_size,
            content_hash: item.content_hash,
            payload: item.payload.as_deref(),
            payload_algorithm: item.payload_algorithm,
            chunks: wire_chunks,
        };
        let encoded = postcard::to_allocvec(&wire)?;
        if encoded.len() > limits.max_item_record_bytes {
            return Err(EafError::LimitExceeded(
                "Encoded item record exceeds limit".into(),
            ));
        }
        let rec_len = u32::try_from(encoded.len())
            .map_err(|_| EafError::LimitExceeded("Item record length overflow".into()))?;
        uncompressed_items_len = uncompressed_items_len
            .checked_add(4 + encoded.len() as u64)
            .ok_or_else(|| EafError::LimitExceeded("Items section size overflow".into()))?;
        if uncompressed_items_len > limits.max_items_section_bytes {
            return Err(EafError::LimitExceeded(
                "Items section size limit exceeded".into(),
            ));
        }
        zstd_enc.write_all(&rec_len.to_le_bytes())?;
        zstd_enc.write_all(&encoded)?;
    }

    zstd_enc
        .finish()
        .map_err(|e| EafError::Compression(e.to_string()))?;
    let items_len = items_writer.bytes_written;
    let items_digest = *items_writer.hasher.finalize().as_bytes();
    let writer = items_writer.inner;

    // 3. Write sorted fixed-size 64-byte chunk index section (uncompressed for O(log N) seek).
    let chunks_offset = items_offset
        .checked_add(items_len)
        .ok_or_else(|| EafError::Format("Chunk index offset overflow".into()))?;

    let mut chunks_hasher = blake3::Hasher::new();
    for entry in sorted_chunks.values() {
        let rec = entry.to_bytes();
        writer.write_all(&rec)?;
        chunks_hasher.update(&rec);
    }

    // 4. Write 160-byte checksummed footer
    let footer = ArchiveFooter {
        version: FORMAT_VERSION,
        flags: FLAG_ITEMS_COMPRESSED,
        items_offset,
        items_len,
        items_count: metadata.items.len() as u64,
        chunks_offset,
        chunks_len,
        chunks_count,
        items_digest,
        chunks_digest: *chunks_hasher.finalize().as_bytes(),
    };
    writer.write_all(&footer.to_bytes())?;

    // 5. Write 20-byte header at offset 0
    writer.seek(SeekFrom::Start(0))?;
    writer.write_all(HEADER_MAGIC)?;
    writer.write_all(&[0u8; 16])?;

    Ok(())
}

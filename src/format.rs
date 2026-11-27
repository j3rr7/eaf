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
/// Current sectioned index format schema version.
pub const FORMAT_VERSION: u32 = 2;
/// Maximum uncompressed size of an inline file payload stored inside item metadata.
pub const MAX_INLINE_SIZE: u64 = 4096;
/// Maximum uncompressed size of a single FastCDC chunk.
pub const MAX_CHUNK_SIZE: u64 = 262_144;
/// Maximum compressed size of a single chunk or inline payload.
pub const MAX_COMPRESSED_CHUNK_SIZE: u64 = 1024 * 1024;
/// Maximum number of bytes accepted in a single length-prefixed item record by default.
pub const DEFAULT_MAX_ITEM_RECORD_BYTES: usize = 4 * 1024 * 1024;
/// Maximum size of the items section by default (100 MiB).
pub const DEFAULT_MAX_ITEMS_SECTION_BYTES: u64 = 100 * 1024 * 1024;
/// Maximum size of the chunk index section by default (256 MiB = 4,194,304 chunks).
pub const DEFAULT_MAX_CHUNKS_SECTION_BYTES: u64 = 256 * 1024 * 1024;

/// Configurable resource bounds enforced during archive header, footer, and metadata decoding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MetadataLimits {
    /// Maximum total bytes allowed in the items section.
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
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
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
    /// BLAKE3 digest of the full uncompressed file content (`Some` for files, `None` otherwise).
    pub content_hash: Option<[u8; 32]>,
    /// Inlined compressed payload if <= 4KB.
    pub payload: Option<Vec<u8>>,
    /// Payload algorithm: 0 = Zstd, 1 = LZ4.
    pub payload_algorithm: u8,
    /// Ordered list of chunks making up a large file.
    pub chunks: Vec<ItemChunkRef>,
}

/// Reference to a deduplicated chunk belonging to a file item.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ItemChunkRef {
    /// Lowercase hex BLAKE3 hash of the unique chunk.
    pub hash: String,
    /// Position within the uncompressed file.
    pub file_pos: u64,
    /// Size of this uncompressed chunk.
    pub uncompressed_size: u64,
}

/// Location and compression metadata for a unique chunk stored in the archive payload region.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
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
        let offset = u64::from_le_bytes(
            bytes[32..40]
                .try_into()
                .map_err(|_| EafError::Format("Invalid chunk offset bytes".into()))?,
        );
        let compressed_size = u64::from_le_bytes(
            bytes[40..48]
                .try_into()
                .map_err(|_| EafError::Format("Invalid chunk compressed size bytes".into()))?,
        );
        let uncompressed_size = u64::from_le_bytes(
            bytes[48..56]
                .try_into()
                .map_err(|_| EafError::Format("Invalid chunk uncompressed size bytes".into()))?,
        );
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
        if self.algorithm > 1
            || self.compressed_size == 0
            || self.uncompressed_size == 0
            || self.compressed_size > MAX_COMPRESSED_CHUNK_SIZE
            || self.uncompressed_size > MAX_CHUNK_SIZE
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
        if version != FORMAT_VERSION || flags != 0 {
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
}

/// Seekable reader handle for an archive's validated header and footer.
/// Allows streaming items and O(log N) on-disk binary search over chunks without loading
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

    /// Streams each length-prefixed item record from disk while verifying the BLAKE3
    /// digest of the items section and enforcing per-record and cumulative limits.
    pub fn stream_items<R: Read + Seek, F>(&self, reader: &mut R, mut on_item: F) -> EafResult<()>
    where
        F: FnMut(ArchiveItem) -> EafResult<()>,
    {
        reader.seek(SeekFrom::Start(self.footer.items_offset))?;
        let mut hasher = blake3::Hasher::new();
        let mut consumed = 0u64;
        let mut total_chunk_refs = 0usize;
        let mut record_buf = Vec::new();

        for _ in 0..self.footer.items_count {
            if self.footer.items_len - consumed < 4 {
                return Err(EafError::Format("Truncated item length prefix".into()));
            }
            let mut len_bytes = [0u8; 4];
            reader.read_exact(&mut len_bytes)?;
            hasher.update(&len_bytes);
            consumed += 4;

            let record_len = u32::from_le_bytes(len_bytes) as usize;
            if record_len == 0 {
                return Err(EafError::Format("Empty item record".into()));
            }
            if record_len > self.limits.max_item_record_bytes {
                return Err(EafError::LimitExceeded(format!(
                    "Item record length {} exceeds limit {}",
                    record_len, self.limits.max_item_record_bytes
                )));
            }
            if (record_len as u64) > self.footer.items_len - consumed {
                return Err(EafError::Format(
                    "Item record extends past items section".into(),
                ));
            }

            record_buf.resize(record_len, 0);
            reader.read_exact(&mut record_buf)?;
            hasher.update(&record_buf);
            consumed += record_len as u64;

            let item = decode_item_record(&record_buf, &self.limits)?;
            total_chunk_refs = total_chunk_refs
                .checked_add(item.chunks.len())
                .ok_or_else(|| EafError::LimitExceeded("Total chunk ref count overflow".into()))?;
            if total_chunk_refs > self.limits.max_total_chunk_refs {
                return Err(EafError::LimitExceeded(format!(
                    "Total chunk refs {} exceeds limit {}",
                    total_chunk_refs, self.limits.max_total_chunk_refs
                )));
            }
            on_item(item)?;
        }

        if consumed != self.footer.items_len {
            return Err(EafError::Format("Trailing bytes in items section".into()));
        }
        if hasher.finalize().as_bytes() != &self.footer.items_digest {
            return Err(EafError::Integrity(
                "Items section checksum mismatch".into(),
            ));
        }
        Ok(())
    }

    /// Streams and verifies the chunk index section digest, strict sort order, and bounds
    /// without buffering the entire chunk map in memory.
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

    /// Finds a single item by ID by streaming the items section (verifying section digests)
    /// without loading the chunk map into memory.
    pub fn find_item_by_id<R: Read + Seek>(
        &self,
        reader: &mut R,
        target_id: i64,
    ) -> EafResult<Option<ArchiveItem>> {
        if target_id <= 0 {
            return Ok(None);
        }
        let mut found = None;
        self.stream_items(reader, |item| {
            if item.id == Some(target_id) {
                if found.is_some() {
                    return Err(EafError::Format("Duplicate item ID".into()));
                }
                found = Some(item);
            }
            Ok(())
        })?;
        self.verify_chunk_index_stream(reader)?;
        if let Some(ref item) = found {
            validate_single_item_basics(item, &self.limits)?;
        }
        Ok(found)
    }

    /// Reads and validates the full `EafMetadata` into memory using the configured limits.
    pub fn read_all_metadata<R: Read + Seek>(&self, reader: &mut R) -> EafResult<EafMetadata> {
        let mut items = Vec::with_capacity(self.footer.items_count.min(4096) as usize);
        self.stream_items(reader, |item| {
            items.push(item);
            Ok(())
        })?;

        reader.seek(SeekFrom::Start(self.footer.chunks_offset))?;
        let mut hasher = blake3::Hasher::new();
        let mut chunks = HashMap::with_capacity(self.footer.chunks_count.min(4096) as usize);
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
            chunks.insert(format_hex_hash(&entry.hash), entry.to_eaf_chunk());
        }

        if hasher.finalize().as_bytes() != &self.footer.chunks_digest {
            return Err(EafError::Integrity(
                "Chunk index section checksum mismatch".into(),
            ));
        }

        let metadata = EafMetadata { items, chunks };
        validate_metadata_with_limits(&metadata, self.footer.items_offset, &self.limits)?;
        Ok(metadata)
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

struct BoundedItemChunkRefSeed;

impl<'de> DeserializeSeed<'de> for BoundedItemChunkRefSeed {
    type Value = ItemChunkRef;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
        struct RefVisitor;
        impl<'de> Visitor<'de> for RefVisitor {
            type Value = ItemChunkRef;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "ItemChunkRef tuple")
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                let hash = seq
                    .next_element_seed(BoundedStringSeed { max_len: 64 })?
                    .ok_or_else(|| de::Error::invalid_length(0, &self))?;
                let file_pos = seq
                    .next_element::<u64>()?
                    .ok_or_else(|| de::Error::invalid_length(1, &self))?;
                let uncompressed_size = seq
                    .next_element::<u64>()?
                    .ok_or_else(|| de::Error::invalid_length(2, &self))?;
                Ok(ItemChunkRef {
                    hash,
                    file_pos,
                    uncompressed_size,
                })
            }
        }
        deserializer.deserialize_struct(
            "ItemChunkRef",
            &["hash", "file_pos", "uncompressed_size"],
            RefVisitor,
        )
    }
}

struct BoundedChunkRefsSeed {
    max_len: usize,
}

impl<'de> DeserializeSeed<'de> for BoundedChunkRefsSeed {
    type Value = Vec<ItemChunkRef>;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
        struct VecVisitor(usize);
        impl<'de> Visitor<'de> for VecVisitor {
            type Value = Vec<ItemChunkRef>;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "a sequence of at most {} chunk references", self.0)
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                if let Some(hint) = seq.size_hint()
                    && hint > self.0
                {
                    return Err(de::Error::custom(
                        "chunk ref count exceeds bounded allocation limit",
                    ));
                }
                let cap = seq.size_hint().unwrap_or(0).min(self.0).min(256);
                let mut out = Vec::with_capacity(cap);
                while let Some(elem) = seq.next_element_seed(BoundedItemChunkRefSeed)? {
                    if out.len() >= self.0 {
                        return Err(de::Error::custom(
                            "chunk ref count exceeds bounded allocation limit",
                        ));
                    }
                    out.push(elem);
                }
                Ok(out)
            }
        }
        deserializer.deserialize_seq(VecVisitor(self.max_len))
    }
}

struct BoundedArchiveItemSeed<'a> {
    limits: &'a MetadataLimits,
}

impl<'de> DeserializeSeed<'de> for BoundedArchiveItemSeed<'_> {
    type Value = ArchiveItem;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
        struct ItemVisitor<'a>(&'a MetadataLimits);
        impl<'de> Visitor<'de> for ItemVisitor<'_> {
            type Value = ArchiveItem;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "ArchiveItem record")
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
                        max_len: self.0.max_name_bytes,
                    })?
                    .ok_or_else(|| de::Error::invalid_length(3, &self))?;
                let symlink_target = seq
                    .next_element_seed(BoundedOptionStringSeed {
                        max_len: self.0.max_symlink_target_bytes,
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
                    .next_element_seed(BoundedChunkRefsSeed {
                        max_len: self.0.max_chunks_per_item,
                    })?
                    .ok_or_else(|| de::Error::invalid_length(13, &self))?;

                Ok(ArchiveItem {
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
            "ArchiveItem",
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
            ItemVisitor(self.limits),
        )
    }
}

/// Decodes a single postcard-encoded `ArchiveItem` record using bounded allocation visitors
/// and rejects any trailing bytes.
pub fn decode_item_record(bytes: &[u8], limits: &MetadataLimits) -> EafResult<ArchiveItem> {
    if bytes.len() > limits.max_item_record_bytes {
        return Err(EafError::LimitExceeded(format!(
            "Item record length {} exceeds limit {}",
            bytes.len(),
            limits.max_item_record_bytes
        )));
    }
    let mut deserializer = postcard::Deserializer::from_bytes(bytes);
    let item = BoundedArchiveItemSeed { limits }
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
    if item.payload_algorithm > 1 {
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
            || payload.len() as u64 != item.compressed_size as u64)
    {
        return Err(invalid("Invalid inline payload metadata"));
    }
    Ok(())
}

/// Validates all structural, bounds, graph, chunk, and path invariants of an `EafMetadata` instance.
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
        // Also compute total depth for items whose parent was already in `complete`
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

    // Validate chunk references and symlink targets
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
                if reference.file_pos != position
                    || reference.uncompressed_size != chunk.uncompressed_size
                {
                    return Err(invalid("Invalid chunk sequence"));
                }
                position = position
                    .checked_add(reference.uncompressed_size)
                    .ok_or_else(|| invalid("File size overflow"))?;
                compressed = compressed
                    .checked_add(chunk.compressed_size)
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

/// Writes length-prefixed items, the sorted fixed-record chunk index, the 160-byte checksummed
/// footer, and the 20-byte archive header.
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

    // 1. Write length-prefixed items section
    let mut items_hasher = blake3::Hasher::new();
    let mut items_len = 0u64;
    for item in &metadata.items {
        let encoded = postcard::to_allocvec(item)?;
        if encoded.len() > limits.max_item_record_bytes {
            return Err(EafError::LimitExceeded(
                "Encoded item record exceeds limit".into(),
            ));
        }
        let rec_len = u32::try_from(encoded.len())
            .map_err(|_| EafError::LimitExceeded("Item record length overflow".into()))?;
        let len_bytes = rec_len.to_le_bytes();
        items_len = items_len
            .checked_add(4 + encoded.len() as u64)
            .ok_or_else(|| EafError::LimitExceeded("Items section size overflow".into()))?;
        if items_len > limits.max_items_section_bytes {
            return Err(EafError::LimitExceeded(
                "Items section size limit exceeded".into(),
            ));
        }
        writer.write_all(&len_bytes)?;
        writer.write_all(&encoded)?;
        items_hasher.update(&len_bytes);
        items_hasher.update(&encoded);
    }

    // 2. Write sorted fixed-size 64-byte chunk index section
    let chunks_offset = items_offset
        .checked_add(items_len)
        .ok_or_else(|| EafError::Format("Chunk index offset overflow".into()))?;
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

    let mut chunks_hasher = blake3::Hasher::new();
    for entry in sorted_chunks.values() {
        let rec = entry.to_bytes();
        writer.write_all(&rec)?;
        chunks_hasher.update(&rec);
    }

    // 3. Write 160-byte checksummed footer
    let footer = ArchiveFooter {
        version: FORMAT_VERSION,
        flags: 0,
        items_offset,
        items_len,
        items_count: metadata.items.len() as u64,
        chunks_offset,
        chunks_len,
        chunks_count,
        items_digest: *items_hasher.finalize().as_bytes(),
        chunks_digest: *chunks_hasher.finalize().as_bytes(),
    };
    writer.write_all(&footer.to_bytes())?;

    // 4. Write 20-byte header at offset 0
    writer.seek(SeekFrom::Start(0))?;
    writer.write_all(HEADER_MAGIC)?;
    writer.write_all(&[0u8; 16])?;

    Ok(())
}

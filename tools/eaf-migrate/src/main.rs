use eaf_core::{
    ArchiveItem, EafChunk, EafError, EafMetadata, EafResult, HEADER_SIZE, ItemChunkRef, ItemKind,
    MAX_CHUNK_SIZE, MAX_COMPRESSED_CHUNK_SIZE, MAX_INLINE_SIZE, validate_entry_name,
    write_metadata_to_file,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;

mod pack;
pub use pack::{PACK_MAGIC, is_pack_archive, migrate_pack_archive, unpack_pack_archive};

const LEGACY_MAGIC: &[u8; 4] = b"EAF\x02";
const MAX_LEGACY_METADATA_SIZE: u64 = 100 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
struct LegacyArchiveItem {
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
    payload: Option<Vec<u8>>,
    payload_algorithm: u8,
    chunks: Vec<LegacyChunkRef>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct LegacyChunkRef {
    hash: String,
    file_pos: u64,
    uncompressed_size: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct LegacyMetadata {
    items: Vec<LegacyArchiveItem>,
    chunks: HashMap<String, EafChunk>,
}

fn read_legacy_metadata<R: Read + Seek>(reader: &mut R) -> EafResult<(LegacyMetadata, u64)> {
    let file_len = reader.seek(SeekFrom::End(0))?;
    if file_len < HEADER_SIZE {
        return Err(EafError::Format(
            "Legacy archive shorter than header".into(),
        ));
    }
    let mut header = [0u8; 20];
    reader.seek(SeekFrom::Start(0))?;
    reader.read_exact(&mut header)?;
    if &header[0..4] != LEGACY_MAGIC {
        return Err(EafError::Format(
            "Input is not a legacy EAFv2 archive (expected magic EAF\\x02)".into(),
        ));
    }
    let metadata_offset = u64::from_le_bytes(
        header[4..12]
            .try_into()
            .map_err(|_| EafError::Format("Invalid metadata offset".into()))?,
    );
    let metadata_len = u64::from_le_bytes(
        header[12..20]
            .try_into()
            .map_err(|_| EafError::Format("Invalid metadata length".into()))?,
    );
    if metadata_offset < HEADER_SIZE
        || metadata_len == 0
        || metadata_len > MAX_LEGACY_METADATA_SIZE
        || metadata_offset
            .checked_add(metadata_len)
            .is_none_or(|end| end > file_len)
    {
        return Err(EafError::Format(
            "Invalid legacy metadata bounds or size".into(),
        ));
    }
    reader.seek(SeekFrom::Start(metadata_offset))?;
    let mut compressed = vec![0u8; metadata_len as usize];
    reader.read_exact(&mut compressed)?;

    let decoder = zstd::stream::read::Decoder::new(&compressed[..])
        .map_err(|e| EafError::Compression(e.to_string()))?;
    let mut decompressed = Vec::new();
    decoder
        .take(MAX_LEGACY_METADATA_SIZE + 1)
        .read_to_end(&mut decompressed)
        .map_err(|e| EafError::Compression(e.to_string()))?;
    if decompressed.len() as u64 > MAX_LEGACY_METADATA_SIZE {
        return Err(EafError::LimitExceeded(
            "Legacy decompressed metadata exceeds 100 MiB limit".into(),
        ));
    }

    let meta: LegacyMetadata = serde_json::from_slice(&decompressed)
        .map_err(|e| EafError::Format(format!("Legacy JSON metadata error: {e}")))?;
    Ok((meta, metadata_offset))
}

fn decompress_checked(
    compressed: &[u8],
    algorithm: u8,
    expected_size: u64,
    max_size: u64,
) -> EafResult<Vec<u8>> {
    if compressed.len() as u64 > MAX_COMPRESSED_CHUNK_SIZE || expected_size > max_size {
        return Err(EafError::LimitExceeded(
            "Legacy block exceeds next-gen size bounds".into(),
        ));
    }
    let expected = usize::try_from(expected_size)
        .map_err(|_| EafError::LimitExceeded("Size overflow".into()))?;
    let data = match algorithm {
        0 => {
            let decoder = zstd::stream::read::Decoder::new(compressed)
                .map_err(|e| EafError::Compression(e.to_string()))?;
            let mut out = Vec::with_capacity(expected);
            decoder
                .take(expected_size + 1)
                .read_to_end(&mut out)
                .map_err(|e| EafError::Compression(e.to_string()))?;
            out
        }
        1 => {
            let prefix: [u8; 4] = compressed
                .get(..4)
                .ok_or_else(|| EafError::Format("Missing LZ4 size prefix".into()))?
                .try_into()
                .map_err(|_| EafError::Format("Invalid LZ4 size prefix".into()))?;
            if u32::from_le_bytes(prefix) as u64 != expected_size {
                return Err(EafError::Format("LZ4 size mismatch".into()));
            }
            lz4_flex::block::decompress(&compressed[4..], expected)
                .map_err(|e| EafError::Compression(e.to_string()))?
        }
        _ => return Err(EafError::Format("Unknown legacy algorithm".into())),
    };
    if data.len() != expected {
        return Err(EafError::Format("Decoded size mismatch".into()));
    }
    Ok(data)
}

/// Converts a legacy `EAF\x02` archive into a verified next-generation `EAF\x03` indexed archive.
pub fn migrate_legacy_archive(input: &Path, output: &Path) -> EafResult<usize> {
    let mut legacy_file = File::open(input)?;
    let (legacy, meta_offset) = read_legacy_metadata(&mut legacy_file)?;

    // Build path map so migrated items are deterministically ordered and validated.
    let mut id_to_item: HashMap<i64, &LegacyArchiveItem> = HashMap::new();
    for item in &legacy.items {
        let id = item
            .id
            .filter(|&id| id > 0)
            .ok_or_else(|| EafError::Format("Legacy item missing valid ID".into()))?;
        if id_to_item.insert(id, item).is_some() {
            return Err(EafError::Format("Duplicate legacy item ID".into()));
        }
    }

    let mut ordered_items: BTreeMap<Vec<String>, &LegacyArchiveItem> = BTreeMap::new();
    for item in &legacy.items {
        let mut comps = vec![item.name.clone()];
        let mut cur = item.parent_id;
        let mut depth = 0usize;
        while cur != 0 {
            depth += 1;
            if depth > 256 {
                return Err(EafError::Format(
                    "Legacy parent cycle or depth limit".into(),
                ));
            }
            let parent = id_to_item
                .get(&cur)
                .ok_or_else(|| EafError::Format("Missing legacy parent".into()))?;
            comps.push(parent.name.clone());
            cur = parent.parent_id;
        }
        comps.reverse();
        for c in &comps {
            validate_entry_name(c)?;
        }
        ordered_items.insert(comps, item);
    }

    let mut out_file = File::create(output)?;
    out_file.write_all(&[0u8; HEADER_SIZE as usize])?;
    let mut write_offset = HEADER_SIZE;

    let mut new_meta = EafMetadata::default();
    let mut path_to_new_id: HashMap<Vec<String>, i64> = HashMap::new();
    path_to_new_id.insert(Vec::new(), 0);
    let mut raw_buf = Vec::new();

    for (new_id, (comps, old_item)) in (1i64..).zip(ordered_items) {
        let parent_id = *path_to_new_id
            .get(&comps[..comps.len() - 1])
            .unwrap_or(&0i64);
        path_to_new_id.insert(comps.clone(), new_id);

        if old_item.kind != ItemKind::File {
            new_meta.items.push(ArchiveItem {
                id: Some(new_id),
                parent_id,
                kind: old_item.kind,
                name: old_item.name.clone(),
                symlink_target: old_item.symlink_target.clone(),
                created_at: old_item.created_at,
                modified_at: old_item.modified_at,
                accessed_at: old_item.accessed_at,
                size: 0,
                compressed_size: 0,
                content_hash: None,
                payload: None,
                payload_algorithm: 0,
                chunks: Vec::new(),
            });
            continue;
        }

        if let Some(ref payload) = old_item.payload {
            let decoded = decompress_checked(
                payload,
                old_item.payload_algorithm,
                old_item.size as u64,
                MAX_INLINE_SIZE,
            )?;
            let content_hash = *blake3::hash(&decoded).as_bytes();
            new_meta.items.push(ArchiveItem {
                id: Some(new_id),
                parent_id,
                kind: ItemKind::File,
                name: old_item.name.clone(),
                symlink_target: None,
                created_at: old_item.created_at,
                modified_at: old_item.modified_at,
                accessed_at: old_item.accessed_at,
                size: old_item.size,
                compressed_size: payload.len() as i64,
                content_hash: Some(content_hash),
                payload: Some(payload.clone()),
                payload_algorithm: old_item.payload_algorithm,
                chunks: Vec::new(),
            });
        } else {
            let mut whole_hasher = blake3::Hasher::new();
            let mut new_refs = Vec::with_capacity(old_item.chunks.len());
            let mut total_compressed = 0u64;

            for chunk_ref in &old_item.chunks {
                let old_chunk = legacy.chunks.get(&chunk_ref.hash).ok_or_else(|| {
                    EafError::Format(format!("Missing legacy chunk {}", chunk_ref.hash))
                })?;
                if old_chunk.offset < HEADER_SIZE
                    || old_chunk
                        .offset
                        .checked_add(old_chunk.compressed_size)
                        .is_none_or(|end| end > meta_offset)
                {
                    return Err(EafError::Format("Legacy chunk out of bounds".into()));
                }
                legacy_file.seek(SeekFrom::Start(old_chunk.offset))?;
                raw_buf.resize(old_chunk.compressed_size as usize, 0);
                legacy_file.read_exact(&mut raw_buf)?;

                let decoded = decompress_checked(
                    &raw_buf,
                    old_chunk.algorithm,
                    old_chunk.uncompressed_size,
                    MAX_CHUNK_SIZE,
                )?;
                let actual_hash = blake3::hash(&decoded).to_hex().to_string();
                if actual_hash != chunk_ref.hash {
                    return Err(EafError::Integrity(format!(
                        "Legacy chunk {} failed BLAKE3 verification",
                        chunk_ref.hash
                    )));
                }
                whole_hasher.update(&decoded);

                if !new_meta.chunks.contains_key(&chunk_ref.hash) {
                    out_file.write_all(&raw_buf)?;
                    let offset = write_offset;
                    write_offset = write_offset
                        .checked_add(old_chunk.compressed_size)
                        .ok_or_else(|| EafError::Format("Output offset overflow".into()))?;
                    new_meta.chunks.insert(
                        chunk_ref.hash.clone(),
                        EafChunk {
                            offset,
                            compressed_size: old_chunk.compressed_size,
                            uncompressed_size: old_chunk.uncompressed_size,
                            algorithm: old_chunk.algorithm,
                        },
                    );
                }
                total_compressed += old_chunk.compressed_size;
                new_refs.push(ItemChunkRef {
                    hash: chunk_ref.hash.clone(),
                    file_pos: chunk_ref.file_pos,
                    block_offset: 0,
                    uncompressed_size: chunk_ref.uncompressed_size,
                });
            }

            new_meta.items.push(ArchiveItem {
                id: Some(new_id),
                parent_id,
                kind: ItemKind::File,
                name: old_item.name.clone(),
                symlink_target: None,
                created_at: old_item.created_at,
                modified_at: old_item.modified_at,
                accessed_at: old_item.accessed_at,
                size: old_item.size,
                compressed_size: total_compressed as i64,
                content_hash: Some(*whole_hasher.finalize().as_bytes()),
                payload: None,
                payload_algorithm: 0,
                chunks: new_refs,
            });
        }
    }

    let count = new_meta.items.len();
    write_metadata_to_file(&mut out_file, &new_meta)?;
    out_file.sync_all()?;
    Ok(count)
}

/// Converts either a legacy `EAF\x02` archive or a `.pack` archive (auto-detected by magic)
/// into a next-generation `EAF\x03` archive.
pub fn migrate_archive(input: &Path, output: &Path) -> EafResult<usize> {
    if is_pack_archive(input) {
        migrate_pack_archive(input, output)
    } else {
        migrate_legacy_archive(input, output)
    }
}

#[cfg(not(test))]
fn main() {
    use std::path::PathBuf;
    let args: Vec<String> = std::env::args().collect();
    let usage = || {
        eprintln!("Usage:");
        eprintln!("  eaf-migrate <legacy-v2.eaf | input.pack> <nextgen-v3.eaf>");
        eprintln!("  eaf-migrate unpack <input.pack> <output-dir>");
        std::process::exit(2);
    };
    if args.len() == 4 && args[1] == "unpack" {
        let input = PathBuf::from(&args[2]);
        let out_dir = PathBuf::from(&args[3]);
        match unpack_pack_archive(&input, &out_dir) {
            Ok(count) => println!(
                "Unpacked {} items from '{}' into '{}'",
                count,
                input.display(),
                out_dir.display()
            ),
            Err(e) => {
                eprintln!("Unpack failed: {e}");
                std::process::exit(1);
            }
        }
        return;
    }
    if args.len() != 3 {
        usage();
    }
    let input = PathBuf::from(&args[1]);
    let output = PathBuf::from(&args[2]);
    match migrate_archive(&input, &output) {
        Ok(count) => {
            println!(
                "Migrated {} items from '{}' to '{}'",
                count,
                input.display(),
                output.display()
            );
        }
        Err(e) => {
            eprintln!("Migration failed: {e}");
            std::process::exit(1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use eaf_core::archiver::Archiver;
    use tempfile::tempdir;

    #[test]
    fn migrates_legacy_v2_archive_to_verified_nextgen_format() {
        let tmp = tempdir().unwrap();
        let legacy_path = tmp.path().join("legacy.eaf");
        let nextgen_path = tmp.path().join("nextgen.eaf");

        let small_data = b"legacy inline hello";
        let large_data = vec![0x42u8; 20_000];
        let small_comp = lz4_flex::block::compress_prepend_size(small_data);
        let large_comp = zstd::bulk::compress(&large_data, 3).unwrap();
        let large_hash = blake3::hash(&large_data).to_hex().to_string();

        let mut legacy_file = File::create(&legacy_path).unwrap();
        legacy_file.write_all(&[0u8; 20]).unwrap();
        let chunk_offset = 20u64;
        legacy_file.write_all(&large_comp).unwrap();

        let mut meta = LegacyMetadata::default();
        meta.items.push(LegacyArchiveItem {
            id: Some(1),
            parent_id: 0,
            kind: ItemKind::Folder,
            name: "root".into(),
            symlink_target: None,
            created_at: None,
            modified_at: None,
            accessed_at: None,
            size: 0,
            compressed_size: 0,
            payload: None,
            payload_algorithm: 0,
            chunks: Vec::new(),
        });
        meta.items.push(LegacyArchiveItem {
            id: Some(2),
            parent_id: 1,
            kind: ItemKind::File,
            name: "small.txt".into(),
            symlink_target: None,
            created_at: None,
            modified_at: None,
            accessed_at: None,
            size: small_data.len() as i64,
            compressed_size: small_comp.len() as i64,
            payload: Some(small_comp),
            payload_algorithm: 1,
            chunks: Vec::new(),
        });
        meta.items.push(LegacyArchiveItem {
            id: Some(3),
            parent_id: 1,
            kind: ItemKind::File,
            name: "large.bin".into(),
            symlink_target: None,
            created_at: None,
            modified_at: None,
            accessed_at: None,
            size: large_data.len() as i64,
            compressed_size: large_comp.len() as i64,
            payload: None,
            payload_algorithm: 0,
            chunks: vec![LegacyChunkRef {
                hash: large_hash.clone(),
                file_pos: 0,
                uncompressed_size: large_data.len() as u64,
            }],
        });
        meta.chunks.insert(
            large_hash,
            EafChunk {
                offset: chunk_offset,
                compressed_size: large_comp.len() as u64,
                uncompressed_size: large_data.len() as u64,
                algorithm: 0,
            },
        );

        let meta_offset = legacy_file.seek(SeekFrom::End(0)).unwrap();
        let json = serde_json::to_vec(&meta).unwrap();
        let comp_meta = zstd::bulk::compress(&json, 3).unwrap();
        legacy_file.write_all(&comp_meta).unwrap();
        legacy_file.seek(SeekFrom::Start(0)).unwrap();
        legacy_file.write_all(LEGACY_MAGIC).unwrap();
        legacy_file.write_all(&meta_offset.to_le_bytes()).unwrap();
        legacy_file
            .write_all(&(comp_meta.len() as u64).to_le_bytes())
            .unwrap();
        drop(legacy_file);

        let migrated = migrate_legacy_archive(&legacy_path, &nextgen_path).unwrap();
        assert_eq!(migrated, 3);

        let report = Archiver::new(&nextgen_path).verify().unwrap();
        assert_eq!(report.files_verified, 2);
        assert_eq!(report.unique_chunks_verified, 1);

        let out_dir = tmp.path().join("out");
        Archiver::new(&nextgen_path).extract_all(&out_dir).unwrap();
        assert_eq!(
            std::fs::read(out_dir.join("root/small.txt")).unwrap(),
            small_data
        );
        assert_eq!(
            std::fs::read(out_dir.join("root/large.bin")).unwrap(),
            large_data
        );
    }
}

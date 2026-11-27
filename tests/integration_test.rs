use eaf_core::{
    ALGO_LZ4, ALGO_RAW, ArchiveItem, ChunkingProfile, CompressionLevel, EafChunk, EafMetadata,
    FOOTER_SIZE, ItemChunkRef, ItemKind, archiver::Archiver, list_items, read_metadata_from_file,
    traversal::scan_path, write_metadata_to_file,
};
use std::fs::{self, File, FileTimes};
use std::io::Write;
use std::time::{Duration, UNIX_EPOCH};
use tempfile::tempdir;

#[test]
fn rejects_mismatched_decompressed_size_and_writer_limit() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("invalid.eaf");
    for algorithm in [0, 1] {
        let payload = if algorithm == 0 {
            zstd::bulk::compress(b"oversized", 1).unwrap()
        } else {
            lz4_flex::block::compress_prepend_size(b"oversized")
        };
        let mut metadata = EafMetadata::default();
        metadata.items.push(ArchiveItem {
            id: Some(1),
            parent_id: 0,
            kind: ItemKind::File,
            name: "file".into(),
            symlink_target: None,
            created_at: None,
            modified_at: None,
            accessed_at: None,
            size: 1,
            compressed_size: payload.len() as i64,
            content_hash: Some(*blake3::hash(b"o").as_bytes()),
            payload: Some(payload),
            payload_algorithm: algorithm,
            chunks: Vec::new(),
        });
        let mut archive = File::create(&path).unwrap();
        archive.write_all(&[0; 20]).unwrap();
        write_metadata_to_file(&mut archive, &metadata).unwrap();
        drop(archive);
        let mut output = Vec::new();
        assert!(
            Archiver::new(&path)
                .extract_single_to_writer(1, &mut output)
                .is_err()
        );
        assert!(output.is_empty());
        assert!(
            Archiver::new(&path)
                .with_max_extraction_size(Some(0))
                .extract_single_to_writer(1, &mut output)
                .is_err()
        );
    }
}

#[test]
fn rejects_invalid_metadata_invariants() {
    use std::io::Cursor;

    let hash = "a".repeat(64);
    let item = ArchiveItem {
        id: Some(1),
        parent_id: 0,
        kind: ItemKind::File,
        name: "file".into(),
        symlink_target: None,
        created_at: None,
        modified_at: None,
        accessed_at: None,
        size: 3,
        compressed_size: 3,
        content_hash: Some(*blake3::hash(b"abc").as_bytes()),
        payload: None,
        payload_algorithm: 0,
        chunks: vec![ItemChunkRef {
            hash: hash.clone(),
            file_pos: 0,
            block_offset: 0,
            uncompressed_size: 3,
        }],
    };
    let mut valid = EafMetadata::default();
    valid.items.push(item);
    valid.chunks.insert(
        hash.clone(),
        EafChunk {
            offset: 20,
            compressed_size: 3,
            uncompressed_size: 3,
            algorithm: 0,
        },
    );
    let check = |metadata: &EafMetadata| {
        let mut archive = Cursor::new(vec![0; 23]);
        write_metadata_to_file(&mut archive, metadata)
            .and_then(|_| read_metadata_from_file(&mut archive))
            .is_ok()
    };
    assert!(check(&valid));
    let mut bad = valid.clone();
    bad.items[0].parent_id = 1;
    assert!(!check(&bad));
    let mut bad = valid.clone();
    bad.items.push(bad.items[0].clone());
    assert!(!check(&bad));
    let mut bad = valid.clone();
    bad.items[0].chunks[0].block_offset = 1;
    assert!(!check(&bad));
    let mut bad = valid.clone();
    bad.chunks.clear();
    assert!(!check(&bad));
    let mut bad = valid.clone();
    bad.chunks.get_mut(&hash).unwrap().offset = u64::MAX;
    assert!(!check(&bad));
    let mut bad = valid.clone();
    bad.chunks.get_mut(&hash).unwrap().algorithm = 3;
    assert!(!check(&bad));
    let mut bad = valid.clone();
    bad.items[0].content_hash = None;
    assert!(!check(&bad));
}

#[test]
fn streaming_chunks_match_whole_file_fastcdc() {
    let tmp = tempdir().unwrap();
    let source = tmp.path().join("data.bin");
    let mut state = 1u64;
    let data: Vec<u8> = (0..9 * 1024 * 1024)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state as u8
        })
        .collect();
    fs::write(&source, &data).unwrap();
    let scanned = scan_path(&source).unwrap();

    // Verify both Dedup (16K/64K/256K) and Balanced (256K/1M/4M) match whole-file FastCDC!
    for (profile, min, avg, max) in [
        (ChunkingProfile::Dedup, 16384u32, 65536u32, 262144u32),
        (
            ChunkingProfile::Balanced,
            256 * 1024,
            1024 * 1024,
            4 * 1024 * 1024,
        ),
    ] {
        let archive = tmp.path().join(format!("data_{avg}.eaf"));
        Archiver::new(&archive)
            .with_profile(profile)
            .archive(&scanned)
            .unwrap();
        let metadata = read_metadata_from_file(&mut File::open(&archive).unwrap()).unwrap();
        let actual = &metadata.items[0].chunks;
        let expected: Vec<_> = fastcdc::v2020::FastCDC::new(&data, min, avg, max)
            .map(|chunk| (chunk.offset as u64, chunk.length as u64))
            .collect();
        assert_eq!(
            actual
                .iter()
                .map(|c| (c.file_pos, c.uncompressed_size))
                .collect::<Vec<_>>(),
            expected
        );
        // Random incompressible data must trigger Raw/Stored bypass (ALGO_RAW)
        assert!(metadata.chunks.values().all(|c| c.algorithm == ALGO_RAW));
        let report = Archiver::new(&archive).verify().unwrap();
        assert_eq!(report.files_verified, 1);
        assert_eq!(report.total_uncompressed_bytes, data.len() as u64);
    }
}

#[test]
fn test_solid_small_file_packing_and_manual_overrides() {
    let tmp_dir = tempdir().unwrap();
    let source_dir = tmp_dir.path().join("source");
    fs::create_dir(&source_dir).unwrap();

    // 20 small compressible files <= 64 KiB should pack into a SINGLE shared solid block
    for i in 0..20 {
        let body = format!("Shared compressible template line {i:02}\n").repeat(40);
        fs::write(source_dir.join(format!("small_{i:02}.txt")), body).unwrap();
    }

    let archive_path = tmp_dir.path().join("solid.eaf");
    let items = scan_path(&source_dir).unwrap();

    // Default Balanced profile packs small files into 1 shared solid block
    Archiver::new(&archive_path)
        .with_compression(CompressionLevel::Hard)
        .with_durable(true)
        .archive(&items)
        .unwrap();

    let mut f = File::open(&archive_path).unwrap();
    let meta = read_metadata_from_file(&mut f).unwrap();
    drop(f);
    assert_eq!(
        meta.chunks.len(),
        1,
        "All 20 small files should share a single solid block"
    );

    // Verify full integrity and extraction (both extract_all and extract_single)
    let report = Archiver::new(&archive_path).verify().unwrap();
    assert_eq!(report.files_verified, 20);
    assert_eq!(report.unique_chunks_verified, 1);

    let extract_dir = tmp_dir.path().join("extracted");
    Archiver::new(&archive_path)
        .extract_all(&extract_dir)
        .unwrap();
    for i in 0..20 {
        let expected = format!("Shared compressible template line {i:02}\n").repeat(40);
        assert_eq!(
            fs::read_to_string(extract_dir.join("source").join(format!("small_{i:02}.txt")))
                .unwrap(),
            expected
        );
    }

    // Single-file extraction out of a shared solid block
    let target_item = meta
        .items
        .iter()
        .find(|i| i.name == "small_13.txt")
        .unwrap();
    let mut single_bytes = Vec::new();
    Archiver::new(&archive_path)
        .extract_single_to_writer(target_item.id.unwrap(), &mut single_bytes)
        .unwrap();
    assert_eq!(
        String::from_utf8(single_bytes).unwrap(),
        "Shared compressible template line 13\n".repeat(40)
    );

    // Deleting one small file and running update() cleanly repacks the solid block (no dead data)
    fs::remove_file(source_dir.join("small_05.txt")).unwrap();
    Archiver::new(&archive_path)
        .update(&scan_path(&source_dir).unwrap())
        .unwrap();
    let updated_report = Archiver::new(&archive_path).verify().unwrap();
    assert_eq!(updated_report.files_verified, 19);
    assert_eq!(updated_report.unique_chunks_verified, 1);

    // Manual overrides: custom chunk sizes + custom Zstd level + invalid config rejection
    let custom_archive = tmp_dir.path().join("custom.eaf");
    Archiver::new(&custom_archive)
        .with_profile(ChunkingProfile::Archive)
        .with_chunk_sizes(32 * 1024, 128 * 1024, 512 * 1024)
        .with_small_file_threshold(8 * 1024)
        .with_solid_block_size(256 * 1024)
        .with_zstd_level(6)
        .archive(&scan_path(&source_dir).unwrap())
        .unwrap();
    assert!(Archiver::new(&custom_archive).verify().is_ok());

    let bad_override = Archiver::new(&tmp_dir.path().join("bad.eaf"))
        .with_chunk_sizes(128 * 1024, 64 * 1024, 256 * 1024)
        .archive(&items);
    assert!(bad_override.is_err());
}

#[test]
fn test_pack_unpack_lifecycle() {
    let tmp_dir = tempdir().unwrap();
    let source_dir = tmp_dir.path().join("source");
    fs::create_dir(&source_dir).unwrap();

    let file1_path = source_dir.join("hello.txt");
    let mut file1 = File::create(&file1_path).unwrap();
    writeln!(file1, "Hello EAF Lifecycle").unwrap();

    let subdir = source_dir.join("subdir");
    fs::create_dir(&subdir).unwrap();
    let file2_path = subdir.join("nested.txt");
    let mut file2 = File::create(&file2_path).unwrap();
    writeln!(file2, "Nested content").unwrap();

    let archive_path = tmp_dir.path().join("test.eaf");
    let items = scan_path(&source_dir).unwrap();

    let mut archiver = Archiver::new(&archive_path);
    archiver.archive(&items).unwrap();
    drop(archiver);

    let extract_dir = tmp_dir.path().join("extracted");
    fs::create_dir(&extract_dir).unwrap();

    let archiver = Archiver::new(&archive_path);
    archiver.extract_all(&extract_dir).unwrap();

    let extracted_file1 = extract_dir.join("source").join("hello.txt");
    let extracted_file2 = extract_dir.join("source").join("subdir").join("nested.txt");

    assert!(extracted_file1.exists());
    assert!(extracted_file2.exists());
    assert_eq!(
        fs::read_to_string(extracted_file1).unwrap(),
        "Hello EAF Lifecycle\n"
    );
    assert_eq!(
        fs::read_to_string(extracted_file2).unwrap(),
        "Nested content\n"
    );
}

#[test]
fn test_path_resolution_bug_fix() {
    let tmp_dir = tempdir().unwrap();
    let source_dir_name = "target_folder";
    let source_dir = tmp_dir.path().join(source_dir_name);
    fs::create_dir(&source_dir).unwrap();

    File::create(source_dir.join("test.txt")).unwrap();

    let original_cwd = std::env::current_dir().unwrap();
    std::env::set_current_dir(tmp_dir.path()).unwrap();

    let relative_path = std::path::Path::new(".").join(source_dir_name);
    let items = scan_path(&relative_path).unwrap();

    std::env::set_current_dir(original_cwd).unwrap();

    let root_item = items
        .iter()
        .find(|i| i.relative_path == std::path::Path::new(source_dir_name))
        .expect("Root folder not found");

    assert_eq!(root_item.metadata.name, source_dir_name);
    assert_eq!(root_item.relative_path.to_str().unwrap(), source_dir_name);
}

#[test]
fn test_metadata_preservation() {
    let tmp_dir = tempdir().unwrap();
    let source_dir = tmp_dir.path().join("source");
    fs::create_dir(&source_dir).unwrap();

    let file_path = source_dir.join("timed.txt");
    let file = File::create(&file_path).unwrap();
    let target_time = UNIX_EPOCH + Duration::from_secs(1577836800);
    let times = FileTimes::new()
        .set_accessed(target_time)
        .set_modified(target_time);
    file.set_times(times).unwrap();
    drop(file);

    let archive_path = tmp_dir.path().join("test_meta.eaf");
    let items = scan_path(&source_dir).unwrap();

    let mut archiver = Archiver::new(&archive_path);
    archiver.archive(&items).unwrap();
    drop(archiver);

    let extract_dir = tmp_dir.path().join("extracted");
    fs::create_dir(&extract_dir).unwrap();

    let archiver = Archiver::new(&archive_path);
    archiver.extract_all(&extract_dir).unwrap();

    let extracted_file = extract_dir.join("source").join("timed.txt");
    let meta = fs::metadata(extracted_file).unwrap();
    let ext_mtime = meta
        .modified()
        .unwrap()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();

    assert_eq!(ext_mtime, 1577836800);
}

#[test]
fn test_extract_single() {
    let tmp_dir = tempdir().unwrap();
    let source_dir = tmp_dir.path().join("source");
    fs::create_dir(&source_dir).unwrap();

    let file_path = source_dir.join("single.txt");
    let mut file = File::create(&file_path).unwrap();
    writeln!(file, "Single File Extract").unwrap();

    let archive_path = tmp_dir.path().join("single_test.eaf");
    let items = scan_path(&source_dir).unwrap();

    let mut archiver = Archiver::new(&archive_path);
    archiver.archive(&items).unwrap();
    drop(archiver);

    let extract_dir = tmp_dir.path().join("extracted");
    fs::create_dir(&extract_dir).unwrap();

    let items = list_items(&archive_path).unwrap();
    let single_item = items.into_iter().find(|i| i.name == "single.txt").unwrap();

    let archiver = Archiver::new(&archive_path);
    archiver
        .extract_single(single_item.id.unwrap(), &extract_dir)
        .unwrap();

    let extracted_file = extract_dir.join("single.txt");
    assert!(extracted_file.exists());
    assert_eq!(
        fs::read_to_string(extracted_file).unwrap(),
        "Single File Extract\n"
    );
}

#[test]
fn test_content_deduplication() {
    let tmp_dir = tempdir().unwrap();
    let source_dir = tmp_dir.path().join("source");
    fs::create_dir(&source_dir).unwrap();

    let data = "A".repeat(200_000);

    let file1_path = source_dir.join("file1.txt");
    fs::write(&file1_path, &data).unwrap();

    let file2_path = source_dir.join("file2.txt");
    fs::write(&file2_path, &data).unwrap();

    let file3_path = source_dir.join("file3.txt");
    let file3_data = "B".repeat(80_000);
    fs::write(&file3_path, &file3_data).unwrap();

    let archive_path = tmp_dir.path().join("dedup_test.eaf");
    let items = scan_path(&source_dir).unwrap();

    let mut archiver = Archiver::new(&archive_path);
    archiver.archive(&items).unwrap();
    drop(archiver);

    let mut f = File::open(&archive_path).unwrap();
    let metadata = read_metadata_from_file(&mut f).unwrap();

    let file1_item = metadata
        .items
        .iter()
        .find(|i| i.name == "file1.txt")
        .unwrap();
    let file1_chunks = file1_item.chunks.len();

    let total_chunks = metadata.chunks.len();
    assert_eq!(total_chunks, file1_chunks + 1);

    drop(f);

    let extract_dir = tmp_dir.path().join("extracted");
    fs::create_dir(&extract_dir).unwrap();

    let archiver = Archiver::new(&archive_path);
    archiver.extract_all(&extract_dir).unwrap();

    let ext_file1 = extract_dir.join("source").join("file1.txt");
    let ext_file2 = extract_dir.join("source").join("file2.txt");
    let ext_file3 = extract_dir.join("source").join("file3.txt");

    assert_eq!(fs::read_to_string(ext_file1).unwrap(), data);
    assert_eq!(fs::read_to_string(ext_file2).unwrap(), data);
    assert_eq!(fs::read_to_string(ext_file3).unwrap(), file3_data);
}

#[test]
fn test_inlined_payloads() {
    let tmp_dir = tempdir().unwrap();
    let source_dir = tmp_dir.path().join("source");
    fs::create_dir(&source_dir).unwrap();

    // Create a small file <= 4 KB
    let small_data = "S".repeat(1024);
    let small_path = source_dir.join("small.txt");
    fs::write(&small_path, &small_data).unwrap();

    // Create a large file > 4 KB
    let large_data = "L".repeat(100_000);
    let large_path = source_dir.join("large.txt");
    fs::write(&large_path, &large_data).unwrap();

    let archive_path = tmp_dir.path().join("inlined_test.eaf");
    let items = scan_path(&source_dir).unwrap();

    // Inline payloads are active under ChunkingProfile::Dedup (or explicit inline override)
    let mut archiver = Archiver::new(&archive_path).with_profile(ChunkingProfile::Dedup);
    archiver.archive(&items).unwrap();
    drop(archiver);

    let mut f = File::open(&archive_path).unwrap();
    let metadata = read_metadata_from_file(&mut f).unwrap();

    let small_item = metadata
        .items
        .iter()
        .find(|i| i.name == "small.txt")
        .unwrap();
    assert!(small_item.payload.is_some());
    assert_eq!(small_item.size, 1024);
    assert_eq!(small_item.chunks.len(), 0);

    let large_item = metadata
        .items
        .iter()
        .find(|i| i.name == "large.txt")
        .unwrap();
    assert!(large_item.payload.is_none());
    assert_eq!(large_item.size, 100_000);
    assert!(!large_item.chunks.is_empty());

    drop(f);

    let extract_dir = tmp_dir.path().join("extracted");
    fs::create_dir(&extract_dir).unwrap();

    let archiver = Archiver::new(&archive_path);
    archiver.extract_all(&extract_dir).unwrap();

    let ext_small = extract_dir.join("source").join("small.txt");
    let ext_large = extract_dir.join("source").join("large.txt");

    assert_eq!(fs::read_to_string(ext_small).unwrap(), small_data);
    assert_eq!(fs::read_to_string(ext_large).unwrap(), large_data);
}

#[test]
fn test_lz4_fast_compression() {
    let tmp_dir = tempdir().unwrap();
    let source_dir = tmp_dir.path().join("source");
    fs::create_dir(&source_dir).unwrap();

    let file1_path = source_dir.join("hello_fast.txt");
    let small_body = "LZ4 Fast Compression is extremely quick and reliable\n".repeat(10);
    fs::write(&file1_path, &small_body).unwrap();

    let subdir = source_dir.join("subdir");
    fs::create_dir(&subdir).unwrap();
    let file2_path = subdir.join("large_fast.txt");
    let large_data = "FAST-LZ4-".repeat(10_000);
    fs::write(&file2_path, &large_data).unwrap();

    let archive_path = tmp_dir.path().join("test_fast.eaf");
    let items = scan_path(&source_dir).unwrap();

    let mut archiver = Archiver::new(&archive_path)
        .with_profile(ChunkingProfile::Dedup)
        .with_compression(CompressionLevel::Fast);
    archiver.archive(&items).unwrap();
    drop(archiver);

    let mut f = File::open(&archive_path).unwrap();
    let metadata = read_metadata_from_file(&mut f).unwrap();

    let inline_item = metadata
        .items
        .iter()
        .find(|i| i.name == "hello_fast.txt")
        .unwrap();
    assert_eq!(inline_item.payload_algorithm, ALGO_LZ4);

    let chunk_item = metadata
        .items
        .iter()
        .find(|i| i.name == "large_fast.txt")
        .unwrap();
    let first_chunk_ref = &chunk_item.chunks[0];
    let chunk = metadata.chunks.get(&first_chunk_ref.hash).unwrap();
    assert_eq!(chunk.algorithm, ALGO_LZ4);

    drop(f);

    let extract_dir = tmp_dir.path().join("extracted");
    fs::create_dir(&extract_dir).unwrap();

    let archiver = Archiver::new(&archive_path);
    archiver.extract_all(&extract_dir).unwrap();

    let ext_file1 = extract_dir.join("source").join("hello_fast.txt");
    let ext_file2 = extract_dir
        .join("source")
        .join("subdir")
        .join("large_fast.txt");

    assert_eq!(fs::read_to_string(ext_file1).unwrap(), small_body);
    assert_eq!(fs::read_to_string(ext_file2).unwrap(), large_data);
}

#[test]
fn test_security_path_traversal_blocked() {
    let tmp_dir = tempdir().unwrap();
    let archive_path = tmp_dir.path().join("traversal_exploit.eaf");

    let mut f = File::create(&archive_path).unwrap();
    f.write_all(&[0u8; 20]).unwrap();

    let mut metadata = EafMetadata::default();
    metadata.items.push(ArchiveItem {
        id: Some(1),
        parent_id: 0,
        kind: ItemKind::File,
        name: "../traversal_exploit_written.txt".to_string(),
        symlink_target: None,
        created_at: Some(1577836800),
        modified_at: Some(1577836800),
        accessed_at: Some(1577836800),
        size: 4,
        compressed_size: lz4_flex::block::compress_prepend_size(b"evil").len() as i64,
        content_hash: Some(*blake3::hash(b"evil").as_bytes()),
        payload: Some(lz4_flex::block::compress_prepend_size(b"evil")),
        payload_algorithm: 1,
        chunks: Vec::new(),
    });

    write_metadata_to_file(&mut f, &metadata).unwrap();
    drop(f);

    let extract_dir = tmp_dir.path().join("extracted");
    fs::create_dir(&extract_dir).unwrap();

    let archiver = Archiver::new(&archive_path);
    let res = archiver.extract_all(&extract_dir);

    assert!(res.is_err());
    let err_str = format!("{:?}", res.unwrap_err());
    assert!(
        err_str.contains("Path traversal")
            || err_str.contains("UnsafePath")
            || err_str.contains("escaped root")
    );

    let outside_file = tmp_dir.path().join("traversal_exploit_written.txt");
    assert!(!outside_file.exists());
}

#[test]
fn test_security_symlink_traversal_blocked() {
    let tmp_dir = tempdir().unwrap();
    let archive_path = tmp_dir.path().join("symlink_exploit.eaf");

    let mut f = File::create(&archive_path).unwrap();
    f.write_all(&[0u8; 20]).unwrap();

    let mut metadata = EafMetadata::default();
    metadata.items.push(ArchiveItem {
        id: Some(1),
        parent_id: 0,
        kind: ItemKind::Symlink,
        name: "malicious_symlink".to_string(),
        symlink_target: Some("../outside_target".to_string()),
        created_at: Some(1577836800),
        modified_at: Some(1577836800),
        accessed_at: Some(1577836800),
        size: 0,
        compressed_size: 0,
        content_hash: None,
        payload: None,
        payload_algorithm: 0,
        chunks: Vec::new(),
    });

    write_metadata_to_file(&mut f, &metadata).unwrap();
    drop(f);

    let extract_dir = tmp_dir.path().join("extracted");
    fs::create_dir(&extract_dir).unwrap();

    let archiver = Archiver::new(&archive_path);
    let res = archiver.extract_all(&extract_dir);

    assert!(res.is_err());
    let err_str = format!("{:?}", res.unwrap_err());
    assert!(
        err_str.contains("Path traversal")
            || err_str.contains("escaped root")
            || err_str.contains("UnsafePath")
            || err_str.contains("blocked")
    );
}

#[test]
fn test_header_validation() {
    let tmp_dir = tempdir().unwrap();
    let archive_path = tmp_dir.path().join("header_test.eaf");

    let mut f = File::create(&archive_path).unwrap();
    f.write_all(&[0u8; 20]).unwrap();

    let metadata = EafMetadata::default();
    write_metadata_to_file(&mut f, &metadata).unwrap();
    drop(f);

    let mut f = File::open(&archive_path).unwrap();
    let read_meta = read_metadata_from_file(&mut f).unwrap();
    assert_eq!(read_meta.items.len(), 0);
}

#[test]
fn test_invalid_magic_validation() {
    let tmp_dir = tempdir().unwrap();
    let archive_path = tmp_dir.path().join("invalid_magic.eaf");

    let mut f = File::create(&archive_path).unwrap();
    f.write_all(&[0u8; 200]).unwrap();
    drop(f);

    let mut f = File::open(&archive_path).unwrap();
    let res = read_metadata_from_file(&mut f);
    assert!(res.is_err());
    let err_str = format!("{:?}", res.unwrap_err());
    assert!(err_str.contains("Invalid EAF magic"));
}

#[test]
fn legacy_headers_are_rejected() {
    let tmp = tempdir().unwrap();
    for magic in [b"Pack", b"EAF\x02"] {
        let path = tmp.path().join("legacy.eaf");
        let mut bytes = [0u8; 200];
        bytes[..4].copy_from_slice(magic);
        fs::write(&path, bytes).unwrap();
        assert!(list_items(&path).is_err());
        let archiver = Archiver::new(&path);
        assert!(archiver.extract_all(&tmp.path().join("all")).is_err());
        assert!(
            archiver
                .extract_single(1, &tmp.path().join("single"))
                .is_err()
        );
    }
}

#[test]
fn metadata_footer_rejects_corruption_and_invalid_bounds() {
    use std::io::Cursor;
    let mut archive = Cursor::new(vec![0; 20]);
    write_metadata_to_file(&mut archive, &EafMetadata::default()).unwrap();
    let bytes = archive.into_inner();
    let footer = bytes.len() - FOOTER_SIZE as usize;

    for offset in [
        footer,
        footer + 8,
        footer + 12,
        footer + 16,
        footer + 24,
        footer + 32,
        footer + 40,
        footer + 48,
        footer + 56,
        footer + 64,
        footer + 96,
        footer + 128,
    ] {
        let mut corrupt = bytes.clone();
        corrupt[offset] ^= 0x01;
        assert!(read_metadata_from_file(&mut Cursor::new(corrupt)).is_err());
    }
    assert!(read_metadata_from_file(&mut Cursor::new(&bytes[..bytes.len() - 1])).is_err());

    // Inserting trailing bytes into items section even with recomputed digests must fail.
    let mut trailing = bytes.clone();
    trailing.insert(footer, 0);
    let new_footer = footer + 1;
    let items_len = (new_footer - 20) as u64;
    let chunks_offset = 20u64 + items_len;
    trailing[new_footer + 24..new_footer + 32].copy_from_slice(&items_len.to_le_bytes());
    trailing[new_footer + 40..new_footer + 48].copy_from_slice(&chunks_offset.to_le_bytes());
    let items_digest = blake3::hash(&trailing[20..new_footer]);
    trailing[new_footer + 64..new_footer + 96].copy_from_slice(items_digest.as_bytes());
    let footer_digest = blake3::hash(&trailing[new_footer..new_footer + 128]);
    trailing[new_footer + 128..new_footer + 160].copy_from_slice(footer_digest.as_bytes());
    assert!(read_metadata_from_file(&mut Cursor::new(trailing)).is_err());
}

#[test]
fn test_zip_bomb_extraction_limit() {
    let tmp_dir = tempdir().unwrap();
    let source_dir = tmp_dir.path().join("source");
    fs::create_dir(&source_dir).unwrap();

    let file_path = source_dir.join("bomb.txt");
    let mut file = File::create(&file_path).unwrap();
    writeln!(file, "This is some data to test limits").unwrap();

    let archive_path = tmp_dir.path().join("bomb_test.eaf");
    let items = scan_path(&source_dir).unwrap();

    let mut archiver = Archiver::new(&archive_path);
    archiver.archive(&items).unwrap();
    drop(archiver);

    let extract_dir = tmp_dir.path().join("extracted");
    fs::create_dir(&extract_dir).unwrap();

    let archiver = Archiver::new(&archive_path).with_max_extraction_size(Some(10));
    let res = archiver.extract_all(&extract_dir);

    assert!(res.is_err());
    let err_str = format!("{:?}", res.unwrap_err());
    assert!(err_str.contains("Extraction size limit exceeded"));

    let items = list_items(&archive_path).unwrap();
    let file_item = items.into_iter().find(|i| i.name == "bomb.txt").unwrap();

    let archiver = Archiver::new(&archive_path).with_max_extraction_size(Some(10));
    let res_single = archiver.extract_single(file_item.id.unwrap(), &extract_dir);
    assert!(res_single.is_err());
    let err_str_single = format!("{:?}", res_single.unwrap_err());
    assert!(err_str_single.contains("Extraction size limit exceeded"));

    let mut sink = Vec::new();
    let res_writer = Archiver::new(&archive_path)
        .with_max_extraction_size(Some(10))
        .extract_single_to_writer(file_item.id.unwrap(), &mut sink);
    assert!(res_writer.is_err());
    assert!(sink.is_empty());
}

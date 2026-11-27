use eaf_core::{
    ArchiveIndex, ArchiveItem, CancellationToken, ChunkingProfile, CompressionLevel, EafError,
    EafMetadata, ItemKind, MetadataLimits, ProgressDecision, ProgressPhase, SymlinkPolicy,
    archiver::Archiver, decode_item_record, is_windows_reserved_name, parse_hex_hash,
    read_metadata_from_file, read_metadata_with_limits, traversal::scan_path, validate_entry_name,
    validate_symlink_target, write_metadata_to_file,
};
use std::fs::{self, File, FileTimes};
use std::io::{Cursor, Seek, SeekFrom, Write};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, UNIX_EPOCH};
use tempfile::tempdir;

#[test]
fn rejects_hostile_metadata_allocation_bounds_and_varints() {
    let tight = MetadataLimits {
        max_items: 2,
        max_chunks: 2,
        max_item_record_bytes: 256,
        max_chunks_per_item: 2,
        max_total_chunk_refs: 2,
        max_name_bytes: 16,
        max_symlink_target_bytes: 16,
        max_path_depth: 3,
        ..MetadataLimits::default()
    };

    // Hostile postcard varint claiming huge string/vec length inside tiny buffer
    let mut hostile = vec![0x00, 0x00, 0x00]; // id=None, parent_id=0, kind=File(0)
    hostile.extend_from_slice(&[0xFF, 0xFF, 0xFF, 0xFF, 0x0F]); // hostile huge string length varint
    assert!(decode_item_record(&hostile, &tight).is_err());

    // Hostile huge item record exceeding max_item_record_bytes
    let oversized = vec![0u8; 300];
    assert!(matches!(
        decode_item_record(&oversized, &tight),
        Err(EafError::LimitExceeded(_))
    ));

    // Archive exceeding max_items limit in footer must be rejected BEFORE reading items
    let tmp = tempdir().unwrap();
    let src = tmp.path().join("src");
    fs::create_dir(&src).unwrap();
    for i in 0..4 {
        fs::write(src.join(format!("f{i}.txt")), b"hi").unwrap();
    }
    let archive = tmp.path().join("many.eaf");
    Archiver::new(&archive)
        .archive(&scan_path(&src).unwrap())
        .unwrap();

    let mut f = File::open(&archive).unwrap();
    let err = read_metadata_with_limits(&mut f, tight.clone()).unwrap_err();
    assert!(matches!(err, EafError::LimitExceeded(_)));

    // Archive exceeding max_path_depth must be rejected
    let deep_root = tmp.path().join("d1");
    let deep_leaf = deep_root.join("d2").join("d3").join("d4");
    fs::create_dir_all(&deep_leaf).unwrap();
    fs::write(deep_leaf.join("leaf.txt"), b"x").unwrap();
    let deep_archive = tmp.path().join("deep.eaf");
    Archiver::new(&deep_archive)
        .archive(&scan_path(&deep_root).unwrap())
        .unwrap();

    let depth_limit = MetadataLimits {
        max_path_depth: 3,
        ..MetadataLimits::default()
    };
    let mut f = File::open(&deep_archive).unwrap();
    let err = read_metadata_with_limits(&mut f, depth_limit).unwrap_err();
    assert!(matches!(err, EafError::LimitExceeded(_)));
}

#[test]
fn rejects_unsafe_names_ads_reserved_and_symlink_targets() {
    let bad_names = [
        "",
        ".",
        "..",
        "a/b",
        "a\\b",
        "foo:bar",
        "secret.txt:$DATA",
        "C:file.txt",
        "trailing.",
        "trailing ",
        "has\0nul",
        "has\x01ctrl",
        "CON",
        "con.txt",
        "PRN",
        "aux.log",
        "NUL",
        "nul.tar.gz",
        "COM1",
        "com9.bin",
        "LPT1",
        "lpt3.txt",
        "COM¹",
        "LPT²",
    ];
    for name in bad_names {
        assert!(
            validate_entry_name(name).is_err(),
            "Expected '{}' to be rejected",
            name
        );
    }

    assert!(is_windows_reserved_name("CON"));
    assert!(is_windows_reserved_name("nul.txt"));
    assert!(is_windows_reserved_name("com4"));
    assert!(!is_windows_reserved_name("console.txt"));
    assert!(!is_windows_reserved_name("normal_file.rs"));

    // Symlink target validation
    assert!(validate_symlink_target(&["dir"], "sibling.txt").is_ok());
    assert!(validate_symlink_target(&["a", "b"], "../c.txt").is_ok());
    assert!(validate_symlink_target(&[], "../escape").is_err());
    assert!(validate_symlink_target(&["a"], "../../escape").is_err());
    assert!(validate_symlink_target(&["a"], "/etc/passwd").is_err());
    assert!(validate_symlink_target(&["a"], "\\\\server\\share\\x").is_err());
    assert!(validate_symlink_target(&["a"], "C:\\Windows\\win.ini").is_err());
    assert!(validate_symlink_target(&["a"], "file.txt:ads").is_err());
    assert!(validate_symlink_target(&["a"], "CON.txt").is_err());
    assert!(validate_symlink_target(&["a"], "").is_err());
}

#[test]
fn rejects_case_insensitive_sibling_collision_during_extraction() {
    let tmp = tempdir().unwrap();
    let archive_path = tmp.path().join("case_collision.eaf");
    let mut f = File::create(&archive_path).unwrap();
    f.write_all(&[0u8; 20]).unwrap();

    let payload_a = lz4_flex::block::compress_prepend_size(b"aaa");
    let payload_b = lz4_flex::block::compress_prepend_size(b"bbb");
    let mut meta = EafMetadata::default();
    meta.items.push(ArchiveItem {
        id: Some(1),
        parent_id: 0,
        kind: ItemKind::File,
        name: "Readme.txt".into(),
        symlink_target: None,
        created_at: None,
        modified_at: None,
        accessed_at: None,
        size: 3,
        compressed_size: payload_a.len() as i64,
        content_hash: Some(*blake3::hash(b"aaa").as_bytes()),
        payload: Some(payload_a),
        payload_algorithm: 1,
        chunks: Vec::new(),
    });
    meta.items.push(ArchiveItem {
        id: Some(2),
        parent_id: 0,
        kind: ItemKind::File,
        name: "README.TXT".into(),
        symlink_target: None,
        created_at: None,
        modified_at: None,
        accessed_at: None,
        size: 3,
        compressed_size: payload_b.len() as i64,
        content_hash: Some(*blake3::hash(b"bbb").as_bytes()),
        payload: Some(payload_b),
        payload_algorithm: 1,
        chunks: Vec::new(),
    });
    write_metadata_to_file(&mut f, &meta).unwrap();
    drop(f);

    let out = tmp.path().join("out");
    let err = Archiver::new(&archive_path).extract_all(&out).unwrap_err();
    assert!(matches!(err, EafError::UnsafePath(_)));
    assert!(!out.exists(), "Failed staged extraction must not publish");
}

#[test]
fn rejects_chained_symlink_and_honors_symlink_policies() {
    let tmp = tempdir().unwrap();
    let archive_path = tmp.path().join("symlinks.eaf");
    let mut f = File::create(&archive_path).unwrap();
    f.write_all(&[0u8; 20]).unwrap();

    let payload = lz4_flex::block::compress_prepend_size(b"hello");
    let mut meta = EafMetadata::default();
    meta.items.push(ArchiveItem {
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
        content_hash: None,
        payload: None,
        payload_algorithm: 0,
        chunks: Vec::new(),
    });
    meta.items.push(ArchiveItem {
        id: Some(2),
        parent_id: 1,
        kind: ItemKind::File,
        name: "target.txt".into(),
        symlink_target: None,
        created_at: None,
        modified_at: None,
        accessed_at: None,
        size: 5,
        compressed_size: payload.len() as i64,
        content_hash: Some(*blake3::hash(b"hello").as_bytes()),
        payload: Some(payload),
        payload_algorithm: 1,
        chunks: Vec::new(),
    });
    meta.items.push(ArchiveItem {
        id: Some(3),
        parent_id: 1,
        kind: ItemKind::Symlink,
        name: "link_a".into(),
        symlink_target: Some("target.txt".into()),
        created_at: None,
        modified_at: None,
        accessed_at: None,
        size: 0,
        compressed_size: 0,
        content_hash: None,
        payload: None,
        payload_algorithm: 0,
        chunks: Vec::new(),
    });
    meta.items.push(ArchiveItem {
        id: Some(4),
        parent_id: 1,
        kind: ItemKind::Symlink,
        name: "link_chain".into(),
        symlink_target: Some("link_a/sub".into()),
        created_at: None,
        modified_at: None,
        accessed_at: None,
        size: 0,
        compressed_size: 0,
        content_hash: None,
        payload: None,
        payload_algorithm: 0,
        chunks: Vec::new(),
    });
    write_metadata_to_file(&mut f, &meta).unwrap();
    drop(f);

    // SafeRelative rejects chained symlink traversal
    let out_chain = tmp.path().join("out_chain");
    let err = Archiver::new(&archive_path)
        .with_symlink_policy(SymlinkPolicy::SafeRelative)
        .extract_all(&out_chain)
        .unwrap_err();
    assert!(matches!(err, EafError::UnsafePath(_)));

    // Reject policy rejects any archive with symlinks
    let out_reject = tmp.path().join("out_reject");
    let err = Archiver::new(&archive_path)
        .with_symlink_policy(SymlinkPolicy::Reject)
        .extract_all(&out_reject)
        .unwrap_err();
    assert!(matches!(err, EafError::UnsafePath(_)));

    // Skip policy extracts regular files safely without creating symlinks
    let out_skip = tmp.path().join("out_skip");
    Archiver::new(&archive_path)
        .with_symlink_policy(SymlinkPolicy::Skip)
        .extract_all(&out_skip)
        .unwrap();
    assert_eq!(
        fs::read_to_string(out_skip.join("root").join("target.txt")).unwrap(),
        "hello"
    );
    assert!(!out_skip.join("root").join("link_a").exists());
}

#[test]
fn blocks_extraction_into_preexisting_symlink_or_junction() {
    let tmp = tempdir().unwrap();
    let src = tmp.path().join("source");
    fs::create_dir(&src).unwrap();
    fs::write(src.join("secret.txt"), b"should not escape").unwrap();

    let archive = tmp.path().join("test.eaf");
    Archiver::new(&archive)
        .archive(&scan_path(&src).unwrap())
        .unwrap();

    let outside = tmp.path().join("outside_victim");
    fs::create_dir(&outside).unwrap();

    let extract_dir = tmp.path().join("extract_dir");
    fs::create_dir(&extract_dir).unwrap();
    let trap_path = extract_dir.join("source");

    #[cfg(windows)]
    {
        // Directory junctions work on Windows WITHOUT Administrator privileges!
        let status = std::process::Command::new("cmd")
            .args([
                "/C",
                "mklink",
                "/J",
                trap_path.to_str().unwrap(),
                outside.to_str().unwrap(),
            ])
            .status()
            .expect("failed to execute mklink /J");
        assert!(status.success(), "mklink /J should succeed");
    }

    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(&outside, &trap_path).unwrap();
    }

    let err = Archiver::new(&archive)
        .extract_all(&extract_dir)
        .unwrap_err();
    assert!(
        matches!(err, EafError::UnsafePath(_)),
        "Expected UnsafePath, got {:?}",
        err
    );
    assert!(
        !outside.join("secret.txt").exists(),
        "Extraction must NEVER write through a pre-existing symlink or junction!"
    );

    // Ensure staging dir was cleaned up inside extract_dir
    let leftover_stages: Vec<_> = fs::read_dir(&extract_dir)
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| e.file_name().to_string_lossy().starts_with(".eaf-stage-"))
        .collect();
    assert!(
        leftover_stages.is_empty(),
        "Staging directory must be cleaned up on error"
    );
}

#[test]
fn content_aware_update_detects_same_size_same_mtime_edits_and_kind_changes() {
    let tmp = tempdir().unwrap();
    let src = tmp.path().join("project");
    fs::create_dir(&src).unwrap();

    let fixed_time = UNIX_EPOCH + Duration::from_secs(1_700_000_000);
    let set_fixed = |p: &std::path::Path| {
        let f = File::options().write(true).open(p).unwrap();
        f.set_times(
            FileTimes::new()
                .set_accessed(fixed_time)
                .set_modified(fixed_time),
        )
        .unwrap();
    };

    let inline_path = src.join("small.txt");
    fs::write(&inline_path, b"AAAA").unwrap();
    set_fixed(&inline_path);

    let large_path = src.join("large.bin");
    fs::write(&large_path, vec![0x11u8; 80_000]).unwrap();
    set_fixed(&large_path);

    let morph_path = src.join("morph");
    fs::write(&morph_path, b"originally a file").unwrap();

    let archive = tmp.path().join("proj.eaf");
    Archiver::new(&archive)
        .archive(&scan_path(&src).unwrap())
        .unwrap();

    // Edit BOTH small and large files with the EXACT same size AND restore the EXACT same mtime!
    fs::write(&inline_path, b"BBBB").unwrap();
    set_fixed(&inline_path);

    let mut modified_large = vec![0x11u8; 80_000];
    modified_large[40_000] = 0x22;
    fs::write(&large_path, &modified_large).unwrap();
    set_fixed(&large_path);

    // Change `morph` from a file into a folder containing a file
    fs::remove_file(&morph_path).unwrap();
    fs::create_dir(&morph_path).unwrap();
    fs::write(morph_path.join("inside.txt"), b"now inside dir").unwrap();

    Archiver::new(&archive)
        .update(&scan_path(&src).unwrap())
        .unwrap();

    // Verify full integrity and extracted contents
    let report = Archiver::new(&archive).verify().unwrap();
    assert_eq!(report.files_verified, 3);

    let out = tmp.path().join("extracted");
    Archiver::new(&archive).extract_all(&out).unwrap();
    assert_eq!(fs::read(out.join("project/small.txt")).unwrap(), b"BBBB");
    assert_eq!(
        fs::read(out.join("project/large.bin")).unwrap(),
        modified_large
    );
    assert_eq!(
        fs::read_to_string(out.join("project/morph/inside.txt")).unwrap(),
        "now inside dir"
    );
}

#[test]
fn archive_output_is_reproducible_across_worker_counts_and_timestamps() {
    let tmp = tempdir().unwrap();
    let dir_a = tmp.path().join("a").join("tree");
    let dir_b = tmp.path().join("b").join("tree");
    fs::create_dir_all(dir_a.join("sub")).unwrap();
    fs::create_dir_all(dir_b.join("sub")).unwrap();

    let payload1 = vec![0x5Au8; 150_000];
    let payload2: Vec<u8> = (0..200_000).map(|i| ((i * 31) % 251) as u8).collect();

    for (root, ts) in [(&dir_a, 1_600_000_000u64), (&dir_b, 1_700_000_000u64)] {
        for (rel, data) in [
            ("alpha.bin", payload1.as_slice()),
            ("beta.bin", payload2.as_slice()),
            ("dup.bin", payload1.as_slice()),
            ("sub/small.txt", b"reproducible!".as_slice()),
        ] {
            let p = root.join(rel);
            fs::write(&p, data).unwrap();
            let t = UNIX_EPOCH + Duration::from_secs(ts);
            let f = File::options().write(true).open(&p).unwrap();
            f.set_times(FileTimes::new().set_accessed(t).set_modified(t))
                .unwrap();
        }
    }

    let arch_1w = tmp.path().join("arch_1w.eaf");
    let arch_4w = tmp.path().join("arch_4w.eaf");
    let arch_b = tmp.path().join("arch_b.eaf");

    Archiver::new(&arch_1w)
        .with_reproducible(true)
        .with_worker_count(1)
        .archive(&scan_path(&dir_a).unwrap())
        .unwrap();

    Archiver::new(&arch_4w)
        .with_reproducible(true)
        .with_worker_count(4)
        .archive(&scan_path(&dir_a).unwrap())
        .unwrap();

    Archiver::new(&arch_b)
        .with_reproducible(true)
        .with_worker_count(4)
        .archive(&scan_path(&dir_b).unwrap())
        .unwrap();

    let bytes_1w = fs::read(&arch_1w).unwrap();
    let bytes_4w = fs::read(&arch_4w).unwrap();
    let bytes_b = fs::read(&arch_b).unwrap();

    assert_eq!(
        bytes_1w, bytes_4w,
        "Worker count must not change archive bytes"
    );
    assert_eq!(
        bytes_1w, bytes_b,
        "Reproducible mode must produce byte-for-byte identical archives across timestamps"
    );
}

#[test]
fn detects_chunk_bitflip_corruption_during_verify_and_extraction() {
    let tmp = tempdir().unwrap();
    let src = tmp.path().join("src");
    fs::create_dir(&src).unwrap();
    let data: Vec<u8> = (0..120_000).map(|i| ((i * 17 + 3) % 256) as u8).collect();
    fs::write(src.join("data.bin"), &data).unwrap();

    let archive = tmp.path().join("corrupt.eaf");
    Archiver::new(&archive)
        .with_compression(CompressionLevel::Fast)
        .archive(&scan_path(&src).unwrap())
        .unwrap();

    assert!(Archiver::new(&archive).verify().is_ok());

    // Corrupt a payload byte inside the first chunk WITHOUT modifying metadata or footer!
    let meta = read_metadata_from_file(&mut File::open(&archive).unwrap()).unwrap();
    let first_chunk = meta.chunks.values().next().unwrap();
    let corrupt_offset = first_chunk.offset + first_chunk.compressed_size / 2;

    let mut rw = File::options()
        .read(true)
        .write(true)
        .open(&archive)
        .unwrap();
    rw.seek(SeekFrom::Start(corrupt_offset)).unwrap();
    let mut byte = [0u8; 1];
    std::io::Read::read_exact(&mut rw, &mut byte).unwrap();
    byte[0] ^= 0xFF;
    rw.seek(SeekFrom::Start(corrupt_offset)).unwrap();
    rw.write_all(&byte).unwrap();
    drop(rw);

    // Metadata still passes checksum, but verify() and extraction MUST detect the payload corruption!
    assert!(Archiver::new(&archive).verify().is_err());
    assert!(
        Archiver::new(&archive)
            .extract_all(&tmp.path().join("out_all"))
            .is_err()
    );
    assert!(!tmp.path().join("out_all").exists());

    let file_id = meta
        .items
        .iter()
        .find(|i| i.kind == ItemKind::File)
        .unwrap()
        .id
        .unwrap();
    assert!(
        Archiver::new(&archive)
            .extract_single(file_id, &tmp.path().join("out_single"))
            .is_err()
    );
    let mut sink = Vec::new();
    assert!(
        Archiver::new(&archive)
            .extract_single_to_writer(file_id, &mut sink)
            .is_err()
    );
}

#[test]
fn cancellation_token_and_progress_control_abort_cleanly() {
    let tmp = tempdir().unwrap();
    let src = tmp.path().join("src");
    fs::create_dir(&src).unwrap();
    for i in 0..8 {
        fs::write(src.join(format!("f{i}.bin")), vec![i as u8; 80_000]).unwrap();
    }

    let archive = tmp.path().join("cancelled.eaf");
    let items = scan_path(&src).unwrap();

    // 1. Pre-cancelled token
    let token = CancellationToken::new();
    token.cancel();
    let err = Archiver::new(&archive)
        .with_cancellation_token(token)
        .archive(&items)
        .unwrap_err();
    assert!(matches!(err, EafError::Cancelled));
    assert!(!archive.exists());

    // 2. Cancel mid-archiving via progress callback
    let events_seen = Arc::new(AtomicUsize::new(0));
    let events_clone = Arc::clone(&events_seen);
    let err = Archiver::new(&archive)
        .with_progress_control(move |ev| {
            assert_eq!(ev.phase, ProgressPhase::Archiving);
            let n = events_clone.fetch_add(1, Ordering::Relaxed);
            if n >= 2 {
                ProgressDecision::Cancel
            } else {
                ProgressDecision::Continue
            }
        })
        .archive(&items)
        .unwrap_err();
    assert!(matches!(err, EafError::Cancelled));
    assert!(!archive.exists());

    // Ensure no temp files were leaked in tmp dir
    let leftover_tmps: Vec<_> = fs::read_dir(tmp.path())
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| e.file_name().to_string_lossy().contains(".eaf.tmp."))
        .collect();
    assert!(leftover_tmps.is_empty());
}

#[test]
fn seekable_chunk_index_binary_search_finds_all_chunks() {
    let tmp = tempdir().unwrap();
    let src = tmp.path().join("src");
    fs::create_dir(&src).unwrap();
    let mut state = 0x1234_5678_9ABC_DEF0u64;
    let data: Vec<u8> = (0..1_200_000)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state as u8
        })
        .collect();
    fs::write(src.join("big.bin"), &data).unwrap();

    let archive = tmp.path().join("seek.eaf");
    Archiver::new(&archive)
        .with_profile(ChunkingProfile::Dedup)
        .archive(&scan_path(&src).unwrap())
        .unwrap();

    let mut f = File::open(&archive).unwrap();
    let full = read_metadata_from_file(&mut f).unwrap();
    assert!(full.chunks.len() > 5);

    let index = ArchiveIndex::open(&mut f, MetadataLimits::default()).unwrap();
    for (hex, expected_chunk) in &full.chunks {
        let raw = parse_hex_hash(hex).unwrap();
        let found = index.lookup_chunk(&mut f, &raw).unwrap();
        assert_eq!(found.as_ref(), Some(expected_chunk));
    }

    // Absent hash must return Ok(None)
    assert_eq!(index.lookup_chunk(&mut f, &[0u8; 32]).unwrap(), None);

    // Single-file extraction via seekable index must match original data byte-for-byte
    let file_id = full
        .items
        .iter()
        .find(|i| i.kind == ItemKind::File)
        .unwrap()
        .id
        .unwrap();
    let mut extracted = Vec::new();
    Archiver::new(&archive)
        .extract_single_to_writer(file_id, &mut extracted)
        .unwrap();
    assert_eq!(extracted, data);

    // Verify in-memory Cursor seekable index works identically
    let raw_bytes = fs::read(&archive).unwrap();
    let mut cursor = Cursor::new(raw_bytes);
    let mem_idx = ArchiveIndex::open(&mut cursor, MetadataLimits::default()).unwrap();
    assert_eq!(mem_idx.footer.chunks_count as usize, full.chunks.len());
}

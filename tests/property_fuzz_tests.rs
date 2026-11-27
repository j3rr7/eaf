use eaf_core::{
    ArchiveIndex, CompressionLevel, MetadataLimits, archiver::Archiver, decode_item_record,
    read_metadata_from_file, traversal::scan_path, validate_entry_name, validate_symlink_target,
};
use std::fs;
use std::io::Cursor;
use tempfile::tempdir;

struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        Self(seed.max(1))
    }

    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn next_usize(&mut self, max_exclusive: usize) -> usize {
        if max_exclusive == 0 {
            return 0;
        }
        (self.next_u64() as usize) % max_exclusive
    }

    fn fill_bytes(&mut self, buf: &mut [u8]) {
        for b in buf.iter_mut() {
            *b = self.next_u64() as u8;
        }
    }
}

#[test]
fn fuzz_arbitrary_and_mutated_archives_never_panic() {
    let tmp = tempdir().unwrap();
    let src = tmp.path().join("seed_src");
    fs::create_dir(&src).unwrap();
    fs::write(src.join("inline.txt"), b"small inline data").unwrap();
    fs::write(src.join("chunked.bin"), vec![0xABu8; 70_000]).unwrap();

    let archive_path = tmp.path().join("seed.eaf");
    Archiver::new(&archive_path)
        .archive(&scan_path(&src).unwrap())
        .unwrap();
    let valid_bytes = fs::read(&archive_path).unwrap();

    let mut rng = Rng::new(0xDEAD_BEEF_CAFE_BABE);
    let tight_limits = MetadataLimits {
        max_items_section_bytes: 512 * 1024,
        max_chunks_section_bytes: 512 * 1024,
        max_items: 256,
        max_chunks: 1024,
        max_item_record_bytes: 64 * 1024,
        ..MetadataLimits::default()
    };

    // 1. Pure random inputs of varying lengths (0..512 bytes)
    for _ in 0..1_000 {
        let len = rng.next_usize(512);
        let mut buf = vec![0u8; len];
        rng.fill_bytes(&mut buf);
        let _ = read_metadata_from_file(&mut Cursor::new(&buf));
        let _ = ArchiveIndex::open(&mut Cursor::new(&buf), tight_limits.clone());
    }

    // 2. Random truncations and bitflips of a valid archive
    for _ in 0..1_000 {
        let mut mutated = valid_bytes.clone();
        match rng.next_usize(3) {
            0 => {
                let cut = rng.next_usize(mutated.len());
                mutated.truncate(cut);
            }
            1 => {
                let flips = 1 + rng.next_usize(8);
                for _ in 0..flips {
                    let pos = rng.next_usize(mutated.len());
                    mutated[pos] ^= 1u8 << rng.next_usize(8);
                }
            }
            _ => {
                let pos = rng.next_usize(mutated.len());
                let extra_len = 1 + rng.next_usize(32);
                let mut extra = vec![0u8; extra_len];
                rng.fill_bytes(&mut extra);
                mutated.splice(pos..pos, extra);
            }
        }
        let _ = read_metadata_from_file(&mut Cursor::new(&mutated));
    }
}

#[test]
fn fuzz_item_record_decoder_handles_hostile_varints_and_garbage() {
    let mut rng = Rng::new(0x0102_0304_0506_0708);
    let limits = MetadataLimits {
        max_item_record_bytes: 2048,
        max_chunks_per_item: 64,
        max_name_bytes: 128,
        max_symlink_target_bytes: 128,
        ..MetadataLimits::default()
    };

    for i in 0..2_000 {
        let len = rng.next_usize(300);
        let mut buf = vec![0u8; len];
        if i % 4 == 0 && len > 8 {
            // Bias towards high-bit varint storms (0x80..=0xFF)
            for b in &mut buf {
                *b = 0x80 | (rng.next_u64() as u8);
            }
        } else {
            rng.fill_bytes(&mut buf);
        }
        let _ = decode_item_record(&buf, &limits);
    }
}

#[test]
fn fuzz_path_and_symlink_validators_preserve_invariants() {
    let mut rng = Rng::new(0x9988_7766_5544_3322);
    let alphabet = [
        "a",
        "b",
        ".",
        "..",
        "/",
        "\\",
        ":",
        "CON",
        "nul",
        "COM1",
        "LPT2",
        " ",
        "\0",
        "\n",
        "🦀",
        "日本語",
        "file.txt",
        "$DATA",
    ];

    for _ in 0..1_500 {
        let parts = 1 + rng.next_usize(6);
        let mut candidate = String::new();
        for _ in 0..parts {
            candidate.push_str(alphabet[rng.next_usize(alphabet.len())]);
        }

        if validate_entry_name(&candidate).is_ok() {
            assert!(!candidate.is_empty());
            assert!(candidate != "." && candidate != "..");
            assert!(!candidate.contains('/'));
            assert!(!candidate.contains('\\'));
            assert!(!candidate.contains(':'));
            assert!(!candidate.contains('\0'));
            assert!(!candidate.ends_with('.') && !candidate.ends_with(' '));
        }

        if let Ok(resolved) = validate_symlink_target(&["sub", "dir"], &candidate) {
            assert!(!resolved.is_empty());
            for seg in &resolved {
                assert!(validate_entry_name(seg).is_ok());
            }
        }
    }
}

#[test]
fn property_randomized_trees_roundtrip_and_reproduce() {
    let mut rng = Rng::new(0xCAFE_F00D_1234_5678);
    let levels = [
        CompressionLevel::Fast,
        CompressionLevel::Normal,
        CompressionLevel::Hard,
    ];

    for case in 0..12 {
        let tmp = tempdir().unwrap();
        let root = tmp.path().join(format!("tree_{case}"));
        fs::create_dir(&root).unwrap();

        let subdirs = [
            root.clone(),
            root.join("alpha"),
            root.join("alpha").join("nested"),
            root.join("unicode_日本語"),
        ];
        for d in &subdirs {
            fs::create_dir_all(d).unwrap();
        }

        // Include exact boundary sizes: 0, 1, 4095, 4096, 4097, and randomized multi-chunk sizes
        let boundary_sizes = [0usize, 1, 4095, 4096, 4097];
        let mut expected_files = Vec::new();

        for (idx, &sz) in boundary_sizes.iter().enumerate() {
            let dir = &subdirs[idx % subdirs.len()];
            let file_path = dir.join(format!("boundary_{sz}.bin"));
            let mut data = vec![0u8; sz];
            rng.fill_bytes(&mut data);
            fs::write(&file_path, &data).unwrap();
            let rel = file_path.strip_prefix(tmp.path()).unwrap().to_path_buf();
            expected_files.push((rel, data));
        }

        // Duplicate + random large files
        let mut shared_blob = vec![0u8; 32_768 + rng.next_usize(65_536)];
        rng.fill_bytes(&mut shared_blob);
        for (dup_idx, dir) in subdirs.iter().enumerate().take(2) {
            let p = dir.join(format!("dup_{dup_idx}.bin"));
            fs::write(&p, &shared_blob).unwrap();
            let rel = p.strip_prefix(tmp.path()).unwrap().to_path_buf();
            expected_files.push((rel, shared_blob.clone()));
        }

        let level = levels[case % levels.len()];
        let archive_1 = tmp.path().join("a1.eaf");
        let archive_2 = tmp.path().join("a2.eaf");
        let scanned = scan_path(&root).unwrap();

        Archiver::new(&archive_1)
            .with_compression(level)
            .with_worker_count(1)
            .archive(&scanned)
            .unwrap();
        Archiver::new(&archive_2)
            .with_compression(level)
            .with_worker_count(4)
            .archive(&scanned)
            .unwrap();

        // Reproducibility check
        assert_eq!(
            fs::read(&archive_1).unwrap(),
            fs::read(&archive_2).unwrap(),
            "Case {case} failed byte-for-byte reproducibility"
        );

        // Full integrity verify
        let report = Archiver::new(&archive_1).verify().unwrap();
        assert_eq!(report.files_verified, expected_files.len());

        // Extract and verify every file byte-for-byte
        let out = tmp.path().join("extracted");
        Archiver::new(&archive_1).extract_all(&out).unwrap();
        for (rel, expected_data) in &expected_files {
            let actual = fs::read(out.join(rel)).unwrap();
            assert_eq!(
                actual,
                *expected_data,
                "Case {case} mismatch for {}",
                rel.display()
            );
        }
    }
}

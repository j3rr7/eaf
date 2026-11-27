# EAF

A high-performance, hardened file container and archiving library written in Rust 2024 using a versioned binary format (`.eaf`).

---

## Features

- **Configurable FastCDC Chunking & Solid Small-File Packing** – Preset profiles (`Balanced` default, `Dedup`, `Archive`) plus manual overrides for FastCDC `(min, avg, max)` chunk sizes, small-file solid-block threshold, solid-block target size, and inline threshold.
- **Cryptographic Deduplication & Integrity (BLAKE3)** – Pre-compression deduplication stores duplicate chunks/blocks once and verifies both per-chunk and whole-file BLAKE3 hashes on extraction and via `Archiver::verify()`.
- **Adaptive Compression with Raw Bypass** – LZ4 (`Fast`), Zstd-3 (`Normal`), Zstd-9 (`Hard`), Zstd-19 (`Ultra`), or manual `CompressionLevel::Zstd(1..=22)`, with automatic Raw/Stored bypass (`ALGO_RAW`) for incompressible data so archives never expand incompressible blocks.
- **Full-Core Bounded Deterministic Pipeline** – Zero-copy windowed FastCDC chunker, single-pass hashing on single-chunk files, 4 MiB buffered writes, opt-in `durable` (`sync_all`) flushes (default `false` for speed), explicit `CancellationToken` / progress cancellation, and byte-for-byte reproducible output.
- **Compact Seekable Versioned Binary Index (Format v3)** – Zstd-compressed length-prefixed postcard items referencing chunks by compact `u32` indices, paired with an uncompressed sorted 64-byte fixed-record chunk index supporting `O(1)` index reads and `O(log N)` on-disk binary search (`ArchiveIndex`), plus a 160-byte checksummed footer (`EAFIDX03`, version 3).
- **Hardened Extraction & Atomic Publication** – Private staging directory with no-follow operations (`openat`/`mkdirat`/`symlinkat` + `O_NOFOLLOW` on Unix; `FILE_FLAG_OPEN_REPARSE_POINT`, `FILE_ATTRIBUTE_REPARSE_POINT` checks, and case-collision rejection on Windows), explicit `SymlinkPolicy`, 1-block decoded cache for fast solid-block extraction, and atomic publication/replacement.
- **Content-Aware Incremental Updates** – Streaming BLAKE3 content fingerprints detect same-size edits with unchanged mtimes and kind changes while zero-decompression compacting unchanged chunks and cleanly repacking partially dead solid blocks.

### Profiles & Manual Overrides

| Profile | FastCDC (min / avg / max) | Small-file solid threshold | Solid block target | Best for |
| --- | --- | --- | --- | --- |
| `ChunkingProfile::Balanced` *(default)* | 256 KiB / 1 MiB / 4 MiB | 64 KiB | 2 MiB | General archiving (high ratio + high speed) |
| `ChunkingProfile::Dedup` | 16 KiB / 64 KiB / 256 KiB | 0 (4 KiB inline) | 256 KiB | Backup-style fine-grained deduplication |
| `ChunkingProfile::Archive` | 512 KiB / 2 MiB / 4 MiB | 256 KiB | 4 MiB | Maximum compression ratio |

### Binary Format Overview (Clean Break)

The core runtime rejects legacy `Pack` and `EAF\x02` archives. An optional standalone offline migration utility is provided in [`tools/eaf-migrate`](tools/eaf-migrate).

Layout:
1. **Header (20 bytes)**: `EAF\x03` followed by 16 reserved zero bytes.
2. **Payload Region**: Deduplicated compressed/raw chunks and shared solid blocks in deterministic order.
3. **Items Section**: Zstd-compressed sequence of `u32`-length-prefixed postcard item records referencing chunks via `u32` index + `block_offset` + `uncompressed_size` (decoded with bounded allocation visitors).
4. **Seekable Chunk Index Section**: Sorted array of fixed 64-byte records (`[u8; 32]` BLAKE3 hash, `u64` offset, `u64` stored size, `u64` uncompressed size, `u8` algorithm `0=Zstd / 1=LZ4 / 2=Raw`, 7 zero bytes).
5. **Footer (160 bytes)**: `EAFIDX03`, version (`3`), flags (`FLAG_ITEMS_COMPRESSED`), items/chunks offsets, lengths, counts, `items_digest`, `chunks_digest`, and `footer_digest` (all BLAKE3).

> **Note:** BLAKE3 digests detect accidental corruption and truncation; they do not provide authenticated encryption or protect against an attacker who can forge the entire archive.

---

## Acknowledgements

Thanks to [pack](https://pack.ac) for the inspiration and for maintaining their project.

> [!NOTE]
> This product includes software developed by [pack.ac](https://pack.ac).
> Consult pack [original source code](https://pack.ac/source) for details.

---

## Getting Started

### Installation

Add `eaf-core` to your `Cargo.toml`:

```toml
[dependencies]
eaf-core = { path = "path/to/eaf-core" }
```

### Quick Usage

#### 1. Archiving a Directory (Profiles, Overrides, & Opt-in Durability)
```rust
use std::path::Path;
use eaf_core::{
    archiver::Archiver, traversal::scan_path, ChunkingProfile, CompressionLevel,
};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let source_dir = Path::new("my_folder");
    let archive_path = Path::new("backup.eaf");

    let scanned_items = scan_path(source_dir)?;

    let mut archiver = Archiver::new(&archive_path)
        .with_profile(ChunkingProfile::Balanced) // Balanced (default), Dedup, or Archive
        .with_compression(CompressionLevel::Normal) // Fast (LZ4), Normal (Zstd-3), Hard (Zstd-9), Ultra (Zstd-19), or Zstd(n)
        .with_durable(false) // Opt-in `sync_all()` crash durability (default: false for max speed)
        .with_reproducible(true);

    // Optional manual overrides:
    // .with_chunk_sizes(256 * 1024, 1024 * 1024, 4 * 1024 * 1024)
    // .with_small_file_threshold(64 * 1024)
    // .with_solid_block_size(2 * 1024 * 1024)
    // .with_zstd_level(6)

    archiver.archive(&scanned_items)?;
    Ok(())
}
```

#### 2. Verifying and Extracting an Archive Safely
```rust
use std::path::Path;
use eaf_core::{archiver::Archiver, SymlinkPolicy};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let archive_path = Path::new("backup.eaf");
    let destination_dir = Path::new("extracted_files");

    let archiver = Archiver::new(&archive_path)
        .with_max_extraction_size(Some(10 * 1024 * 1024 * 1024))
        .with_symlink_policy(SymlinkPolicy::SafeRelative);

    let report = archiver.verify()?;
    println!(
        "Verified {} files ({} unique chunks/blocks)",
        report.files_verified, report.unique_chunks_verified
    );

    archiver.extract_all(destination_dir)?;
    Ok(())
}
```

#### 3. Listing Archive Contents (Streaming)
```rust
use std::path::Path;
use eaf_core::list_items;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let items = list_items(Path::new("backup.eaf"))?;
    for item in items {
        println!("Name: {}, Size: {} bytes, Kind: {:?}", item.name, item.size, item.kind);
    }
    Ok(())
}
```

---

## Verification

```bash
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test --all-targets
cargo bench
cd tools/eaf-migrate && cargo test
```

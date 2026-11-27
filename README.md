# EAF

A high-performance, hardened file container and archiving library written in Rust 2024 using a versioned binary format (`.eaf`).

---

## Features

- **Streaming Content-Defined Chunking (FastCDC)** – Streams files across buffer boundaries to match whole-file chunking with bounded memory.
- **Cryptographic Deduplication & Integrity (BLAKE3)** – Stores duplicate chunks once and verifies both per-chunk and whole-file BLAKE3 hashes on extraction and via `Archiver::verify()`.
- **Dual-Mode Compression** – LZ4 (`CompressionLevel::Fast`) for speed or Zstandard (`Normal` level 3 / `Hard` level 19) for ratio.
- **Bounded Deterministic Pipeline** – Configurable bounded worker pool with explicit `CancellationToken` / progress cancellation and byte-for-byte reproducible archive output.
- **Seekable Versioned Binary Index** – Length-prefixed postcard item records plus a sorted 64-byte fixed-record chunk index supporting `O(log N)` on-disk binary search (`ArchiveIndex`) and checksummed 160-byte footer (`EAFIDX03`, version 2).
- **Hardened Extraction & Atomic Publication** – Extracts into a private staging directory using no-follow operations (`openat`/`mkdirat`/`symlinkat` with `O_NOFOLLOW` on Unix; `FILE_FLAG_OPEN_REPARSE_POINT` and reparse-point checks on Windows), explicit `SymlinkPolicy`, cross-platform unsafe-name/ADS/reserved-name rejection, case-collision detection, and atomic publication/replacement.
- **Content-Aware Incremental Updates** – Uses streaming BLAKE3 digests rather than mtime-only heuristics to catch same-size edits with unchanged timestamps and kind changes while compacting unchanged chunks without decompression.

### Binary Format Overview (Clean Break)

The core runtime rejects legacy `Pack` and `EAF\x02` archives. An optional standalone offline migration utility is provided in [`tools/eaf-migrate`](tools/eaf-migrate).

Layout:
1. **Header (20 bytes)**: `EAF\x03` followed by 16 reserved zero bytes.
2. **Payload Region**: Deduplicated compressed chunks in deterministic order.
3. **Items Section**: Sequence of `u32`-length-prefixed postcard `ArchiveItem` records (decoded with bounded allocation visitors).
4. **Seekable Chunk Index Section**: Sorted array of fixed 64-byte records (`[u8; 32]` BLAKE3 hash, `u64` offset, `u64` compressed size, `u64` uncompressed size, `u8` algorithm, 7 zero bytes).
5. **Footer (160 bytes)**: `EAFIDX03`, version (`2`), flags (`0`), items/chunks offsets, lengths, counts, `items_digest`, `chunks_digest`, and `footer_digest` (all BLAKE3).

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

#### 1. Archiving a Directory (Deterministic / Reproducible)
```rust
use std::path::Path;
use eaf_core::{archiver::Archiver, traversal::scan_path, CompressionLevel};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let source_dir = Path::new("my_folder");
    let archive_path = Path::new("backup.eaf");

    let scanned_items = scan_path(source_dir)?;

    let mut archiver = Archiver::new(&archive_path)
        .with_compression(CompressionLevel::Normal)
        .with_reproducible(true);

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
    println!("Verified {} files ({} chunks)", report.files_verified, report.unique_chunks_verified);

    archiver.extract_all(destination_dir)?;
    Ok(())
}
```

#### 3. Listing Archive Contents (Streaming, Without Loading Chunk Index)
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

## Advanced Controls

### Progress & Cooperative Cancellation
Use `CancellationToken` or `with_progress_control` for aggregate progress reporting and clean cancellation:

```rust
use eaf_core::{archiver::Archiver, CancellationToken, ProgressDecision};

let token = CancellationToken::new();
let archiver = Archiver::new(archive_path)
    .with_cancellation_token(token.clone())
    .with_progress_control(|event| {
        println!(
            "[{:?}] {}/{} files ({}/{} bytes)",
            event.phase,
            event.files_completed,
            event.total_files,
            event.total_bytes_processed,
            event.total_bytes
        );
        ProgressDecision::Continue
    });
```

### Extraction Security Controls
- **Race-Free Private Staging**: Extracts into a freshly created private staging directory and publishes atomically where supported, refusing to traverse or replace pre-existing symlinks or Windows directory junctions/reparse points.
- **Cross-Platform Path Hygiene**: Rejects `..`, path separators, NUL/control characters, Windows Alternate Data Streams (`:`), trailing dots/spaces, Windows reserved device names (`CON`, `PRN`, `AUX`, `NUL`, `COM0`-`COM9`, `LPT0`-`LPT9`), and case-insensitive sibling collisions.
- **Explicit `SymlinkPolicy`**: `SafeRelative` (default, validates relative bounds and blocks chained symlinks, creating symlinks only after regular files), `Reject`, or `Skip`.
- **Bounded Resources**: `MetadataLimits` caps section bytes, item/chunk counts, nesting depth, and per-record decoding allocations; `.with_max_extraction_size(Some(bytes))` bounds cumulative decompressed output across all extraction entry points.

---

## Contributing & Verification

```bash
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test --all-targets
cargo bench
```

To test the standalone legacy migration tool:
```bash
cd tools/eaf-migrate && cargo test
```

# EAF Project Improvement Opportunities

## Current architecture

EAF is a Rust 2024 library built around `Archiver`, `scan_path`, and metadata helpers. Traversal uses `walkdir`; large files are read in 8 MiB blocks, split with FastCDC, identified with BLAKE3, compressed with Zstd or LZ4, and written to a custom archive. Small files (up to 4 KiB) are compressed into JSON metadata. The archive has a 20-byte header followed by payload chunks and compressed metadata. `update` and `add` rebuild a temporary archive while copying preserved compressed chunks. A legacy FPC Pack/SQLite compatibility path is also present.

The current integration suite has 13 passing tests covering lifecycle operations, deduplication, inline files, compression modes, timestamps, traversal/symlink checks, extraction limits, malformed magic, and legacy archives. `cargo test` passes, but emits deprecation warnings for `filetime` APIs.

## Prioritized recommendations

| Priority | Change | Complexity | Main benefit |
| --- | --- | --- | --- |
| P0 | Validate archive bounds and metadata invariants | Medium | Safer untrusted-archive handling |
| P0 | Harden extraction against symlink races and platform paths | High | Stronger security boundary |
| P1 | Stream chunking and preserve deterministic order | Medium | Lower memory use and reproducible output |
| P1 | Make incremental updates content-aware | Medium | Fewer missed or incorrect updates |
| P1 | Add a versioned metadata/index format | High | Faster scaling to large archives |
| P2 | Improve progress, cancellation, and errors | Medium | Better application integration |
| P2 | Add fuzzing, property tests, benchmarks, and CI gates | Medium | Earlier regression detection |
| P3 | Add optional authenticated encryption | High | Confidentiality and tamper detection |
| P3 | Separate manifests from content-addressed storage | High | Snapshots and scalable backends |

## Detailed recommendations

### 1. Validate header ranges and metadata invariants (P0)

`read_metadata_from_file` checks the magic bytes but trusts the 64-bit offset and length, converts the length to `usize`, allocates immediately, and only then reads. A malformed archive can therefore cause excessive allocation or confusing I/O errors. Its `try_into().unwrap()` calls operate on fixed-size slices and are not independently a malformed-input panic risk.

**Implementation:** check the reader length; use checked arithmetic for `offset + length`; reject ranges outside the file; cap compressed and decompressed metadata; parse fixed fields without panic paths. Validate item IDs, parent relationships, chunk offsets/sizes, compression algorithms, and duplicate references before exposing metadata.

**Benefits:** protects against resource-exhaustion and corruption attacks and provides precise diagnostics. **Trade-offs:** extra validation and seeks; limits become format/API compatibility decisions.

### 2. Harden extraction against symlink races (P0)

`validate_safe_path` performs lexical normalization and a prefix comparison. That blocks common `..` attacks, but lexical checks do not prevent a pre-existing destination symlink or junction from redirecting a later create/write operation. Windows prefixes, reserved names, alternate data streams, and case-insensitive comparisons also need an explicit policy.

**Implementation:** extract into a newly created private staging directory, use component-wise no-follow creation where supported, reject unsafe pre-existing entries, and atomically rename the completed tree. Add Unix and Windows tests for symlinks, junctions, absolute targets, `..`, prefixes, and case variants. Expose a `SymlinkPolicy` rather than relying on implicit behavior.

**Benefits:** closes TOCTOU-style extraction escapes and aligns implementation with the README’s security claims. **Trade-offs:** staging consumes disk space; safe symlink restoration is platform-dependent. Complexity is high because Windows and Unix APIs differ.

### 3. Stream chunking and make output deterministic (P1)

The large-file path runs FastCDC independently on each 8 MiB buffer, so chunk boundaries cannot span buffers. Parallel processing also affects the order in which chunks from different files are written, and metadata uses a `HashMap`. Archives are therefore not naturally reproducible.

**Implementation:** carry chunker state across reads or use a streaming chunker; assemble references in file-position order; impose a deterministic chunk-write and metadata-key order when reproducibility is requested. Use a bounded producer/consumer pipeline with cancellation and explicit worker error propagation.

**Benefits:** better deduplication at buffer boundaries, bounded memory, reproducible metadata, and clearer progress. **Trade-offs:** more pipeline complexity and potentially different deduplication results for newly created archives.

### 4. Make incremental updates content-aware (P1)

`update` treats a file as changed when `modified_at` differs. Timestamp resolution and restored timestamps can make this incorrect, including missed same-size edits. Update/add also compact by copying chunks into a new file, so preserved references need strict validation.

**Implementation:** store a fingerprint containing size, timestamp, and preferably a BLAKE3 digest or sampled digest. Add tests for same-size edits with unchanged timestamps, renames, deleted parents, duplicate chunks across updates, interrupted replacement, and cross-volume rename failures. Use a unique temporary file beside the destination and document durability guarantees.

**Benefits:** correct change detection and safer compaction. **Trade-offs:** hashing unchanged files costs I/O; durable flush/rename is slower.

### 5. Introduce a versioned metadata/index format (P1)

The whole metadata object is JSON-compressed and loaded into memory. `HashMap<String, EafChunk>` and the complete item list will make listing or extracting one entry increasingly expensive as archives grow. The header has a version marker but no explicit schema, feature flags, footer, or checksum.

**Implementation:** define a versioned binary format (CBOR, MessagePack, postcard, or a documented custom length-delimited format), retain JSON as an optional diagnostic export, and add a footer/index with schema version, metadata length, and checksum. For very large archives, use a sorted chunk index or sidecar database.

**Benefits:** smaller metadata, faster parsing, bounded access, and clearer forward compatibility. **Trade-offs:** less human-readable and high migration/compatibility cost.

### 6. Improve public operation control (P2)

Progress is a boxed callback with no cancellation result, operation ID, phase, or aggregate progress. `configure_connection` and database initialization functions are documented as compatibility no-ops, which can mislead callers.

**Implementation:** add typed `ArchiveOptions`/`ExtractOptions`, cancellation tokens or a callback decision, aggregate file/byte progress, and phases. Add structured errors for invalid algorithms, integrity failures, limits, and cancellation. Deprecate or rename no-op SQLite APIs.

**Benefits:** better CLI/GUI/service integration and diagnostics. **Trade-offs:** public callback and error shapes become compatibility commitments.

### 7. Add format-focused testing and quality gates (P2)

Current tests are valuable integration tests but mostly use `unwrap`, and there are no visible property/fuzz tests for arbitrary headers, truncation, metadata cycles, missing chunks, unknown algorithms, or path edge cases.

**Implementation:** add `proptest` or `cargo-fuzz` targets for metadata parsing and extraction paths; test empty files, Unicode names, permissions, huge sizes, truncation, duplicate IDs, parent cycles, and decompression failures. Run `cargo fmt --check`, Clippy with warnings denied, MSRV checks, and Windows/Linux CI. Replace deprecated `filetime` calls with `std::fs::set_times` where the supported toolchain permits.

**Benefits:** catches security and portability regressions early. **Trade-offs:** CI, fuzzing, and triage add maintenance cost.

### 8. Benchmark before tuning (P2)

The advertised performance has no benchmark harness. The 4 KiB inline threshold, FastCDC parameters, 8 MiB buffer, and compression levels are fixed without workload evidence.

**Implementation:** add Criterion benchmarks for compressible/incompressible data, duplicate-heavy trees, small files, listing, extraction, and incremental update. Track throughput, archive size, peak memory, CPU time, and dedup ratio. Only make thresholds configurable after measurements justify it.

**Benefits:** repeatable performance claims and safer optimization. **Trade-offs:** benchmark maintenance and risk of optimizing synthetic workloads.

### 9. Add opt-in authenticated encryption (P3)

BLAKE3 identifies chunks for deduplication. Detecting corruption requires recomputing and comparing hashes on read; a hash alone provides neither confidentiality nor archive authentication.

**Implementation:** add an explicit encrypted format feature using a modern AEAD such as XChaCha20-Poly1305 or AES-GCM, a password KDF, per-archive/per-chunk nonces, authenticated headers, and key-rotation guidance.

**Benefits:** protects sensitive backups and detects tampering. **Trade-offs:** key management is complex; encryption can reduce cross-file deduplication, while convergent encryption introduces information-leakage risks.

### 10. Consider content-addressed storage (P3)

Every update/add currently produces a new single archive and copies preserved chunks. Separating a logical manifest from immutable content-addressed packs could support snapshots, garbage collection, resumable transfer, and object storage.

**Implementation:** introduce a chunk-store trait, implement local packed storage first, then optionally add S3-compatible storage. Keep manifests as snapshot roots and garbage-collect unreachable chunks.

**Benefits:** less rewrite amplification and scalable backup workflows. **Trade-offs:** substantially more product and consistency complexity; a single local file remains simpler for small archives.

## Suggested sequence

1. Add malformed-input, extraction-race, and portability tests; establish CI and benchmarks.
2. Implement checked header/metadata parsing and structured integrity errors.
3. Harden extraction with staging/no-follow behavior and document symlink policy.
4. Refactor chunk processing into a bounded streaming pipeline with deterministic ordering.
5. Improve update fingerprints and atomic replacement/durability behavior.
6. Design a versioned metadata/footer format with backward-compatible reading before changing the writer.
7. Evaluate encryption and remote/content-addressed storage after the core invariants and performance baseline are stable.

## Conclusion

The project has a strong compact foundation. The highest-return work is hardening the existing reader, extraction boundary, update logic, and large-file pipeline—not adding another compression algorithm. Once those invariants are measured and tested, a versioned index and optional encrypted/content-addressed backends can extend EAF without prematurely complicating the current API.

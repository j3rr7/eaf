# EAF: Product Specification & Architecture Blueprint

This document serves as the single source of truth for the **EAF** (Efficient Archive Format) project. It defines the product vision, core design principles, version history, current architecture, and future roadmap. 

---

## 🎯 1. Product Vision & Value Proposition

EAF is a high-performance, single-instance-storage (deduplicated) read-only archiving container format written in Rust. It is designed to bridge the gap between traditional compressed archives (like `.tar.gz` or `.zip`) and mountable read-only filesystems (like SquashFS and DwarFS).

### Core Goals:
1. **Maximum Storage Density:** Intelligent content-defined chunking (FastCDC) and cryptographic deduplication (BLAKE3) ensure duplicate files and sub-file blocks are stored exactly once.
2. **High-Ratio Compression:** Block-clustered compression ensures the compression algorithm (Zstd or LZ4) has large windows of similar data to work with, maximizing compression ratios.
3. **Instant Random Access:** Structured index querying enables files to be accessed, listed, or partially extracted without decompressing the entire archive.
4. **Hardened Security:** Built-in defenses against Zip-slip/path traversal, absolute symlink escapes, and zip bomb resource exhaustion.
5. **VFS Mountability:** The format layout is optimized to eventually be mounted directly as a read-only virtual filesystem (via FUSE).

---

## 🔄 2. Product Evolution & Version Memory

EAF has evolved over several distinct iterations. Understanding this history keeps the codebase consistent:

```
  ┌────────────────────────┐
  │  Legacy FPC Pack (.db)  │ ──► SQLite-backed archive format
  └───────────┬────────────┘
              │
              ▼
  ┌────────────────────────┐
  │   EAF v2 (Magic 0x02)  │ ──► Monolithic JSON metadata at end;
  └───────────┬────────────┘     Individual chunk compression (64KB chunks)
              │
              ▼
  ┌────────────────────────┐
  │   EAF v3 (Magic 0x03)  │ ──► Block-clustered compression (2MB blocks);
  └───────────┬────────────┘     Compact Bincode serialization & binary [u8; 32] keys
              │
              ▼
  ┌────────────────────────┐
  │   EAF v4 (Magic 0x04)  │ ──► Embedded SQLite Metadata Database;
  │    (Current Target)    │     Instant lookups, O(1) memory, VFS mountable
  └────────────────────────┘
```

### 📋 Version Specification Table

| Format Version | Magic Bytes | Metadata Engine | Compression Style | Primary Limitations |
| :--- | :--- | :--- | :--- | :--- |
| **Legacy FPC** | `Pack` | SQLite 3 | Individual Zstd blocks | Non-standard container headers; heavy DB footprint. |
| **EAF v2** | `EAF\x02` | Monolithic JSON | Individual chunk (LZ4/Zstd) | Poor compression ratios (block boundary penalty); slow JSON parsing. |
| **EAF v3** | `EAF\x03` | Monolithic Bincode | Block-clustered (2 MiB) | Listing files still requires parsing the entire metadata index in RAM. |
| **EAF v4** | `EAF\x04` | Embedded SQLite | Block-clustered (2 MiB) | None. Fully implemented with dictionary-based inline compression and performance metrics. |

---

## 🏗️ 3. EAF v4 Container Specification (Target)

The container format is divided into three physical segments inside the `.eaf` file:

```
┌───────────────────────────────────────────────────────────────────┐
│ HEADER (20 bytes)                                                 │
│ [0..4]   "EAF\x04"                                                │
│ [4..12]  Metadata DB file offset (u64 LE)                         │
│ [12..20] Metadata DB compressed size (u64 LE)                     │
├───────────────────────────────────────────────────────────────────┤
│ DATA SECTION                                                      │
│ - Compressed Blocks (Accumulated chunks compressed in 2MB blocks)  │
│ - Inlined Payloads (Inline files <= 4KB)                          │
├───────────────────────────────────────────────────────────────────┤
│ METADATA SECTION                                                  │
│ - Zstd-compressed SQLite Database containing indices for items,   │
│   chunks, and blocks.                                             │
└───────────────────────────────────────────────────────────────────┘
```

### 🗃️ SQLite Metadata Schema

To achieve zero-startup overhead and instant path traversal, the metadata is compiled into a local SQLite database that is zipped and written to the tail of the EAF container:

```sql
-- Represents directories, files, and symlinks
CREATE TABLE items (
    id INTEGER PRIMARY KEY,
    parent_id INTEGER NOT NULL,
    kind INTEGER NOT NULL,            -- 0 = File, 1 = Folder, 2 = Symlink
    name TEXT NOT NULL,
    symlink_target TEXT,
    created_at INTEGER,
    modified_at INTEGER,
    accessed_at INTEGER,
    size INTEGER NOT NULL,
    compressed_size INTEGER NOT NULL,
    payload BLOB,                     -- Small file inlines (<= 4KB)
    payload_algorithm INTEGER NOT NULL, -- 0 = Zstd, 1 = LZ4, 2 = Zstd with Dict
    dictionary_id INTEGER             -- References dictionaries(id)
);
CREATE INDEX idx_items_parent ON items(parent_id);

-- Represents the ordered list of chunks making up a large file
CREATE TABLE item_chunks (
    item_id INTEGER NOT NULL,
    position INTEGER NOT NULL,
    hash BLOB NOT NULL,               -- 32-byte raw BLAKE3 hash
    file_pos INTEGER NOT NULL,
    uncompressed_size INTEGER NOT NULL,
    PRIMARY KEY (item_id, position)
);

-- Maps unique chunk hashes to their physical block layout
CREATE TABLE chunks (
    hash BLOB PRIMARY KEY,            -- 32-byte raw hash
    block_index INTEGER NOT NULL,
    block_offset INTEGER NOT NULL,
    uncompressed_size INTEGER NOT NULL
);

-- Registers compressed blocks in the archive
CREATE TABLE blocks (
    id INTEGER PRIMARY KEY,           -- block_index
    file_offset INTEGER NOT NULL,
    compressed_size INTEGER NOT NULL,
    uncompressed_size INTEGER NOT NULL,
    algorithm INTEGER NOT NULL        -- 0 = Zstd, 1 = LZ4
);

-- Stores Zstd dictionaries trained on small inline payloads
CREATE TABLE dictionaries (
    id INTEGER PRIMARY KEY,
    data BLOB NOT NULL
);
```

---

## 🛠️ 4. Active Technical Rules & Best Practices

When writing or modifying code in the EAF codebase, adhere to these rules:

1. **Security-First Pathing:** All extractions must canonicalize the destination folder and lexically normalize target paths. Prevent extraction if any item attempts to write outside the target directory (Zip-Slip defense).
2. **Symlink Sanity:** Symlink target paths must be checked. Block absolute targets or relative paths escaping the root.
3. **Resource Protection:** Limit maximum cumulative extraction size via `with_max_extraction_size` to protect against zip bomb DoS attacks.
4. **Cache Integrity:** Keep block caches local or thread-safe. When reading contiguous chunks, the decompressor must query the cache first before performing Disk I/O.
5. **No-decompression Compaction:** When calling `update()` or `add()`, copy existing blocks directly by mapping their indexes rather than decompressing their payloads.

---

## 🚀 5. Roadmap

* [x] **Phase 1: Block Clustering (v3)** – Implement 2 MiB blocks and cache-aware decompression (completed).
* [x] **Phase 2: SQLite Catalog (v4)** – Transition from Bincode metadata serialization to an embedded SQLite database block (completed).
* [ ] **Phase 3: Fragment Packing** – Implement a fragment table to pack tails and tiny files, removing inline payloads from metadata.
* [ ] **Phase 4: Virtual Mount Driver (FUSE)** – Create a companion CLI tool to mount EAF containers directly as read-only directories.
* [ ] **Phase 5: LSH Similarity Clustering** – Implement MinHash-based clustering to group similar files into matching blocks during scan.

# EAF

A high-performance file container and archiving library written in Rust. It utilizes a custom binary format (`.eaf`).

---

## Features

- **Content-Defined Chunking (FastCDC)** – Dynamically splits files into variable-sized chunks for intelligent single-instance storage.
- **Cryptographic Deduplication** – Uses **BLAKE3** hashing to ensure duplicate data blocks are stored only once.
- **Dual-Mode Compression** – use LZ4 for speed or Zstandard (configurable levels) for better compression.
- **Parallel Execution** – multithreaded scanning/compression.
- **Hardened Security** – protects against directory traversal, symlink escapes, and zip-bomb/resource-exhaustion attacks.
- **Legacy Compatibility** – Support `.pack` archives. [learn more](https://pack.ac) 

---

## Acknowledgements

Thanks to [pack](https://pack.ac) for the inspiration and for maintaining their project. I include optional support for that project: [https://pack.ac/legal](https://pack.ac/legal)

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

#### 1. Archiving a Directory
```rust
use std::path::Path;
use eaf_core::{archiver::Archiver, traversal::scan_path, CompressionLevel};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let source_dir = Path::new("my_folder");
    let archive_path = Path::new("backup.eaf");

    // Scan filesystem paths and prepare metadata
    let scanned_items = scan_path(source_dir)?;

    // Perform the archiving operation
    let mut archiver = Archiver::new(&archive_path)
        .with_compression(CompressionLevel::Normal); // Normal (Zstd-3), Fast (LZ4), or Hard (Zstd-19)
        
    archiver.archive(&scanned_items)?;
    Ok(())
}
```

#### 2. Extracting an Archive
```rust
use std::path::Path;
use eaf_core::archiver::Archiver;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let archive_path = Path::new("backup.eaf");
    let destination_dir = Path::new("extracted_files");

    let archiver = Archiver::new(&archive_path)
        .with_max_extraction_size(Some(10 * 1024 * 1024 * 1024)); // Guard against 10GB Zip Bombs
        
    archiver.extract_all(destination_dir)?;
    Ok(())
}
```

#### 3. Listing Archive Contents
```rust
use std::path::Path;
use eaf_core::list_items;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let archive_path = Path::new("backup.eaf");
    let items = list_items(&archive_path)?;

    for item in items {
        println!(
            "Name: {}, Size: {} bytes, Kind: {:?}",
            item.name, item.size, item.kind
        );
    }
    Ok(())
}
```

---

## Advanced Features & Integrations

### Progress Feedback
Use `with_progress` to hook a custom progress reporter for CLI progress bars (like `indicatif`) or GUI updates:

```rust
let mut archiver = Archiver::new(&archive_path)
    .with_progress(|event| {
        if event.is_completed {
            println!("Finished: {:?}", event.file_path);
        } else {
            println!("Progress: {}/{} bytes", event.bytes_written, event.total_size);
        }
    });
```

### Extraction Security Controls
To keep your system safe, `eaf-core` enforces strict boundaries:
- **Symlinks** are checked dynamically. Absolute links and relative links that climb outside the extraction target directory are rejected.
- **Zip-Slip Attacks** are mitigated via strict lexical normalizations.
- **Zip Bombs** can be blocked by defining `.with_max_extraction_size(Some(bytes))` during extraction.

---

## Contributing

To get started:

1. **Prerequisites** – Ensure you have the latest stable Rust toolchain installed.
2. **Build the Crate** – Compile the core library:
   ```bash
   cargo build
   ```
3. **Run the Tests** – Ensure all unit and integration tests pass before making pull requests:
   ```bash
   cargo test
   ```

--- 

## Support

If you'd like to support this project, a donation is appreciated:
[![Sponsor][github-sponsor-badge]][github-sponsor]
[![Buy Me a Coffee](https://img.shields.io/badge/Buy%20me%20a%20coffee-☕-ffdd00)](https://www.buymeacoffee.com/yourname)
[![PayPal](https://img.shields.io/badge/Donate-PayPal-blue)](https://www.paypal.me/yourname)

_Thanks for any support — it helps keep development going!_

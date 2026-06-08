use eaf_core::{
    ArchiveItem, EafMetadata, ItemKind, archiver::Archiver, list_items, traversal::scan_path,
    write_metadata_to_file,
};
use filetime::{FileTime, set_file_times};
use std::fs::{self, File};
use std::io::{Read, Write};
use tempfile::tempdir;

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

    // Verify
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
    File::create(&file_path).unwrap();

    let mtime = FileTime::from_unix_time(1577836800, 0);
    let atime = FileTime::from_unix_time(1577836800, 0);
    set_file_times(&file_path, atime, mtime).unwrap();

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
    let ext_mtime = FileTime::from_last_modification_time(&meta);

    assert_eq!(ext_mtime.unix_seconds(), 1577836800);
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

    let data = "A".repeat(100_000);

    let file1_path = source_dir.join("file1.txt");
    fs::write(&file1_path, &data).unwrap();

    let file2_path = source_dir.join("file2.txt");
    fs::write(&file2_path, &data).unwrap();

    let file3_path = source_dir.join("file3.txt");
    let file3_data = "B".repeat(5000);
    fs::write(&file3_path, &file3_data).unwrap();

    let archive_path = tmp_dir.path().join("dedup_test.eaf");
    let items = scan_path(&source_dir).unwrap();

    let mut archiver = Archiver::new(&archive_path);
    archiver.archive(&items).unwrap();
    drop(archiver);

    let mut f = File::open(&archive_path).unwrap();
    let metadata = eaf_core::read_metadata_from_file(&mut f).unwrap();

    let file1_item = metadata
        .items
        .iter()
        .find(|i| i.name == "file1.txt")
        .unwrap();
    let file1_chunks = file1_item.chunks.len();

    let total_chunks = metadata.chunks.len();
    // deduplication is successful if total unique chunks equal file1 chunks + 1 (for file3)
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

    let mut archiver = Archiver::new(&archive_path);
    archiver.archive(&items).unwrap();
    drop(archiver);

    let mut f = File::open(&archive_path).unwrap();
    let metadata = eaf_core::read_metadata_from_file(&mut f).unwrap();

    // Verify small file has no payload and has 1 chunk
    let small_item = metadata
        .items
        .iter()
        .find(|i| i.name == "small.txt")
        .unwrap();
    assert!(small_item.payload.is_none());
    assert_eq!(small_item.size, 1024);
    assert_eq!(small_item.chunks.len(), 1);

    // Verify large file has no payload and has chunks
    let large_item = metadata
        .items
        .iter()
        .find(|i| i.name == "large.txt")
        .unwrap();
    assert!(large_item.payload.is_none());
    assert_eq!(large_item.size, 100_000);
    assert!(large_item.chunks.len() > 0);

    drop(f);

    // Verify both files extract correctly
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
    use eaf_core::CompressionLevel;

    let tmp_dir = tempdir().unwrap();
    let source_dir = tmp_dir.path().join("source");
    fs::create_dir(&source_dir).unwrap();

    let file1_path = source_dir.join("hello_fast.txt");
    let mut file1 = File::create(&file1_path).unwrap();
    writeln!(
        file1,
        "LZ4 Fast Compression is extremely quick and reliable"
    )
    .unwrap();

    let subdir = source_dir.join("subdir");
    fs::create_dir(&subdir).unwrap();
    let file2_path = subdir.join("large_fast.txt");
    let mut file2 = File::create(&file2_path).unwrap();
    let large_data = "FAST-LZ4-".repeat(2000);
    writeln!(file2, "{}", large_data).unwrap();

    let archive_path = tmp_dir.path().join("test_fast.eaf");
    let items = scan_path(&source_dir).unwrap();

    let mut archiver = Archiver::new(&archive_path).with_compression(CompressionLevel::Fast);
    archiver.archive(&items).unwrap();
    drop(archiver);

    let mut f = File::open(&archive_path).unwrap();
    let metadata = eaf_core::read_metadata_from_file(&mut f).unwrap();

    // Verify metadata shows block algorithm is LZ4 (1) for chunks
    let inline_item = metadata
        .items
        .iter()
        .find(|i| i.name == "hello_fast.txt")
        .unwrap();
    assert!(inline_item.payload.is_none());
    let inline_chunk_ref = &inline_item.chunks[0];
    let inline_chunk = metadata.chunks.get(&inline_chunk_ref.hash).unwrap();
    let inline_block = metadata.blocks.get(inline_chunk.block_index as usize).unwrap();
    assert_eq!(inline_block.algorithm, 1); // 1 = LZ4

    let chunk_item = metadata
        .items
        .iter()
        .find(|i| i.name == "large_fast.txt")
        .unwrap();
    let first_chunk_ref = &chunk_item.chunks[0];
    let chunk = metadata.chunks.get(&first_chunk_ref.hash).unwrap();
    let block = metadata.blocks.get(chunk.block_index as usize).unwrap();
    assert_eq!(block.algorithm, 1); // 1 = LZ4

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

    assert!(ext_file1.exists());
    assert!(ext_file2.exists());
    assert_eq!(
        fs::read_to_string(ext_file1).unwrap(),
        "LZ4 Fast Compression is extremely quick and reliable\n"
    );
    assert_eq!(
        fs::read_to_string(ext_file2).unwrap(),
        format!("{}\n", large_data)
    );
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
        compressed_size: 4,
        payload: Some(lz4_flex::block::compress_prepend_size(b"evil")),
        payload_algorithm: 1, // LZ4
        dictionary_id: None,
        chunks: Vec::new(),
    });

    write_metadata_to_file(&mut f, &metadata).unwrap();
    drop(f);

    let extract_dir = tmp_dir.path().join("extracted");
    fs::create_dir(&extract_dir).unwrap();

    let archiver = Archiver::new(&archive_path);
    let res = archiver.extract_all(&extract_dir);

    // Verify it failed
    assert!(res.is_err());
    let err_str = format!("{:?}", res.unwrap_err());
    assert!(err_str.contains("Path traversal") || err_str.contains("escaped root"));

    // Verify no file was written outside the extraction directory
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
        payload: None,
        payload_algorithm: 0,
        dictionary_id: None,
        chunks: Vec::new(),
    });

    write_metadata_to_file(&mut f, &metadata).unwrap();
    drop(f);

    let extract_dir = tmp_dir.path().join("extracted");
    fs::create_dir(&extract_dir).unwrap();

    let archiver = Archiver::new(&archive_path);
    let res = archiver.extract_all(&extract_dir);

    // Verify it failed or blocked the traversal symlink target
    assert!(res.is_err());
    let err_str = format!("{:?}", res.unwrap_err());
    assert!(
        err_str.contains("Path traversal")
            || err_str.contains("escaped root")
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
    let read_meta = eaf_core::read_metadata_from_file(&mut f).unwrap();
    assert_eq!(read_meta.items.len(), 0);
}

#[test]
fn test_invalid_magic_validation() {
    let tmp_dir = tempdir().unwrap();
    let archive_path = tmp_dir.path().join("invalid_magic.eaf");

    let mut f = File::create(&archive_path).unwrap();
    f.write_all(b"NOT_EAF_magic_header_20_bytes").unwrap();
    drop(f);

    let mut f = File::open(&archive_path).unwrap();
    let res = eaf_core::read_metadata_from_file(&mut f);
    assert!(res.is_err());
    let err_str = format!("{:?}", res.unwrap_err());
    assert!(err_str.contains("Invalid EAF magic"));
}

#[test]
fn test_zip_bomb_extraction_limit() {
    let tmp_dir = tempdir().unwrap();
    let source_dir = tmp_dir.path().join("source");
    fs::create_dir(&source_dir).unwrap();

    let file_path = source_dir.join("bomb.txt");
    let mut file = File::create(&file_path).unwrap();
    writeln!(file, "This is some data to test limits").unwrap(); // length is 32 bytes

    let archive_path = tmp_dir.path().join("bomb_test.eaf");
    let items = scan_path(&source_dir).unwrap();

    let mut archiver = Archiver::new(&archive_path);
    archiver.archive(&items).unwrap();
    drop(archiver);

    let extract_dir = tmp_dir.path().join("extracted");
    fs::create_dir(&extract_dir).unwrap();

    let archiver = Archiver::new(&archive_path).with_max_extraction_size(Some(10)); // Limit to 10 bytes!
    let res = archiver.extract_all(&extract_dir);

    assert!(res.is_err());
    let err_str = format!("{:?}", res.unwrap_err());
    assert!(err_str.contains("Extraction size limit exceeded"));

    // Verify it also applies to extract_single
    let items = list_items(&archive_path).unwrap();
    let file_item = items.into_iter().find(|i| i.name == "bomb.txt").unwrap();

    let archiver = Archiver::new(&archive_path).with_max_extraction_size(Some(10));
    let res_single = archiver.extract_single(file_item.id.unwrap(), &extract_dir);
    assert!(res_single.is_err());
    let err_str_single = format!("{:?}", res_single.unwrap_err());
    assert!(err_str_single.contains("Extraction size limit exceeded"));
}

#[test]
fn test_legacy_fpc_pack_extraction() {
    let tmp_dir = tempdir().unwrap();
    let archive_path = tmp_dir.path().join("legacy_fpc.pack");

    // Create a FPC Pack format SQLite database
    {
        let conn = rusqlite::Connection::open(&archive_path).unwrap();

        // Create tables
        conn.execute(
            "CREATE TABLE Item(ID INTEGER PRIMARY KEY, Parent INTEGER, Kind INTEGER, Name TEXT)",
            [],
        )
        .unwrap();
        conn.execute(
            "CREATE TABLE Content(ID INTEGER PRIMARY KEY, Value BLOB)",
            [],
        )
        .unwrap();
        conn.execute(
            "CREATE TABLE ItemContent(ID INTEGER PRIMARY KEY, Item INTEGER, ItemPosition INTEGER, Content INTEGER, ContentPosition INTEGER, Size INTEGER)",
            [],
        ).unwrap();

        // Insert items
        // Folder: root/subdir (ID = 1)
        conn.execute(
            "INSERT INTO Item (Parent, Kind, Name) VALUES (0, 1, 'subdir')",
            [],
        )
        .unwrap();

        // File 1: root/hello.txt (ID = 2) (uncompressed raw chunk)
        conn.execute(
            "INSERT INTO Item (Parent, Kind, Name) VALUES (0, 0, 'hello.txt')",
            [],
        )
        .unwrap();

        // File 2: root/subdir/nested.txt (ID = 3) (Zstd compressed chunk)
        conn.execute(
            "INSERT INTO Item (Parent, Kind, Name) VALUES (1, 0, 'nested.txt')",
            [],
        )
        .unwrap();

        // Insert raw content for hello.txt: "Hello Legacy FPC Pack"
        let hello_data = b"Hello Legacy FPC Pack";
        conn.execute(
            "INSERT INTO Content (ID, Value) VALUES (1, ?1)",
            rusqlite::params![hello_data.to_vec()],
        )
        .unwrap();

        conn.execute(
            "INSERT INTO ItemContent (Item, ItemPosition, Content, ContentPosition, Size) VALUES (2, 0, 1, 0, ?1)",
            rusqlite::params![hello_data.len() as i32],
        ).unwrap();

        // Insert Zstd compressed content for nested.txt: "Nested legacy compressed content"
        let nested_raw_data = b"Nested legacy compressed content";
        let nested_compressed = zstd::bulk::compress(nested_raw_data, 3).unwrap();

        conn.execute(
            "INSERT INTO Content (ID, Value) VALUES (2, ?1)",
            rusqlite::params![nested_compressed],
        )
        .unwrap();

        conn.execute(
            "INSERT INTO ItemContent (Item, ItemPosition, Content, ContentPosition, Size) VALUES (3, 0, 2, 0, ?1)",
            rusqlite::params![nested_raw_data.len() as i32],
        ).unwrap();
    }

    // Overwrite the first 16 bytes with standard FPC Pack magic header
    {
        use std::io::{Seek, Write};
        let mut file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&archive_path)
            .unwrap();

        let mut header = [0u8; 16];
        header[0..4].copy_from_slice(b"Pack");
        header[4] = 0x00;
        header[5] = 0x20; // 8192 in little-endian
        // Remaining 10 bytes are zeros

        file.seek(std::io::SeekFrom::Start(0)).unwrap();
        file.write_all(&header).unwrap();
    }

    // Test list_items
    let items = list_items(&archive_path).unwrap();
    assert_eq!(items.len(), 3);

    let folder_item = items.iter().find(|i| i.name == "subdir").unwrap();
    assert_eq!(folder_item.kind, ItemKind::Folder);
    assert_eq!(folder_item.parent_id, 0);

    let hello_item = items.iter().find(|i| i.name == "hello.txt").unwrap();
    assert_eq!(hello_item.kind, ItemKind::File);
    assert_eq!(hello_item.size, 21);

    let nested_item = items.iter().find(|i| i.name == "nested.txt").unwrap();
    assert_eq!(nested_item.kind, ItemKind::File);
    assert_eq!(nested_item.size, 32);

    // Test extract_all
    let extract_dir = tmp_dir.path().join("extracted_all");
    let archiver = Archiver::new(&archive_path);
    archiver.extract_all(&extract_dir).unwrap();

    let extracted_hello = extract_dir.join("hello.txt");
    let extracted_nested = extract_dir.join("subdir").join("nested.txt");

    assert!(extracted_hello.exists());
    assert!(extracted_nested.exists());
    assert_eq!(
        fs::read_to_string(extracted_hello).unwrap(),
        "Hello Legacy FPC Pack"
    );
    assert_eq!(
        fs::read_to_string(extracted_nested).unwrap(),
        "Nested legacy compressed content"
    );

    // Test extract_single
    let extract_dir_single = tmp_dir.path().join("extracted_single");
    archiver
        .extract_single(nested_item.id.unwrap(), &extract_dir_single)
        .unwrap();

    let extracted_single_nested = extract_dir_single.join("nested.txt");
    assert!(extracted_single_nested.exists());
    assert_eq!(
        fs::read_to_string(extracted_single_nested).unwrap(),
        "Nested legacy compressed content"
    );
}

#[test]
fn test_sqlite_metadata_direct_lookup() {
    let tmp_dir = tempdir().unwrap();
    let source_dir = tmp_dir.path().join("source");
    fs::create_dir(&source_dir).unwrap();

    let file1_path = source_dir.join("a.txt");
    fs::write(&file1_path, "Content A").unwrap();
    let file2_path = source_dir.join("b.txt");
    fs::write(&file2_path, "Content B").unwrap();

    let archive_path = tmp_dir.path().join("sqlite_lookup.eaf");
    let items = scan_path(&source_dir).unwrap();

    let mut archiver = Archiver::new(&archive_path);
    archiver.archive(&items).unwrap();

    // Verify we can read directly via SQLite without EafMetadata parsing
    let mut file = File::open(&archive_path).unwrap();
    let mut header = [0u8; 20];
    use std::io::Seek;
    file.seek(std::io::SeekFrom::Start(0)).unwrap();
    file.read_exact(&mut header).unwrap();

    assert_eq!(&header[0..4], b"EAF\x04");

    let metadata_offset = u64::from_le_bytes(header[4..12].try_into().unwrap());
    let metadata_len = u64::from_le_bytes(header[12..20].try_into().unwrap());

    file.seek(std::io::SeekFrom::Start(metadata_offset)).unwrap();
    let mut compressed_db = vec![0u8; metadata_len as usize];
    file.read_exact(&mut compressed_db).unwrap();

    let decompressed_db = zstd::bulk::decompress(&compressed_db, 50 * 1024 * 1024).unwrap();

    let temp_db_path = tmp_dir.path().join("direct_query.db");
    fs::write(&temp_db_path, &decompressed_db).unwrap();

    let conn = rusqlite::Connection::open(&temp_db_path).unwrap();
    let mut stmt = conn.prepare("SELECT name, size FROM items WHERE kind = 0 ORDER BY name").unwrap();
    let rows = stmt.query_map([], |row| {
        let name: String = row.get(0)?;
        let size: i64 = row.get(1)?;
        Ok((name, size))
    }).unwrap();

    let mut queried_items = Vec::new();
    for r in rows {
        queried_items.push(r.unwrap());
    }

    assert_eq!(queried_items.len(), 2);
    assert_eq!(queried_items[0], ("a.txt".to_string(), 9));
    assert_eq!(queried_items[1], ("b.txt".to_string(), 9));
}

#[test]
fn test_dictionary_payload_compression() {
    let tmp_dir = tempdir().unwrap();
    let archive_path = tmp_dir.path().join("compat_dict.eaf");

    // Manually train a dictionary on some samples
    let samples = (1..=10).map(|i| {
        format!("Sample {} of repetitive text for dictionary training.", i).into_bytes()
    }).collect::<Vec<_>>();
    let dict_data = zstd::dict::from_samples(&samples, 1024).unwrap();

    // Compress a payload with the dictionary
    let test_data = b"Sample 5 of repetitive text for dictionary training.";
    let mut compressor = zstd::bulk::Compressor::with_dictionary(3, &dict_data).unwrap();
    let compressed_payload = compressor.compress(test_data).unwrap();

    // Create a metadata database manually
    let mut metadata = EafMetadata::default();
    metadata.dictionaries.insert(42, dict_data);
    metadata.items.push(ArchiveItem {
        id: Some(1),
        parent_id: 0,
        kind: ItemKind::File,
        name: "dict_compat.txt".to_string(),
        symlink_target: None,
        created_at: None,
        modified_at: None,
        accessed_at: None,
        size: test_data.len() as i64,
        compressed_size: compressed_payload.len() as i64,
        payload: Some(compressed_payload),
        payload_algorithm: 2, // Zstd with dict
        dictionary_id: Some(42),
        chunks: Vec::new(),
    });

    let mut file = File::create(&archive_path).unwrap();
    file.write_all(&[0u8; 20]).unwrap();
    write_metadata_to_file(&mut file, &metadata).unwrap();
    drop(file);

    // Now extract it
    let extract_dir = tmp_dir.path().join("extracted");
    let archiver = Archiver::new(&archive_path);
    archiver.extract_all(&extract_dir).unwrap();

    let extracted_file = extract_dir.join("dict_compat.txt");
    assert!(extracted_file.exists());
    assert_eq!(fs::read(&extracted_file).unwrap(), test_data);
}

#[test]
fn test_dictionary_fallback_heuristics() {
    let tmp_dir = tempdir().unwrap();
    let source_dir = tmp_dir.path().join("source");
    fs::create_dir(&source_dir).unwrap();

    // Create 3 files of size 2KB each.
    // This is below the minimum sample threshold (8), so training should be bypassed.
    for i in 1..=3 {
        let file_path = source_dir.join(format!("file_{}.txt", i));
        let content = format!("Small content for fallback: {}", "a".repeat(2000));
        fs::write(&file_path, content).unwrap();
    }

    let archive_path = tmp_dir.path().join("fallback_test.eaf");
    let items = scan_path(&source_dir).unwrap();

    let mut archiver = Archiver::new(&archive_path);
    archiver.archive(&items).unwrap();

    let metrics = archiver.metrics.lock().unwrap().clone();
    assert!(!metrics.dictionary_trained, "Dictionary should not be trained for few samples");

    // Extract and verify
    let extract_dir = tmp_dir.path().join("extracted");
    archiver.extract_all(&extract_dir).unwrap();

    for i in 1..=3 {
        let extracted_path = extract_dir.join("source").join(format!("file_{}.txt", i));
        assert!(extracted_path.exists());
    }
}

#[test]
fn test_metrics_collection() {
    let tmp_dir = tempdir().unwrap();
    let source_dir = tmp_dir.path().join("source");
    fs::create_dir(&source_dir).unwrap();

    // Add one inline file and one large chunked file
    let inline_file = source_dir.join("small.txt");
    fs::write(&inline_file, "Small inline content").unwrap();

    let large_file = source_dir.join("large.txt");
    fs::write(&large_file, "Large content repeat ".repeat(200000)).unwrap(); // ~4MB

    let archive_path = tmp_dir.path().join("metrics_test.eaf");
    let items = scan_path(&source_dir).unwrap();

    let mut archiver = Archiver::new(&archive_path);
    archiver.archive(&items).unwrap();

    let metrics = archiver.metrics.lock().unwrap().clone();
    assert_eq!(metrics.total_files, 2);
    assert_eq!(metrics.inline_files_count, 1);
    assert!(metrics.total_uncompressed_bytes > 4000000);
    assert!(metrics.total_compressed_bytes > 0);

    // Extract and assert extraction latency is recorded
    let extract_dir = tmp_dir.path().join("extracted");
    archiver.extract_all(&extract_dir).unwrap();

    let extract_metrics = archiver.metrics.lock().unwrap().clone();
    assert!(extract_metrics.decompression_latency_micro > 0, "Decompression latency should be recorded");
}

#[test]
fn test_fragment_packing_efficiency() {
    let tmp_dir = tempdir().unwrap();
    let source_dir = tmp_dir.path().join("source");
    fs::create_dir(&source_dir).unwrap();

    // Create 50 small files (each ~3 KB)
    let mut small_contents = Vec::new();
    for i in 0..50 {
        let content = format!("File content index {} with repeating text. ", i).repeat(60); // ~3 KB
        let file_path = source_dir.join(format!("small_{}.txt", i));
        fs::write(&file_path, &content).unwrap();
        small_contents.push(content);
    }

    // Create 5 large files (each ~1 MB)
    let mut large_contents = Vec::new();
    for i in 0..5 {
        let content = format!("Large file content {} with repetitive text. ", i).repeat(20000); // ~1 MB
        let file_path = source_dir.join(format!("large_{}.txt", i));
        fs::write(&file_path, &content).unwrap();
        large_contents.push(content);
    }

    let archive_path = tmp_dir.path().join("fragment_packing.eaf");
    let items = scan_path(&source_dir).unwrap();

    let mut archiver = Archiver::new(&archive_path);
    archiver.archive(&items).unwrap();

    // Verify metadata block sizes
    let mut f = File::open(&archive_path).unwrap();
    let metadata = eaf_core::read_metadata_from_file(&mut f).unwrap();

    // We expect some blocks to be regular blocks (> 128KB, e.g. 2MB) and some to be fragment blocks (around 128KB or less)
    let mut has_regular_block = false;
    let mut has_fragment_block = false;

    for block in &metadata.blocks {
        if block.uncompressed_size >= 2 * 1024 * 1024 {
            has_regular_block = true;
        } else if block.uncompressed_size > 0 && block.uncompressed_size <= 150 * 1024 {
            has_fragment_block = true;
        }
    }

    assert!(has_regular_block, "Should have regular blocks of 2MB");
    assert!(has_fragment_block, "Should have fragment blocks under 150KB");

    // Extract all and verify correctness
    let extract_dir = tmp_dir.path().join("extracted");
    archiver.extract_all(&extract_dir).unwrap();

    for i in 0..50 {
        let path = extract_dir.join("source").join(format!("small_{}.txt", i));
        assert!(path.exists());
        assert_eq!(fs::read_to_string(path).unwrap(), small_contents[i]);
    }

    for i in 0..5 {
        let path = extract_dir.join("source").join(format!("large_{}.txt", i));
        assert!(path.exists());
        assert_eq!(fs::read_to_string(path).unwrap(), large_contents[i]);
    }
}

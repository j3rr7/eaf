//! Reader for `.pack` archives (Pack / pack.ac).
//!
//! A `.pack` file is an SQLite database whose first 16 bytes are replaced with a custom
//! magic (`"Pack\0..."`) instead of `"SQLite format 3\0"`. Its schema is:
//!
//! ```sql
//! CREATE TABLE Content(ID INTEGER PRIMARY KEY, Value BLOB);
//! CREATE TABLE Item(ID INTEGER PRIMARY KEY, Parent INTEGER, Kind INTEGER, Name TEXT);
//! CREATE TABLE ItemContent(ID INTEGER PRIMARY KEY, Item INTEGER, ItemPosition INTEGER,
//!                          Content INTEGER, ContentPosition INTEGER, Size INTEGER);
//! ```
//!
//! `Item.Kind`: `0` = file, `1` = directory, `2` = symbolic link. Directories carry no content;
//! their place in the tree is given by `Parent` (`NULL`/`0` = root). Files and symlinks are
//! reconstructed from `ItemContent` rows: each row copies `Size` bytes from the decoded
//! `Content.Value` blob at `ContentPosition` to `ItemPosition` in the output. For symlinks the
//! reconstructed bytes are the link's target path.
//!
//! `Content.Value` blobs are self-contained Zstandard frames (blobs that don't benefit from
//! compression are stored raw, which is detected via the Zstandard frame magic).

use eaf_core::{
    ArchiveItem, EafError, EafResult, ItemKind, archiver::Archiver, traversal::ScannedItem,
    validate_entry_name, validate_symlink_target,
};
use rusqlite::{Connection, OpenFlags, OptionalExtension};
use std::collections::{BTreeMap, HashMap};
use std::fs::{self, File};
use std::io::{BufWriter, Cursor, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

/// Prefix of the custom 16-byte Pack header.
pub const PACK_MAGIC: &[u8; 4] = b"Pack";
/// Standard SQLite header string the Pack header replaces.
const SQLITE_MAGIC: &[u8; 16] = b"SQLite format 3\0";
/// Zstandard frame magic (little-endian `0xFD2FB528`).
const ZSTD_MAGIC: [u8; 4] = [0x28, 0xB5, 0x2F, 0xFD];
/// Maximum folder nesting accepted while rebuilding paths (guards against parent cycles).
const MAX_DEPTH: usize = 1024;
/// Upper bound on the decoded prefix of one Content blob we are willing to hold in memory.
const MAX_DECODED_CONTENT: u64 = 8 * 1024 * 1024 * 1024;
/// Maximum length of a symlink target string.
const MAX_SYMLINK_TARGET: u64 = 32 * 1024;

/// `Item.Kind` values used by Pack.
const PACK_KIND_FILE: i64 = 0;
const PACK_KIND_DIRECTORY: i64 = 1;
const PACK_KIND_SYMLINK: i64 = 2;

fn db_err(e: rusqlite::Error) -> EafError {
    EafError::Format(format!("Pack SQLite error: {e}"))
}

/// Returns `true` if the file starts with the custom Pack magic (or is an already-transformed
/// plain SQLite database, e.g. produced by `pack --transform-to-sqlite3`).
pub fn is_pack_archive(path: &Path) -> bool {
    let mut header = [0u8; 16];
    match File::open(path).and_then(|mut f| f.read_exact(&mut header)) {
        Ok(()) => &header[..4] == PACK_MAGIC || &header == SQLITE_MAGIC,
        Err(_) => false,
    }
}

/// A Pack database opened through a temporary copy whose header has been rewritten to the
/// standard SQLite magic (the equivalent of `pack --transform-to-sqlite3`).
struct PackDb {
    conn: Connection,
    _tmp: tempfile::TempDir,
}

impl PackDb {
    fn open(input: &Path) -> EafResult<Self> {
        let mut src = File::open(input)?;
        let mut header = [0u8; 16];
        src.read_exact(&mut header)
            .map_err(|_| EafError::Format("Pack file shorter than 16-byte header".into()))?;
        if &header[..4] != PACK_MAGIC && &header != SQLITE_MAGIC {
            return Err(EafError::Format(
                "Input is not a .pack archive (expected 'Pack' magic)".into(),
            ));
        }

        let tmp = tempfile::tempdir()?;
        let db_path = tmp.path().join("pack.sqlite3");
        {
            let mut dst = File::create(&db_path)?;
            dst.write_all(SQLITE_MAGIC)?;
            std::io::copy(&mut src, &mut dst)?;
            dst.sync_all()?;
        }

        let conn = Connection::open_with_flags(
            &db_path,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .map_err(db_err)?;
        // Reject databases that do not carry the Pack schema early, with a clear message.
        for table in ["Item", "Content", "ItemContent"] {
            let found: Option<String> = conn
                .query_row(
                    "SELECT name FROM sqlite_master WHERE type='table' AND name=?1",
                    [table],
                    |r| r.get(0),
                )
                .optional()
                .map_err(db_err)?;
            if found.is_none() {
                return Err(EafError::Format(format!(
                    "Pack database is missing the '{table}' table"
                )));
            }
        }
        Ok(Self { conn, _tmp: tmp })
    }
}

#[derive(Debug, Clone)]
struct PackItem {
    parent: i64,
    kind: ItemKind,
    name: String,
}

/// Fully resolved entry of the Pack tree.
#[derive(Debug, Clone)]
struct PackEntry {
    id: i64,
    components: Vec<String>,
    kind: ItemKind,
}

/// Reads the `Item` table and rebuilds validated relative paths, sorted parent-first.
fn read_tree(conn: &Connection) -> EafResult<Vec<PackEntry>> {
    let mut stmt = conn
        .prepare("SELECT ID, Parent, Kind, Name FROM Item")
        .map_err(db_err)?;
    let rows = stmt
        .query_map([], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, Option<i64>>(1)?.unwrap_or(0),
                r.get::<_, Option<i64>>(2)?,
                r.get::<_, Option<String>>(3)?.unwrap_or_default(),
            ))
        })
        .map_err(db_err)?;
    let mut items: HashMap<i64, PackItem> = HashMap::new();
    for row in rows {
        let (id, parent, kind, name) = row.map_err(db_err)?;
        let kind = match kind {
            Some(PACK_KIND_FILE) => ItemKind::File,
            Some(PACK_KIND_DIRECTORY) => ItemKind::Folder,
            Some(PACK_KIND_SYMLINK) => ItemKind::Symlink,
            other => {
                return Err(EafError::Format(format!(
                    "Pack item '{name}' has unknown Kind {other:?}"
                )));
            }
        };
        items.insert(id, PackItem { parent, kind, name });
    }

    let mut by_path: BTreeMap<Vec<String>, PackEntry> = BTreeMap::new();
    for (&id, item) in &items {
        let mut comps = vec![item.name.clone()];
        let mut cur = item.parent;
        let mut depth = 0usize;
        while cur != 0 {
            depth += 1;
            if depth > MAX_DEPTH {
                return Err(EafError::Format("Pack parent cycle or depth limit".into()));
            }
            let parent = items.get(&cur).ok_or_else(|| {
                EafError::Format(format!("Pack item '{}' has missing parent {cur}", item.name))
            })?;
            if parent.kind != ItemKind::Folder {
                return Err(EafError::Format(format!(
                    "Pack item '{}' has non-directory parent '{}'",
                    item.name, parent.name
                )));
            }
            comps.push(parent.name.clone());
            cur = parent.parent;
        }
        comps.reverse();
        for c in &comps {
            validate_entry_name(c)?;
        }
        if by_path.contains_key(&comps) {
            return Err(EafError::Format(format!(
                "Duplicate path in pack archive: '{}'",
                comps.join("/")
            )));
        }
        by_path.insert(
            comps.clone(),
            PackEntry {
                id,
                components: comps,
                kind: item.kind,
            },
        );
    }
    // BTreeMap ordering guarantees parents precede their children.
    Ok(by_path.into_values().collect())
}

/// One-entry cache holding the decoded prefix of the most recently used Content blob.
struct ContentCache {
    id: i64,
    /// Decoded bytes (possibly only a prefix of the full blob).
    data: Vec<u8>,
    /// `true` when `data` holds the entire decoded blob.
    complete: bool,
}

/// Returns at least `needed` decoded bytes of Content `id`, decoding only as much as required.
fn load_content<'a>(
    conn: &Connection,
    cache: &'a mut Option<ContentCache>,
    id: i64,
    needed: u64,
) -> EafResult<&'a [u8]> {
    let hit = cache
        .as_ref()
        .is_some_and(|c| c.id == id && (c.complete || c.data.len() as u64 >= needed));
    if !hit {
        if needed > MAX_DECODED_CONTENT {
            return Err(EafError::LimitExceeded(format!(
                "Pack content {id} slice exceeds decode limit"
            )));
        }
        let blob: Vec<u8> = conn
            .query_row("SELECT Value FROM Content WHERE ID=?1", [id], |r| {
                r.get::<_, Option<Vec<u8>>>(0)
            })
            .optional()
            .map_err(db_err)?
            .ok_or_else(|| EafError::Format(format!("Missing pack content {id}")))?
            .unwrap_or_default();

        let (data, complete) = if blob.starts_with(&ZSTD_MAGIC) {
            let decoder = zstd::stream::read::Decoder::new(&blob[..])
                .map_err(|e| EafError::Compression(e.to_string()))?;
            let mut out = Vec::with_capacity(usize::try_from(needed).unwrap_or(0));
            decoder
                .take(needed)
                .read_to_end(&mut out)
                .map_err(|e| EafError::Compression(format!("Pack content {id}: {e}")))?;
            (out, false)
        } else {
            // Pack stores blobs that do not benefit from compression verbatim.
            (blob, true)
        };
        *cache = Some(ContentCache { id, data, complete });
    }
    let c = cache.as_ref().expect("cache populated above");
    if (c.data.len() as u64) < needed {
        return Err(EafError::Format(format!(
            "Pack content {id} is shorter than referenced ({} < {needed} bytes)",
            c.data.len()
        )));
    }
    Ok(&c.data)
}

/// One validated `ItemContent` row.
struct Slice {
    item_pos: u64,
    content: i64,
    content_pos: u64,
    size: u64,
}

/// Loads the `ItemContent` rows of an item ordered by `ItemPosition`, plus the item's size.
fn item_slices(conn: &Connection, item_id: i64) -> EafResult<(Vec<Slice>, u64)> {
    let mut stmt = conn
        .prepare_cached(
            "SELECT ItemPosition, Content, ContentPosition, Size FROM ItemContent \
             WHERE Item=?1 ORDER BY ItemPosition, ID",
        )
        .map_err(db_err)?;
    let rows: Vec<(i64, i64, i64, i64)> = stmt
        .query_map([item_id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))
        .map_err(db_err)?
        .collect::<Result<_, _>>()
        .map_err(db_err)?;

    let mut slices = Vec::with_capacity(rows.len());
    let mut end = 0u64;
    for (item_pos, content, content_pos, size) in rows {
        let (Ok(item_pos), Ok(content_pos), Ok(size)) = (
            u64::try_from(item_pos),
            u64::try_from(content_pos),
            u64::try_from(size),
        ) else {
            return Err(EafError::Format("Negative offset in pack ItemContent".into()));
        };
        if size == 0 {
            continue;
        }
        let slice_end = item_pos
            .checked_add(size)
            .ok_or_else(|| EafError::Format("Pack item range overflow".into()))?;
        end = end.max(slice_end);
        slices.push(Slice {
            item_pos,
            content,
            content_pos,
            size,
        });
    }
    Ok((slices, end))
}

/// Copies the decoded slices into `out` at their `ItemPosition` offsets.
fn write_slices<W: Write + Seek>(
    conn: &Connection,
    cache: &mut Option<ContentCache>,
    slices: &[Slice],
    out: &mut W,
) -> EafResult<()> {
    let mut pos = 0u64;
    for s in slices {
        let needed = s
            .content_pos
            .checked_add(s.size)
            .ok_or_else(|| EafError::Format("Pack content range overflow".into()))?;
        let data = load_content(conn, cache, s.content, needed)?;
        if s.item_pos != pos {
            out.seek(SeekFrom::Start(s.item_pos))?;
        }
        out.write_all(&data[s.content_pos as usize..needed as usize])?;
        pos = s.item_pos + s.size;
    }
    Ok(())
}

/// Reconstructs a file item into `out`, returning the file size.
fn write_file_item(
    conn: &Connection,
    cache: &mut Option<ContentCache>,
    item_id: i64,
    out: &mut File,
) -> EafResult<u64> {
    let (slices, end) = item_slices(conn, item_id)?;
    let mut writer = BufWriter::with_capacity(1 << 20, &mut *out);
    write_slices(conn, cache, &slices, &mut writer)?;
    writer.flush()?;
    drop(writer);
    out.set_len(end)?;
    Ok(end)
}

/// Reconstructs a symlink item's content, which is its target path string.
fn read_symlink_target(
    conn: &Connection,
    cache: &mut Option<ContentCache>,
    entry: &PackEntry,
) -> EafResult<String> {
    let (slices, end) = item_slices(conn, entry.id)?;
    if end > MAX_SYMLINK_TARGET {
        return Err(EafError::LimitExceeded(format!(
            "Symlink '{}' target exceeds {MAX_SYMLINK_TARGET} bytes",
            entry.components.join("/")
        )));
    }
    let mut buf = Cursor::new(vec![0u8; end as usize]);
    write_slices(conn, cache, &slices, &mut buf)?;
    let mut bytes = buf.into_inner();
    while bytes.last() == Some(&0) {
        bytes.pop();
    }
    let target = String::from_utf8(bytes).map_err(|_| {
        EafError::Format(format!(
            "Symlink '{}' target is not valid UTF-8",
            entry.components.join("/")
        ))
    })?;
    // Only relative targets that stay inside the archive root are accepted.
    let parent: Vec<&str> = entry.components[..entry.components.len() - 1]
        .iter()
        .map(String::as_str)
        .collect();
    validate_symlink_target(&parent, &target)?;
    Ok(target.replace('\\', "/"))
}

/// Creates `dir` as a real directory, refusing to follow pre-existing symlinks/reparse points.
fn ensure_real_dir(dir: &Path) -> EafResult<()> {
    match fs::symlink_metadata(dir) {
        Ok(m) if m.is_dir() && !m.file_type().is_symlink() => Ok(()),
        Ok(_) => Err(EafError::UnsafePath(format!(
            "Refusing to extract through non-directory '{}'",
            dir.display()
        ))),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            fs::create_dir(dir)?;
            Ok(())
        }
        Err(e) => Err(e.into()),
    }
}

/// Creates parent directories of `components` under `root` and returns the full path.
fn prepare_parent(root: &Path, components: &[String]) -> EafResult<PathBuf> {
    let mut path = root.to_path_buf();
    for c in &components[..components.len() - 1] {
        path.push(c);
        ensure_real_dir(&path)?;
    }
    path.push(components.last().expect("non-empty components"));
    Ok(path)
}

#[cfg(unix)]
fn create_symlink(target: &str, link: &Path, _target_is_dir: bool) -> std::io::Result<()> {
    std::os::unix::fs::symlink(target, link)
}

#[cfg(windows)]
fn create_symlink(target: &str, link: &Path, target_is_dir: bool) -> std::io::Result<()> {
    let target = target.replace('/', "\\");
    if target_is_dir {
        std::os::windows::fs::symlink_dir(target, link)
    } else {
        std::os::windows::fs::symlink_file(target, link)
    }
}

#[cfg(not(any(unix, windows)))]
fn create_symlink(_target: &str, _link: &Path, _target_is_dir: bool) -> std::io::Result<()> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "symlinks are not supported on this platform",
    ))
}

/// Result of extracting one pack entry.
struct Extracted {
    entry: PackEntry,
    size: u64,
    symlink_target: Option<String>,
}

/// Extracts the pack tree into `out_dir`. Directories (`Kind = 1`) are created from the tree
/// alone, files (`Kind = 0`) are rebuilt from their content slices, and symlinks (`Kind = 2`)
/// have their target string decoded and — when `create_symlinks` is set — are created last,
/// after every directory and file, so they can never redirect other writes.
fn extract_into(db: &PackDb, out_dir: &Path, create_symlinks: bool) -> EafResult<Vec<Extracted>> {
    let entries = read_tree(&db.conn)?;
    fs::create_dir_all(out_dir)?;

    for e in entries.iter().filter(|e| e.kind == ItemKind::Folder) {
        let mut dir = out_dir.to_path_buf();
        for c in &e.components {
            dir.push(c);
            ensure_real_dir(&dir)?;
        }
    }

    // Files sorted by first Content blob so files sharing a solid blob decode it once.
    let mut first_content: HashMap<i64, i64> = HashMap::new();
    {
        let mut stmt = db
            .conn
            .prepare("SELECT Item, MIN(Content) FROM ItemContent GROUP BY Item")
            .map_err(db_err)?;
        let rows = stmt
            .query_map([], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?)))
            .map_err(db_err)?;
        for row in rows {
            let (item, content) = row.map_err(db_err)?;
            first_content.insert(item, content);
        }
    }
    let mut files: Vec<&PackEntry> = entries.iter().filter(|e| e.kind == ItemKind::File).collect();
    files.sort_by_key(|e| (first_content.get(&e.id).copied().unwrap_or(i64::MIN), e.id));

    let mut sizes: HashMap<i64, u64> = HashMap::new();
    let mut cache: Option<ContentCache> = None;
    for e in files {
        let path = prepare_parent(out_dir, &e.components)?;
        let mut file = File::options()
            .read(true)
            .write(true)
            .create_new(true)
            .open(&path)
            .map_err(|err| {
                EafError::Other(format!("Cannot create '{}': {err}", path.display()))
            })?;
        let size = write_file_item(&db.conn, &mut cache, e.id, &mut file)?;
        sizes.insert(e.id, size);
    }

    let folders: std::collections::HashSet<&[String]> = entries
        .iter()
        .filter(|e| e.kind == ItemKind::Folder)
        .map(|e| e.components.as_slice())
        .collect();
    let mut targets: HashMap<i64, String> = HashMap::new();
    for e in entries.iter().filter(|e| e.kind == ItemKind::Symlink) {
        let target = read_symlink_target(&db.conn, &mut cache, e)?;
        if create_symlinks {
            let parent: Vec<&str> = e.components[..e.components.len() - 1]
                .iter()
                .map(String::as_str)
                .collect();
            let resolved = validate_symlink_target(&parent, &target)?;
            let target_is_dir = folders.contains(resolved.as_slice());
            let link = prepare_parent(out_dir, &e.components)?;
            create_symlink(&target, &link, target_is_dir).map_err(|err| {
                let hint = if cfg!(windows) {
                    " (on Windows, creating symlinks requires Developer Mode or administrator rights)"
                } else {
                    ""
                };
                EafError::Other(format!(
                    "Cannot create symlink '{}' -> '{target}': {err}{hint}",
                    link.display()
                ))
            })?;
        }
        targets.insert(e.id, target);
    }

    Ok(entries
        .into_iter()
        .map(|entry| Extracted {
            size: sizes.get(&entry.id).copied().unwrap_or(0),
            symlink_target: targets.remove(&entry.id),
            entry,
        })
        .collect())
}

/// Unpacks a `.pack` archive into `out_dir`, recreating directories, files and symlinks.
/// Existing files are never overwritten. Returns the number of extracted items.
pub fn unpack_pack_archive(input: &Path, out_dir: &Path) -> EafResult<usize> {
    let db = PackDb::open(input)?;
    Ok(extract_into(&db, out_dir, true)?.len())
}

/// Converts a `.pack` archive into a next-generation `EAF\x03` archive.
/// Returns the number of migrated items.
pub fn migrate_pack_archive(input: &Path, output: &Path) -> EafResult<usize> {
    let db = PackDb::open(input)?;
    let staging_parent = output
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let staging = tempfile::Builder::new()
        .prefix(".eaf-pack-migrate-")
        .tempdir_in(staging_parent)?;
    // Symlinks are stored as metadata in EAF, so they never need to exist on disk here.
    let extracted = extract_into(&db, staging.path(), false)?;

    let scanned: Vec<ScannedItem> = extracted
        .into_iter()
        .map(|x| {
            let relative_path: PathBuf = x.entry.components.iter().collect();
            ScannedItem {
                full_path: staging.path().join(&relative_path),
                relative_path,
                metadata: ArchiveItem {
                    id: None,
                    parent_id: 0,
                    kind: x.entry.kind,
                    name: x.entry.components.last().cloned().unwrap_or_default(),
                    symlink_target: x.symlink_target,
                    created_at: None,
                    modified_at: None,
                    accessed_at: None,
                    size: x.size as i64,
                    compressed_size: 0,
                    content_hash: None,
                    payload: None,
                    payload_algorithm: 0,
                    chunks: Vec::new(),
                },
            }
        })
        .collect();

    Archiver::new(output).archive(&scanned)?;
    Ok(scanned.len())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    const SCHEMA: &str =
        "CREATE TABLE Item(ID INTEGER PRIMARY KEY, Parent INTEGER, Kind INTEGER, Name TEXT);
         CREATE TABLE Content(ID INTEGER PRIMARY KEY, Value BLOB);
         CREATE TABLE ItemContent(ID INTEGER PRIMARY KEY, Item INTEGER, ItemPosition INTEGER,
             Content INTEGER, ContentPosition INTEGER, Size INTEGER);";

    /// Writes the SQLite DB built by `fill` to `path`, replacing its header with Pack magic.
    fn write_pack(path: &Path, fill: impl FnOnce(&Connection)) {
        let db_path = path.with_extension("sqlite3");
        {
            let conn = Connection::open(&db_path).unwrap();
            conn.execute_batch(SCHEMA).unwrap();
            fill(&conn);
        }
        let mut bytes = fs::read(&db_path).unwrap();
        bytes[..16].copy_from_slice(b"Pack\0 \0\0\0\0\0\0\0\0\0\0");
        fs::write(path, bytes).unwrap();
        fs::remove_file(db_path).unwrap();
    }

    fn insert_item(conn: &Connection, id: i64, parent: Option<i64>, kind: i64, name: &str) {
        conn.execute(
            "INSERT INTO Item VALUES (?1, ?2, ?3, ?4)",
            rusqlite::params![id, parent, kind, name],
        )
        .unwrap();
    }

    fn insert_content(conn: &Connection, id: i64, blob: &[u8]) {
        conn.execute(
            "INSERT INTO Content VALUES (?1, ?2)",
            rusqlite::params![id, blob],
        )
        .unwrap();
    }

    fn insert_slice(conn: &Connection, item: i64, ipos: i64, content: i64, cpos: i64, size: i64) {
        conn.execute(
            "INSERT INTO ItemContent(Item, ItemPosition, Content, ContentPosition, Size)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            rusqlite::params![item, ipos, content, cpos, size],
        )
        .unwrap();
    }

    /// Builds a `.pack` with folders, a shared solid zstd blob, a split large file, an empty
    /// file and (optionally) symlinks whose targets live in a zstd blob.
    fn build_pack(path: &Path, with_symlinks: bool) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
        let a = b"hello from a.txt".to_vec();
        let b = b"and this is b.txt, sharing a solid blob".to_vec();
        let big: Vec<u8> = (0..300_000u32).map(|i| (i % 251) as u8).collect();
        let (a2, b2, big2) = (a.clone(), b.clone(), big.clone());
        write_pack(path, move |conn| {
            insert_item(conn, 1, None, 1, "root");
            insert_item(conn, 2, Some(1), 0, "a.txt");
            insert_item(conn, 3, Some(1), 0, "b.txt");
            insert_item(conn, 4, Some(1), 1, "sub");
            insert_item(conn, 5, Some(4), 0, "big.bin");
            insert_item(conn, 6, Some(1), 1, "empty_dir");
            insert_item(conn, 7, Some(0), 0, "empty.txt");

            let mut solid = b"PADDING".to_vec();
            solid.extend_from_slice(&a);
            solid.extend_from_slice(&b);
            insert_content(conn, 1, &zstd::bulk::compress(&solid, 3).unwrap());
            let split = 200_000usize;
            insert_content(conn, 2, &zstd::bulk::compress(&big[..split], 3).unwrap());
            insert_content(conn, 3, &big[split..]); // stored raw

            insert_slice(conn, 2, 0, 1, 7, a.len() as i64);
            insert_slice(conn, 3, 0, 1, 7 + a.len() as i64, b.len() as i64);
            // Inserted out of order to exercise ORDER BY ItemPosition.
            insert_slice(conn, 5, split as i64, 3, 0, (big.len() - split) as i64);
            insert_slice(conn, 5, 0, 2, 0, split as i64);

            if with_symlinks {
                insert_item(conn, 8, Some(1), 2, "link_a");
                insert_item(conn, 9, Some(4), 2, "link_up");
                insert_item(conn, 10, Some(1), 2, "link_dir");
                let targets = b"a.txt../b.txtsub";
                insert_content(conn, 4, &zstd::bulk::compress(targets, 3).unwrap());
                insert_slice(conn, 8, 0, 4, 0, 5);
                insert_slice(conn, 9, 0, 4, 5, 8);
                insert_slice(conn, 10, 0, 4, 13, 3);
            }
        });
        (a2, b2, big2)
    }

    #[test]
    fn unpacks_synthetic_pack_archive() {
        let tmp = tempdir().unwrap();
        let pack = tmp.path().join("test.pack");
        let (a, b, big) = build_pack(&pack, false);
        assert!(is_pack_archive(&pack));

        let out = tmp.path().join("out");
        assert_eq!(unpack_pack_archive(&pack, &out).unwrap(), 7);
        assert_eq!(fs::read(out.join("root/a.txt")).unwrap(), a);
        assert_eq!(fs::read(out.join("root/b.txt")).unwrap(), b);
        assert_eq!(fs::read(out.join("root/sub/big.bin")).unwrap(), big);
        assert_eq!(fs::read(out.join("empty.txt")).unwrap(), b"");
        assert!(out.join("root/empty_dir").is_dir());

        // Never overwrites existing files.
        assert!(unpack_pack_archive(&pack, &out).is_err());
    }

    #[test]
    fn unpacks_symlinks_when_supported() {
        let tmp = tempdir().unwrap();
        let pack = tmp.path().join("links.pack");
        let (a, b, _) = build_pack(&pack, true);
        let out = tmp.path().join("out");
        match unpack_pack_archive(&pack, &out) {
            Ok(count) => {
                assert_eq!(count, 10);
                assert_eq!(fs::read_link(out.join("root/link_a")).unwrap(), Path::new("a.txt"));
                assert_eq!(fs::read(out.join("root/link_a")).unwrap(), a);
                assert_eq!(fs::read(out.join("root/sub/link_up")).unwrap(), b);
                assert!(out.join("root/link_dir").is_dir());
                assert!(fs::symlink_metadata(out.join("root/link_dir")).unwrap().is_symlink());
            }
            // Unprivileged Windows accounts cannot create symlinks; everything else must work.
            Err(e) if cfg!(windows) && e.to_string().contains("Developer Mode") => {
                assert_eq!(fs::read(out.join("root/a.txt")).unwrap(), a);
            }
            Err(e) => panic!("unpack failed: {e}"),
        }
    }

    #[test]
    fn migrates_synthetic_pack_with_symlinks_to_nextgen() {
        let tmp = tempdir().unwrap();
        let pack = tmp.path().join("test.pack");
        let (a, _b, big) = build_pack(&pack, true);
        let eaf = tmp.path().join("out.eaf");

        assert_eq!(crate::migrate_archive(&pack, &eaf).unwrap(), 10);
        let report = Archiver::new(&eaf).verify().unwrap();
        assert_eq!(report.files_verified, 4);

        let mut links: Vec<(String, String)> = eaf_core::list_items(&eaf)
            .unwrap()
            .into_iter()
            .filter(|i| i.kind == ItemKind::Symlink)
            .map(|i| (i.name, i.symlink_target.unwrap()))
            .collect();
        links.sort();
        assert_eq!(
            links,
            vec![
                ("link_a".into(), "a.txt".into()),
                ("link_dir".into(), "sub".into()),
                ("link_up".into(), "../b.txt".into()),
            ]
        );

        let out = tmp.path().join("x");
        let extracted = Archiver::new(&eaf)
            .with_symlink_policy(eaf_core::SymlinkPolicy::Skip)
            .extract_all(&out);
        extracted.unwrap();
        assert_eq!(fs::read(out.join("root/a.txt")).unwrap(), a);
        assert_eq!(fs::read(out.join("root/sub/big.bin")).unwrap(), big);
        assert!(out.join("root/empty_dir").is_dir());
        // Staging directory must be cleaned up.
        assert!(
            fs::read_dir(tmp.path())
                .unwrap()
                .all(|e| !e.unwrap().file_name().to_string_lossy().starts_with(".eaf-pack"))
        );
    }

    #[test]
    fn rejects_traversal_names_and_escaping_symlinks() {
        let tmp = tempdir().unwrap();
        let pack = tmp.path().join("evil.pack");
        write_pack(&pack, |conn| insert_item(conn, 1, Some(0), 0, "../evil.txt"));
        assert!(unpack_pack_archive(&pack, &tmp.path().join("out")).is_err());
        assert!(!tmp.path().join("evil.txt").exists());

        let pack = tmp.path().join("evil_link.pack");
        write_pack(&pack, |conn| {
            insert_item(conn, 1, None, 2, "escape");
            insert_content(conn, 1, b"../../outside");
            insert_slice(conn, 1, 0, 1, 0, 13);
        });
        assert!(unpack_pack_archive(&pack, &tmp.path().join("out2")).is_err());
        assert!(fs::symlink_metadata(tmp.path().join("out2/escape")).is_err());
    }

    #[test]
    fn rejects_unknown_kind_and_non_directory_parent() {
        let tmp = tempdir().unwrap();
        let pack = tmp.path().join("kind.pack");
        write_pack(&pack, |conn| insert_item(conn, 1, None, 7, "weird"));
        assert!(unpack_pack_archive(&pack, &tmp.path().join("o1")).is_err());

        let pack = tmp.path().join("parent.pack");
        write_pack(&pack, |conn| {
            insert_item(conn, 1, None, 0, "file.txt");
            insert_item(conn, 2, Some(1), 0, "child.txt");
        });
        assert!(unpack_pack_archive(&pack, &tmp.path().join("o2")).is_err());
    }

    #[test]
    fn unpacks_bundled_readme_pack() {
        let sample = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../README.pack");
        if !sample.exists() {
            return;
        }
        let tmp = tempdir().unwrap();
        let out = tmp.path().join("out");
        assert_eq!(unpack_pack_archive(&sample, &out).unwrap(), 1);
        let extracted = fs::read(out.join("README.md")).unwrap();
        assert_eq!(extracted.len(), 6728);
        assert!(extracted.starts_with(b"# EAF"));
    }
}

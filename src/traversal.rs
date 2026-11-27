use crate::error::{EafError, EafResult};
use crate::format::{ArchiveItem, ItemKind};
use std::fs;
use std::path::{Path, PathBuf};
use walkdir::WalkDir;

/// Represents a file system item scanned and ready to be archived.
#[derive(Clone, Debug)]
pub struct ScannedItem {
    /// Metadata associated with the scanned item.
    pub metadata: ArchiveItem,
    /// Absolute OS file system path to the physical item.
    pub full_path: PathBuf,
    /// The computed path of the item relative to the archive container root.
    pub relative_path: PathBuf,
}

/// Recursively scans the provided directory or file path in deterministic sorted order,
/// creating a list of files, directories, and symlinks with computed relative paths and
/// metadata prepared for archiving.
///
/// # Errors
/// Returns `EafError::Io` if reading metadata or walking the directory fails.
pub fn scan_path(root_path: &Path) -> EafResult<Vec<ScannedItem>> {
    let canonical_root = fs::canonicalize(root_path)?;
    let _base_name = canonical_root
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| EafError::InvalidPath(canonical_root.clone()))?;

    let mut items = Vec::new();

    for entry in WalkDir::new(&canonical_root).sort_by_file_name() {
        let entry = entry.map_err(|e| EafError::Io(e.into()))?;
        let full_path = entry.path().to_path_buf();

        // Calculate relative path within archive
        let stripped = full_path
            .strip_prefix(canonical_root.parent().unwrap_or(&canonical_root))
            .map_err(|_| EafError::Other("Failed to strip prefix".into()))?
            .to_path_buf();

        let metadata = fs::symlink_metadata(&full_path)?;
        let kind = if metadata.is_symlink() {
            ItemKind::Symlink
        } else if metadata.is_dir() {
            ItemKind::Folder
        } else {
            ItemKind::File
        };

        let symlink_target = if kind == ItemKind::Symlink {
            Some(
                fs::read_link(&full_path)?
                    .to_string_lossy()
                    .replace('\\', "/"),
            )
        } else {
            None
        };

        let created = fs_metadata_to_timestamp(metadata.created().ok());
        let modified = fs_metadata_to_timestamp(metadata.modified().ok());
        let accessed = fs_metadata_to_timestamp(metadata.accessed().ok());
        let size = if kind == ItemKind::File {
            i64::try_from(metadata.len())
                .map_err(|_| EafError::Format("File size exceeds i64::MAX".into()))?
        } else {
            0
        };

        items.push(ScannedItem {
            metadata: ArchiveItem {
                id: None,
                parent_id: 0,
                kind,
                name: entry.file_name().to_string_lossy().to_string(),
                symlink_target,
                created_at: created,
                modified_at: modified,
                accessed_at: accessed,
                size,
                compressed_size: 0,
                content_hash: None,
                payload: None,
                payload_algorithm: 0,
                chunks: Vec::new(),
            },
            full_path,
            relative_path: stripped,
        });
    }

    Ok(items)
}

fn fs_metadata_to_timestamp(time: Option<std::time::SystemTime>) -> Option<i64> {
    time.and_then(|t| {
        if let Ok(d) = t.duration_since(std::time::UNIX_EPOCH) {
            i64::try_from(d.as_secs()).ok()
        } else if let Ok(d) = std::time::UNIX_EPOCH.duration_since(t) {
            i64::try_from(d.as_secs()).ok().map(|s| -s)
        } else {
            None
        }
    })
}

use crate::error::{EafError, EafResult};
use std::collections::{HashMap, HashSet};
use std::fs::{self, File, FileTimes, OpenOptions};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(1);

#[cfg(windows)]
const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
#[cfg(windows)]
const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
#[cfg(windows)]
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;

/// Policy governing how symbolic links in an archive are handled during extraction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SymlinkPolicy {
    /// Validate that every symlink target is strictly relative, stays inside the archive root,
    /// contains no unsafe path segments or chained symlink traversal, and restore it only after
    /// all directories and regular files are extracted. Unsafe symlinks fail extraction.
    #[default]
    SafeRelative,
    /// Reject any archive containing symlinks during extraction.
    Reject,
    /// Silently skip symlinks during extraction (still validating archive metadata).
    Skip,
}

/// Validates a single archive entry base name against cross-platform path security rules.
///
/// Rejects empty names, `.`, `..`, path separators (`/` and `\`), NUL and ASCII control
/// characters, colons (`:` — Windows drive prefixes and Alternate Data Streams), trailing dots
/// or spaces, and Windows reserved device names (`CON`, `PRN`, `AUX`, `NUL`, `COM0`-`COM9`,
/// `LPT0`-`LPT9`, including superscript variants).
pub fn validate_entry_name(name: &str) -> EafResult<()> {
    if name.is_empty() || name == "." || name == ".." {
        return Err(EafError::UnsafePath(format!(
            "Invalid archive entry name: '{}'",
            name
        )));
    }
    if name.contains('/') || name.contains('\\') {
        return Err(EafError::UnsafePath(format!(
            "Path traversal or separator in entry name: '{}'",
            name
        )));
    }
    if name.contains(':') {
        return Err(EafError::UnsafePath(format!(
            "Windows drive prefix or Alternate Data Stream ':' in entry name: '{}'",
            name
        )));
    }
    if name.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(EafError::UnsafePath(format!(
            "Control or NUL character in entry name: '{}'",
            name
        )));
    }
    if name.ends_with('.') || name.ends_with(' ') {
        return Err(EafError::UnsafePath(format!(
            "Trailing dot or space in entry name: '{}'",
            name
        )));
    }
    if is_windows_reserved_name(name) {
        return Err(EafError::UnsafePath(format!(
            "Windows reserved device name in entry name: '{}'",
            name
        )));
    }
    Ok(())
}

/// Checks whether a filename matches a Windows reserved device name (case-insensitive,
/// ignoring extensions after the first dot, and including superscript COM/LPT forms).
pub fn is_windows_reserved_name(name: &str) -> bool {
    let stem = name.split('.').next().unwrap_or(name).trim_end_matches(' ');
    let upper = stem.to_ascii_uppercase();
    if matches!(
        upper.as_str(),
        "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$"
    ) {
        return true;
    }
    if let Some(rest) = upper
        .strip_prefix("COM")
        .or_else(|| upper.strip_prefix("LPT"))
    {
        if rest.len() == 1 && rest.as_bytes()[0].is_ascii_digit() {
            return true;
        }
        if matches!(rest, "¹" | "²" | "³") {
            return true;
        }
    }
    false
}

/// Validates a symbolic link target relative to its parent's normalized path components.
///
/// Returns the resolved relative components inside the archive root on success, or
/// `EafError::UnsafePath` if the target is absolute, uses Windows drive/UNC/ADS syntax,
/// contains unsafe components, or climbs outside the archive root.
pub fn validate_symlink_target(parent_components: &[&str], target: &str) -> EafResult<Vec<String>> {
    if target.is_empty() {
        return Err(EafError::UnsafePath("Empty symlink target".into()));
    }
    if target.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(EafError::UnsafePath(
            "Control or NUL character in symlink target".into(),
        ));
    }
    if target.starts_with('/') || target.starts_with('\\') {
        return Err(EafError::UnsafePath(format!(
            "Absolute or UNC symlink target '{}' blocked",
            target
        )));
    }
    if target.contains(':') {
        return Err(EafError::UnsafePath(format!(
            "Drive prefix or ADS symlink target '{}' blocked",
            target
        )));
    }

    let mut resolved: Vec<String> = parent_components.iter().map(|s| (*s).to_string()).collect();
    for segment in target.split(['/', '\\']) {
        if segment.is_empty() || segment == "." {
            continue;
        }
        if segment == ".." {
            if resolved.pop().is_none() {
                return Err(EafError::UnsafePath(format!(
                    "Path traversal attempt in symlink target '{}' (escaped root)",
                    target
                )));
            }
        } else {
            validate_entry_name(segment)?;
            resolved.push(segment.to_string());
        }
    }

    if resolved.is_empty() {
        return Err(EafError::UnsafePath(format!(
            "Symlink target '{}' resolves to extraction root",
            target
        )));
    }

    Ok(resolved)
}

/// Returns true if the given metadata represents a symbolic link or Windows reparse point
/// (including directory junctions and volume mount points).
pub fn is_reparse_or_symlink(meta: &fs::Metadata) -> bool {
    if meta.file_type().is_symlink() {
        return true;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return true;
        }
    }
    false
}

/// Converts optional Unix epoch seconds to `FileTimes` and applies them directly to an open `File`
/// handle (race-free, without re-opening by path).
pub fn set_file_timestamps(
    file: &File,
    modified_at: Option<i64>,
    accessed_at: Option<i64>,
) -> EafResult<()> {
    let mut times = FileTimes::new();
    let mut any = false;
    if let Some(m) = modified_at.and_then(unix_secs_to_system_time) {
        times = times.set_modified(m);
        any = true;
    }
    if let Some(a) = accessed_at.and_then(unix_secs_to_system_time) {
        times = times.set_accessed(a);
        any = true;
    }
    if any {
        file.set_times(times)?;
    }
    Ok(())
}

/// Applies timestamps to a directory without following symlinks or reparse points.
pub fn set_dir_timestamps_nofollow(
    path: &Path,
    modified_at: Option<i64>,
    accessed_at: Option<i64>,
) -> EafResult<()> {
    if modified_at.is_none() && accessed_at.is_none() {
        return Ok(());
    }
    let meta = fs::symlink_metadata(path)?;
    if is_reparse_or_symlink(&meta) || !meta.is_dir() {
        return Err(EafError::UnsafePath(format!(
            "Refusing to set timestamps on non-directory or symlink '{}'",
            path.display()
        )));
    }

    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        let file = OpenOptions::new()
            .write(true)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
            .open(path)?;
        set_file_timestamps(&file, modified_at, accessed_at)?;
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_DIRECTORY)
            .open(path)?;
        set_file_timestamps(&file, modified_at, accessed_at)?;
    }

    Ok(())
}

fn unix_secs_to_system_time(secs: i64) -> Option<SystemTime> {
    if secs >= 0 {
        UNIX_EPOCH.checked_add(Duration::from_secs(secs as u64))
    } else {
        UNIX_EPOCH.checked_sub(Duration::from_secs(secs.unsigned_abs()))
    }
}

fn unique_suffix() -> String {
    let seq = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.subsec_nanos())
        .unwrap_or(0);
    format!("{pid}-{seq}-{nanos}")
}

/// Syncs a parent directory on Unix for durable atomic renames (best-effort on filesystems
/// that disallow directory fsync).
fn sync_parent_dir(path: &Path) {
    #[cfg(unix)]
    {
        if let Some(parent) = path.parent() {
            let parent = if parent.as_os_str().is_empty() {
                Path::new(".")
            } else {
                parent
            };
            if let Ok(dir) = File::open(parent) {
                let _ = dir.sync_all();
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
}

/// Crash-safe atomic file writer created in the destination's parent directory.
///
/// Automatically deletes the temporary file on drop unless [`AtomicFile::commit`] succeeds.
pub struct AtomicFile {
    file: Option<File>,
    temp_path: PathBuf,
    target_path: PathBuf,
    committed: bool,
}

impl AtomicFile {
    /// Creates a new uniquely named temporary file in the same directory as `target_path`,
    /// refusing to follow symlinks/reparse points.
    pub fn create(target_path: &Path) -> EafResult<Self> {
        let parent = target_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        if !parent.exists() {
            fs::create_dir_all(parent)?;
        }
        let parent_meta = fs::symlink_metadata(parent)?;
        if is_reparse_or_symlink(&parent_meta) || !parent_meta.is_dir() {
            return Err(EafError::UnsafePath(format!(
                "Parent directory '{}' is a symlink or not a directory",
                parent.display()
            )));
        }
        if let Ok(existing) = fs::symlink_metadata(target_path) {
            if is_reparse_or_symlink(&existing) {
                return Err(EafError::UnsafePath(format!(
                    "Target path '{}' is a symlink or reparse point",
                    target_path.display()
                )));
            }
            if existing.is_dir() {
                return Err(EafError::UnsafePath(format!(
                    "Target path '{}' is a directory",
                    target_path.display()
                )));
            }
        }

        let base = target_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("archive");

        for _ in 0..64 {
            let candidate = parent.join(format!(".{base}.eaf.tmp.{}", unique_suffix()));
            match open_new_nofollow(&candidate) {
                Ok(file) => {
                    return Ok(Self {
                        file: Some(file),
                        temp_path: candidate,
                        target_path: target_path.to_path_buf(),
                        committed: false,
                    });
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(EafError::Io(e)),
            }
        }
        Err(EafError::Other(
            "Failed to allocate unique temporary file".into(),
        ))
    }

    pub fn file(&self) -> &File {
        self.file.as_ref().expect("AtomicFile already committed")
    }

    pub fn file_mut(&mut self) -> &mut File {
        self.file.as_mut().expect("AtomicFile already committed")
    }

    /// Flushes data to disk (optionally calling `sync_all` when `durable` is `true`),
    /// verifies target safety, and atomically renames the temporary file into `target_path`.
    pub fn commit(mut self, durable: bool) -> EafResult<()> {
        if let Some(mut file) = self.file.take() {
            use std::io::Write;
            file.flush()?;
            if durable {
                file.sync_all()?;
            }
            drop(file);
        }
        if let Ok(existing) = fs::symlink_metadata(&self.target_path)
            && is_reparse_or_symlink(&existing)
        {
            return Err(EafError::UnsafePath(format!(
                "Refusing to replace symlink or reparse point '{}'",
                self.target_path.display()
            )));
        }
        fs::rename(&self.temp_path, &self.target_path)?;
        if durable {
            sync_parent_dir(&self.target_path);
        }
        self.committed = true;
        Ok(())
    }
}

impl Drop for AtomicFile {
    fn drop(&mut self) {
        if !self.committed {
            self.file.take();
            let _ = fs::remove_file(&self.temp_path);
        }
    }
}

fn open_new_nofollow(path: &Path) -> std::io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    opts.open(path)
}

/// Private staging directory for race-free extraction and atomic publication into `output_dir`.
///
/// On Unix, directory traversal and entry creation inside the staging tree use `openat`,
/// `mkdirat`, and `symlinkat` with `O_NOFOLLOW` relative to an owned root directory FD.
/// On Windows, every component is validated against reparse points (`FILE_ATTRIBUTE_REPARSE_POINT`),
/// case-insensitive collisions are explicitly rejected, and files are created exclusively with
/// `FILE_FLAG_OPEN_REPARSE_POINT`.
pub struct StagingDir {
    staging_path: PathBuf,
    output_dir: PathBuf,
    output_existed: bool,
    committed: bool,
    /// Tracks lowercased sibling names per parent directory path to block case-insensitive collisions.
    seen_case_folded: HashMap<Vec<String>, HashSet<String>>,
    #[cfg(unix)]
    root_fd: std::os::unix::io::OwnedFd,
}

impl StagingDir {
    /// Creates a private staging directory on the same filesystem/volume as `output_dir`.
    pub fn create(output_dir: &Path) -> EafResult<Self> {
        let output_existed = match fs::symlink_metadata(output_dir) {
            Ok(meta) => {
                if is_reparse_or_symlink(&meta) {
                    return Err(EafError::UnsafePath(format!(
                        "Extraction destination '{}' is a symlink or reparse point",
                        output_dir.display()
                    )));
                }
                if !meta.is_dir() {
                    return Err(EafError::UnsafePath(format!(
                        "Extraction destination '{}' exists and is not a directory",
                        output_dir.display()
                    )));
                }
                true
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
            Err(e) => return Err(EafError::Io(e)),
        };

        let stage_parent = if output_existed {
            output_dir.to_path_buf()
        } else {
            let parent = output_dir
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or_else(|| Path::new("."));
            if !parent.exists() {
                fs::create_dir_all(parent)?;
            }
            let parent_meta = fs::symlink_metadata(parent)?;
            if is_reparse_or_symlink(&parent_meta) || !parent_meta.is_dir() {
                return Err(EafError::UnsafePath(format!(
                    "Extraction parent '{}' is a symlink or not a directory",
                    parent.display()
                )));
            }
            parent.to_path_buf()
        };

        let mut staging_path = None;
        for _ in 0..64 {
            let candidate = stage_parent.join(format!(".eaf-stage-{}", unique_suffix()));
            match create_private_dir(&candidate) {
                Ok(()) => {
                    staging_path = Some(candidate);
                    break;
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(EafError::Io(e)),
            }
        }
        let staging_path = staging_path
            .ok_or_else(|| EafError::Other("Failed to create unique staging directory".into()))?;

        #[cfg(unix)]
        let root_fd = open_dir_nofollow_unix(&staging_path)?;

        Ok(Self {
            staging_path,
            output_dir: output_dir.to_path_buf(),
            output_existed,
            committed: false,
            seen_case_folded: HashMap::new(),
            #[cfg(unix)]
            root_fd,
        })
    }

    pub fn path(&self) -> &Path {
        &self.staging_path
    }

    fn record_entry(&mut self, components: &[&str]) -> EafResult<()> {
        if components.is_empty() {
            return Err(EafError::UnsafePath("Empty component path".into()));
        }
        for &c in components {
            validate_entry_name(c)?;
        }
        let parent_key: Vec<String> = components[..components.len() - 1]
            .iter()
            .map(|s| s.to_ascii_lowercase())
            .collect();
        let leaf_folded = components[components.len() - 1].to_ascii_lowercase();
        let siblings = self.seen_case_folded.entry(parent_key).or_default();
        if !siblings.insert(leaf_folded) {
            return Err(EafError::UnsafePath(format!(
                "Case-insensitive sibling collision for '{}'",
                components.join("/")
            )));
        }
        Ok(())
    }

    /// Creates a directory inside the staging tree using race-free no-follow operations.
    pub fn create_dir(&mut self, components: &[&str]) -> EafResult<PathBuf> {
        self.record_entry(components)?;

        #[cfg(unix)]
        {
            use std::os::unix::io::AsRawFd;
            let parent_fd = self.open_parent_dir_unix(&components[..components.len() - 1])?;
            let leaf = cstring_component(components[components.len() - 1])?;
            // SAFETY: parent_fd is a valid directory FD and leaf is a NUL-terminated component.
            let rc = unsafe { libc::mkdirat(parent_fd.as_raw_fd(), leaf.as_ptr(), 0o755) };
            if rc != 0 {
                return Err(EafError::Io(std::io::Error::last_os_error()));
            }
            Ok(join_components(&self.staging_path, components))
        }

        #[cfg(windows)]
        {
            let parent_path =
                self.verify_parent_chain_windows(&components[..components.len() - 1])?;
            let target = parent_path.join(components[components.len() - 1]);
            fs::create_dir(&target)?;
            let meta = fs::symlink_metadata(&target)?;
            if is_reparse_or_symlink(&meta) || !meta.is_dir() {
                return Err(EafError::UnsafePath(
                    "Created directory unexpectedly became a reparse point".into(),
                ));
            }
            Ok(target)
        }
    }

    /// Creates a new regular file inside the staging tree exclusively without following symlinks.
    pub fn create_file(&mut self, components: &[&str]) -> EafResult<(File, PathBuf)> {
        self.record_entry(components)?;

        #[cfg(unix)]
        {
            use std::os::unix::io::{AsRawFd, FromRawFd};
            let parent_fd = self.open_parent_dir_unix(&components[..components.len() - 1])?;
            let leaf = cstring_component(components[components.len() - 1])?;
            let flags =
                libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC;
            // SAFETY: parent_fd is a valid directory FD and leaf is a NUL-terminated component.
            let fd = unsafe { libc::openat(parent_fd.as_raw_fd(), leaf.as_ptr(), flags, 0o644) };
            if fd < 0 {
                return Err(EafError::Io(std::io::Error::last_os_error()));
            }
            // SAFETY: fd was freshly returned by openat.
            let file = unsafe { File::from_raw_fd(fd) };
            Ok((file, join_components(&self.staging_path, components)))
        }

        #[cfg(windows)]
        {
            let parent_path =
                self.verify_parent_chain_windows(&components[..components.len() - 1])?;
            let target = parent_path.join(components[components.len() - 1]);
            let file = open_new_nofollow(&target)?;
            Ok((file, target))
        }
    }

    /// Creates a validated relative symbolic link inside the staging tree without following
    /// symlinks along the parent chain.
    pub fn create_symlink(
        &mut self,
        components: &[&str],
        target: &str,
        target_is_dir: bool,
    ) -> EafResult<PathBuf> {
        self.record_entry(components)?;
        validate_symlink_target(&components[..components.len() - 1], target)?;

        #[cfg(unix)]
        {
            let _ = target_is_dir;
            use std::os::unix::io::AsRawFd;
            let parent_fd = self.open_parent_dir_unix(&components[..components.len() - 1])?;
            let leaf = cstring_component(components[components.len() - 1])?;
            let c_target = cstring_component(target)?;
            // SAFETY: parent_fd is a valid directory FD and both strings are NUL-terminated.
            let rc =
                unsafe { libc::symlinkat(c_target.as_ptr(), parent_fd.as_raw_fd(), leaf.as_ptr()) };
            if rc != 0 {
                return Err(EafError::Io(std::io::Error::last_os_error()));
            }
            Ok(join_components(&self.staging_path, components))
        }

        #[cfg(windows)]
        {
            let parent_path =
                self.verify_parent_chain_windows(&components[..components.len() - 1])?;
            let link_path = parent_path.join(components[components.len() - 1]);
            let win_target = target.replace('/', "\\");
            if target_is_dir {
                std::os::windows::fs::symlink_dir(&win_target, &link_path)?;
            } else {
                std::os::windows::fs::symlink_file(&win_target, &link_path)?;
            }
            Ok(link_path)
        }
    }

    /// Publishes the staged tree into `output_dir` atomically where supported, refusing to
    /// traverse or replace any pre-existing symlinks or reparse points in the destination.
    pub fn publish(mut self, overwrite_existing_files: bool) -> EafResult<()> {
        if !self.output_existed {
            #[cfg(unix)]
            {
                // Close root_fd before renaming staging_path
                // (OwnedFd will be dropped after commit; rename works with open fd on Unix).
            }
            fs::rename(&self.staging_path, &self.output_dir)?;
            sync_parent_dir(&self.output_dir);
            self.committed = true;
            return Ok(());
        }

        // Verify output_dir is still a real directory and not a symlink/reparse point.
        let out_meta = fs::symlink_metadata(&self.output_dir)?;
        if is_reparse_or_symlink(&out_meta) || !out_meta.is_dir() {
            return Err(EafError::UnsafePath(format!(
                "Extraction destination '{}' is a symlink or no longer a directory",
                self.output_dir.display()
            )));
        }

        // Phase 1: pre-flight safety check on all destination paths before moving anything.
        preflight_check_publish(
            &self.staging_path,
            &self.output_dir,
            overwrite_existing_files,
        )?;

        // Phase 2: publish entries from staging into output_dir.
        publish_dir_contents(
            &self.staging_path,
            &self.output_dir,
            overwrite_existing_files,
        )?;

        // Clean up the now-empty staging directory inside output_dir.
        let _ = fs::remove_dir_all(&self.staging_path);
        sync_parent_dir(&self.output_dir);
        self.committed = true;
        Ok(())
    }

    #[cfg(unix)]
    fn open_parent_dir_unix(
        &self,
        parent_components: &[&str],
    ) -> EafResult<std::os::unix::io::OwnedFd> {
        use std::os::unix::io::{AsRawFd, FromRawFd, OwnedFd};
        let dup_fd = unsafe { libc::fcntl(self.root_fd.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 0) };
        if dup_fd < 0 {
            return Err(EafError::Io(std::io::Error::last_os_error()));
        }
        let mut current = unsafe { OwnedFd::from_raw_fd(dup_fd) };
        for &comp in parent_components {
            let c_comp = cstring_component(comp)?;
            let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
            let next_fd = unsafe { libc::openat(current.as_raw_fd(), c_comp.as_ptr(), flags) };
            if next_fd < 0 {
                return Err(EafError::Io(std::io::Error::last_os_error()));
            }
            current = unsafe { OwnedFd::from_raw_fd(next_fd) };
        }
        Ok(current)
    }

    #[cfg(windows)]
    fn verify_parent_chain_windows(&self, parent_components: &[&str]) -> EafResult<PathBuf> {
        let mut current = self.staging_path.clone();
        let root_meta = fs::symlink_metadata(&current)?;
        if is_reparse_or_symlink(&root_meta) || !root_meta.is_dir() {
            return Err(EafError::UnsafePath(
                "Staging root is no longer a real directory".into(),
            ));
        }
        for &comp in parent_components {
            current.push(comp);
            let meta = fs::symlink_metadata(&current)?;
            if is_reparse_or_symlink(&meta) || !meta.is_dir() {
                return Err(EafError::UnsafePath(format!(
                    "Encountered symlink or reparse point in staging chain '{}'",
                    current.display()
                )));
            }
        }
        Ok(current)
    }
}

impl Drop for StagingDir {
    fn drop(&mut self) {
        if !self.committed {
            let _ = fs::remove_dir_all(&self.staging_path);
        }
    }
}

fn create_private_dir(path: &Path) -> std::io::Result<()> {
    #[allow(unused_mut)]
    let mut builder = fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(path)
}

#[cfg(unix)]
fn open_dir_nofollow_unix(path: &Path) -> EafResult<std::os::unix::io::OwnedFd> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::io::FromRawFd;
    let c_path = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| EafError::InvalidPath(path.to_path_buf()))?;
    let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
    let fd = unsafe { libc::open(c_path.as_ptr(), flags) };
    if fd < 0 {
        return Err(EafError::Io(std::io::Error::last_os_error()));
    }
    Ok(unsafe { std::os::unix::io::OwnedFd::from_raw_fd(fd) })
}

#[cfg(unix)]
fn cstring_component(comp: &str) -> EafResult<std::ffi::CString> {
    std::ffi::CString::new(comp)
        .map_err(|_| EafError::UnsafePath("Interior NUL byte in path component".into()))
}

#[cfg(unix)]
fn join_components(root: &Path, components: &[&str]) -> PathBuf {
    let mut path = root.to_path_buf();
    for c in components {
        path.push(c);
    }
    path
}

fn preflight_check_publish(
    src_dir: &Path,
    dst_dir: &Path,
    overwrite_existing_files: bool,
) -> EafResult<()> {
    let dst_dir_meta = fs::symlink_metadata(dst_dir)?;
    if is_reparse_or_symlink(&dst_dir_meta) || !dst_dir_meta.is_dir() {
        return Err(EafError::UnsafePath(format!(
            "Destination directory '{}' is a symlink or reparse point",
            dst_dir.display()
        )));
    }

    for entry in fs::read_dir(src_dir)? {
        let entry = entry?;
        let name = entry.file_name();
        let src_path = entry.path();
        let dst_path = dst_dir.join(&name);

        let src_meta = fs::symlink_metadata(&src_path)?;
        match fs::symlink_metadata(&dst_path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(EafError::Io(e)),
            Ok(dst_meta) => {
                if is_reparse_or_symlink(&dst_meta) {
                    return Err(EafError::UnsafePath(format!(
                        "Refusing to extract into pre-existing symlink or reparse point '{}'",
                        dst_path.display()
                    )));
                }
                if src_meta.is_dir() && dst_meta.is_dir() && !is_reparse_or_symlink(&src_meta) {
                    preflight_check_publish(&src_path, &dst_path, overwrite_existing_files)?;
                } else if src_meta.is_file()
                    && dst_meta.is_file()
                    && !is_reparse_or_symlink(&src_meta)
                    && overwrite_existing_files
                {
                    continue;
                } else {
                    return Err(EafError::UnsafePath(format!(
                        "Destination entry '{}' already exists and conflicts with staged entry",
                        dst_path.display()
                    )));
                }
            }
        }
    }
    Ok(())
}

fn publish_dir_contents(
    src_dir: &Path,
    dst_dir: &Path,
    overwrite_existing_files: bool,
) -> EafResult<()> {
    let dst_dir_meta = fs::symlink_metadata(dst_dir)?;
    if is_reparse_or_symlink(&dst_dir_meta) || !dst_dir_meta.is_dir() {
        return Err(EafError::UnsafePath(format!(
            "Destination directory '{}' changed into a symlink or reparse point",
            dst_dir.display()
        )));
    }

    for entry in fs::read_dir(src_dir)? {
        let entry = entry?;
        let name = entry.file_name();
        let src_path = entry.path();
        let dst_path = dst_dir.join(&name);

        let src_meta = fs::symlink_metadata(&src_path)?;
        match fs::symlink_metadata(&dst_path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                fs::rename(&src_path, &dst_path)?;
            }
            Err(e) => return Err(EafError::Io(e)),
            Ok(dst_meta) => {
                if is_reparse_or_symlink(&dst_meta) {
                    return Err(EafError::UnsafePath(format!(
                        "Refusing to traverse or replace symlink/reparse point '{}'",
                        dst_path.display()
                    )));
                }
                if src_meta.is_dir() && dst_meta.is_dir() && !is_reparse_or_symlink(&src_meta) {
                    publish_dir_contents(&src_path, &dst_path, overwrite_existing_files)?;
                    let _ = fs::remove_dir(&src_path);
                } else if src_meta.is_file()
                    && dst_meta.is_file()
                    && !is_reparse_or_symlink(&src_meta)
                    && overwrite_existing_files
                {
                    fs::rename(&src_path, &dst_path)?;
                } else {
                    return Err(EafError::UnsafePath(format!(
                        "Destination entry '{}' already exists",
                        dst_path.display()
                    )));
                }
            }
        }
    }
    Ok(())
}

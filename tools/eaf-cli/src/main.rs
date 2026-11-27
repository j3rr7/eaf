use clap::{Args, Parser, Subcommand, ValueEnum};
use eaf_core::{
    ChunkingConfig, ChunkingProfile, CompressionLevel, EafResult, archiver::Archiver, list_items,
    traversal::scan_path,
};
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::{Duration, Instant};

#[derive(Debug, Parser)]
#[command(name = "eaf", version, about = "Create and manage EAF archives")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Clone, Args)]
struct PackTuningArgs {
    /// Preset chunking and small-file solid-packing profile.
    #[arg(long, value_enum, default_value_t = Profile::Balanced)]
    profile: Profile,
    /// Compression preset (`fast` = LZ4, `normal` = Zstd-3, `hard` = Zstd-9, `ultra` = Zstd-19).
    #[arg(long, value_enum, default_value_t = Compression::Normal)]
    compression: Compression,
    /// Manual Zstd compression level override (1..=22); overrides `--compression`.
    #[arg(long)]
    zstd_level: Option<i32>,
    /// Manual FastCDC minimum chunk size in bytes.
    #[arg(long)]
    min_chunk: Option<u32>,
    /// Manual FastCDC average chunk size in bytes.
    #[arg(long)]
    avg_chunk: Option<u32>,
    /// Manual FastCDC maximum chunk size in bytes.
    #[arg(long)]
    max_chunk: Option<u32>,
    /// Manual small-file solid-block threshold in bytes (0 disables solid packing).
    #[arg(long)]
    small_file_threshold: Option<u64>,
    /// Manual shared solid-block target size in bytes.
    #[arg(long)]
    solid_block_size: Option<usize>,
    /// Manual inline payload threshold in bytes (used when `--small-file-threshold 0`).
    #[arg(long)]
    inline_threshold: Option<u64>,
    /// Worker thread count override (defaults to all logical CPU cores).
    #[arg(long)]
    workers: Option<usize>,
    /// Flush archive with `sync_all()` before atomic rename (opt-in crash durability).
    #[arg(long)]
    durable: bool,
    /// Strip filesystem timestamps for reproducible archive output.
    #[arg(long)]
    reproducible: bool,
}

impl PackTuningArgs {
    fn apply(&self, mut archiver: Archiver) -> Archiver {
        let mut chunking = ChunkingConfig::from_profile(self.profile.into());
        if let Some(v) = self.min_chunk {
            chunking.min_chunk_size = v;
        }
        if let Some(v) = self.avg_chunk {
            chunking.avg_chunk_size = v;
        }
        if let Some(v) = self.max_chunk {
            chunking.max_chunk_size = v;
        }
        if let Some(v) = self.small_file_threshold {
            chunking.small_file_threshold = v;
        }
        if let Some(v) = self.solid_block_size {
            chunking.solid_block_target_size = v;
        }
        if let Some(v) = self.inline_threshold {
            chunking.inline_threshold = v;
        }

        let level = match self.zstd_level {
            Some(lvl) => CompressionLevel::Zstd(lvl),
            None => self.compression.into(),
        };

        archiver = archiver
            .with_chunking(chunking)
            .with_compression(level)
            .with_durable(self.durable)
            .with_reproducible(self.reproducible);
        if let Some(workers) = self.workers {
            archiver = archiver.with_worker_count(workers);
        }
        archiver
    }
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Create an archive.
    #[command(alias = "c")]
    Create {
        source: PathBuf,
        archive: PathBuf,
        #[command(flatten)]
        tuning: PackTuningArgs,
    },
    /// List archive entries.
    #[command(alias = "l")]
    List { archive: PathBuf },
    /// Check archive integrity.
    #[command(alias = "v")]
    Verify { archive: PathBuf },
    /// Extract an archive.
    #[command(alias = "x")]
    Extract {
        archive: PathBuf,
        destination: PathBuf,
        #[arg(long)]
        overwrite: bool,
        /// Flush extracted single files with `sync_all()`.
        #[arg(long)]
        durable: bool,
    },
    /// Update an archive from a file or directory.
    #[command(alias = "u")]
    Update {
        archive: PathBuf,
        source: PathBuf,
        #[command(flatten)]
        tuning: PackTuningArgs,
    },
    /// Convert a legacy Pack/EAF v2 archive to the current format.
    Migrate { input: PathBuf, output: PathBuf },
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum Profile {
    Balanced,
    Dedup,
    Archive,
}

impl From<Profile> for ChunkingProfile {
    fn from(value: Profile) -> Self {
        match value {
            Profile::Balanced => Self::Balanced,
            Profile::Dedup => Self::Dedup,
            Profile::Archive => Self::Archive,
        }
    }
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum Compression {
    Fast,
    Normal,
    Hard,
    Ultra,
}

impl From<Compression> for CompressionLevel {
    fn from(value: Compression) -> Self {
        match value {
            Compression::Fast => Self::Fast,
            Compression::Normal => Self::Normal,
            Compression::Hard => Self::Hard,
            Compression::Ultra => Self::Ultra,
        }
    }
}

fn main() {
    if let Err(error) = run(Cli::parse()) {
        eprintln!("error: {error}");
        std::process::exit(1);
    }
}

fn run(cli: Cli) -> EafResult<()> {
    match cli.command {
        Command::Create {
            source,
            archive,
            tuning,
        } => {
            let items = scan_path(&source)?;
            let mut archiver = tuning
                .apply(Archiver::new(&archive))
                .with_progress(progress_callback());
            let result = archiver.archive(&items);
            eprintln!();
            result
        }
        Command::List { archive } => {
            for item in list_items(&archive)? {
                println!("{}\t{}", item.kind as u8, item.name);
            }
            Ok(())
        }
        Command::Verify { archive } => {
            Archiver::new(&archive).verify()?;
            println!("OK");
            Ok(())
        }
        Command::Extract {
            archive,
            destination,
            overwrite,
            durable,
        } => Archiver::new(&archive)
            .with_overwrite_existing(overwrite)
            .with_durable(durable)
            .extract_all(&destination),
        Command::Update {
            archive,
            source,
            tuning,
        } => {
            let items = scan_path(&source)?;
            let mut archiver = tuning
                .apply(Archiver::new(&archive))
                .with_progress(progress_callback());
            let result = archiver.update(&items);
            eprintln!();
            result
        }
        Command::Migrate { input, output } => {
            let count = eaf_migrate::migrate_legacy_archive(&input, &output)?;
            println!("migrated {count} items");
            Ok(())
        }
    }
}

fn progress_callback() -> impl Fn(&eaf_core::ProgressEvent) + Send + Sync + 'static {
    let last_update = Mutex::new(Instant::now() - Duration::from_secs(1));
    move |event| {
        let Ok(mut last_update) = last_update.lock() else {
            return;
        };
        if last_update.elapsed() < Duration::from_millis(250) && !event.is_completed {
            return;
        }
        *last_update = Instant::now();

        let percent = if event.total_bytes == 0 {
            100
        } else {
            event
                .total_bytes_processed
                .saturating_mul(100)
                .checked_div(event.total_bytes)
                .unwrap_or(100)
                .min(100)
        };
        eprint!(
            "\r{:?}: {}/{} files ({}%)",
            event.phase, event.files_completed, event.total_files, percent
        );
    }
}

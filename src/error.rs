use std::path::PathBuf;
use thiserror::Error;

/// Error types returned by EAF Core operations.
#[derive(Error, Debug)]
pub enum EafError {
    /// Error originating from metadata serialization/deserialization.
    #[error("Serialization error: {0}")]
    Serialization(#[from] postcard::Error),
    /// Error originating from OS file systems or standard IO.
    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),
    /// Compression or decompression execution failure.
    #[error("Compression error: {0}")]
    Compression(String),
    /// Path provided was invalid or cannot be resolved.
    #[error("Invalid path: {0}")]
    InvalidPath(PathBuf),
    /// Malformed archive header, footer, metadata, or invariant violation.
    #[error("Format error: {0}")]
    Format(String),
    /// Cryptographic checksum or content hash verification failure.
    #[error("Integrity error: {0}")]
    Integrity(String),
    /// A configured security or resource bound was exceeded.
    #[error("Limit exceeded: {0}")]
    LimitExceeded(String),
    /// Unsafe path, traversal, reserved name, ADS, or symlink security violation.
    #[error("Unsafe path: {0}")]
    UnsafePath(String),
    /// Operation was explicitly cancelled by the caller.
    #[error("Operation cancelled")]
    Cancelled,
    /// Other miscellaneous error strings.
    #[error("Other error: {0}")]
    Other(String),
}

/// A specialized Result type for EAF operations.
pub type EafResult<T> = std::result::Result<T, EafError>;

use thiserror::Error;

pub type Result<T, E = Error> = std::result::Result<T, E>;

#[derive(Debug, Error)]
pub enum Error {
    #[error("{path}: {source}")]
    Io {
        path: String,
        #[source]
        source: std::io::Error,
    },
    /// The input is not a well-formed instance of the format it claims to be.
    #[error("malformed binary: {0}")]
    Malformed(String),
    /// Well-formed, but outside what this version handles (other formats, architectures…).
    #[error("unsupported: {0}")]
    Unsupported(String),
    /// An address or range does not lie inside the mapped image.
    #[error("out of bounds: {0}")]
    OutOfBounds(String),
    /// Arithmetic on an address would overflow.
    #[error("address arithmetic overflow: {0}")]
    Overflow(String),
    #[error("invalid input: {0}")]
    Invalid(String),
    #[error("not found: {0}")]
    NotFound(String),
    /// A persisted file failed an integrity check.
    #[error("corrupt data: {0}")]
    Corrupt(String),
    #[error("schema violation: {0}")]
    Schema(String),
    #[error("{0}")]
    Other(String),
}

impl Error {
    pub fn io(path: impl AsRef<std::path::Path>, source: std::io::Error) -> Self {
        Error::Io {
            path: path.as_ref().display().to_string(),
            source,
        }
    }
    pub fn malformed(m: impl Into<String>) -> Self {
        Error::Malformed(m.into())
    }
}

impl From<serde_json::Error> for Error {
    fn from(e: serde_json::Error) -> Self {
        Error::Invalid(e.to_string())
    }
}

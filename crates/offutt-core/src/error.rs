use thiserror::Error;

pub type Result<T> = std::result::Result<T, OffuttError>;

#[derive(Debug, Error)]
pub enum OffuttError {
    #[error("invalid release version: {0}")]
    InvalidVersion(String),

    #[error("cryptographic error: {0}")]
    Crypto(String),

    #[error("signature verification failed: {0}")]
    InvalidSignature(String),

    #[error("catalog expired at {expires_at} (current time: {now})")]
    CatalogExpired { expires_at: String, now: String },

    #[error("catalog epoch regression: candidate {candidate} < current {current}")]
    EpochRegression { current: u64, candidate: u64 },

    #[error("invalid catalog: {0}")]
    InvalidCatalog(String),

    #[error("invalid Omaha XML request: {0}")]
    InvalidOmahaXml(String),

    #[error("request payload exceeds maximum allowed size")]
    PayloadTooLarge,

    #[error("invalid payload filename: {0}")]
    InvalidFilename(String),

    #[error("storage error: {0}")]
    Storage(String),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("XML error: {0}")]
    Xml(#[from] quick_xml::Error),
}

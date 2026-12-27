use thiserror::Error;

/// Unified error type for `throne-core`.
#[derive(Debug, Error)]
pub enum CoreError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("SQLite error: {0}")]
    Sqlite(#[from] rusqlite::Error),

    #[error("Regex error: {0}")]
    Regex(#[from] regex::Error),

    #[error("URL parse error: {0}")]
    Url(#[from] url::ParseError),

    #[error("Invalid CIDR or IP address: {0}")]
    InvalidCidr(String),

    #[error("Invalid routing config: {0}")]
    InvalidRoutingConfig(String),

    #[error("Node source error: {0}")]
    NodeSource(String),

    #[error("Configuration mismatch: {0}")]
    ConfigSigMismatch(String),

    #[error("Database safety guard triggered: {0}")]
    DbGuard(String),

    #[error("Database committed (integrity OK), but post-commit verification failed: {0}")]
    DbVerificationFailed(String),

    #[error("Benchmark error: {0}")]
    Benchmark(String),

    #[error("Network error: {0}")]
    Network(String),

    #[error("Process execution error: {0}")]
    Process(String),

    #[error("Invalid argument: {0}")]
    InvalidArgument(String),

    #[error("Administrator elevation required: {0}")]
    ElevationRequired(String),

    #[error("System proxy error: {0}")]
    SystemProxy(String),

    #[error("Clash API error: {0}")]
    ClashApi(String),

    #[error("VPN state error: {0}")]
    VpnState(String),

    #[error("SSRF protection blocked request: {0}")]
    SsrfBlocked(String),
}

pub type Result<T> = std::result::Result<T, CoreError>;

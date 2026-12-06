use thiserror::Error;

/// Errors returned by Creduent cryptographic, verification, discovery, and delegation operations.
#[derive(Debug, Error)]
pub enum CreduentError {
    #[error("invalid key format: {0}")]
    InvalidKey(String),

    #[error("invalid signature format: {0}")]
    InvalidSignature(String),

    #[error("invalid document schema: {0}")]
    InvalidSchema(String),

    #[error("unsafe target URL blocked (SSRF guard): {0}")]
    SsrfBlocked(String),

    #[error("path traversal rejected: {0}")]
    PathTraversal(String),

    #[error("agent not found: {0}")]
    AgentNotFound(String),

    #[error("delegation error ({code}): {message}")]
    Delegation { code: &'static str, message: String },

    #[error("JSON serialization error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("URL parse error: {0}")]
    UrlParse(#[from] url::ParseError),

    #[cfg(feature = "http")]
    #[error("HTTP request error: {0}")]
    Http(#[from] reqwest::Error),
}

pub type Result<T> = std::result::Result<T, CreduentError>;

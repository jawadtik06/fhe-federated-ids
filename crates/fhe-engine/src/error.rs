//! Error type for the whole crate. Library code never panics: every fallible
//! step maps to one of these variants.

use thiserror::Error;

/// All failures surfaced by `fhe-engine`.
#[derive(Debug, Error)]
pub enum FheEngineError {
    #[error("key generation failed: {0}")]
    KeyGeneration(String),
    #[error("encryption failed: {0}")]
    Encryption(String),
    #[error("decryption failed: {0}")]
    Decryption(String),
    #[error("serialization failed: {0}")]
    Serialization(String),
    #[error("deserialization failed (corrupt, truncated or oversized input): {0}")]
    Deserialization(String),
    #[error("homomorphic evaluation failed: {0}")]
    Evaluation(String),
    #[error("no branch ciphertexts were supplied")]
    EmptyBatch,
    #[error("too many branches: {got} supplied, maximum is {max} (u16 accumulator limit)")]
    TooManyBranches { got: usize, max: usize },
    #[error("invalid threshold configuration: {0}")]
    InvalidConfig(String),
}

/// Crate-wide result alias.
pub type Result<T> = std::result::Result<T, FheEngineError>;

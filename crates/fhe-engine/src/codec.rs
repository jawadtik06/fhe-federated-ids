//! `bincode` wire encoding with explicit size limits on decode, so a hostile peer
//! cannot make us allocate unbounded memory from a forged length prefix.

use bincode::Options;
use serde::{de::DeserializeOwned, Serialize};

use crate::error::{FheEngineError, Result};

/// Suggested decode limits (bytes). Tune to your parameter set.
pub const LIMIT_CIPHERTEXT: u64 = 64 * 1024 * 1024;
pub const LIMIT_PUBLIC_KEY: u64 = 1024 * 1024 * 1024;
pub const LIMIT_SERVER_KEY: u64 = 8 * 1024 * 1024 * 1024;

/// Serializes any serde value to bytes.
pub fn to_bytes<T: Serialize>(value: &T) -> Result<Vec<u8>> {
    bincode::DefaultOptions::new()
        .serialize(value)
        .map_err(|e| FheEngineError::Serialization(e.to_string()))
}

/// Deserializes bytes, refusing anything that would decode to more than `limit` bytes.
pub fn from_bytes<T: DeserializeOwned>(bytes: &[u8], limit: u64) -> Result<T> {
    bincode::DefaultOptions::new()
        .with_limit(limit)
        .deserialize(bytes)
        .map_err(|e| FheEngineError::Deserialization(e.to_string()))
}

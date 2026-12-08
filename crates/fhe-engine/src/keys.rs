//! Key generation and encryption/decryption entry points.
//!
//! Roles:
//! * Branches  -> `CompactPublicKey` only (encrypt).
//! * Aggregator -> `ServerKey` only (evaluate; cannot decrypt).
//! * Analyst   -> `ClientKey` (decrypt; never leaves the analyst).
//!
//! We use `CompactPublicKey` as the "PublicKey": the classic TFHE `PublicKey`
//! is hundreds of MB, the compact one is a few KB-MB and encrypts into compact
//! lists that are far smaller on the wire.

use std::panic::{catch_unwind, AssertUnwindSafe};

use tfhe::prelude::*;
use tfhe::{
    set_server_key, unset_server_key, ClientKey, CompactCiphertextList, CompactPublicKey,
    ConfigBuilder, FheBool, FheUint16, ServerKey,
};

use crate::error::{FheEngineError, Result};
use crate::types::{
    CompactFeatureUpload, EncryptedAlert, EncryptedFeatureVector, PlainFeatureVector,
    FEATURE_COUNT,
};

/// The three key types produced by one generation ceremony.
pub struct KeyBundle {
    pub client_key: ClientKey,
    pub public_key: CompactPublicKey,
    pub server_key: ServerKey,
}

/// Generates the key triple with TFHE-rs default (128-bit secure) parameters.
///
/// Every party must use the same parameter set; the default `ConfigBuilder` is
/// used everywhere in this crate. `generate_keys` is wrapped in `catch_unwind`
/// so an internal failure (e.g. OOM-adjacent assertion) becomes an error.
pub fn generate_keys() -> Result<KeyBundle> {
    let (client_key, server_key) = catch_unwind(AssertUnwindSafe(|| {
        tfhe::generate_keys(ConfigBuilder::default().build())
    }))
    .map_err(|_| FheEngineError::KeyGeneration("TFHE-rs key generation panicked".into()))?;

    let public_key = catch_unwind(AssertUnwindSafe(|| CompactPublicKey::new(&client_key)))
        .map_err(|_| FheEngineError::KeyGeneration("compact public key derivation panicked".into()))?;

    Ok(KeyBundle { client_key, public_key, server_key })
}

/// BRANCH SIDE: encrypts a feature vector with the public key only.
/// Each `u8` is widened to `u16` (see crate docs) and packed in one compact list.
pub fn encrypt_features(
    public_key: &CompactPublicKey,
    features: &PlainFeatureVector,
) -> Result<CompactFeatureUpload> {
    let mut builder = CompactCiphertextList::builder(public_key);
    for v in features.as_array() {
        builder.push(u16::from(v));
    }
    Ok(CompactFeatureUpload { list: builder.build() })
}

/// RAII guard: installs the server key on the *current thread* and removes it on drop.
pub(crate) struct ServerKeyGuard;

impl ServerKeyGuard {
    pub(crate) fn install(server_key: &ServerKey) -> Self {
        set_server_key(server_key.clone());
        ServerKeyGuard
    }
}

impl Drop for ServerKeyGuard {
    fn drop(&mut self) {
        unset_server_key();
    }
}

impl CompactFeatureUpload {
    /// AGGREGATOR SIDE: expands the compact list into five `FheUint16`.
    /// Expansion performs key-switching, hence needs the `ServerKey` (set on this thread).
    pub fn expand(&self, server_key: &ServerKey) -> Result<EncryptedFeatureVector> {
        let _guard = ServerKeyGuard::install(server_key);
        let expander = self
            .list
            .expand()
            .map_err(|e| FheEngineError::Evaluation(format!("compact list expansion: {e}")))?;

        let mut out = Vec::with_capacity(FEATURE_COUNT);
        for i in 0..FEATURE_COUNT {
            let ct = expander
                .get::<FheUint16>(i)
                .map_err(|e| FheEngineError::Evaluation(format!("element {i}: {e}")))?
                .ok_or_else(|| FheEngineError::Evaluation(format!("element {i} missing in upload")))?;
            out.push(ct);
        }
        let cts: [FheUint16; FEATURE_COUNT] = out
            .try_into()
            .map_err(|_| FheEngineError::Evaluation("upload does not hold exactly 5 values".into()))?;
        Ok(EncryptedFeatureVector { cts })
    }
}

/// ANALYST SIDE: decrypts the global alert.
pub fn decrypt_alert(client_key: &ClientKey, alert: &EncryptedAlert) -> Result<bool> {
    let b: bool = FheBool::decrypt(&alert.0, client_key);
    Ok(b)
}

/// ANALYST SIDE (debug/audit): decrypts an aggregated vector.
pub fn decrypt_vector(
    client_key: &ClientKey,
    v: &EncryptedFeatureVector,
) -> Result<[u16; FEATURE_COUNT]> {
    let vals: Vec<u16> = v.cts.iter().map(|c| c.decrypt(client_key)).collect();
    vals.try_into()
        .map_err(|_| FheEngineError::Decryption("unexpected vector length".into()))
}

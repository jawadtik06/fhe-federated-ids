//! # fhe-engine
//!
//! FHE core of a privacy-preserving federated IDS, built on TFHE-rs (`tfhe` 1.x).
//!
//! ## Trust model
//! | Party       | Holds              | Can                                   |
//! |-------------|--------------------|---------------------------------------|
//! | Branch      | `CompactPublicKey` | encrypt its own telemetry             |
//! | Aggregator  | `ServerKey`        | add / compare / score; cannot decrypt |
//! | Analyst     | `ClientKey`        | decrypt the final alert (and audits)  |
//!
//! ## Why `FheUint16` and not `FheUint8`
//! TFHE integer arithmetic is modular: `FheUint8` wraps at 256 and you cannot
//! observe it. With 3 branches of 90 SYNs, an 8-bit sum is `270 mod 256 = 14`,
//! which would silently erase the exact attack we want to detect. Each `u8` is
//! therefore widened to `u16` *before* encryption; up to [`MAX_BRANCHES`] = 257
//! branches fit (`257*255 = u16::MAX`). [`ThresholdConfig::validate`] also
//! bounds the weighted score so it cannot wrap either.
//!
//! ## Why compact public key + compact lists
//! The classic TFHE `PublicKey` is huge. `CompactPublicKey` is small and
//! encrypts into `CompactCiphertextList`s (small on the wire). The aggregator
//! expands them (needs `ServerKey`, thread-local; handled by RAII guards).
//!
//! ## Wire formats
//! `bincode` 1.x via serde. Decoding always takes a size limit
//! (see [`codec`]) to bound allocations from untrusted peers. Authenticate and
//! integrity-protect transports (mTLS on gRPC); FHE ciphertexts are malleable.
//!
//! ## Noise / correctness
//! Adds, scalar multiplications and comparisons are all within TFHE-rs's
//! guaranteed-correct parameters (failure probability ~2^-128 per PBS).

pub mod codec;
pub mod error;
pub mod keys;
pub mod ops;
pub mod types;

pub use codec::{from_bytes, to_bytes, LIMIT_CIPHERTEXT, LIMIT_PUBLIC_KEY, LIMIT_SERVER_KEY};
pub use error::{FheEngineError, Result};
pub use keys::{decrypt_alert, decrypt_vector, encrypt_features, generate_keys, KeyBundle};
pub use ops::{aggregate, aggregate_and_evaluate, aggregate_parallel, evaluate_threat};
pub use types::{
    CompactFeatureUpload, EncryptedAlert, EncryptedFeatureVector, PlainFeatureVector,
    ThresholdConfig, FEATURE_COUNT, MAX_BRANCHES,
};

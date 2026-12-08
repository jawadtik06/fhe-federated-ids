//! Plaintext and ciphertext data structures.

use serde::{Deserialize, Serialize};
use tfhe::{CompactCiphertextList, FheBool, FheUint16};

use crate::error::{FheEngineError, Result};

/// Number of metrics in a feature vector.
pub const FEATURE_COUNT: usize = 5;

/// Maximum number of branches that can be summed without `u16` overflow:
/// `257 * 255 = 65_535 = u16::MAX`.
pub const MAX_BRANCHES: usize = 257;

/// Quantized network-security telemetry from ONE branch for ONE time window.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlainFeatureVector {
    pub failed_logins: u8,
    pub syn_count: u8,
    pub unique_dst_ports: u8,
    pub avg_payload_bytes: u8,
    pub dns_query_rate: u8,
}

impl PlainFeatureVector {
    pub const fn new(
        failed_logins: u8,
        syn_count: u8,
        unique_dst_ports: u8,
        avg_payload_bytes: u8,
        dns_query_rate: u8,
    ) -> Self {
        Self { failed_logins, syn_count, unique_dst_ports, avg_payload_bytes, dns_query_rate }
    }

    /// Canonical ordering used everywhere (encryption, thresholds, weights).
    pub const fn as_array(&self) -> [u8; FEATURE_COUNT] {
        [
            self.failed_logins,
            self.syn_count,
            self.unique_dst_ports,
            self.avg_payload_bytes,
            self.dns_query_rate,
        ]
    }
}

/// What a branch transmits: a *compact* ciphertext list produced with the
/// `CompactPublicKey`. It is small on the wire and needs no key material other
/// than the public key to create. The aggregator expands it (see
/// [`CompactFeatureUpload::expand`]) into ready-to-compute ciphertexts.
#[derive(Clone, Serialize, Deserialize)]
pub struct CompactFeatureUpload {
    pub(crate) list: CompactCiphertextList,
}

/// Five computation-ready `FheUint16` ciphertexts (one per metric).
///
/// Values are *widened* from `u8` to `u16` before encryption so that summing up
/// to [`MAX_BRANCHES`] branches cannot wrap modulo 2^8 (TFHE integer arithmetic
/// is modular, and overflow is invisible under encryption).
#[derive(Clone, Serialize, Deserialize)]
pub struct EncryptedFeatureVector {
    pub cts: [FheUint16; FEATURE_COUNT],
}

/// Encrypted global alert bit. Only the holder of the `ClientKey` can read it.
#[derive(Clone, Serialize, Deserialize)]
pub struct EncryptedAlert(pub FheBool);

/// Plaintext (public) detection policy, applied to the *aggregated* vector:
///
/// `alert = OR_i (sum_i > feature_thresholds[i])  OR  (sum_i w_i * sum_i > score_threshold)`
///
/// The policy is not secret; only the telemetry is.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ThresholdConfig {
    pub feature_thresholds: [u16; FEATURE_COUNT],
    pub weights: [u16; FEATURE_COUNT],
    pub score_threshold: u16,
}

impl Default for ThresholdConfig {
    /// Order: failed_logins, syn_count, unique_dst_ports, avg_payload_bytes, dns_query_rate.
    fn default() -> Self {
        Self {
            feature_thresholds: [50, 250, 300, 600, 500],
            weights: [10, 1, 2, 0, 1],
            score_threshold: 1000,
        }
    }
}

impl ThresholdConfig {
    /// Verifies that the weighted score cannot overflow `u16` for `num_branches`
    /// branches (worst case: every metric at 255 in every branch). Overflow
    /// would silently wrap under encryption and could HIDE an attack.
    pub fn validate(&self, num_branches: usize) -> Result<()> {
        if num_branches == 0 {
            return Err(FheEngineError::EmptyBatch);
        }
        if num_branches > MAX_BRANCHES {
            return Err(FheEngineError::TooManyBranches { got: num_branches, max: MAX_BRANCHES });
        }
        let n = u32::try_from(num_branches)
            .map_err(|e| FheEngineError::InvalidConfig(e.to_string()))?;
        let max_input = 255u32 * n;
        let max_score: u32 = self.weights.iter().map(|w| u32::from(*w) * max_input).sum();
        if max_score > u32::from(u16::MAX) {
            return Err(FheEngineError::InvalidConfig(format!(
                "worst-case weighted score {max_score} overflows u16 for {num_branches} branches; reduce weights"
            )));
        }
        Ok(())
    }
}

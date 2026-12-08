//! Homomorphic aggregation and threat scoring (AGGREGATOR SIDE).
//!
//! # `set_server_key` is thread-local
//! TFHE-rs stores the `ServerKey` in a thread-local. Every public function here
//! installs it on the calling thread through an RAII guard (and removes it on
//! return). For rayon, worker threads do NOT inherit it: [`aggregate_parallel`]
//! uses `rayon::broadcast` to install a clone on every worker of the global pool
//! before the parallel section, and removes it afterwards. If you write your own
//! `par_iter`, do the same (or `map_init(|| set_server_key(k.clone()), ..)`).
//! Calling it from *inside* a custom rayon pool will broadcast to the global pool
//! only; use `pool.install` + `pool.broadcast` in that case.

use rayon::prelude::*;
use tfhe::prelude::*;
use tfhe::{set_server_key, unset_server_key, FheBool, FheUint16, ServerKey};

use crate::error::{FheEngineError, Result};
use crate::keys::ServerKeyGuard;
use crate::types::{
    EncryptedAlert, EncryptedFeatureVector, ThresholdConfig, FEATURE_COUNT, MAX_BRANCHES,
};

fn check_count(n: usize) -> Result<()> {
    if n == 0 {
        return Err(FheEngineError::EmptyBatch);
    }
    if n > MAX_BRANCHES {
        return Err(FheEngineError::TooManyBranches { got: n, max: MAX_BRANCHES });
    }
    Ok(())
}

fn to_array(cols: Vec<FheUint16>) -> Result<EncryptedFeatureVector> {
    let cts: [FheUint16; FEATURE_COUNT] = cols
        .try_into()
        .map_err(|_| FheEngineError::Evaluation("aggregate has wrong column count".into()))?;
    Ok(EncryptedFeatureVector { cts })
}

/// Sum of one metric across branches. Requires the server key on this thread.
fn column_sum(branches: &[EncryptedFeatureVector], i: usize) -> Result<FheUint16> {
    let mut it = branches.iter().filter_map(|b| b.cts.get(i));
    let mut acc = it.next().ok_or(FheEngineError::EmptyBatch)?.clone();
    for ct in it {
        acc += ct;
    }
    Ok(acc)
}

fn aggregate_inner(branches: &[EncryptedFeatureVector]) -> Result<EncryptedFeatureVector> {
    let cols: Result<Vec<_>> = (0..FEATURE_COUNT).map(|i| column_sum(branches, i)).collect();
    to_array(cols?)
}

fn evaluate_inner(agg: &EncryptedFeatureVector, cfg: &ThresholdConfig) -> Result<EncryptedAlert> {
    // Rule 1: any single aggregated metric above its own threshold.
    let mut flags = agg
        .cts
        .iter()
        .zip(cfg.feature_thresholds.iter())
        .map(|(ct, t)| ct.gt(*t));
    let first: FheBool = flags
        .next()
        .ok_or_else(|| FheEngineError::Evaluation("empty feature vector".into()))?;
    let any_feature = flags.fold(first, |a, b| a | b);

    // Rule 2: plaintext-weighted sum (ciphertext * clear scalar is cheap) above score threshold.
    let mut terms = agg.cts.iter().zip(cfg.weights.iter()).map(|(ct, w)| ct * *w);
    let first_term = terms
        .next()
        .ok_or_else(|| FheEngineError::Evaluation("empty feature vector".into()))?;
    let score = terms.fold(first_term, |a, b| a + b);
    let score_hit = score.gt(cfg.score_threshold);

    Ok(EncryptedAlert(any_feature | score_hit))
}

/// Element-wise homomorphic sum of all branch vectors (single-threaded wrt. our code).
pub fn aggregate(
    server_key: &ServerKey,
    branches: &[EncryptedFeatureVector],
) -> Result<EncryptedFeatureVector> {
    check_count(branches.len())?;
    let _guard = ServerKeyGuard::install(server_key);
    aggregate_inner(branches)
}

/// Same result as [`aggregate`], but the five metric columns are summed in parallel.
/// Installs the server key on every rayon worker (see module docs).
pub fn aggregate_parallel(
    server_key: &ServerKey,
    branches: &[EncryptedFeatureVector],
) -> Result<EncryptedFeatureVector> {
    check_count(branches.len())?;
    rayon::broadcast(|_| set_server_key(server_key.clone()));
    let cols: Result<Vec<FheUint16>> = (0..FEATURE_COUNT)
        .into_par_iter()
        .map(|i| column_sum(branches, i))
        .collect();
    rayon::broadcast(|_| unset_server_key());
    to_array(cols?)
}

/// Evaluates the threat rule on an aggregated vector; returns an encrypted alert.
/// `num_branches` is used to prove the weighted score cannot overflow `u16`.
pub fn evaluate_threat(
    server_key: &ServerKey,
    aggregated: &EncryptedFeatureVector,
    config: &ThresholdConfig,
    num_branches: usize,
) -> Result<EncryptedAlert> {
    config.validate(num_branches)?;
    let _guard = ServerKeyGuard::install(server_key);
    evaluate_inner(aggregated, config)
}

/// Aggregate + evaluate under a single server-key installation.
/// No intermediate value is ever decrypted.
pub fn aggregate_and_evaluate(
    server_key: &ServerKey,
    branches: &[EncryptedFeatureVector],
    config: &ThresholdConfig,
) -> Result<EncryptedAlert> {
    check_count(branches.len())?;
    config.validate(branches.len())?;
    let _guard = ServerKeyGuard::install(server_key);
    let agg = aggregate_inner(branches)?;
    evaluate_inner(&agg, config)
}

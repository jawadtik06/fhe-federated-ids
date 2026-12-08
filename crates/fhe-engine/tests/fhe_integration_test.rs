//! End-to-end tests. Run with `--release` (FHE in debug builds takes forever):
//! cargo test --release --test fhe_integration_test -- --nocapture --test-threads=1

use std::error::Error;
use std::sync::OnceLock;
use std::time::Instant;

use fhe_engine::*;
use tfhe::{ClientKey, CompactPublicKey, ServerKey};

type TestResult = std::result::Result<(), Box<dyn Error>>;

/// Keys as each party would hold them after a network round-trip.
struct Fixture {
    client_key: ClientKey,         // analyst only
    public_key: CompactPublicKey,  // branches (deserialized copy)
    server_key: ServerKey,         // aggregator (deserialized copy)
}

fn fixture() -> &'static Fixture {
    static F: OnceLock<Fixture> = OnceLock::new();
    F.get_or_init(|| {
        let t = Instant::now();
        let bundle = generate_keys().expect("keygen");
        println!("[time] keygen:                     {:?}", t.elapsed());

        let t = Instant::now();
        let pk_bytes = to_bytes(&bundle.public_key).expect("ser pk");
        let sk_bytes = to_bytes(&bundle.server_key).expect("ser sk");
        println!(
            "[size] public key {:.2} MiB, server key {:.2} MiB",
            pk_bytes.len() as f64 / 1_048_576.0,
            sk_bytes.len() as f64 / 1_048_576.0
        );
        let public_key: CompactPublicKey = from_bytes(&pk_bytes, LIMIT_PUBLIC_KEY).expect("de pk");
        let server_key: ServerKey = from_bytes(&sk_bytes, LIMIT_SERVER_KEY).expect("de sk");
        println!("[time] key ser/de round-trip:      {:?}", t.elapsed());

        Fixture { client_key: bundle.client_key, public_key, server_key }
    })
}

/// Branch -> network -> aggregator: returns computation-ready ciphertexts.
fn ship_branch(f: &Fixture, v: &PlainFeatureVector) -> std::result::Result<EncryptedFeatureVector, Box<dyn Error>> {
    let t = Instant::now();
    let upload = encrypt_features(&f.public_key, v)?;
    let wire = to_bytes(&upload)?;
    println!("[time] encrypt (1 branch):         {:?}  ({} bytes on wire)", t.elapsed(), wire.len());

    let upload: CompactFeatureUpload = from_bytes(&wire, LIMIT_CIPHERTEXT)?;
    let t = Instant::now();
    let enc = upload.expand(&f.server_key)?;
    println!("[time] expand (1 branch):          {:?}", t.elapsed());

    // Also prove the expanded form survives the wire.
    let wire2 = to_bytes(&enc)?;
    let enc: EncryptedFeatureVector = from_bytes(&wire2, LIMIT_CIPHERTEXT)?;
    Ok(enc)
}

fn run(name: &str, branches: &[PlainFeatureVector], expected_sums: [u16; 5], expected_alert: bool) -> TestResult {
    println!("\n=== {name} ===");
    let f = fixture();
    let cfg = ThresholdConfig::default();

    let enc: Vec<_> = branches.iter().map(|b| ship_branch(f, b)).collect::<std::result::Result<_, _>>()?;

    // Audit-only: decrypt the aggregate to verify no u8/u16 wrap-around occurred.
    let agg = aggregate(&f.server_key, &enc)?;
    assert_eq!(decrypt_vector(&f.client_key, &agg)?, expected_sums, "aggregated sums");

    let t = Instant::now();
    let alert = aggregate_and_evaluate(&f.server_key, &enc, &cfg)?;
    println!("[time] aggregate + evaluate:       {:?}", t.elapsed());

    let alert_bytes = to_bytes(&alert)?;
    let alert: EncryptedAlert = from_bytes(&alert_bytes, LIMIT_CIPHERTEXT)?;

    let t = Instant::now();
    let decrypted = decrypt_alert(&f.client_key, &alert)?;
    println!("[time] decrypt alert:              {:?}", t.elapsed());
    println!("[result] alert = {decrypted}");

    assert_eq!(decrypted, expected_alert);
    Ok(())
}

#[test]
fn benign_scenario_no_alert() -> TestResult {
    let b = [
        PlainFeatureVector::new(1, 10, 5, 100, 8),
        PlainFeatureVector::new(0, 12, 4, 110, 7),
        PlainFeatureVector::new(2, 8, 6, 90, 9),
    ];
    // sums: [3, 30, 15, 300, 24]; weighted score = 30+30+30+0+24 = 114
    run("benign", &b, [3, 30, 15, 300, 24], false)
}

#[test]
fn distributed_attack_triggers_alert() -> TestResult {
    // Each branch: 90 SYNs (< 250, looks normal locally). Sum = 270 > 250.
    // (An FheUint8 pipeline would have wrapped 270 to 14 and missed it.)
    let b = [
        PlainFeatureVector::new(2, 90, 10, 120, 10),
        PlainFeatureVector::new(1, 90, 12, 118, 11),
        PlainFeatureVector::new(3, 90, 8, 122, 9),
    ];
    run("distributed attack", &b, [6, 270, 30, 360, 30], true)
}

#[test]
fn parallel_aggregation_matches_sequential() -> TestResult {
    println!("\n=== parallel vs sequential aggregation ===");
    let f = fixture();
    let b = [
        PlainFeatureVector::new(2, 90, 10, 120, 10),
        PlainFeatureVector::new(1, 90, 12, 118, 11),
        PlainFeatureVector::new(3, 90, 8, 122, 9),
    ];
    let enc: Vec<_> = b.iter().map(|v| ship_branch(f, v)).collect::<std::result::Result<_, _>>()?;

    let t = Instant::now();
    let par = aggregate_parallel(&f.server_key, &enc)?;
    println!("[time] aggregate_parallel:         {:?}", t.elapsed());
    let seq = aggregate(&f.server_key, &enc)?;

    assert_eq!(decrypt_vector(&f.client_key, &par)?, decrypt_vector(&f.client_key, &seq)?);
    Ok(())
}

#[test]
fn error_paths_do_not_panic() -> TestResult {
    let f = fixture();
    assert!(matches!(aggregate(&f.server_key, &[]), Err(FheEngineError::EmptyBatch)));

    let garbage = [0u8; 16];
    let r: Result<EncryptedAlert> = from_bytes(&garbage, LIMIT_CIPHERTEXT);
    assert!(matches!(r, Err(FheEngineError::Deserialization(_))));

    let bad = ThresholdConfig { weights: [1000; 5], ..ThresholdConfig::default() };
    assert!(matches!(bad.validate(3), Err(FheEngineError::InvalidConfig(_))));
    Ok(())
}

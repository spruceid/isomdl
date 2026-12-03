//! Known-answer tests for ML-DSA, from two published sources. See `test/ml_dsa/README.md`.
//!
//! - The NIST ACVP sample vectors for FIPS 204 key generation, signature generation and
//!   signature verification. They test the `ml-dsa` crate, and that the wrappers of this
//!   module are the pure ML-DSA of the external interface with an empty context.
//! - The COSE examples of RFC 9964. They test the encoding around the signature: the AKP
//!   `COSE_Key`, the algorithm identifiers and the `COSE_Sign1`.

use coset::{iana, sig_structure_data, CoseSign1, SignatureContext};
use ml_dsa::{EncodedSignature, EncodedVerifyingKey, ExpandedSigningKey, ExpandedSigningKeyBytes};
use serde_json::Value;
use sha2::{Digest, Sha256};
use signature::{SignatureEncoding, Signer, Verifier};

use super::{MlDsa44, MlDsa65, MlDsa87, ParameterSet, Signature, SigningKey, VerifyingKey};
use crate::cbor;
use crate::cose::{MaybeTagged, PublicKey, SignatureAlgorithm};
use crate::definitions::device_key::cose_key::CoseKey;

const KEYGEN: &str = include_str!("../../../test/ml_dsa/acvp/keygen.json");
const SIGGEN: &str = include_str!("../../../test/ml_dsa/acvp/siggen.json");
const SIGVER: &str = include_str!("../../../test/ml_dsa/acvp/sigver.json");
const RFC_9964: &str = include_str!("../../../test/ml_dsa/rfc9964.json");

fn bytes(test: &Value, field: &str) -> Vec<u8> {
    let hex = test[field]
        .as_str()
        .unwrap_or_else(|| panic!("no {field} in tcId {}", test["tcId"]));
    hex::decode(hex).unwrap()
}

/// Run `run` on every test group of an ACVP file, with the parameter set of the group.
/// Returns the number of test cases, so that a test cannot pass on an empty file.
fn for_each_group(file: &str, run: impl Fn(&str, &Value)) -> usize {
    let file: Value = serde_json::from_str(file).unwrap();
    let groups = file["testGroups"].as_array().unwrap();
    groups
        .iter()
        .map(|group| {
            run(group["parameterSet"].as_str().unwrap(), group);
            group["tests"].as_array().unwrap().len()
        })
        .sum()
}

/// Call a function that is generic over the parameter set with the one that `$name` names.
macro_rules! with_parameter_set {
    ($name:expr, $function:ident($($argument:expr),*)) => {
        match $name {
            "ML-DSA-44" => $function::<MlDsa44>($($argument),*),
            "ML-DSA-65" => $function::<MlDsa65>($($argument),*),
            "ML-DSA-87" => $function::<MlDsa87>($($argument),*),
            other => panic!("unknown parameter set {other}"),
        }
    };
}

fn tests(group: &Value) -> &Vec<Value> {
    group["tests"].as_array().unwrap()
}

/// FIPS 204 `ML-DSA.KeyGen_internal`: the seed ξ gives the public and the private key.
fn key_generation<P: ParameterSet>(group: &Value) {
    for test in tests(group) {
        let seed: [u8; 32] = bytes(test, "seed").try_into().unwrap();

        let key = SigningKey::<P>::from_seed(&seed);
        assert_eq!(
            key.verifying_key().to_bytes(),
            bytes(test, "pk"),
            "pk of tcId {}",
            test["tcId"]
        );

        #[allow(deprecated)]
        let expanded = ml_dsa::SigningKey::<P>::from_seed(&seed.into())
            .expanded_key()
            .to_expanded();
        assert_eq!(
            expanded.as_slice(),
            bytes(test, "sk"),
            "sk of tcId {}",
            test["tcId"]
        );
    }
}

#[test]
fn acvp_key_generation() {
    let count = for_each_group(KEYGEN, |parameter_set, group| {
        with_parameter_set!(parameter_set, key_generation(group))
    });
    assert_eq!(count, 9);
}

/// FIPS 204 `ML-DSA.Sign`, external interface, pure. A deterministic group signs with
/// `rnd` = 32 zero bytes; a hedged one gives its `rnd`.
fn signature_generation<P: ParameterSet>(group: &Value) {
    let deterministic = group["deterministic"].as_bool().unwrap();

    for test in tests(group) {
        let id = &test["tcId"];
        let (message, context) = (bytes(test, "message"), bytes(test, "context"));
        let expected = bytes(test, "signature");

        // ACVP gives the expanded private key, not the seed.
        let sk = ExpandedSigningKeyBytes::<P>::try_from(bytes(test, "sk").as_slice()).unwrap();
        #[allow(deprecated)]
        let sk = ExpandedSigningKey::<P>::from_expanded(&sk);

        let signature = if deterministic {
            sk.sign_deterministic(&message, &context).unwrap()
        } else {
            // M' of FIPS 204 Algorithm 2, to give `rnd` to `ML-DSA.Sign_internal`.
            let rnd: [u8; 32] = bytes(test, "rnd").try_into().unwrap();
            let prefix = [0, u8::try_from(context.len()).unwrap()];
            sk.sign_internal(&[&prefix, &context, &message], &rnd.into())
        };
        assert_eq!(signature.encode().as_slice(), expected, "tcId {id}");

        let pk = EncodedVerifyingKey::<P>::try_from(bytes(test, "pk").as_slice()).unwrap();
        assert!(
            ml_dsa::VerifyingKey::<P>::decode(&pk)
                .verify_with_context(&message, &context, &signature),
            "tcId {id}"
        );

        // The verifier of this module is the one of an empty context, and only that one.
        let verifies = VerifyingKey::<P>::from_bytes(&bytes(test, "pk"))
            .unwrap()
            .verify(&message, &Signature::try_from(expected.as_slice()).unwrap())
            .is_ok();
        assert_eq!(verifies, context.is_empty(), "tcId {id}");
    }
}

#[test]
fn acvp_signature_generation() {
    let count = for_each_group(SIGGEN, |parameter_set, group| {
        with_parameter_set!(parameter_set, signature_generation(group))
    });
    assert_eq!(count, 18);
}

/// FIPS 204 `ML-DSA.Verify`, external interface, pure: valid signatures, and ones with a
/// modified message, commitment, `z` or hint.
fn signature_verification<P: ParameterSet>(group: &Value) {
    for test in tests(group) {
        let id = &test["tcId"];
        let (message, context) = (bytes(test, "message"), bytes(test, "context"));
        let signature = bytes(test, "signature");
        let expected = test["testPassed"].as_bool().unwrap();

        let pk = EncodedVerifyingKey::<P>::try_from(bytes(test, "pk").as_slice()).unwrap();
        let pk = ml_dsa::VerifyingKey::<P>::decode(&pk);
        // A signature that does not decode is a signature that does not verify.
        let verifies = EncodedSignature::<P>::try_from(signature.as_slice())
            .ok()
            .and_then(|signature| ml_dsa::Signature::<P>::decode(&signature))
            .is_some_and(|signature| pk.verify_with_context(&message, &context, &signature));
        assert_eq!(verifies, expected, "tcId {id}: {}", test["reason"]);

        if context.is_empty() {
            let verifies = Signature::<P>::try_from(signature.as_slice())
                .and_then(|signature| {
                    VerifyingKey::<P>::from_bytes(&bytes(test, "pk"))?.verify(&message, &signature)
                })
                .is_ok();
            assert_eq!(verifies, expected, "tcId {id}: {}", test["reason"]);
        }
    }
}

#[test]
fn acvp_signature_verification() {
    let count = for_each_group(SIGVER, |parameter_set, group| {
        with_parameter_set!(parameter_set, signature_verification(group))
    });
    assert_eq!(count, 18);
}

/// An example of RFC 9964 Appendix A.2: the all-zeros seed, its `COSE_Key` and a
/// `COSE_Sign1` that it signs.
fn rfc_9964_example<P: ParameterSet>(example: &Value) {
    let seed: [u8; 32] = bytes(example, "priv").try_into().unwrap();
    let key = SigningKey::<P>::from_seed(&seed);
    let public_key = bytes(example, "raw_public_key");
    assert_eq!(key.verifying_key().to_bytes(), public_key);

    // The COSE_Key: an AKP key with the algorithm and the public key. `priv` is the seed.
    let encoded_key = bytes(example, "key");
    let cose_key: CoseKey = cbor::from_slice(&encoded_key).unwrap();
    let CoseKey::AKP {
        alg,
        public_key: akp_public_key,
    } = &cose_key
    else {
        panic!("expected an AKP key")
    };
    assert_eq!(iana::Algorithm::from(*alg), P::ALGORITHM);
    assert_eq!(akp_public_key, &public_key);
    let key_map: Vec<(ciborium::Value, ciborium::Value)> =
        cbor::from_slice::<ciborium::Value>(&encoded_key)
            .unwrap()
            .into_map()
            .unwrap();
    let parameter = |label: i64| {
        let (_, value) = key_map
            .iter()
            .find(|(key, _)| key == &label.into())
            .unwrap();
        value.as_bytes().unwrap().clone()
    };
    assert_eq!(parameter(-2), seed);

    // The `kid` is the thumbprint of RFC 9679: this crate writes the public AKP key as
    // the deterministic encoding of its `kty`, `alg` and `pub`, which is what is hashed.
    let thumbprint = Sha256::digest(cbor::to_vec(&cose_key).unwrap()).to_vec();
    assert_eq!(parameter(2), thumbprint);

    // The COSE_Sign1.
    let cose_sign1: MaybeTagged<CoseSign1> = cbor::from_slice(&bytes(example, "sign1")).unwrap();
    assert!(cose_sign1.is_tagged());
    assert_eq!(
        cose_sign1.protected.header.alg,
        Some(coset::Algorithm::Assigned(P::ALGORITHM))
    );
    assert_eq!(cose_sign1.protected.header.key_id, thumbprint);
    assert_eq!(cose_sign1.signature, bytes(example, "raw_signature"));

    let to_be_signed = sig_structure_data(
        SignatureContext::CoseSign1,
        cose_sign1.protected.clone(),
        None,
        &[],
        cose_sign1.payload.as_ref().unwrap(),
    );
    assert_eq!(to_be_signed, bytes(example, "raw_to_be_signed"));

    let verifying_key = PublicKey::from_cose_key(&cose_key).unwrap();
    assert!(verifying_key
        .verify_cose_sign1(&cose_sign1, None, None)
        .is_success());

    let mut tampered = cose_sign1.clone();
    tampered.inner.payload.as_mut().unwrap()[0] ^= 1;
    assert!(!verifying_key
        .verify_cose_sign1(&tampered, None, None)
        .is_success());

    // The RFC does not say so, but its examples are deterministic signatures: signing
    // again gives the same bytes.
    assert_eq!(key.algorithm(), P::ALGORITHM);
    let signature: Signature<P> = key.sign(&to_be_signed);
    assert_eq!(signature.to_vec(), cose_sign1.signature);
}

#[test]
fn rfc_9964_cose_examples() {
    let file: Value = serde_json::from_str(RFC_9964).unwrap();
    let examples = file["examples"].as_array().unwrap();
    assert_eq!(examples.len(), 3);
    for example in examples {
        with_parameter_set!(
            example["parameterSet"].as_str().unwrap(),
            rfc_9964_example(example)
        );
    }
}

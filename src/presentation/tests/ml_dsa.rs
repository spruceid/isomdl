//! An mdoc whose issuer, device and reader all sign with ML-DSA, through the public flow.
//!
//! ISO/IEC 18013-5 does not define ML-DSA, so there is no external fixture to check
//! against: these tests show that what this crate issues and presents, it also verifies,
//! and that it refuses what it should.

use std::collections::BTreeSet;

use signature::{SignatureEncoding, Signer};

use crate::cose::ml_dsa::{MlDsa44, MlDsa65, MlDsa87, ParameterSet, Signature, SigningKey};
use crate::cose::SignatureAlgorithm;
use crate::definitions::device_key::cose_key::{AKPAlgorithm, CoseKey};
use crate::definitions::device_request::{DeviceRequest, ItemsRequest};
use crate::definitions::helpers::{NonEmptyMap, NonEmptyVec};
use crate::definitions::session::Handover;
use crate::definitions::x509::{
    revocation::RevocationFetcher,
    test::{MlDsaTestPki, TestPki},
    trust_anchor::{TrustAnchorRegistry, TrustPurpose},
    validation::{AnyDocType, MdocProfile, ValidationOptions},
    X5Chain,
};
use crate::definitions::{DeviceKeyInfo, DeviceResponse, ValidityInfo};
use crate::issuance::mdoc::test::{minimal_test_mdoc_builder_for, valid_for_a_year, MDL_DOC_TYPE};
use crate::issuance::Mdoc;
use crate::presentation::authentication::ResponseValidationOutcome;
use crate::presentation::device::{Document, SessionManagerInit};
use crate::presentation::reader_utils::{validate_response, ReaderValidationConfig};
use crate::presentation::test_utils::{
    tamper_device_signature, test_namespaces, TestExchange, TestReader, ISOMDL_NAMESPACE,
};

#[path = "ml_dsa_vectors.rs"]
mod vectors;

const ASK: &[(&str, &str, &[&str])] = &[(MDL_DOC_TYPE, ISOMDL_NAMESPACE, &["age_over_21"])];

fn akp_algorithm<P: ParameterSet>() -> AKPAlgorithm {
    (P::ALGORITHM as i128).try_into().unwrap()
}

/// An mdoc with the ML-DSA device key `device_key`, signed by `signer`.
fn issue<S, Sig, P>(x5chain: X5Chain, signer: S, device_key: &SigningKey<P>) -> Mdoc
where
    S: Signer<Sig> + SignatureAlgorithm,
    Sig: SignatureEncoding,
    P: ParameterSet,
{
    issue_valid(x5chain, signer, device_key, valid_for_a_year())
}

/// [`issue`] with the validity of the MSO.
fn issue_valid<S, Sig, P>(
    x5chain: X5Chain,
    signer: S,
    device_key: &SigningKey<P>,
    validity_info: ValidityInfo,
) -> Mdoc
where
    S: Signer<Sig> + SignatureAlgorithm,
    Sig: SignatureEncoding,
    P: ParameterSet,
{
    minimal_test_mdoc_builder_for(MDL_DOC_TYPE, validity_info)
        .device_key_info(DeviceKeyInfo {
            device_key: CoseKey::AKP {
                alg: akp_algorithm::<P>(),
                public_key: device_key.verifying_key().to_bytes(),
            },
            key_authorizations: None,
            key_info: None,
        })
        .issue::<S, Sig>(x5chain, signer)
        .expect("failed to issue mdoc")
}

/// A device that holds `mdoc` and signs with `device_key`.
fn exchange<P: ParameterSet>(mdoc: Mdoc, device_key: SigningKey<P>) -> TestExchange {
    TestExchange::with_device_signer([mdoc], move |payload| {
        let signature: Signature<P> = device_key.sign(payload);
        signature.to_vec()
    })
}

async fn validate(
    exchange: &TestExchange,
    response: &DeviceResponse,
    trust_anchors: &TrustAnchorRegistry,
    revocation_fetcher: &impl RevocationFetcher,
) -> ResponseValidationOutcome {
    let wanted: BTreeSet<String> = [MDL_DOC_TYPE.to_string()].into();
    let config = ReaderValidationConfig {
        trust_anchors,
        requested_doc_types: Some(&wanted),
        options: &ValidationOptions::default(),
        profiles: &AnyDocType(MdocProfile::MDL),
    };
    validate_response(
        response,
        &exchange.session_transcript(),
        &config,
        revocation_fetcher,
        &exchange.e_reader_key_private(),
    )
    .await
}

fn assert_valid(outcome: &ResponseValidationOutcome) {
    assert!(outcome.errors.is_empty(), "{:?}", outcome.errors);
    assert!(outcome.failed.is_empty(), "{:?}", outcome.failed);
    let document = outcome
        .single_document()
        .expect("the credential should have validated");
    assert!(document.warnings.is_empty(), "{:?}", document.warnings);
    assert_eq!(
        document.namespaces[ISOMDL_NAMESPACE]["age_over_21"],
        serde_json::json!(true)
    );
}

fn assert_invalid(outcome: &ResponseValidationOutcome, expected: &str) {
    assert!(outcome.single_document().is_none());
    let failures = format!("{:?} {:?}", outcome.errors, outcome.failed);
    assert!(failures.contains(expected), "{failures}");
}

/// The IACA signs the document signer certificate and the CRL, the document signer signs
/// the MSO and the device signs the device authentication: every one with ML-DSA.
async fn an_mdoc_presents<P: ParameterSet>() {
    let pki = MlDsaTestPki::<P>::issuer();
    let device_key = SigningKey::<P>::from_seed(&rand::random());
    let mdoc = issue::<_, Signature<P>, P>(pki.x5chain(), pki.leaf_key.clone(), &device_key);
    assert_eq!(
        mdoc.issuer_auth.protected.header.alg,
        Some(coset::Algorithm::Assigned(P::ALGORITHM))
    );

    let exchange = exchange(mdoc, device_key);
    let response = exchange.respond(ASK);
    let registry = pki.registry(TrustPurpose::Iaca);

    let outcome = validate(&exchange, &response, &registry, &pki.fetcher()).await;
    assert_valid(&outcome);

    // The CRL is read and its ML-DSA signature accepted: one that cannot be verified
    // would be a warning, not this error.
    let leaf_serial = pki.leaf.tbs_certificate.serial_number.clone();
    let revoking = pki.fetcher_revoking(&[leaf_serial]);
    let outcome = validate(&exchange, &response, &registry, &revoking).await;
    assert_invalid(&outcome, "revoked");
}

#[tokio::test]
async fn an_mdoc_presents_with_ml_dsa_44() {
    an_mdoc_presents::<MlDsa44>().await
}

#[tokio::test]
async fn an_mdoc_presents_with_ml_dsa_65() {
    an_mdoc_presents::<MlDsa65>().await
}

#[tokio::test]
async fn an_mdoc_presents_with_ml_dsa_87() {
    an_mdoc_presents::<MlDsa87>().await
}

#[tokio::test]
async fn a_tampered_device_signature_is_refused() {
    let pki = MlDsaTestPki::<MlDsa65>::issuer();
    let device_key = SigningKey::<MlDsa65>::from_seed(&rand::random());
    let mdoc = issue::<_, Signature<MlDsa65>, _>(pki.x5chain(), pki.leaf_key.clone(), &device_key);

    let exchange = exchange(mdoc, device_key);
    let mut response = exchange.respond(ASK);
    tamper_device_signature(TestExchange::document_mut(&mut response, 0));

    let registry = pki.registry(TrustPurpose::Iaca);
    let outcome = validate(&exchange, &response, &registry, &pki.fetcher()).await;
    assert_invalid(&outcome, "device signature");
}

/// The device signs with a key that is not the one of the MSO.
#[tokio::test]
async fn a_device_signature_of_another_key_is_refused() {
    let pki = MlDsaTestPki::<MlDsa65>::issuer();
    let device_key = SigningKey::<MlDsa65>::from_seed(&rand::random());
    let mdoc = issue::<_, Signature<MlDsa65>, _>(pki.x5chain(), pki.leaf_key.clone(), &device_key);

    let exchange = exchange(mdoc, SigningKey::<MlDsa65>::from_seed(&rand::random()));
    let response = exchange.respond(ASK);

    let registry = pki.registry(TrustPurpose::Iaca);
    let outcome = validate(&exchange, &response, &registry, &pki.fetcher()).await;
    assert_invalid(&outcome, "device signature");
}

/// The MSO is signed by a key that is not the one of the document signer certificate.
#[tokio::test]
async fn an_issuer_signature_of_another_key_is_refused() {
    let pki = MlDsaTestPki::<MlDsa65>::issuer();
    let device_key = SigningKey::<MlDsa65>::from_seed(&rand::random());
    let other_key = SigningKey::<MlDsa65>::from_seed(&rand::random());
    let mdoc = issue::<_, Signature<MlDsa65>, _>(pki.x5chain(), other_key, &device_key);

    let exchange = exchange(mdoc, device_key);
    let response = exchange.respond(ASK);

    let registry = pki.registry(TrustPurpose::Iaca);
    let outcome = validate(&exchange, &response, &registry, &pki.fetcher()).await;
    assert_invalid(&outcome, "IssuerAuthentication");
}

/// A chain is not trusted because its algorithm is ML-DSA: the root must be an anchor.
#[tokio::test]
async fn an_ml_dsa_chain_under_another_root_is_refused() {
    let pki = MlDsaTestPki::<MlDsa65>::issuer();
    let device_key = SigningKey::<MlDsa65>::from_seed(&rand::random());
    let mdoc = issue::<_, Signature<MlDsa65>, _>(pki.x5chain(), pki.leaf_key.clone(), &device_key);

    let exchange = exchange(mdoc, device_key);
    let response = exchange.respond(ASK);

    let registry = MlDsaTestPki::<MlDsa65>::issuer().registry(TrustPurpose::Iaca);
    let outcome = validate(&exchange, &response, &registry, &pki.fetcher()).await;
    assert_invalid(&outcome, "CertificateChain");
}

/// The algorithms are independent: an ECDSA issuer can bind an ML-DSA device key.
#[tokio::test]
async fn an_ecdsa_issuer_binds_an_ml_dsa_device_key() {
    let pki = TestPki::issuer();
    let device_key = SigningKey::<MlDsa44>::from_seed(&rand::random());
    let mdoc =
        issue::<_, p256::ecdsa::Signature, _>(pki.x5chain(), pki.leaf_key.clone(), &device_key);

    let exchange = exchange(mdoc, device_key);
    let response = exchange.respond(ASK);

    let outcome = validate(&exchange, &response, &pki.iaca_registry(), &pki.fetcher()).await;
    assert_valid(&outcome);
}

/// The device authenticates a reader whose certificate and request are signed with ML-DSA.
#[tokio::test]
async fn a_reader_authenticates_with_ml_dsa() {
    let issuer_pki = MlDsaTestPki::<MlDsa65>::issuer();
    let device_key = SigningKey::<MlDsa65>::from_seed(&rand::random());
    let mdoc = issue::<_, Signature<MlDsa65>, _>(
        issuer_pki.x5chain(),
        issuer_pki.leaf_key.clone(),
        &device_key,
    );

    let reader_pki = MlDsaTestPki::<MlDsa65>::reader();
    let authenticate = |valid: bool| {
        let documents = NonEmptyMap::new(mdoc.doc_type.clone(), Document::from(mdoc.clone()));
        let reader_pki = &reader_pki;
        async move {
            let engaged = SessionManagerInit::initialise(documents, None, None)
                .unwrap()
                .engage(Handover::QR)
                .unwrap();
            let mut reader = TestReader::engage(&engaged);

            let doc_request = reader.doc_request_signed_with(
                ItemsRequest::mdl(test_namespaces()),
                reader_pki.x5chain(),
                MlDsa65::ALGORITHM,
                |payload| {
                    let signature: Signature<MlDsa65> = reader_pki.leaf_key.sign(payload);
                    let mut signature = signature.to_vec();
                    if !valid {
                        signature[0] ^= 0xff;
                    }
                    signature
                },
            );
            let request = DeviceRequest {
                version: DeviceRequest::VERSION.to_string(),
                doc_requests: NonEmptyVec::new(doc_request),
                device_request_info: None,
                reader_auth_all: None,
            };

            let establishment = reader.session_establishment(&request);
            let (_, outcome) = engaged
                .process_session_establishment(
                    establishment,
                    reader_pki.registry(TrustPurpose::ReaderCa),
                    &AnyDocType(MdocProfile::MDL),
                    &(),
                )
                .await
                .unwrap();
            outcome
        }
    };

    let outcome = authenticate(true).await;
    let doc_request = &outcome.doc_requests[0];
    assert!(doc_request.errors.is_empty(), "{:?}", doc_request.errors);
    assert!(doc_request.is_reader_authenticated());

    let outcome = authenticate(false).await;
    let doc_request = &outcome.doc_requests[0];
    assert!(!doc_request.is_reader_authenticated());
    assert!(!doc_request.errors.is_empty());
}

//! Test vectors for an mdoc that is signed with ML-DSA: `test/ml_dsa/mdoc/*.json`.
//!
//! No other implementation has read these vectors. See `test/ml_dsa/README.md` for what
//! each part of a vector is checked against.
//!
//! [`generate`] writes the files. It is ignored: the files are the vectors, and a new run
//! gives other ones, because the salts of the data elements, the serial numbers of the
//! certificates and the keys of the session are random.
//!
//! ```bash
//! cargo test --features ml-dsa --lib ml_dsa_test::vectors::generate -- --ignored
//! ```

use coset::{sig_structure_data, CoseSign1, Label, SignatureContext};
use der::{Decode, Encode};
use serde_json::{json, Value};
use time::{format_description::well_known::Rfc3339, macros::datetime, OffsetDateTime};
use x509_cert::{
    time::{Time, Validity},
    Certificate,
};

use super::*;
use crate::cbor;
use crate::cose::MaybeTagged;
use crate::definitions::device_signed::DeviceAuthentication;
use crate::definitions::helpers::Tag24;
use crate::definitions::session::SessionTranscript180135;
use crate::definitions::x509::test::{StaticCrlFetcher, EKU_MDOC_DS};
use crate::definitions::x509::trust_anchor::TrustAnchor;
use crate::definitions::x509::x5chain::X5CHAIN_COSE_HEADER_LABEL;
use crate::definitions::{DeviceAuth, IssuerSigned, Mso};

/// The certificates, the CRL and the MSO are valid from here…
const VALID_FROM: OffsetDateTime = datetime!(2026-01-01 0:00 UTC);
/// …the MSO and the CRL to here…
const VALID_UNTIL: OffsetDateTime = datetime!(2027-01-01 0:00 UTC);
/// …and the certificates to here.
const CERTIFICATES_VALID_UNTIL: OffsetDateTime = datetime!(2036-01-01 0:00 UTC);
/// The time at which a reader validates a vector.
const VALIDATION_TIME: OffsetDateTime = datetime!(2026-07-01 0:00 UTC);

fn path(file: &str) -> String {
    format!("{}/test/ml_dsa/{file}", env!("CARGO_MANIFEST_DIR"))
}

fn vector_path<P: ParameterSet>() -> String {
    path(&format!("mdoc/{}.json", name::<P>().to_lowercase()))
}

/// "ML-DSA-44", as in ACVP and in RFC 9964.
fn name<P: ParameterSet>() -> &'static str {
    match P::ALGORITHM {
        coset::iana::Algorithm::ML_DSA_44 => "ML-DSA-44",
        coset::iana::Algorithm::ML_DSA_65 => "ML-DSA-65",
        _ => "ML-DSA-87",
    }
}

fn x509_time(time: OffsetDateTime) -> Time {
    Time::try_from(std::time::SystemTime::from(time)).unwrap()
}

fn bytes(value: &Value) -> Vec<u8> {
    hex::decode(value.as_str().expect("expected a hex string")).unwrap()
}

/// The key generation test cases of ACVP for this parameter set: the keys of a vector
/// are the first three, so that NIST already says what their public keys are.
fn acvp_keys<P: ParameterSet>() -> Vec<Value> {
    let file: Value =
        serde_json::from_str(&std::fs::read_to_string(path("acvp/keygen.json")).unwrap()).unwrap();
    file["testGroups"]
        .as_array()
        .unwrap()
        .iter()
        .find(|group| group["parameterSet"] == name::<P>())
        .unwrap()["tests"]
        .as_array()
        .unwrap()
        .clone()
}

fn seed(key: &Value) -> [u8; 32] {
    bytes(&key["seed"]).try_into().unwrap()
}

fn to_be_signed(cose_sign1: &CoseSign1, detached_payload: Option<&[u8]>) -> Vec<u8> {
    sig_structure_data(
        SignatureContext::CoseSign1,
        cose_sign1.protected.clone(),
        None,
        &[],
        detached_payload.unwrap_or_else(|| cose_sign1.payload.as_ref().unwrap()),
    )
}

/// The bytes that the device signs, detached: `DeviceAuthenticationBytes`.
fn device_authentication_bytes(
    session_transcript: &SessionTranscript180135,
    document: &crate::definitions::device_response::Document,
) -> Vec<u8> {
    cbor::to_vec(
        &Tag24::new(DeviceAuthentication::new(
            session_transcript.clone(),
            document.doc_type.clone(),
            document.device_signed.namespaces.clone(),
        ))
        .unwrap(),
    )
    .unwrap()
}

fn device_signature(
    document: &crate::definitions::device_response::Document,
) -> &MaybeTagged<CoseSign1> {
    match &document.device_signed.device_auth {
        DeviceAuth::DeviceSignature(signature) => signature,
        DeviceAuth::DeviceMac(_) => panic!("expected a device signature"),
    }
}

/// The content of the `protected` byte string. A parsed `COSE_Sign1` keeps the bytes that
/// it was read from; one that was just built encodes its header.
fn protected_bytes(cose_sign1: &CoseSign1) -> Vec<u8> {
    use coset::CborSerializable;

    let protected = &cose_sign1.protected;
    protected
        .original_data
        .clone()
        .unwrap_or_else(|| protected.header.clone().to_vec().unwrap())
}

fn cose_sign1_json(cose_sign1: &MaybeTagged<CoseSign1>, detached_payload: Option<&[u8]>) -> Value {
    json!({
        "protected": hex::encode(protected_bytes(cose_sign1)),
        "to_be_signed": hex::encode(to_be_signed(cose_sign1, detached_payload)),
        "signature": hex::encode(&cose_sign1.signature),
        "cose_sign1": hex::encode(cbor::to_vec(cose_sign1).unwrap()),
    })
}

fn generate_vector<P: ParameterSet>() {
    let keys = acvp_keys::<P>();
    let (iaca, document_signer, device) = (&keys[0], &keys[1], &keys[2]);

    // 1. The keys, and the certificates of the issuer.
    let pki = MlDsaTestPki::<P>::from_seeds(
        &seed(iaca),
        &seed(document_signer),
        Validity {
            not_before: x509_time(VALID_FROM),
            not_after: x509_time(CERTIFICATES_VALID_UNTIL),
        },
        EKU_MDOC_DS,
    );
    let crl = pki.crl(x509_time(VALID_FROM), x509_time(VALID_UNTIL), &[]);
    let device_key = SigningKey::<P>::from_seed(&seed(device));

    // 2. and 3. The MSO over the data elements, signed by the document signer.
    let mdoc = issue_valid::<_, Signature<P>, P>(
        pki.x5chain(),
        pki.leaf_key.clone(),
        &device_key,
        ValidityInfo {
            signed: VALID_FROM,
            valid_from: VALID_FROM,
            valid_until: VALID_UNTIL,
            expected_update: None,
        },
    );
    let cose_key = cbor::to_vec(&mdoc.mso.device_key_info.device_key).unwrap();

    // The presentation: the device discloses one element and signs the session.
    let exchange = exchange(mdoc, device_key.clone());
    let response = exchange.respond(ASK);
    let session_transcript = exchange.session_transcript();
    let document = response.documents.as_ref().unwrap().iter().next().unwrap();
    let issuer_auth = &document.issuer_signed.issuer_auth;
    let device_authentication = device_authentication_bytes(&session_transcript, document);

    let key = |role: &str, key: &Value, signing_key: &SigningKey<P>| {
        json!({
            "role": role,
            "acvp_tc_id": key["tcId"],
            "seed": key["seed"],
            "public_key": hex::encode(signing_key.verifying_key().to_bytes()),
        })
    };

    let vector = json!({
        "description": format!(
            "An ISO/IEC 18013-5 mdoc (an mDL) that is signed with {0}: the IACA signs the \
             document signer certificate and the CRL, the document signer signs the MSO and \
             the device signs the DeviceAuthentication. Hex strings. See README.md.",
            name::<P>()
        ),
        "parameter_set": name::<P>(),
        "cose_algorithm": P::ALGORITHM as i64,
        "signing": "ML-DSA.Sign of FIPS 204: pure, empty context, deterministic (rnd is 32 zero bytes)",
        "validation_time": VALIDATION_TIME.format(&Rfc3339).unwrap(),
        "keys": {
            "iaca": key("signs the certificates and the CRL", iaca, &pki.root_key),
            "document_signer": key("signs the MSO", document_signer, &pki.leaf_key),
            "device": key("signs the DeviceAuthentication", device, &device_key),
        },
        "iaca_certificate": hex::encode(pki.root.to_der().unwrap()),
        "document_signer_certificate": hex::encode(pki.leaf.to_der().unwrap()),
        "crl": hex::encode(crl),
        "device_cose_key": hex::encode(cose_key),
        "doc_type": document.doc_type,
        "mso": hex::encode(issuer_auth.payload.as_ref().unwrap()),
        "issuer_auth": cose_sign1_json(issuer_auth, None),
        "issuer_signed": hex::encode(cbor::to_vec(&document.issuer_signed).unwrap()),
        "session_transcript": hex::encode(cbor::to_vec(&session_transcript).unwrap()),
        "e_reader_key_private": hex::encode(exchange.e_reader_key_private()),
        "device_authentication": hex::encode(&device_authentication),
        "device_signature": cose_sign1_json(
            device_signature(document),
            Some(&device_authentication)
        ),
        "device_response": hex::encode(cbor::to_vec(&response).unwrap()),
        "disclosed": { ISOMDL_NAMESPACE: { "age_over_21": true } },
    });

    let mut json = serde_json::to_string_pretty(&vector).unwrap();
    json.push('\n');
    std::fs::write(vector_path::<P>(), json).unwrap();
}

#[test]
#[ignore = "writes the test vectors: see the module documentation"]
fn generate() {
    generate_vector::<MlDsa44>();
    generate_vector::<MlDsa65>();
    generate_vector::<MlDsa87>();
}

/// Sign `message` with the key of `seed`, and check the public key on the way.
fn sign<P: ParameterSet>(key: &Value, message: &[u8]) -> Vec<u8> {
    let signing_key = SigningKey::<P>::from_seed(&seed(key));
    assert_eq!(
        signing_key.verifying_key().to_bytes(),
        bytes(&key["public_key"])
    );
    let signature: Signature<P> = signing_key.sign(message);
    signature.to_vec()
}

/// Check that a `COSE_Sign1` of a vector is the one that the vector describes, and that
/// signing again with the seed gives the same signature.
fn check_cose_sign1<P: ParameterSet>(
    expected: &Value,
    cose_sign1: &MaybeTagged<CoseSign1>,
    detached_payload: Option<&[u8]>,
    key: &Value,
) {
    assert_eq!(
        cose_sign1.protected.header.alg,
        Some(coset::Algorithm::Assigned(P::ALGORITHM))
    );
    assert_eq!(protected_bytes(cose_sign1), bytes(&expected["protected"]));
    assert_eq!(
        cbor::to_vec(cose_sign1).unwrap(),
        bytes(&expected["cose_sign1"])
    );

    let to_be_signed = to_be_signed(cose_sign1, detached_payload);
    assert_eq!(to_be_signed, bytes(&expected["to_be_signed"]));
    assert_eq!(cose_sign1.signature, bytes(&expected["signature"]));
    assert_eq!(sign::<P>(key, &to_be_signed), cose_sign1.signature);
}

async fn validate_vector(
    vector: &Value,
    response: &DeviceResponse,
    session_transcript: &SessionTranscript180135,
) -> ResponseValidationOutcome {
    let trust_anchors = TrustAnchorRegistry {
        anchors: vec![TrustAnchor {
            certificate: Certificate::from_der(&bytes(&vector["iaca_certificate"])).unwrap(),
            purpose: TrustPurpose::Iaca,
        }],
    };
    let validation_time =
        OffsetDateTime::parse(vector["validation_time"].as_str().unwrap(), &Rfc3339).unwrap();
    let wanted: BTreeSet<String> = [MDL_DOC_TYPE.to_string()].into();
    let config = ReaderValidationConfig {
        trust_anchors: &trust_anchors,
        requested_doc_types: Some(&wanted),
        options: &ValidationOptions {
            validation_time: Some(validation_time),
        },
        profiles: &AnyDocType(MdocProfile::MDL),
    };
    validate_response(
        response,
        session_transcript,
        &config,
        &StaticCrlFetcher::from_der(&bytes(&vector["crl"])),
        &bytes(&vector["e_reader_key_private"]).try_into().unwrap(),
    )
    .await
}

async fn check_vector<P: ParameterSet>() {
    let vector: Value =
        serde_json::from_str(&std::fs::read_to_string(vector_path::<P>()).unwrap()).unwrap();
    assert_eq!(vector["parameter_set"], name::<P>());
    assert_eq!(vector["cose_algorithm"], P::ALGORITHM as i64);
    assert_eq!(
        vector["validation_time"],
        VALIDATION_TIME.format(&Rfc3339).unwrap()
    );

    // 1. The keys are ACVP key generation test cases, and are the keys of the
    //    certificates and of the MSO.
    let acvp = acvp_keys::<P>();
    let keys = &vector["keys"];
    for key in [&keys["iaca"], &keys["document_signer"], &keys["device"]] {
        let acvp = acvp
            .iter()
            .find(|test| test["tcId"] == key["acvp_tc_id"])
            .expect("the key is not an ACVP test case");
        assert_eq!(acvp["seed"], key["seed"]);
        assert_eq!(acvp["pk"], key["public_key"]);
    }
    let certificate_key = |certificate: &Value| {
        Certificate::from_der(&bytes(certificate))
            .unwrap()
            .tbs_certificate
            .subject_public_key_info
            .subject_public_key
            .raw_bytes()
            .to_vec()
    };
    assert_eq!(
        certificate_key(&vector["iaca_certificate"]),
        bytes(&keys["iaca"]["public_key"])
    );
    assert_eq!(
        certificate_key(&vector["document_signer_certificate"]),
        bytes(&keys["document_signer"]["public_key"])
    );
    let device_cose_key: CoseKey = cbor::from_slice(&bytes(&vector["device_cose_key"])).unwrap();
    assert_eq!(
        device_cose_key,
        CoseKey::AKP {
            alg: akp_algorithm::<P>(),
            public_key: bytes(&keys["device"]["public_key"]),
        }
    );
    assert_eq!(
        cbor::to_vec(&device_cose_key).unwrap(),
        bytes(&vector["device_cose_key"])
    );

    // 2. The payload: the MSO binds the device key, and is the payload of `issuerAuth`.
    let response: DeviceResponse = cbor::from_slice(&bytes(&vector["device_response"])).unwrap();
    assert_eq!(
        cbor::to_vec(&response).unwrap(),
        bytes(&vector["device_response"])
    );
    let document = response.documents.as_ref().unwrap().iter().next().unwrap();
    assert_eq!(document.doc_type, vector["doc_type"].as_str().unwrap());
    assert_eq!(
        cbor::to_vec(&document.issuer_signed).unwrap(),
        bytes(&vector["issuer_signed"])
    );
    let issuer_signed: IssuerSigned = cbor::from_slice(&bytes(&vector["issuer_signed"])).unwrap();
    let issuer_auth = &issuer_signed.issuer_auth;
    assert_eq!(
        issuer_auth.payload.as_ref().unwrap(),
        &bytes(&vector["mso"])
    );
    let mso = cbor::from_slice::<Tag24<Mso>>(&bytes(&vector["mso"]))
        .unwrap()
        .into_inner();
    assert_eq!(mso.doc_type, document.doc_type);
    assert_eq!(mso.device_key_info.device_key, device_cose_key);
    let (_, x5chain) = issuer_auth
        .unprotected
        .rest
        .iter()
        .find(|(label, _)| label == &Label::Int(X5CHAIN_COSE_HEADER_LABEL))
        .expect("issuerAuth has no x5chain");
    assert_eq!(
        x5chain.as_bytes().unwrap(),
        &bytes(&vector["document_signer_certificate"])
    );

    // 3. The signatures: of the document signer over the MSO, and of the device over the
    //    DeviceAuthentication, which is detached.
    check_cose_sign1::<P>(
        &vector["issuer_auth"],
        issuer_auth,
        None,
        &keys["document_signer"],
    );

    let session_transcript: SessionTranscript180135 =
        cbor::from_slice(&bytes(&vector["session_transcript"])).unwrap();
    let device_authentication = device_authentication_bytes(&session_transcript, document);
    assert_eq!(
        device_authentication,
        bytes(&vector["device_authentication"])
    );
    check_cose_sign1::<P>(
        &vector["device_signature"],
        device_signature(document),
        Some(&device_authentication),
        &keys["device"],
    );

    // 4. End to end: a reader that trusts the IACA accepts the response…
    let outcome = validate_vector(&vector, &response, &session_transcript).await;
    assert!(outcome.errors.is_empty(), "{:?}", outcome.errors);
    assert!(outcome.failed.is_empty(), "{:?}", outcome.failed);
    let validated = outcome.single_document().expect("the vector is not valid");
    assert!(validated.warnings.is_empty(), "{:?}", validated.warnings);
    assert_eq!(
        serde_json::to_value(&validated.namespaces).unwrap(),
        vector["disclosed"]
    );

    // …and refuses it when a signature is not the one of the vector.
    let mut tampered = response.clone();
    TestExchange::document_mut(&mut tampered, 0)
        .issuer_signed
        .issuer_auth
        .inner
        .signature[0] ^= 1;
    let outcome = validate_vector(&vector, &tampered, &session_transcript).await;
    assert_invalid(&outcome, "IssuerAuthentication");

    let mut tampered = response.clone();
    tamper_device_signature(TestExchange::document_mut(&mut tampered, 0));
    let outcome = validate_vector(&vector, &tampered, &session_transcript).await;
    assert_invalid(&outcome, "device signature");
}

#[tokio::test]
async fn the_ml_dsa_44_vector_is_valid() {
    check_vector::<MlDsa44>().await
}

#[tokio::test]
async fn the_ml_dsa_65_vector_is_valid() {
    check_vector::<MlDsa65>().await
}

#[tokio::test]
async fn the_ml_dsa_87_vector_is_valid() {
    check_vector::<MlDsa87>().await
}

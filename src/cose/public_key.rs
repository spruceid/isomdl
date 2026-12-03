//! The public key of a certificate or of a `COSE_Key`, of any algorithm this crate verifies.

use coset::CoseSign1;
use signature::Verifier;
use x509_cert::Certificate;

use crate::cose::sign1::VerificationResult;
use crate::cose::MaybeTagged;
use crate::definitions::device_key::cose_key::{CoseKey, EC2Curve, EC2Y};
use crate::definitions::x509::util::{public_key, SupportedCurve};

#[cfg(feature = "ml-dsa")]
use crate::cose::ml_dsa::{self, MlDsa44, MlDsa65, MlDsa87, ParameterSet};
#[cfg(feature = "ml-dsa")]
use crate::definitions::device_key::cose_key::AKPAlgorithm;

/// A public key that verifies a `COSE_Sign1` or the signature of a certificate or CRL.
///
/// This is the one place that decides which signature algorithms the crate verifies, so
/// that the issuer, the device, the reader, the VICAL and the status list agree on it.
#[derive(Debug, Clone)]
pub enum PublicKey {
    /// ECDSA with SHA-256 (ES256).
    P256(p256::ecdsa::VerifyingKey),
    /// ECDSA with SHA-384 (ES384).
    P384(p384::ecdsa::VerifyingKey),
    #[cfg(feature = "ml-dsa")]
    MlDsa44(ml_dsa::VerifyingKey<MlDsa44>),
    #[cfg(feature = "ml-dsa")]
    MlDsa65(ml_dsa::VerifyingKey<MlDsa65>),
    #[cfg(feature = "ml-dsa")]
    MlDsa87(ml_dsa::VerifyingKey<MlDsa87>),
}

/// Why a [`PublicKey`] could not be read.
#[derive(Debug, Clone, thiserror::Error)]
pub enum PublicKeyError {
    #[error("unsupported public key: {0}")]
    Unsupported(String),
    #[error("malformed public key: {0}")]
    Malformed(String),
}

impl PublicKey {
    /// The subject public key of a certificate.
    pub fn from_certificate(certificate: &Certificate) -> Result<Self, PublicKeyError> {
        #[cfg(feature = "ml-dsa")]
        if let Some(key) = ml_dsa_from_certificate(certificate) {
            return key;
        }

        let malformed = |e: anyhow::Error| PublicKeyError::Malformed(format!("{e:#}"));
        match SupportedCurve::from_certificate(certificate) {
            Some(SupportedCurve::P256) => {
                public_key(certificate).map(Self::P256).map_err(malformed)
            }
            Some(SupportedCurve::P384) => {
                public_key(certificate).map(Self::P384).map_err(malformed)
            }
            None => Err(PublicKeyError::Unsupported(format!(
                "algorithm {} of the certificate, or its curve",
                certificate
                    .tbs_certificate
                    .subject_public_key_info
                    .algorithm
                    .oid
            ))),
        }
    }

    /// The key of a `COSE_Key`, like the device key of an MSO.
    pub fn from_cose_key(key: &CoseKey) -> Result<Self, PublicKeyError> {
        match key {
            CoseKey::EC2 {
                crv: EC2Curve::P256,
                x,
                y,
            } => p256::ecdsa::VerifyingKey::from_sec1_bytes(&sec1_point(x, y))
                .map(Self::P256)
                .map_err(|e| PublicKeyError::Malformed(e.to_string())),
            CoseKey::EC2 {
                crv: EC2Curve::P384,
                x,
                y,
            } => p384::ecdsa::VerifyingKey::from_sec1_bytes(&sec1_point(x, y))
                .map(Self::P384)
                .map_err(|e| PublicKeyError::Malformed(e.to_string())),
            #[cfg(feature = "ml-dsa")]
            CoseKey::AKP { alg, public_key } => {
                let malformed = |_| {
                    PublicKeyError::Malformed(format!("{alg:?} key of {} bytes", public_key.len()))
                };
                match alg {
                    AKPAlgorithm::MlDsa44 => ml_dsa::VerifyingKey::from_bytes(public_key)
                        .map(Self::MlDsa44)
                        .map_err(malformed),
                    AKPAlgorithm::MlDsa65 => ml_dsa::VerifyingKey::from_bytes(public_key)
                        .map(Self::MlDsa65)
                        .map_err(malformed),
                    AKPAlgorithm::MlDsa87 => ml_dsa::VerifyingKey::from_bytes(public_key)
                        .map(Self::MlDsa87)
                        .map_err(malformed),
                }
            }
            #[cfg(not(feature = "ml-dsa"))]
            CoseKey::AKP { alg, .. } => Err(PublicKeyError::Unsupported(format!(
                "{alg:?} needs the `ml-dsa` feature"
            ))),
            CoseKey::EC2 { crv, .. } => Err(PublicKeyError::Unsupported(format!("curve {crv:?}"))),
            CoseKey::OKP { crv, .. } => Err(PublicKeyError::Unsupported(format!("curve {crv:?}"))),
        }
    }

    /// Verify that the signature of a `COSE_Sign1` is authentic.
    ///
    /// Like [`MaybeTagged::verify`], this compares the `alg` of the protected header with
    /// the algorithm of the key only if the header has a registered `alg`.
    pub fn verify_cose_sign1(
        &self,
        cose_sign1: &MaybeTagged<CoseSign1>,
        detached_payload: Option<&[u8]>,
        external_aad: Option<&[u8]>,
    ) -> VerificationResult {
        match self {
            Self::P256(key) => {
                cose_sign1.verify::<_, p256::ecdsa::Signature>(key, detached_payload, external_aad)
            }
            Self::P384(key) => {
                cose_sign1.verify::<_, p384::ecdsa::Signature>(key, detached_payload, external_aad)
            }
            #[cfg(feature = "ml-dsa")]
            Self::MlDsa44(key) => cose_sign1.verify::<_, ml_dsa::Signature<MlDsa44>>(
                key,
                detached_payload,
                external_aad,
            ),
            #[cfg(feature = "ml-dsa")]
            Self::MlDsa65(key) => cose_sign1.verify::<_, ml_dsa::Signature<MlDsa65>>(
                key,
                detached_payload,
                external_aad,
            ),
            #[cfg(feature = "ml-dsa")]
            Self::MlDsa87(key) => cose_sign1.verify::<_, ml_dsa::Signature<MlDsa87>>(
                key,
                detached_payload,
                external_aad,
            ),
        }
    }

    /// Verify the `signatureValue` of a certificate or CRL over its DER-encoded
    /// to-be-signed part.
    ///
    /// An ECDSA signature is the DER `ECDSA-Sig-Value`, hashed with the hash of the curve.
    /// An ML-DSA signature is the raw signature.
    pub(crate) fn verify_x509_signature(
        &self,
        tbs: &[u8],
        signature: &[u8],
    ) -> Result<(), signature::Error> {
        match self {
            Self::P256(key) => key.verify(tbs, &p256::ecdsa::Signature::from_der(signature)?),
            Self::P384(key) => key.verify(tbs, &p384::ecdsa::Signature::from_der(signature)?),
            #[cfg(feature = "ml-dsa")]
            Self::MlDsa44(key) => key.verify(tbs, &signature.try_into()?),
            #[cfg(feature = "ml-dsa")]
            Self::MlDsa65(key) => key.verify(tbs, &signature.try_into()?),
            #[cfg(feature = "ml-dsa")]
            Self::MlDsa87(key) => key.verify(tbs, &signature.try_into()?),
        }
    }
}

/// The SEC1 encoding of a point: uncompressed, or compressed when the `COSE_Key` only has
/// the sign of `y`. The caller checks the length by decoding it.
fn sec1_point(x: &[u8], y: &EC2Y) -> Vec<u8> {
    match y {
        EC2Y::Value(y) => [&[0x04], x, y.as_slice()].concat(),
        EC2Y::SignBit(odd) => [&[if *odd { 0x03 } else { 0x02 }], x].concat(),
    }
}

/// `None` if the certificate does not have an ML-DSA key.
#[cfg(feature = "ml-dsa")]
fn ml_dsa_from_certificate(certificate: &Certificate) -> Option<Result<PublicKey, PublicKeyError>> {
    let spki = &certificate.tbs_certificate.subject_public_key_info;
    let oid = spki.algorithm.oid;

    let decode = |name: &str| {
        // The parameters must be absent, and the key is the bit string as it is.
        if spki.algorithm.parameters.is_some() {
            return Err(PublicKeyError::Malformed(format!(
                "{name} key with algorithm parameters"
            )));
        }
        spki.subject_public_key
            .as_bytes()
            .ok_or_else(|| PublicKeyError::Malformed(format!("{name} key with unused bits")))
    };
    let malformed = |name: &str| PublicKeyError::Malformed(format!("{name} key of a wrong length"));

    if oid == MlDsa44::OID {
        Some(decode("ML-DSA-44").and_then(|bytes| {
            ml_dsa::VerifyingKey::from_bytes(bytes)
                .map(PublicKey::MlDsa44)
                .map_err(|_| malformed("ML-DSA-44"))
        }))
    } else if oid == MlDsa65::OID {
        Some(decode("ML-DSA-65").and_then(|bytes| {
            ml_dsa::VerifyingKey::from_bytes(bytes)
                .map(PublicKey::MlDsa65)
                .map_err(|_| malformed("ML-DSA-65"))
        }))
    } else if oid == MlDsa87::OID {
        Some(decode("ML-DSA-87").and_then(|bytes| {
            ml_dsa::VerifyingKey::from_bytes(bytes)
                .map(PublicKey::MlDsa87)
                .map_err(|_| malformed("ML-DSA-87"))
        }))
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use signature::Signer;

    use super::*;

    fn p256_key() -> (p256::ecdsa::SigningKey, Vec<u8>, Vec<u8>) {
        let key = p256::ecdsa::SigningKey::random(&mut rand::thread_rng());
        let point = key.verifying_key().to_encoded_point(false);
        let (x, y) = (point.x().unwrap().to_vec(), point.y().unwrap().to_vec());
        (key, x, y)
    }

    #[test]
    fn a_compressed_ec2_key_is_the_same_key() {
        let (key, x, y) = p256_key();
        let signature: p256::ecdsa::Signature = key.sign(b"message");

        for y in [EC2Y::SignBit(y[31] & 1 == 1), EC2Y::Value(y)] {
            let cose_key = CoseKey::EC2 {
                crv: EC2Curve::P256,
                x: x.clone(),
                y,
            };
            let PublicKey::P256(public_key) = PublicKey::from_cose_key(&cose_key).unwrap() else {
                panic!("expected a P-256 key")
            };
            assert!(public_key.verify(b"message", &signature).is_ok());
        }
    }

    #[test]
    fn a_coordinate_of_the_wrong_length_is_an_error() {
        let (_, x, y) = p256_key();
        let cose_key = CoseKey::EC2 {
            crv: EC2Curve::P256,
            x: x[1..].to_vec(),
            y: EC2Y::Value(y),
        };
        assert!(matches!(
            PublicKey::from_cose_key(&cose_key),
            Err(PublicKeyError::Malformed(_))
        ));
    }

    #[test]
    fn a_curve_without_a_verifier_is_unsupported() {
        let cose_key = CoseKey::EC2 {
            crv: EC2Curve::P521,
            x: vec![0; 66],
            y: EC2Y::Value(vec![0; 66]),
        };
        assert!(matches!(
            PublicKey::from_cose_key(&cose_key),
            Err(PublicKeyError::Unsupported(_))
        ));
    }

    #[cfg(not(feature = "ml-dsa"))]
    #[test]
    fn an_akp_key_needs_the_ml_dsa_feature() {
        let cose_key = CoseKey::AKP {
            alg: crate::definitions::device_key::cose_key::AKPAlgorithm::MlDsa44,
            public_key: vec![0; 1312],
        };
        assert!(matches!(
            PublicKey::from_cose_key(&cose_key),
            Err(PublicKeyError::Unsupported(_))
        ));
    }
}

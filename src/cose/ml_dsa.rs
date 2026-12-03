//! ML-DSA (FIPS 204) keys and signatures, for `COSE_Sign1` and X.509.
//!
//! The [`ml_dsa`] crate implements the `signature` 3 traits. This crate, like the `p256` and
//! `p384` versions it uses, is on `signature` 2. The types here wrap the `ml_dsa` ones and
//! implement the `signature` 2 traits, so that an ML-DSA key is a signer or a verifier
//! wherever an ECDSA key is.
//!
//! The signatures are "pure" ML-DSA with an empty context string, which is what COSE and
//! X.509 specify. Signing is the deterministic variant.
//!
//! ISO/IEC 18013-5 does not define ML-DSA. An mdoc that uses it is only read by a peer
//! that makes the same choices: the COSE `AKP` key type and the `ML-DSA-44`, `ML-DSA-65`
//! and `ML-DSA-87` algorithms, and the NIST OIDs in certificates.
//!
//! ```
//! use isomdl::cose::ml_dsa::{MlDsa65, Signature, SigningKey};
//! use signature::{Signer, Verifier};
//!
//! let key = SigningKey::<MlDsa65>::from_seed(&[7; 32]);
//! let signature: Signature<MlDsa65> = key.sign(b"message");
//! assert!(key.verifying_key().verify(b"message", &signature).is_ok());
//! ```

use std::fmt;

use const_oid::ObjectIdentifier;
use coset::iana;
use der::{asn1::BitString, Document, Encode};
use ml_dsa::MlDsaParams;
use signature::{KeypairRef, SignatureEncoding, Signer, Verifier};
use x509_cert::spki::{
    self, AlgorithmIdentifierOwned, DynSignatureAlgorithmIdentifier, EncodePublicKey,
    SignatureBitStringEncoding, SubjectPublicKeyInfoOwned,
};

use crate::cose::SignatureAlgorithm;

pub use ml_dsa::{MlDsa44, MlDsa65, MlDsa87};

/// An ML-DSA parameter set, with its COSE and X.509 identifiers.
pub trait ParameterSet: MlDsaParams + Clone + fmt::Debug + 'static {
    /// The COSE algorithm.
    const ALGORITHM: iana::Algorithm;
    /// The OID of the public key and of the signature algorithm in X.509.
    const OID: ObjectIdentifier;
}

impl ParameterSet for MlDsa44 {
    const ALGORITHM: iana::Algorithm = iana::Algorithm::ML_DSA_44;
    const OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.3.17");
}

impl ParameterSet for MlDsa65 {
    const ALGORITHM: iana::Algorithm = iana::Algorithm::ML_DSA_65;
    const OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.3.18");
}

impl ParameterSet for MlDsa87 {
    const ALGORITHM: iana::Algorithm = iana::Algorithm::ML_DSA_87;
    const OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.3.19");
}

/// An ML-DSA private key.
///
/// It also is a key pair for `x509_cert::builder`, to issue the certificate of an ML-DSA
/// key or to sign a certificate with one.
#[derive(Clone)]
pub struct SigningKey<P: ParameterSet> {
    key: ml_dsa::SigningKey<P>,
    verifying_key: VerifyingKey<P>,
}

impl<P: ParameterSet> SigningKey<P> {
    /// The key that FIPS 204 `ML-DSA.KeyGen_internal` derives from a 32-byte seed. The seed
    /// is the private key: generate it with a cryptographic random number generator.
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        let key = ml_dsa::SigningKey::from_seed(&ml_dsa::Seed::from(*seed));
        let verifying_key: &ml_dsa::VerifyingKey<P> = key.as_ref();
        let verifying_key = VerifyingKey(verifying_key.clone());
        Self { key, verifying_key }
    }

    /// The public key.
    pub fn verifying_key(&self) -> VerifyingKey<P> {
        self.verifying_key.clone()
    }
}

impl<P: ParameterSet> AsRef<VerifyingKey<P>> for SigningKey<P> {
    fn as_ref(&self) -> &VerifyingKey<P> {
        &self.verifying_key
    }
}

impl<P: ParameterSet> KeypairRef for SigningKey<P> {
    type VerifyingKey = VerifyingKey<P>;
}

impl<P: ParameterSet> DynSignatureAlgorithmIdentifier for SigningKey<P> {
    fn signature_algorithm_identifier(&self) -> spki::Result<AlgorithmIdentifierOwned> {
        Ok(algorithm_identifier::<P>())
    }
}

impl<P: ParameterSet> fmt::Debug for SigningKey<P> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SigningKey").finish_non_exhaustive()
    }
}

impl<P: ParameterSet> Signer<Signature<P>> for SigningKey<P> {
    fn try_sign(&self, msg: &[u8]) -> Result<Signature<P>, signature::Error> {
        ml_dsa::Signer::try_sign(&self.key, msg)
            .map(Signature)
            .map_err(|_| signature::Error::new())
    }
}

impl<P: ParameterSet> SignatureAlgorithm for SigningKey<P> {
    fn algorithm(&self) -> iana::Algorithm {
        P::ALGORITHM
    }
}

/// An ML-DSA public key.
#[derive(Clone, Debug, PartialEq)]
pub struct VerifyingKey<P: ParameterSet>(ml_dsa::VerifyingKey<P>);

impl<P: ParameterSet> VerifyingKey<P> {
    /// Decode the key from the encoding of FIPS 204 `pkEncode`: the content of the COSE
    /// `pub` parameter and of the X.509 `subjectPublicKey`.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, signature::Error> {
        let encoded = ml_dsa::EncodedVerifyingKey::<P>::try_from(bytes)
            .map_err(|_| signature::Error::new())?;
        Ok(Self(ml_dsa::VerifyingKey::decode(&encoded)))
    }

    /// The encoding that [`from_bytes`](Self::from_bytes) reads.
    pub fn to_bytes(&self) -> Vec<u8> {
        self.0.encode().to_vec()
    }
}

impl<P: ParameterSet> EncodePublicKey for VerifyingKey<P> {
    fn to_public_key_der(&self) -> spki::Result<Document> {
        let subject_public_key = BitString::from_bytes(&self.to_bytes())?;
        let der = SubjectPublicKeyInfoOwned {
            algorithm: algorithm_identifier::<P>(),
            subject_public_key,
        }
        .to_der()?;
        Ok(Document::try_from(der)?)
    }
}

impl<P: ParameterSet> Verifier<Signature<P>> for VerifyingKey<P> {
    fn verify(&self, msg: &[u8], signature: &Signature<P>) -> Result<(), signature::Error> {
        ml_dsa::Verifier::verify(&self.0, msg, &signature.0).map_err(|_| signature::Error::new())
    }
}

impl<P: ParameterSet> SignatureAlgorithm for VerifyingKey<P> {
    fn algorithm(&self) -> iana::Algorithm {
        P::ALGORITHM
    }
}

/// An ML-DSA signature.
#[derive(Clone, Debug, PartialEq)]
pub struct Signature<P: ParameterSet>(ml_dsa::Signature<P>);

impl<P: ParameterSet> TryFrom<&[u8]> for Signature<P> {
    type Error = signature::Error;

    fn try_from(bytes: &[u8]) -> Result<Self, Self::Error> {
        ml_dsa::Signature::try_from(bytes)
            .map(Self)
            .map_err(|_| signature::Error::new())
    }
}

impl<P: ParameterSet> From<Signature<P>> for Vec<u8> {
    fn from(signature: Signature<P>) -> Self {
        signature.0.encode().to_vec()
    }
}

impl<P: ParameterSet> SignatureEncoding for Signature<P> {
    type Repr = Vec<u8>;
}

impl<P: ParameterSet> SignatureBitStringEncoding for Signature<P> {
    fn to_bitstring(&self) -> der::Result<BitString> {
        BitString::from_bytes(&self.to_vec())
    }
}

/// The same for the public key and for the signature, with no parameters.
fn algorithm_identifier<P: ParameterSet>() -> AlgorithmIdentifierOwned {
    AlgorithmIdentifierOwned {
        oid: P::OID,
        parameters: None,
    }
}

#[cfg(test)]
mod tests {
    use coset::{CoseSign1Builder, HeaderBuilder};
    use rstest::rstest;

    use super::*;
    use crate::cose::sign1::PreparedCoseSign1;

    fn sign_and_verify<P: ParameterSet>() {
        let key = SigningKey::<P>::from_seed(&[1; 32]);
        let verifying_key = VerifyingKey::<P>::from_bytes(&key.verifying_key().to_bytes()).unwrap();
        assert_eq!(verifying_key, key.verifying_key());

        let builder = CoseSign1Builder::new()
            .protected(HeaderBuilder::new().algorithm(key.algorithm()).build())
            .payload(b"This is the content.".to_vec());
        let prepared = PreparedCoseSign1::new(builder, None, None, true).unwrap();
        let signature: Signature<P> = key.sign(prepared.signature_payload());
        let mut cose_sign1 = prepared.finalize(signature.to_vec());

        assert!(cose_sign1
            .verify::<_, Signature<P>>(&verifying_key, None, None)
            .is_success());

        let other = SigningKey::<P>::from_seed(&[2; 32]).verifying_key();
        assert!(!cose_sign1
            .verify::<_, Signature<P>>(&other, None, None)
            .is_success());

        cose_sign1.inner.payload = Some(b"This is not the content.".to_vec());
        assert!(!cose_sign1
            .verify::<_, Signature<P>>(&verifying_key, None, None)
            .is_success());
    }

    #[rstest]
    #[case::ml_dsa_44(sign_and_verify::<MlDsa44>)]
    #[case::ml_dsa_65(sign_and_verify::<MlDsa65>)]
    #[case::ml_dsa_87(sign_and_verify::<MlDsa87>)]
    fn a_cose_sign1_is_signed_and_verified(#[case] test: fn()) {
        test()
    }

    /// The parameter set is part of the key: a signature does not verify under the `alg` of
    /// another one.
    #[test]
    fn the_algorithm_of_the_header_must_be_the_one_of_the_key() {
        let key = SigningKey::<MlDsa44>::from_seed(&[1; 32]);
        let builder = CoseSign1Builder::new()
            .protected(
                HeaderBuilder::new()
                    .algorithm(iana::Algorithm::ML_DSA_65)
                    .build(),
            )
            .payload(b"This is the content.".to_vec());
        let prepared = PreparedCoseSign1::new(builder, None, None, true).unwrap();
        let signature: Signature<MlDsa44> = key.sign(prepared.signature_payload());
        let cose_sign1 = prepared.finalize(signature.to_vec());

        assert!(!cose_sign1
            .verify::<_, Signature<MlDsa44>>(&key.verifying_key(), None, None)
            .is_success());
    }

    #[test]
    fn a_key_or_signature_of_the_wrong_length_is_refused() {
        assert!(VerifyingKey::<MlDsa44>::from_bytes(&[0; 100]).is_err());
        assert!(Signature::<MlDsa44>::try_from([0; 100].as_slice()).is_err());
    }
}

#[cfg(test)]
#[path = "tests/ml_dsa_kat.rs"]
mod kat;

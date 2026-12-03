use der::Encode;
use x509_cert::Certificate;

use crate::cose::PublicKey;

/// Check that the issuer certificate signed the subject certificate.
pub fn issuer_signed_subject(subject: &Certificate, issuer: &Certificate) -> bool {
    let tbs = match subject.tbs_certificate.to_der() {
        Ok(tbs) => tbs,
        Err(e) => {
            tracing::error!("failed to encode subject tbs: {e:?}");
            return false;
        }
    };

    verify_signature(issuer, subject.signature.raw_bytes(), &tbs)
}

/// Verify a DER-encoded signature against a signing certificate's public key.
///
/// This is the shared verification primitive used by both certificate chain
/// validation and CRL signature validation.
pub(crate) fn verify_signature(
    signing_cert: &Certificate,
    signature_bytes: &[u8],
    tbs: &[u8],
) -> bool {
    let key = match PublicKey::from_certificate(signing_cert) {
        Ok(key) => key,
        Err(e) => {
            tracing::error!("failed to decode signing certificate public key: {e}");
            return false;
        }
    };

    match key.verify_x509_signature(tbs, signature_bytes) {
        Ok(()) => true,
        Err(e) => {
            tracing::info!("signature verification failed: {e:?}");
            false
        }
    }
}

#[cfg(test)]
mod test {
    use crate::definitions::x509::x5chain::CertificateWithDer;

    use super::issuer_signed_subject;

    #[test]
    pub fn correct_signature_p256() {
        let target = include_bytes!("../../../../test/presentation/isomdl_iaca_signer.pem");
        let issuer = include_bytes!("../../../../test/presentation/isomdl_iaca_root_cert.pem");
        assert!(issuer_signed_subject(
            &CertificateWithDer::from_pem(target).unwrap().inner,
            &CertificateWithDer::from_pem(issuer).unwrap().inner,
        ))
    }

    #[test]
    pub fn incorrect_signature_p256() {
        let issuer = include_bytes!("../../../../test/presentation/isomdl_iaca_signer.pem");
        let target = include_bytes!("../../../../test/presentation/isomdl_iaca_root_cert.pem");
        assert!(!issuer_signed_subject(
            &CertificateWithDer::from_pem(target).unwrap().inner,
            &CertificateWithDer::from_pem(issuer).unwrap().inner,
        ))
    }

    #[test]
    pub fn correct_signature_p384() {
        let target = include_bytes!("../../../../test/presentation/owf_multipaz_ds_p384.pem");
        let issuer = include_bytes!("../../../../test/presentation/owf_multipaz_iaca_p384.pem");
        assert!(issuer_signed_subject(
            &CertificateWithDer::from_pem(target).unwrap().inner,
            &CertificateWithDer::from_pem(issuer).unwrap().inner,
        ))
    }

    #[test]
    pub fn incorrect_signature_p384() {
        // Swap issuer and target to test incorrect signature
        let issuer = include_bytes!("../../../../test/presentation/owf_multipaz_ds_p384.pem");
        let target = include_bytes!("../../../../test/presentation/owf_multipaz_iaca_p384.pem");
        assert!(!issuer_signed_subject(
            &CertificateWithDer::from_pem(target).unwrap().inner,
            &CertificateWithDer::from_pem(issuer).unwrap().inner,
        ))
    }
}

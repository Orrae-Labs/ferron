//! ML-DSA (FIPS 204) keys for the local CA and its leaf certificates.

use aws_lc_rs::signature::{
    KeyPair as _, ML_DSA_65_SIGNING, ML_DSA_87_SIGNING, PqdsaKeyPair, PqdsaSigningAlgorithm,
};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};

pub(crate) struct MlDsaLevel {
    rcgen: &'static rcgen::SignatureAlgorithm,
    aws_lc: &'static PqdsaSigningAlgorithm,
    /// `id-ml-dsa-*` (RFC 9881) names both the key and the signature algorithm.
    oid: &'static [u32],
}

/// ML-DSA-87 (NIST category 5) for the root CA, which stays valid for ten years.
pub(crate) static CA_LEVEL: MlDsaLevel = MlDsaLevel {
    rcgen: &rcgen::PKCS_ML_DSA_87,
    aws_lc: &ML_DSA_87_SIGNING,
    oid: &[2, 16, 840, 1, 101, 3, 4, 3, 19],
};

/// ML-DSA-65 (NIST category 3) for leaf certificates, the same category as ML-KEM-768.
pub(crate) static LEAF_LEVEL: MlDsaLevel = MlDsaLevel {
    rcgen: &rcgen::PKCS_ML_DSA_65,
    aws_lc: &ML_DSA_65_SIGNING,
    oid: &[2, 16, 840, 1, 101, 3, 4, 3, 18],
};

impl MlDsaLevel {
    pub(crate) fn generate(&self) -> Result<rcgen::KeyPair, rcgen::Error> {
        rcgen::KeyPair::generate_for(self.rcgen)
    }
}

/// rcgen 0.14 generates ML-DSA keys but cannot parse them back, so cached keys
/// are loaded through aws-lc-rs and handed to rcgen through its `SigningKey` trait.
pub(crate) struct MlDsaSigningKey {
    key_pair: PqdsaKeyPair,
    algorithm: &'static rcgen::SignatureAlgorithm,
}

impl MlDsaSigningKey {
    /// # Errors
    ///
    /// Fails on a PEM that is not PKCS#8, or on any key that is not ML-DSA at
    /// `level`, such as the ECDSA P-256 keys that earlier releases generated.
    pub(crate) fn from_pem(level: &MlDsaLevel, pem: &str) -> Result<Self, KeyLoadError> {
        let PrivateKeyDer::Pkcs8(pkcs8) =
            PrivateKeyDer::from_pem_slice(pem.as_bytes()).map_err(|_| KeyLoadError::NotPkcs8)?
        else {
            return Err(KeyLoadError::NotPkcs8);
        };
        Self::from_pkcs8_der(level, pkcs8.secret_pkcs8_der())
    }

    /// # Errors
    ///
    /// Fails on any key that is not ML-DSA at `level`.
    pub(crate) fn from_pkcs8_der(level: &MlDsaLevel, der: &[u8]) -> Result<Self, KeyLoadError> {
        let key_pair =
            PqdsaKeyPair::from_pkcs8(level.aws_lc, der).map_err(|_| KeyLoadError::NotMlDsa)?;
        Ok(Self {
            key_pair,
            algorithm: level.rcgen,
        })
    }
}

impl rcgen::PublicKeyData for MlDsaSigningKey {
    fn der_bytes(&self) -> &[u8] {
        self.key_pair.public_key().as_ref()
    }

    fn algorithm(&self) -> &'static rcgen::SignatureAlgorithm {
        self.algorithm
    }
}

impl rcgen::SigningKey for MlDsaSigningKey {
    fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, rcgen::Error> {
        let mut signature = vec![0; self.key_pair.algorithm().signature_len()];
        let written = self
            .key_pair
            .sign(msg, &mut signature)
            .map_err(|_| rcgen::Error::RingUnspecified)?;
        signature.truncate(written);
        Ok(signature)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum KeyLoadError {
    NotPkcs8,
    NotMlDsa,
}

impl std::fmt::Display for KeyLoadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::NotPkcs8 => "the key is not a PKCS#8 private key",
            Self::NotMlDsa => "the key is not an ML-DSA key at the expected level",
        })
    }
}

impl std::error::Error for KeyLoadError {}

/// True only for a `LEAF_LEVEL` key under a `CA_LEVEL` signature. Leaves from
/// earlier releases (ECDSA, signed by an ECDSA CA) fail, so they are reissued.
pub(crate) fn is_ml_dsa_leaf(certificate: &CertificateDer<'_>) -> bool {
    let Ok(certificate) = rasn::der::decode::<rasn_pkix::Certificate>(certificate) else {
        return false;
    };
    let key_oid: &[u32] = &certificate
        .tbs_certificate
        .subject_public_key_info
        .algorithm
        .algorithm;
    let signature_oid: &[u32] = &certificate.signature_algorithm.algorithm;
    key_oid == LEAF_LEVEL.oid && signature_oid == CA_LEVEL.oid
}

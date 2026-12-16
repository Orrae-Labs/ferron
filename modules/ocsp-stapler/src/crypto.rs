//! Cryptographic hashing helpers for OCSP.

use anyhow::{Result, anyhow};
use rasn::types::{ObjectIdentifier, Oid};

/// Hash algorithm of an OCSP `CertID`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) enum CertIdHash {
    #[cfg(not(feature = "fips"))]
    Sha1,
    Sha256,
    Sha384,
    Sha512,
}

impl CertIdHash {
    const ALL: &[Self] = &[
        #[cfg(not(feature = "fips"))]
        Self::Sha1,
        Self::Sha256,
        Self::Sha384,
        Self::Sha512,
    ];

    /// Each arm also checks at compile time that `ALL` lists its variant, so
    /// `from_oid` resolves every variant.
    pub(crate) const fn oid(self) -> &'static Oid {
        match self {
            #[cfg(not(feature = "fips"))]
            Self::Sha1 => {
                const { assert!(Self::is_listed(Self::Sha1), "ALL must list Sha1") };
                Oid::ISO_IDENTIFIED_ORGANISATION_OIW_SECSIG_ALGORITHM_SHA1
            }
            Self::Sha256 => {
                const { assert!(Self::is_listed(Self::Sha256), "ALL must list Sha256") };
                Oid::JOINT_ISO_ITU_T_COUNTRY_US_ORGANIZATION_GOV_CSOR_NIST_ALGORITHMS_HASH_SHA256
            }
            Self::Sha384 => {
                const { assert!(Self::is_listed(Self::Sha384), "ALL must list Sha384") };
                Oid::JOINT_ISO_ITU_T_COUNTRY_US_ORGANIZATION_GOV_CSOR_NIST_ALGORITHMS_HASH_SHA384
            }
            Self::Sha512 => {
                const { assert!(Self::is_listed(Self::Sha512), "ALL must list Sha512") };
                Oid::JOINT_ISO_ITU_T_COUNTRY_US_ORGANIZATION_GOV_CSOR_NIST_ALGORITHMS_HASH_SHA512
            }
        }
    }

    const fn is_listed(hash: Self) -> bool {
        let mut rest = Self::ALL;
        while let [listed, tail @ ..] = rest {
            if *listed as u8 == hash as u8 {
                return true;
            }
            rest = tail;
        }
        false
    }

    const fn algorithm(self) -> &'static aws_lc_rs::digest::Algorithm {
        match self {
            #[cfg(not(feature = "fips"))]
            Self::Sha1 => &aws_lc_rs::digest::SHA1_FOR_LEGACY_USE_ONLY,
            Self::Sha256 => &aws_lc_rs::digest::SHA256,
            Self::Sha384 => &aws_lc_rs::digest::SHA384,
            Self::Sha512 => &aws_lc_rs::digest::SHA512,
        }
    }

    fn from_oid(oid: &ObjectIdentifier) -> Option<Self> {
        Self::ALL.iter().copied().find(|hash| hash.oid() == oid)
    }

    pub(crate) fn digest(self, data: &[u8]) -> Vec<u8> {
        aws_lc_rs::digest::digest(self.algorithm(), data)
            .as_ref()
            .to_vec()
    }
}

/// # Errors
///
/// Fails when `oid` is not SHA-1, SHA-256, SHA-384 or SHA-512. With the
/// `fips` feature, SHA-1 is unsupported too.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn hash_oid(data: impl AsRef<[u8]>, oid: &ObjectIdentifier) -> Result<Vec<u8>> {
    CertIdHash::from_oid(oid)
        .map(|hash| hash.digest(data.as_ref()))
        .ok_or_else(|| anyhow!("Unsupported hash algorithm OID in OCSP response: {oid}"))
}

#[cfg(test)]
mod tests {
    use super::CertIdHash;

    #[test]
    fn from_oid_finds_every_variant_by_its_oid() {
        for hash in CertIdHash::ALL {
            assert_eq!(CertIdHash::from_oid(&hash.oid().to_owned()), Some(*hash));
        }
    }

    #[cfg(not(feature = "fips"))]
    #[test]
    fn all_lists_four_hashes_without_fips() {
        assert_eq!(CertIdHash::ALL.len(), 4);
    }

    #[cfg(feature = "fips")]
    #[test]
    fn sha1_oid_is_unsupported_under_fips() {
        let sha1 =
            rasn::types::Oid::ISO_IDENTIFIED_ORGANISATION_OIW_SECSIG_ALGORITHM_SHA1.to_owned();
        assert_eq!(CertIdHash::from_oid(&sha1), None);
    }

    #[test]
    fn digest_matches_known_sha256_vector() {
        // FIPS 180-2 test vector: SHA-256("abc").
        assert_eq!(
            hex::encode(CertIdHash::Sha256.digest(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }
}

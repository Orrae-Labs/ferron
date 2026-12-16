//! Shared ACME challenge types.
//!
//! Defines the shared data locks used across challenge implementations.

pub mod http01;
pub mod tlsalpn01;

use std::sync::Arc;

use rustls::sign::CertifiedKey;
use tokio::sync::RwLock;

/// A pending TLS-ALPN-01 challenge: the self-signed ACME certificate served
/// to handshakes whose SNI is `identifier`.
#[derive(Debug)]
pub struct TlsAlpn01Challenge {
    pub certified_key: Arc<CertifiedKey>,
    pub identifier: String,
}

/// A pending HTTP-01 challenge.
#[derive(Debug)]
pub struct Http01Challenge {
    pub token: String,
    pub key_authorization: String,
}

/// ACME TLS-ALPN-01 challenge data lock.
pub type TlsAlpn01DataLock = Arc<RwLock<Option<TlsAlpn01Challenge>>>;

/// ACME HTTP-01 challenge data lock.
pub type Http01DataLock = Arc<RwLock<Option<Http01Challenge>>>;

/// The challenge types the `challenge` directive accepts.
///
/// The derived `Debug` names match those of `instant_acme::ChallengeType`
/// and appear in logs and metric attributes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConfiguredChallenge {
    Http01,
    TlsAlpn01,
    Dns01,
}

impl From<ConfiguredChallenge> for instant_acme::ChallengeType {
    fn from(challenge: ConfiguredChallenge) -> Self {
        match challenge {
            ConfiguredChallenge::Http01 => Self::Http01,
            ConfiguredChallenge::TlsAlpn01 => Self::TlsAlpn01,
            ConfiguredChallenge::Dns01 => Self::Dns01,
        }
    }
}

#[must_use]
pub fn parse_challenge_type(s: &str) -> Option<ConfiguredChallenge> {
    match s.to_lowercase().as_str() {
        "http-01" => Some(ConfiguredChallenge::Http01),
        "tls-alpn-01" => Some(ConfiguredChallenge::TlsAlpn01),
        "dns-01" => Some(ConfiguredChallenge::Dns01),
        _ => None,
    }
}

/// ACME TLS-ALPN protocol name used during the handshake.
pub const ACME_TLS_ALPN_NAME: &[u8] = b"acme-tls/1";

#[cfg(test)]
mod tests {
    use super::*;

    // Requirement: logs and metrics name the challenge type with the
    // `Debug` text of instant_acme's ChallengeType.
    #[test]
    fn debug_names_match_instant_acme() {
        for challenge in [
            ConfiguredChallenge::Http01,
            ConfiguredChallenge::TlsAlpn01,
            ConfiguredChallenge::Dns01,
        ] {
            assert_eq!(
                format!("{challenge:?}"),
                format!("{:?}", instant_acme::ChallengeType::from(challenge))
            );
        }
    }

    #[test]
    fn challenge_directive_values_parse() {
        assert_eq!(
            parse_challenge_type("HTTP-01"),
            Some(ConfiguredChallenge::Http01)
        );
        assert_eq!(
            parse_challenge_type("tls-alpn-01"),
            Some(ConfiguredChallenge::TlsAlpn01)
        );
        assert_eq!(
            parse_challenge_type("dns-01"),
            Some(ConfiguredChallenge::Dns01)
        );
        assert_eq!(parse_challenge_type("device-attest-01"), None);
    }
}

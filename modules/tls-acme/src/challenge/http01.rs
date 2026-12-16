//! HTTP-01 ACME challenge implementation.
//!
//! The HTTP-01 challenge requires serving a specific token at a well-known URL:
//! `/.well-known/acme-challenge/<token>`

use super::Http01DataLock;

/// The well-known ACME HTTP-01 challenge path prefix.
pub const ACME_CHALLENGE_PATH_PREFIX: &str = "/.well-known/acme-challenge/";

/// Looks up `token` in the shared resolver locks. Locks that are being written
/// are skipped.
pub fn find_key_authorization(token: &str, resolvers: &[Http01DataLock]) -> Option<String> {
    resolvers.iter().find_map(|lock| {
        lock.try_read()
            .ok()?
            .as_ref()
            .filter(|challenge| challenge.token == token)
            .map(|challenge| challenge.key_authorization.clone())
    })
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use tokio::sync::RwLock;

    use super::*;
    use crate::challenge::Http01Challenge;

    fn published(token: &str, key_authorization: &str) -> Http01DataLock {
        Arc::new(RwLock::new(Some(Http01Challenge {
            token: token.to_string(),
            key_authorization: key_authorization.to_string(),
        })))
    }

    // Requirement: the stage answers a token with the key authorization
    // published for that token, and with nothing for any other token.
    #[test]
    fn key_authorization_is_found_only_for_its_token() {
        let resolvers = vec![
            Arc::new(RwLock::new(None)),
            published("token-a", "token-a.thumbprint"),
            published("token-b", "token-b.thumbprint"),
        ];
        assert_eq!(
            find_key_authorization("token-b", &resolvers).as_deref(),
            Some("token-b.thumbprint")
        );
        assert_eq!(find_key_authorization("token-c", &resolvers), None);
    }
}

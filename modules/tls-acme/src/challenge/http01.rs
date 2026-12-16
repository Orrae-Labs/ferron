//! HTTP-01 ACME challenge implementation.
//!
//! The HTTP-01 challenge requires serving a specific token at a well-known URL:
//! `/.well-known/acme-challenge/<token>`

use super::Http01DataLock;

/// The well-known ACME HTTP-01 challenge path prefix.
pub const ACME_CHALLENGE_PATH_PREFIX: &str = "/.well-known/acme-challenge/";

/// Given a request path, checks if it matches the ACME challenge path prefix,
/// and if so, looks up the token in the shared resolver locks.
pub fn find_key_authorization(path: &str, resolvers: &[Http01DataLock]) -> Option<String> {
    let token = path.strip_prefix(ACME_CHALLENGE_PATH_PREFIX)?;

    resolvers.iter().find_map(|lock| {
        lock.try_read()
            .ok()?
            .as_ref()
            .filter(|(published_token, _)| published_token == token)
            .map(|(_, key_authorization)| key_authorization.clone())
    })
}

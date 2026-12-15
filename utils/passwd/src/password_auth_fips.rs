use std::num::NonZeroU32;

use base64::{Engine, engine::general_purpose::STANDARD_NO_PAD as B64};

/// PBKDF2 iteration count, per the OWASP Password Storage Cheat Sheet.
/// The `expect` runs at compile time, so a zero count fails the build.
const ITERATIONS: NonZeroU32 =
    NonZeroU32::new(600_000).expect("PBKDF2 iteration count is non-zero");

/// Hash `password` with PBKDF2-HMAC-SHA256 and a random 16-byte salt.
///
/// # Errors
///
/// Returns an error if the system random number generator fails.
#[expect(
    clippy::redundant_pub_crate,
    reason = "binary-crate module: `pub` trips `unreachable_pub`, `pub(crate)` names the real reach"
)]
pub(crate) fn generate_hash(password: impl AsRef<[u8]>) -> std::io::Result<String> {
    let mut salt = [0u8; 16];
    getrandom::fill(&mut salt).map_err(std::io::Error::other)?;
    let mut derived = [0u8; 32];

    aws_lc_rs::pbkdf2::derive(
        aws_lc_rs::pbkdf2::PBKDF2_HMAC_SHA256,
        ITERATIONS,
        &salt,
        password.as_ref(),
        &mut derived,
    );

    Ok(format!(
        "$pbkdf2-sha256${ITERATIONS}${}${}",
        B64.encode(salt),
        B64.encode(derived)
    ))
}

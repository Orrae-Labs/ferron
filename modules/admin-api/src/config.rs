use std::collections::HashMap;
use std::net::SocketAddr;

use ferron_core::config::ServerConfigurationBlock;

#[derive(Debug, Clone)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "each bool is an independent on/off switch for one endpoint, read from its own directive; every combination is valid, so there is no state machine to model"
)]
pub struct AdminConfig {
    pub listen: SocketAddr,
    /// When `Some`, clients must send an `Authorization: Bearer <token>` header.
    /// The `/health` endpoint is always exempt from authentication.
    pub auth_token: Option<String>,
    pub health: bool,
    pub status: bool,
    pub config: bool,
    pub reload_post: bool,
    pub reload_get: bool,
    pub runtime: bool,
}

impl AdminConfig {
    /// Returns `None` when the global block has no `admin` directive, which
    /// disables the admin API.
    #[must_use]
    pub fn from_global(global_config: &ServerConfigurationBlock) -> Option<Self> {
        let admin_entries = global_config.directives.get("admin")?;
        let admin_entry = admin_entries.first()?;
        // FIXME: `admin false` is accepted by the validator and the usage text
        // (`admin [bool]`), but it still enables the admin API here, because
        // the flag value is never read.
        let empty_block = ServerConfigurationBlock::default();
        let admin_block = admin_entry.children.as_ref().unwrap_or(&empty_block);

        let listen =
            parse_listen(admin_block).unwrap_or_else(|| SocketAddr::from(([127, 0, 0, 1], 8081)));
        let auth_token = parse_string_value(admin_block, "auth_token");
        let health = parse_bool_flag(admin_block, "health").unwrap_or(true);
        let status = parse_bool_flag(admin_block, "status").unwrap_or(true);
        let config = parse_bool_flag(admin_block, "config").unwrap_or(true);
        let reload_post = parse_bool_flag(admin_block, "reload").unwrap_or(true);
        let reload_get = parse_bool_flag(admin_block, "reload_get").unwrap_or(true);
        let runtime = parse_bool_flag(admin_block, "runtime").unwrap_or(true);

        Some(Self {
            listen,
            auth_token,
            health,
            status,
            config,
            reload_post,
            reload_get,
            runtime,
        })
    }
}

fn parse_listen(block: &ServerConfigurationBlock) -> Option<SocketAddr> {
    let entries = block.directives.get("listen")?;
    let entry = entries.first()?;
    let value = entry.args.first()?;
    let addr_str = value.as_string_with_interpolations(&HashMap::new())?;
    addr_str.parse().ok()
}

fn parse_string_value(block: &ServerConfigurationBlock, directive: &str) -> Option<String> {
    let entries = block.directives.get(directive)?;
    let entry = entries.first()?;
    entry
        .args
        .first()
        .and_then(|v| v.as_string_with_interpolations(&HashMap::new()))
}

/// Accepts `true`, `false`, or bare presence (counts as `true`).
fn parse_bool_flag(block: &ServerConfigurationBlock, directive: &str) -> Option<bool> {
    let entries = block.directives.get(directive)?;
    let entry = entries.first()?;
    Some(entry.get_flag())
}

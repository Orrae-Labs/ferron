use std::collections::HashMap;

use ferron_http::HttpContext;

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct ScgiConfiguration {
    pub backend_server: String,
    pub environment: HashMap<String, String>,
}

impl ScgiConfiguration {
    pub(crate) fn from_http_ctx(ctx: &HttpContext) -> Option<Self> {
        let scgi_entry = ctx.configuration.get_entry("scgi", false)?;
        let mut backend_server = scgi_entry
            .get_value()
            .and_then(|v| v.as_string_with_interpolations(ctx));
        if backend_server.is_none() && !scgi_entry.get_flag() {
            return None;
        }
        let Some(scgi_children) = scgi_entry.children.as_ref() else {
            return Some(Self {
                backend_server: backend_server?,
                environment: HashMap::new(),
            });
        };

        if backend_server.is_none() {
            backend_server = scgi_children
                .get_value("backend")
                .and_then(|v| v.as_string_with_interpolations(ctx));
        }

        let mut environment = HashMap::new();
        if let Some(entries) = scgi_children.directives.get("environment") {
            for entry in entries {
                let mut args_iter = entry.args.iter();
                if let Some(name) = args_iter.next().and_then(|v| v.as_str())
                    && let Some(value) = args_iter
                        .next()
                        .and_then(|v| v.as_string_with_interpolations(ctx))
                {
                    environment.insert(name.to_string(), value);
                }
            }
        }

        Some(Self {
            backend_server: backend_server?,
            environment,
        })
    }
}

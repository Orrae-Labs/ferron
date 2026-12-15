use std::collections::{HashMap, HashSet};

use ferron_http::HttpContext;

/*
  cgi {
    extension ".php"
    interpreter ".php" php-cgi ...
    # or interprerter ".php" false
    environment "A" "B"
  }
*/

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct CgiConfiguration {
    pub additional_extensions: HashSet<String>,
    pub interpreters: HashMap<String, InterpreterSetting>,
    pub environment: HashMap<String, String>,
}

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) enum InterpreterSetting {
    Disabled,
    Command(Vec<String>),
}

impl CgiConfiguration {
    pub(crate) fn from_http_ctx(ctx: &HttpContext) -> Option<Self> {
        let cgi_config = ctx.configuration.get_entry("cgi", false)?;
        if !cgi_config.get_flag() {
            return None;
        }
        let Some(cgi_children) = cgi_config.children.as_ref() else {
            return Some(Self {
                additional_extensions: HashSet::new(),
                interpreters: HashMap::new(),
                environment: HashMap::new(),
            });
        };

        let mut additional_extensions = HashSet::new();
        if let Some(entries) = cgi_children.directives.get("extension") {
            for entry in entries {
                for arg in &entry.args {
                    if let Some(extension) = arg.as_str() {
                        additional_extensions.insert(extension.to_lowercase());
                    }
                }
            }
        }

        let mut interpreters = HashMap::new();
        if let Some(entries) = cgi_children.directives.get("interpreter") {
            for entry in entries {
                let mut args_iter = entry.args.iter();
                if let Some(extension) = args_iter.next().and_then(|v| v.as_str()) {
                    let is_disabled = args_iter.clone().any(|arg| arg.as_boolean() == Some(false));
                    let interpreter_args: Vec<String> = args_iter
                        .filter_map(|arg| arg.as_str().map(str::to_owned))
                        .collect();
                    interpreters.insert(
                        extension.to_string(),
                        if is_disabled || interpreter_args.is_empty() {
                            InterpreterSetting::Disabled
                        } else {
                            InterpreterSetting::Command(interpreter_args)
                        },
                    );
                }
            }
        }

        let mut environment = HashMap::new();
        if let Some(entries) = cgi_children.directives.get("environment") {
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
            additional_extensions,
            interpreters,
            environment,
        })
    }
}

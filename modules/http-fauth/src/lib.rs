#![forbid(unsafe_code)]

use std::sync::Arc;
use std::time::Duration;

use ferron_http::HttpContext;
use http_body_util::combinators::UnsyncBoxBody;

use crate::client::ForwardedAuthClient;
use crate::validator::ForwardedAuthenticationConfigurationValidator;

use crate::client::SendRequestWrapper;

mod client;
mod config;
mod stage;
mod validator;

const DEFAULT_CONCURRENT_CONNECTIONS: usize = 16384;
const DEFAULT_IDLE_TIMEOUT: Duration = Duration::from_secs(60);

/// Body type used for forwarded auth requests.
type ProxyBody = UnsyncBoxBody<bytes::Bytes, std::io::Error>;

/// Connection pool key for forwarded authentication.
#[derive(Hash, Eq, PartialEq, Clone, Debug)]
struct ConnpoolKey {
    url: String,
    unix_socket: Option<String>,
}

/// Connection pool item containing the HTTP client.
type ConnpoolItem = connpool::Item<ConnpoolKey, ConnpoolItemInner>;

/// Inner connection pool item.
struct ConnpoolItemInner {
    client: SendRequestWrapper,
}

pub struct ForwardedAuthenticationModuleLoader {
    client: ForwardedAuthClient,
}

impl Default for ForwardedAuthenticationModuleLoader {
    fn default() -> Self {
        Self {
            // FIXME: `auth_to_concurrent_conns` is validated but never applied. The pool takes its
            // global capacity only in `connpool::Pool::new`, so it is always this default.
            client: ForwardedAuthClient::new(DEFAULT_CONCURRENT_CONNECTIONS),
        }
    }
}

impl ferron_core::loader::ModuleLoader for ForwardedAuthenticationModuleLoader {
    fn register_directives(&mut self, registry: &mut ferron_core::directives::DirectiveRegistry) {
        use ferron_core::directives::{Directive, DirectiveSubblock};
        registry
            .register(
                Directive {
                    name: "auth_to",
                    usage: "auth_to <url> | auth_to { ... }",
                    description: "This directive enables forwarded authentication proxying with backend, copy, and timeout settings.",
                    applicable_protocols: Some(&["http"]),
                    global_only: false,
                    subblock_link: Some(DirectiveSubblock::custom("http_auth_to")),
                },
                DirectiveSubblock::default(),
            )
            .register(
                Directive {
                    name: "auth_to_concurrent_conns",
                    usage: "auth_to_concurrent_conns <limit>",
                    description: "This directive sets the global limit for concurrent auth-to backend connections.",
                    applicable_protocols: Some(&["http"]),
                    global_only: true,
                    subblock_link: None,
                },
                DirectiveSubblock::default(),
            );
        register_subblock_directives(registry);
    }

    fn register_global_configuration_validators(
        &mut self,
        registry: &mut Vec<Box<dyn ferron_core::config::validator::ConfigurationValidator>>,
    ) {
        registry.push(Box::new(ForwardedAuthenticationConfigurationValidator));
    }

    fn register_per_protocol_configuration_validators(
        &mut self,
        registry: &mut std::collections::HashMap<
            &'static str,
            Vec<Box<dyn ferron_core::config::validator::ConfigurationValidator>>,
        >,
    ) {
        registry
            .entry("http")
            .or_default()
            .push(Box::new(ForwardedAuthenticationConfigurationValidator));
    }

    fn register_stages(
        &mut self,
        registry: ferron_core::registry::RegistryBuilder,
    ) -> ferron_core::registry::RegistryBuilder {
        let client = Arc::new(self.client.clone());
        registry.with_stage::<HttpContext, _>(move || {
            Arc::new(stage::ForwardedAuthenticationStage::new(client.clone()))
        })
    }
}

/// Registers the connection directives inside an `auth_to { ... }` block.
fn register_subblock_directives(registry: &mut ferron_core::directives::DirectiveRegistry) {
    use ferron_core::directives::{Directive, DirectiveSubblock};
    registry
        .register(
            Directive {
                name: "url",
                usage: "url <url>",
                description: "This directive sets the forwarded authentication backend URL.",
                applicable_protocols: Some(&["http"]),
                global_only: false,
                subblock_link: None,
            },
            DirectiveSubblock::custom("http_auth_to"),
        )
        .register(
            Directive {
                name: "unix",
                usage: "unix <path>",
                description: "This directive sets the Unix socket path for the auth backend.",
                applicable_protocols: Some(&["http"]),
                global_only: false,
                subblock_link: None,
            },
            DirectiveSubblock::custom("http_auth_to"),
        )
        .register(
            Directive {
                name: "limit",
                usage: "limit <count>",
                description: "This directive sets the per-backend connection limit for auth.",
                applicable_protocols: Some(&["http"]),
                global_only: false,
                subblock_link: None,
            },
            DirectiveSubblock::custom("http_auth_to"),
        )
        .register(
            Directive {
                name: "idle_timeout",
                usage: "idle_timeout <duration>",
                description: "This directive sets the idle timeout for auth backend connections.",
                applicable_protocols: Some(&["http"]),
                global_only: false,
                subblock_link: None,
            },
            DirectiveSubblock::custom("http_auth_to"),
        )
        .register(
            Directive {
                name: "no_verification",
                usage: "no_verification [bool]",
                description:
                    "This directive disables TLS certificate verification for the auth backend.",
                applicable_protocols: Some(&["http"]),
                global_only: false,
                subblock_link: None,
            },
            DirectiveSubblock::custom("http_auth_to"),
        );
    register_request_directives(registry);
}

/// Registers the request and response handling directives inside an `auth_to { ... }` block.
fn register_request_directives(registry: &mut ferron_core::directives::DirectiveRegistry) {
    use ferron_core::directives::{Directive, DirectiveSubblock};
    registry
        .register(
            Directive {
                name: "copy",
                usage: "copy <header>...",
                description: "This directive copies headers from the auth response to the original request.",
                applicable_protocols: Some(&["http"]),
                global_only: false,
                subblock_link: None,
            },
            DirectiveSubblock::custom("http_auth_to"),
        )
        .register(
            Directive {
                name: "request_header",
                usage: "request_header +Name <value> | request_header -Name | request_header Name <value>",
                description: "This directive adds, removes, or replaces a header on the request sent to the auth backend.",
                applicable_protocols: Some(&["http"]),
                global_only: false,
                subblock_link: None,
            },
            DirectiveSubblock::custom("http_auth_to"),
        )
        .register(
            Directive {
                name: "last",
                usage: "last [bool]",
                description: "This directive stops processing further auth_to entries on match.",
                applicable_protocols: Some(&["http"]),
                global_only: false,
                subblock_link: None,
            },
            DirectiveSubblock::custom("http_auth_to"),
        )
        .register(
            Directive {
                name: "intercept_errors",
                usage: "intercept_errors [bool]",
                description: "This directive enables interception of upstream error responses for custom handling.",
                applicable_protocols: Some(&["http"]),
                global_only: false,
                subblock_link: None,
            },
            DirectiveSubblock::custom("http_auth_to"),
        )
        .register(
            Directive {
                name: "append_uri",
                usage: "append_uri [bool]",
                description: "This directive enables appending the URI to the backend URL.",
                applicable_protocols: Some(&["http"]),
                global_only: false,
                subblock_link: None,
            },
            DirectiveSubblock::custom("http_auth_to"),
        )
        .register(
            Directive {
                name: "method",
                usage: "method <method>",
                description: "This directive sets the HTTP method used for forwarded authentication. Default: GET",
                applicable_protocols: Some(&["http"]),
                global_only: false,
                subblock_link: None,
            },
            DirectiveSubblock::custom("http_auth_to"),
        );
}

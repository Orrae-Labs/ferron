use std::collections::HashMap;

use ferron_dns::DnsContext;

pub(super) fn required_string(
    ctx: &DnsContext,
    key: &str,
    provider: &str,
) -> anyhow::Result<String> {
    ctx.config
        .get_value(key)
        .and_then(|v| v.as_string_with_interpolations(&HashMap::new()))
        .ok_or_else(|| anyhow::anyhow!("Missing or invalid `{key}` for '{provider}' DNS provider"))
}

pub(super) fn opt_string(ctx: &DnsContext, key: &str) -> Option<String> {
    ctx.config
        .get_value(key)
        .and_then(|v| v.as_string_with_interpolations(&HashMap::new()))
}

pub(super) fn opt_bool(ctx: &DnsContext, key: &str) -> Option<bool> {
    ctx.config
        .get_value(key)
        .and_then(ferron_core::config::ServerConfigurationValue::as_boolean)
}

macro_rules! dns_provider {
    ($struct:ident, $name:literal, $key:literal, $updater:ident, $ttl:expr_2021) => {
        pub(super) struct $struct;

        impl ::ferron_core::providers::Provider<::ferron_dns::DnsContext> for $struct {
            fn name(&self) -> &'static str {
                $name
            }

            fn execute(
                &self,
                ctx: &mut ::ferron_dns::DnsContext,
            ) -> ::std::result::Result<(), Box<dyn ::std::error::Error>> {
                let credential = $crate::providers::util::required_string(ctx, $key, $name)?;
                ctx.client = ::std::option::Option::Some(::std::sync::Arc::new(
                    $crate::client::DnsStalwartClient::new(
                        ::dns_update_lite::DnsUpdater::$updater(
                            &credential,
                            ::std::option::Option::None,
                        )?,
                        $ttl,
                    ),
                ));
                ::std::result::Result::Ok(())
            }
        }
    };
}

macro_rules! register_providers {
    ($registry:ident, $($mod:ident => $provider:ident),+ $(,)?) => {
        $registry $(
            .with_provider::<::ferron_dns::DnsContext, _>(
                || ::std::sync::Arc::new($mod::$provider)
            )
        )+
    };
}

macro_rules! register_simple_providers {
    ($registry:ident, $($provider:ident),+ $(,)?) => {
        $registry $(
            .with_provider::<::ferron_dns::DnsContext, _>(
                || ::std::sync::Arc::new(simple::$provider)
            )
        )+
    };
}

pub(super) use {dns_provider, register_providers, register_simple_providers};

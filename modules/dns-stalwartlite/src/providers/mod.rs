mod dnsimple;
mod googlecloud;
mod ovh;
mod porkbun;
mod rfc2136;
mod route53;
mod simple;
mod spaceship;

mod util;

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn register_providers(
    registry: ferron_core::registry::RegistryBuilder,
) -> ferron_core::registry::RegistryBuilder {
    let registry = crate::register_providers!(registry,
        dnsimple => DnsimpleDnsProvider,
        googlecloud => GoogleCloudDnsProvider,
        ovh => OvhDnsProvider,
        porkbun => PorkbunDnsProvider,
        rfc2136 => Rfc2136DnsProvider,
        route53 => Route53DnsProvider,
        spaceship => SpaceshipDnsProvider,
    );
    crate::register_simple_providers!(
        registry,
        BunnyDnsProvider,
        CloudflareDnsProvider,
        DesecDnsProvider,
        DigitalOceanDnsProvider,
    )
}

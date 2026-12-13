//! HTTP dynamic compression module for Ferron.
//!
//! Provides a pipeline stage for on-the-fly response body compression
//! based on the client's `Accept-Encoding` header.
//!
//! Supported algorithms: gzip, brotli, deflate, zstd, and the RFC 9842
//! dictionary encodings `dcz` and `dcb` against configured dictionaries.

#![forbid(unsafe_code)]

#[expect(
    clippy::redundant_pub_crate,
    reason = "the stage and validator modules share these items; rustc's unreachable_pub rejects `pub` here"
)]
mod dictionary;
mod stage;
#[cfg(test)]
#[cfg(unix)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "test helpers shared by sibling test modules; rustc's unreachable_pub rejects `pub` here"
)]
mod test_support;
mod validator;

use std::sync::Arc;

use ferron_core::config::validator::ConfigurationValidator;
use ferron_core::loader::ModuleLoader;
use ferron_core::registry::RegistryBuilder;
use ferron_http::HttpContext;

use dictionary::{DictionaryTable, SharedDictionaries};
use stage::{DictionaryServingStage, DynamicCompressionStage};
use validator::DynamicCompressionConfigurationValidator;

/// Module loader for the HTTP dynamic compression module.
///
/// Registers:
/// - Per-protocol configuration validator for the `dynamic_compressed` and
///   `compression_dictionary` directives
/// - Pipeline stage: `DynamicCompressionStage`
///
/// Note: This loader does not register any `Module` instances. All functionality
/// is provided through pipeline stages. The loader owns the dictionary table:
/// it loads the configured dictionaries on every configuration load and
/// shares the table with the stage.
#[derive(Default)]
pub struct HttpCompressionModuleLoader {
    dictionaries: SharedDictionaries,
}

impl ModuleLoader for HttpCompressionModuleLoader {
    fn register_global_configuration_validators(
        &mut self,
        registry: &mut Vec<Box<dyn ConfigurationValidator>>,
    ) {
        registry.push(Box::new(DynamicCompressionConfigurationValidator));
    }

    fn register_directives(&mut self, registry: &mut ferron_core::directives::DirectiveRegistry) {
        use ferron_core::directives::{Directive, DirectiveSubblock};
        registry.register(
            Directive {
                name: "dynamic_compressed",
                usage: "dynamic_compressed [bool]",
                description: "This directive enables on-the-fly compression for dynamic responses using Zstandard, Brotli, gzip, or Deflate.",
                applicable_protocols: Some(&["http"]),
                global_only: false,
                subblock_link: None,
            },
            DirectiveSubblock::default(),
        );
        registry.register(
            Directive {
                name: dictionary::DIRECTIVE,
                usage: "compression_dictionary <file> <match>",
                description: "This directive serves a file as an RFC 9842 compression dictionary for URLs matching the pattern, and compresses dynamic responses on those URLs against it for clients that hold it.",
                applicable_protocols: Some(&["http"]),
                global_only: false,
                subblock_link: None,
            },
            DirectiveSubblock::default(),
        );
    }

    fn register_per_protocol_configuration_validators(
        &mut self,
        registry: &mut std::collections::HashMap<
            &'static str,
            Vec<Box<dyn ConfigurationValidator>>,
        >,
    ) {
        registry
            .entry("http")
            .or_default()
            .push(Box::new(DynamicCompressionConfigurationValidator));
    }

    fn register_stages(&mut self, registry: RegistryBuilder) -> RegistryBuilder {
        let dictionaries = Arc::clone(&self.dictionaries);
        let serving = Arc::clone(&self.dictionaries);
        registry
            .with_stage::<HttpContext, _>(move || {
                Arc::new(DynamicCompressionStage::new(Arc::clone(&dictionaries)))
            })
            .with_stage::<HttpContext, _>(move || {
                Arc::new(DictionaryServingStage::new(Arc::clone(&serving)))
            })
    }

    fn register_modules(
        &mut self,
        _registry: Arc<ferron_core::registry::Registry>,
        _modules: &mut Vec<Arc<dyn ferron_core::Module>>,
        config: Arc<ferron_core::config::ServerConfiguration>,
    ) -> Result<(), Box<dyn std::error::Error>> {
        let table = DictionaryTable::load(&config)?;
        self.dictionaries.store(Arc::new(table));
        Ok(())
    }
}

#![forbid(unsafe_code)]

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use ferron_core::config::ServerConfigurationValue;
use ferron_core::config::validator::{ConfigurationValidationError, ConfigurationValidator};
use ferron_core::loader::ModuleLoader;
use ferron_core::providers::Provider;
use ferron_core::{config_validator_scoped_key, validate_directive};
use ferron_observability::{
    AccessVisitor, ApplicationLogFormatterContext, LogAttributeValue, LogFormatterContext, LogLevel,
};
use serde_json::{Map, Value};

/// The access-log fields a formatter writes. A `fields` directive with no
/// names selects every field, the same as leaving the directive out.
enum FieldFilter {
    All,
    Only(HashSet<String>),
}

impl FieldFilter {
    fn from_log_config(log_config: &ferron_core::config::ServerConfigurationBlock) -> Self {
        let names: HashSet<String> =
            log_config
                .directives
                .get("fields")
                .map_or_default(|entries| {
                    entries
                        .iter()
                        .flat_map(|entry| entry.args.iter())
                        .filter_map(|arg| arg.as_string_with_interpolations(&HashMap::new()))
                        .collect()
                });
        if names.is_empty() {
            Self::All
        } else {
            Self::Only(names)
        }
    }

    fn includes(&self, name: &str) -> bool {
        match self {
            Self::All => true,
            Self::Only(names) => names.contains(name),
        }
    }
}

struct JsonVisitor {
    inner: Map<String, Value>,
    field_filter: FieldFilter,
}

impl AccessVisitor for JsonVisitor {
    fn field_string(&mut self, name: &str, value: &str) {
        if self.field_filter.includes(name) {
            self.inner
                .insert(name.to_string(), Value::String(value.to_string()));
        }
    }

    fn field_u64(&mut self, name: &str, value: u64) {
        if self.field_filter.includes(name) {
            self.inner
                .insert(name.to_string(), Value::Number(value.into()));
        }
    }

    fn field_f64(&mut self, name: &str, value: f64) {
        if self.field_filter.includes(name)
            && let Some(n) = serde_json::Number::from_f64(value)
        {
            self.inner.insert(name.to_string(), Value::Number(n));
        }
    }

    fn field_bool(&mut self, name: &str, value: bool) {
        if self.field_filter.includes(name) {
            self.inner.insert(name.to_string(), Value::Bool(value));
        }
    }
}

struct JsonFormatObservabilityProvider;

impl Provider<LogFormatterContext> for JsonFormatObservabilityProvider {
    fn name(&self) -> &'static str {
        "json"
    }

    fn execute(&self, ctx: &mut LogFormatterContext) -> Result<(), Box<dyn std::error::Error>> {
        let mut visitor = JsonVisitor {
            inner: Map::default(),
            field_filter: FieldFilter::from_log_config(&ctx.log_config),
        };
        ctx.access_event.visit(&mut visitor);
        ctx.output = Some(serde_json::to_string(&visitor.inner)?);
        Ok(())
    }
}

struct JsonApplicationFormatObservabilityProvider;

impl Provider<ApplicationLogFormatterContext> for JsonApplicationFormatObservabilityProvider {
    fn name(&self) -> &'static str {
        "json"
    }

    fn execute(
        &self,
        ctx: &mut ApplicationLogFormatterContext,
    ) -> Result<(), Box<dyn std::error::Error>> {
        let mut json_attributes_map = serde_json::Map::new();
        ctx.log_event.attributes.iter().for_each(|(k, v)| {
            json_attributes_map.insert(
                k.to_string(),
                match v {
                    LogAttributeValue::Bool(b) => serde_json::json!(b),
                    LogAttributeValue::String(s) => serde_json::json!(s),
                    LogAttributeValue::StaticStr(s) => serde_json::json!(s),
                    LogAttributeValue::I64(i) => serde_json::json!(i),
                    LogAttributeValue::F64(f) => serde_json::json!(f),
                },
            );
        });

        let mut json_map = serde_json::Map::new();
        json_map.insert(
            "timestamp".to_string(),
            serde_json::json!(&std::time::UNIX_EPOCH.elapsed().map(|d| d.as_millis()).ok()),
        );
        json_map.insert(
            "level".to_string(),
            serde_json::json!(match ctx.log_event.level {
                LogLevel::Error => "ERROR",
                LogLevel::Warn => "WARN",
                LogLevel::Info => "INFO",
                LogLevel::Debug => "DEBUG",
            }),
        );
        json_map.insert(
            "summary".to_string(),
            serde_json::json!(&ctx.log_event.summary),
        );
        json_map.insert(
            "target".to_string(),
            serde_json::json!(&ctx.log_event.target),
        );
        json_map.insert(
            "attributes".to_string(),
            serde_json::Value::Object(json_attributes_map),
        );

        if let Some(trace_context) = &ctx.log_event.trace_context {
            json_map.insert(
                "trace_context".to_string(),
                serde_json::json!({
                    "trace_id": std::str::from_utf8(&trace_context.trace_id).ok(),
                    "span_id": std::str::from_utf8(&trace_context.span_id).ok(),
                    "sampled": trace_context.sampled
                }),
            );
        } else {
            json_map.insert("trace_context".to_string(), serde_json::Value::Null);
        }

        ctx.output = Some(serde_json::Value::Object(json_map).to_string());

        Ok(())
    }
}

pub struct JsonFormatObservabilityModuleLoader;

impl ModuleLoader for JsonFormatObservabilityModuleLoader {
    fn register_providers(
        &mut self,
        registry: ferron_core::registry::RegistryBuilder,
    ) -> ferron_core::registry::RegistryBuilder {
        registry
            .with_provider::<LogFormatterContext, _>(|| Arc::new(JsonFormatObservabilityProvider))
            .with_provider::<ApplicationLogFormatterContext, _>(|| {
                Arc::new(JsonApplicationFormatObservabilityProvider)
            })
    }

    fn register_directives(&mut self, registry: &mut ferron_core::directives::DirectiveRegistry) {
        use ferron_core::directives::{Directive, DirectiveSubblock};
        registry.register(
            Directive {
                name: "fields",
                usage: "fields <name>...",
                description: "This directive specifies the log field names to include in JSON output. Empty means all fields.",
                applicable_protocols: None,
                global_only: false,
                subblock_link: None,
            },
            DirectiveSubblock::custom("observability"),
        );
    }

    fn register_scoped_configuration_validators(
        &mut self,
        registry: &mut std::collections::HashMap<
            ferron_core::config::validator::ConfigurationValidatorScopedKey,
            Box<dyn ferron_core::config::validator::ConfigurationValidator>,
        >,
    ) {
        registry.insert(
            config_validator_scoped_key!("logformat", "json"),
            Box::new(JsonFormatLogFormatConfigurationValidator),
        );
        registry.insert(
            config_validator_scoped_key!("logformat_application", "json"),
            Box::new(JsonFormatLogApplicationFormatConfigurationValidator),
        );
    }
}

struct JsonFormatLogFormatConfigurationValidator;

impl ConfigurationValidator for JsonFormatLogFormatConfigurationValidator {
    fn validate_block(
        &self,
        config: &ferron_core::config::ServerConfigurationBlock,
        validator_ctx: &mut ferron_core::config::validator::ConfigurationValidatorContext,
    ) -> Result<(), ConfigurationValidationError> {
        validate_directive!(config, validator_ctx.used_directives, fields, optional args(*) => [ServerConfigurationValue::String(_, _) | ServerConfigurationValue::InterpolatedString(_, _)], {});

        Ok(())
    }
}

struct JsonFormatLogApplicationFormatConfigurationValidator;

impl ConfigurationValidator for JsonFormatLogApplicationFormatConfigurationValidator {
    fn validate_block(
        &self,
        _config: &ferron_core::config::ServerConfigurationBlock,
        _validator_ctx: &mut ferron_core::config::validator::ConfigurationValidatorContext,
    ) -> Result<(), ConfigurationValidationError> {
        // STUB: currently, there are no additional directives that need to be validated

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn log_config_with_fields(names: &[&str]) -> ferron_core::config::ServerConfigurationBlock {
        let entry = ferron_core::config::ServerConfigurationDirectiveEntry {
            args: names
                .iter()
                .map(|name| ServerConfigurationValue::String((*name).to_string(), None))
                .collect(),
            ..Default::default()
        };
        ferron_core::config::ServerConfigurationBlock {
            directives: Arc::new(std::iter::once(("fields".to_string(), vec![entry])).collect()),
            ..Default::default()
        }
    }

    #[test]
    fn fields_directive_without_names_selects_all() {
        let filter = FieldFilter::from_log_config(&log_config_with_fields(&[]));
        assert!(matches!(filter, FieldFilter::All));
    }

    #[test]
    fn missing_fields_directive_selects_all() {
        let filter =
            FieldFilter::from_log_config(&ferron_core::config::ServerConfigurationBlock::default());
        assert!(matches!(filter, FieldFilter::All));
    }

    #[test]
    fn fields_directive_with_names_selects_only_those() {
        let filter = FieldFilter::from_log_config(&log_config_with_fields(&["method", "status"]));
        assert!(filter.includes("method"));
        assert!(filter.includes("status"));
        assert!(!filter.includes("path"));
    }

    #[test]
    fn all_filter_writes_every_field() {
        let mut visitor = JsonVisitor {
            inner: Map::default(),
            field_filter: FieldFilter::All,
        };
        visitor.field_string("method", "GET");
        visitor.field_u64("status", 200);
        visitor.field_bool("is_secure", true);

        assert_eq!(visitor.inner.len(), 3);
    }

    #[test]
    fn only_filter_writes_the_listed_fields() {
        let mut visitor = JsonVisitor {
            inner: Map::default(),
            field_filter: FieldFilter::Only(HashSet::from([
                "method".to_string(),
                "status".to_string(),
            ])),
        };
        visitor.field_string("method", "GET");
        visitor.field_string("path", "/secret");
        visitor.field_u64("status", 200);

        assert_eq!(visitor.inner.len(), 2);
        assert_eq!(visitor.inner.get("method"), Some(&Value::from("GET")));
        assert_eq!(visitor.inner.get("status"), Some(&Value::from(200_u64)));
        assert!(!visitor.inner.contains_key("path"));
    }
}

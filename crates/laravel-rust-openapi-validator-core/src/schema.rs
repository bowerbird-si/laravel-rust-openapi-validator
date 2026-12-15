//! OpenAPI 3.0 and 3.1 schema keyword and format validation.
//!
//! Builds on `laravel-rust-json-schema-core` for standard JSON Schema leaf keywords
//! (`multipleOf`, `minimum`, `maximum`, `exclusiveMinimum`, `exclusiveMaximum`, `minLength`,
//! `maxLength`, `pattern`, `minItems`, `maxItems`, `uniqueItems`, `minProperties`, `maxProperties`,
//! `enum`) and on `laravel-rust-uri-core` for `format: uri`, while faithfully implementing
//! OpenAPI-specific semantics (`nullable`, `readOnly`/`writeOnly`, `BreadCrumb`, `FormatRegistry`,
//! and OpenAPI error types).
//!
//! PHP equivalents: `League\OpenAPIValidation\Schema\SchemaValidator`, `FormatsContainer`, and
//! `League\OpenAPIValidation\Schema\Keywords\*`.

use std::collections::{HashMap, HashSet};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use laravel_rust_json_schema_core::{
    CheckMode, ConstraintError, Draft, SecurityLimits as JsonSchemaLimits, Validator as JsonSchemaValidator,
};
use laravel_rust_uri_core::uri_string;
use regex::RegexBuilder;
use serde_json::{Map, Value};

use crate::document::{DocNodeRef, OpenApiSpec};
use crate::error::{BreadCrumb, SchemaError, ValidationError};
use crate::limits::SecurityLimits;

/// Whether data is being validated as an HTTP request or an HTTP response.
///
/// Affects `readOnly` and `writeOnly` properties in `required` checks:
/// - In [`ValidationStrategy::Request`], missing `readOnly` required properties are allowed.
/// - In [`ValidationStrategy::Response`], missing `writeOnly` required properties are allowed.
///
/// PHP: `SchemaValidator::VALIDATE_AS_REQUEST` / `SchemaValidator::VALIDATE_AS_RESPONSE`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ValidationStrategy {
    /// Validate as a request (`readOnly` required properties are not required).
    Request,
    /// Validate as a response (`writeOnly` required properties are not required).
    #[default]
    Response,
}

/// Custom format predicate function type.
pub type FormatChecker = Arc<dyn Fn(&Value) -> bool + Send + Sync>;

/// Extensible registry of OpenAPI `type` + `format` validators.
///
/// Unlike PHP's global static `FormatsContainer`, each `FormatRegistry` is owned by a validator
/// instance so concurrent validators never interfere with one another.
///
/// PHP: `League\OpenAPIValidation\Schema\TypeFormats\FormatsContainer`.
#[derive(Clone)]
pub struct FormatRegistry {
    formats: HashMap<(String, String), FormatChecker>,
}

impl std::fmt::Debug for FormatRegistry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut keys: Vec<(&str, &str)> = self
            .formats
            .keys()
            .map(|(t, fmt)| (t.as_str(), fmt.as_str()))
            .collect();
        keys.sort_unstable();
        f.debug_struct("FormatRegistry")
            .field("registered", &keys)
            .finish()
    }
}

impl Default for FormatRegistry {
    fn default() -> Self {
        Self::with_defaults()
    }
}

impl FormatRegistry {
    /// Creates an empty format registry (PHP: `FormatsContainer::flush()`).
    #[must_use]
    pub fn empty() -> Self {
        Self {
            formats: HashMap::new(),
        }
    }

    /// Creates a registry populated with all built-in OpenAPI formats shipped by
    /// `league/openapi-psr7-validator` 0.24 (PHP: `FormatsContainer::addDefaults()`).
    #[must_use]
    pub fn with_defaults() -> Self {
        let mut reg = Self::empty();
        reg.add_defaults();
        reg
    }

    /// Removes all registered formats (PHP: `FormatsContainer::flush()`).
    pub fn flush(&mut self) {
        self.formats.clear();
    }

    /// Registers all built-in OpenAPI formats (PHP: `FormatsContainer::addDefaults()`).
    pub fn add_defaults(&mut self) {
        self.register_format("string", "byte", |v| v.as_str().is_some_and(validate_format_byte));
        self.register_format("string", "date", |v| v.as_str().is_some_and(validate_format_date));
        self.register_format("string", "date-time", |v| {
            v.as_str().is_some_and(validate_format_datetime)
        });
        self.register_format("string", "email", |v| {
            v.as_str().is_some_and(validate_format_email)
        });
        self.register_format("string", "hostname", |v| {
            v.as_str().is_some_and(validate_format_hostname)
        });
        self.register_format("string", "uri", |v| v.as_str().is_some_and(validate_format_uri));
        self.register_format("string", "uuid", |v| v.as_str().is_some_and(validate_format_uuid));
        self.register_format("string", "ipv4", |v| v.as_str().is_some_and(validate_format_ipv4));
        self.register_format("string", "ipv6", |v| v.as_str().is_some_and(validate_format_ipv6));
        self.register_format("number", "float", |v| v.as_f64().is_some_and(f64::is_finite));
        self.register_format("number", "double", |v| v.as_f64().is_some_and(f64::is_finite));
    }

    /// Registers a custom format validator for `(value_type, format)`.
    ///
    /// PHP: `FormatsContainer::registerFormat(string $type, string $format, $callable)`.
    pub fn register_format<F>(&mut self, value_type: impl Into<String>, format: impl Into<String>, checker: F)
    where
        F: Fn(&Value) -> bool + Send + Sync + 'static,
    {
        self.formats
            .insert((value_type.into(), format.into()), Arc::new(checker));
    }

    /// Looks up the validator for `(value_type, format)`.
    ///
    /// PHP: `FormatsContainer::getFormat(string $type, string $format)`.
    #[must_use]
    pub fn get_format(&self, value_type: &str, format: &str) -> Option<&FormatChecker> {
        self.formats.get(&(value_type.to_owned(), format.to_owned()))
    }
}

/// Validates JSON values against an OpenAPI 3.0 or 3.1 Schema Object.
///
/// PHP: `League\OpenAPIValidation\Schema\SchemaValidator`.
#[derive(Clone, Debug)]
pub struct SchemaValidator {
    strategy: ValidationStrategy,
    formats: FormatRegistry,
    limits: SecurityLimits,
}

impl Default for SchemaValidator {
    fn default() -> Self {
        Self::new(ValidationStrategy::Response)
    }
}

impl SchemaValidator {
    /// Creates a new schema validator with the given [`ValidationStrategy`].
    #[must_use]
    pub fn new(strategy: ValidationStrategy) -> Self {
        Self {
            strategy,
            formats: FormatRegistry::with_defaults(),
            limits: SecurityLimits::default(),
        }
    }

    /// Overrides the [`FormatRegistry`] used for `format` assertions.
    #[must_use]
    pub fn with_formats(mut self, formats: FormatRegistry) -> Self {
        self.formats = formats;
        self
    }

    /// Overrides the [`SecurityLimits`] enforced during validation.
    #[must_use]
    pub fn with_limits(mut self, limits: SecurityLimits) -> Self {
        self.limits = limits;
        self
    }

    /// Validates a standalone JSON value against a standalone OpenAPI schema JSON object.
    ///
    /// PHP: `SchemaValidator::validate($data, Schema $schema, ?BreadCrumb $breadCrumb)`.
    pub fn validate(&self, data: &Value, schema: &Value) -> Result<(), SchemaError> {
        self.validate_with_breadcrumb(data, schema, &BreadCrumb::new())
    }

    /// Validates a standalone JSON value against a standalone OpenAPI schema with an initial
    /// [`BreadCrumb`].
    pub fn validate_with_breadcrumb(
        &self,
        data: &Value,
        schema: &Value,
        breadcrumb: &BreadCrumb,
    ) -> Result<(), SchemaError> {
        let mut steps = 0usize;
        self.validate_node_inner(None, 0, data, schema, breadcrumb, 0, &mut steps)
    }

    /// Validates a value against a schema node inside an [`OpenApiSpec`] (resolving `$ref`s),
    /// charging work against a caller-supplied message-level step counter.
    pub(crate) fn validate_in_spec_with_budget(
        &self,
        spec: &OpenApiSpec,
        data: &Value,
        schema_node: DocNodeRef<'_>,
        breadcrumb: &BreadCrumb,
        steps: &mut usize,
    ) -> Result<(), SchemaError> {
        self.validate_node_inner(
            Some(spec),
            schema_node.doc_id,
            data,
            schema_node.value,
            breadcrumb,
            0,
            steps,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn validate_node_inner(
        &self,
        spec: Option<&OpenApiSpec>,
        doc_id: usize,
        data: &Value,
        schema: &Value,
        breadcrumb: &BreadCrumb,
        depth: usize,
        steps: &mut usize,
    ) -> Result<(), SchemaError> {
        *steps += 1;
        if *steps > self.limits.max_validation_steps {
            return Err(SchemaError::LimitExceeded {
                limit: "max_validation_steps",
                detail: format!(
                    "schema validation step budget exceeded limit of {}",
                    self.limits.max_validation_steps
                ),
            });
        }
        if depth > self.limits.max_schema_depth {
            return Err(SchemaError::LimitExceeded {
                limit: "max_schema_depth",
                detail: format!(
                    "schema validation depth exceeded limit of {}",
                    self.limits.max_schema_depth
                ),
            });
        }

        // OpenAPI 3.1 boolean schemas (`true` / `false`).
        if let Some(b) = schema.as_bool() {
            return if b {
                Ok(())
            } else {
                Err(SchemaError::KeywordMismatch {
                    keyword: "false".to_owned(),
                    message: "Boolean schema false rejects all values".to_owned(),
                    breadcrumb: breadcrumb.clone(),
                })
            };
        }

        let Some(schema_obj) = schema.as_object() else {
            return Err(SchemaError::InvalidSchema {
                message: "OpenAPI schema must be an object or boolean".to_owned(),
            });
        };

        // Resolve `$ref` chain with cycle/depth protection, then evaluate any OpenAPI 3.1 sibling
        // keywords conjunctively alongside the referenced schema.
        if let Some(ref_str) = schema_obj.get("$ref").and_then(Value::as_str) {
            let Some(spec) = spec else {
                return Err(SchemaError::InvalidSchema {
                    message: format!("Cannot resolve $ref '{ref_str}' without an OpenAPI document"),
                });
            };
            let target = spec
                .resolve_ref_once(doc_id, ref_str)
                .map_err(validation_to_schema_err)?;
            self.validate_node_inner(
                Some(spec),
                target.doc_id,
                data,
                target.value,
                breadcrumb,
                depth + 1,
                steps,
            )?;
            if schema_obj.len() == 1 {
                return Ok(());
            }
        }

        let res = self.validate_object_schema(spec, doc_id, data, schema_obj, breadcrumb, depth, steps);
        res.map_err(|e| e.hydrate_breadcrumb(breadcrumb))
    }

    #[allow(clippy::too_many_arguments)]
    fn validate_object_schema(
        &self,
        spec: Option<&OpenApiSpec>,
        doc_id: usize,
        data: &Value,
        schema: &Map<String, Value>,
        breadcrumb: &BreadCrumb,
        depth: usize,
        steps: &mut usize,
    ) -> Result<(), SchemaError> {
        // 1. Nullable (OpenAPI 3.0 `nullable` + OpenAPI 3.1 `type: ["...", "null"]`).
        // Matches PHP cebe/openapi + SchemaValidator:
        // - If `nullable` is explicitly set, use its boolean value.
        // - Else if `type` is set (like cebe/openapi's default), nullable defaults to false
        //   unless `type` is an array containing `"null"` or is `"null"`.
        // - Else (empty / untyped schema), nullable defaults to true.
        let nullable_explicit = schema.get("nullable").and_then(Value::as_bool);
        let nullable_by_type = schema.get("type").is_some_and(|t| match t {
            Value::String(s) => s == "null",
            Value::Array(arr) => arr.iter().any(|item| item.as_str() == Some("null")),
            _ => false,
        });
        let nullable = match nullable_explicit {
            Some(b) => b,
            None => schema.get("type").is_none(),
        };

        if data.is_null() {
            if !nullable && !nullable_by_type {
                return Err(SchemaError::KeywordMismatch {
                    keyword: "nullable".to_owned(),
                    message: "Value cannot be null".to_owned(),
                    breadcrumb: breadcrumb.clone(),
                });
            }
            // Null passed the nullable gate; skip type-specific constraints (e.g., minLength on
            // `type: string, nullable: true`), but still evaluate value-agnostic assertions
            // (`enum`, `const`, `allOf`, `oneOf`, `anyOf`, `not`).
            if let Some(enum_val) = schema.get("enum") {
                self.validate_enum(data, enum_val, breadcrumb)?;
            }
            if let Some(const_val) = schema.get("const") {
                self.validate_const(data, const_val, breadcrumb)?;
            }
            if let Some(all_of) = schema.get("allOf") {
                self.validate_all_of(spec, doc_id, data, all_of, breadcrumb, depth, steps)?;
            }
            if let Some(one_of) = schema.get("oneOf") {
                self.validate_one_of(spec, doc_id, data, one_of, breadcrumb, depth, steps)?;
            }
            if let Some(any_of) = schema.get("anyOf") {
                self.validate_any_of(spec, doc_id, data, any_of, breadcrumb, depth, steps)?;
            }
            if let Some(not_schema) = schema.get("not") {
                self.validate_not(spec, doc_id, data, not_schema, breadcrumb, depth, steps)?;
            }
            return Ok(());
        }

        // 2. Type and format.
        if let Some(type_val) = schema.get("type") {
            let format = schema.get("format").and_then(Value::as_str);
            self.validate_type_and_format(data, type_val, format, breadcrumb)?;
        }

        // 3. Leaf JSON Schema keywords delegated to `laravel-rust-json-schema-core`
        //    (plus defensive type checks matching `league/openapi-psr7-validator` 0.24).
        self.validate_leaf_keywords(spec, data, schema, breadcrumb)?;

        // 4. Required properties (respecting `readOnly` / `writeOnly` strategy).
        if let Some(req_val) = schema.get("required") {
            self.validate_required(spec, doc_id, data, schema, req_val, breadcrumb)?;
        }

        // 5. Enum and OpenAPI 3.1 `const` (exact numeric/value equality).
        if let Some(enum_val) = schema.get("enum") {
            self.validate_enum(data, enum_val, breadcrumb)?;
        }
        if let Some(const_val) = schema.get("const") {
            self.validate_const(data, const_val, breadcrumb)?;
        }

        // 6. Array items.
        if let Some(items_schema) = schema.get("items") {
            self.validate_items(spec, doc_id, data, schema, items_schema, breadcrumb, depth, steps)?;
        }

        // 7. Object properties and additionalProperties (also applies to untyped object schemas).
        let is_object_schema = schema_has_type(schema, "object");
        let has_properties = schema
            .get("properties")
            .and_then(Value::as_object)
            .is_some_and(|m| !m.is_empty());
        let has_additional = schema.contains_key("additionalProperties");
        if (is_object_schema || data.is_object()) && (has_properties || has_additional) {
            self.validate_properties(spec, doc_id, data, schema, breadcrumb, depth, steps)?;
        }

        // 8. Composition keywords: allOf, oneOf, anyOf, not.
        if let Some(all_of) = schema.get("allOf") {
            self.validate_all_of(spec, doc_id, data, all_of, breadcrumb, depth, steps)?;
        }
        if let Some(one_of) = schema.get("oneOf") {
            self.validate_one_of(spec, doc_id, data, one_of, breadcrumb, depth, steps)?;
        }
        if let Some(any_of) = schema.get("anyOf") {
            self.validate_any_of(spec, doc_id, data, any_of, breadcrumb, depth, steps)?;
        }
        if let Some(not_schema) = schema.get("not") {
            self.validate_not(spec, doc_id, data, not_schema, breadcrumb, depth, steps)?;
        }

        // 9. Discriminator: upstream league/openapi-psr7-validator 0.24 is an explicit no-op stub.

        Ok(())
    }

    fn validate_type_and_format(
        &self,
        data: &Value,
        type_val: &Value,
        format: Option<&str>,
        breadcrumb: &BreadCrumb,
    ) -> Result<(), SchemaError> {
        let types: Vec<&str> = match type_val {
            Value::String(s) => vec![s.as_str()],
            Value::Array(arr) => {
                let mut out = Vec::with_capacity(arr.len());
                for item in arr {
                    let Some(s) = item.as_str() else {
                        return Err(SchemaError::InvalidSchema {
                            message: "Schema 'type' array items must be strings".to_owned(),
                        });
                    };
                    out.push(s);
                }
                out
            }
            _ => {
                return Err(SchemaError::InvalidSchema {
                    message: "Schema 'type' must be a string or array of strings".to_owned(),
                });
            }
        };

        let mut matched_type: Option<&str> = None;
        for &ty in &types {
            match ty {
                "object" => {
                    if data.is_object() {
                        matched_type = Some("object");
                    }
                }
                "array" => {
                    if data.is_array() {
                        matched_type = Some("array");
                    }
                }
                "boolean" => {
                    if data.is_boolean() {
                        matched_type = Some("boolean");
                    }
                }
                "number" => {
                    if data.is_number() {
                        matched_type = Some("number");
                    }
                }
                "integer" => {
                    if is_json_integer(data) {
                        matched_type = Some("integer");
                    }
                }
                "string" => {
                    if data.is_string() {
                        matched_type = Some("string");
                    }
                }
                "null" => {
                    if data.is_null() {
                        matched_type = Some("null");
                    }
                }
                unknown => {
                    return Err(SchemaError::InvalidSchema {
                        message: format!("Type '{unknown}' is unexpected."),
                    });
                }
            }
        }

        let Some(matched) = matched_type else {
            let expected: Vec<String> = types.iter().map(|s| (*s).to_owned()).collect();
            let actual = value_type_name(data).to_owned();
            return Err(SchemaError::TypeMismatch {
                message: format!(
                    "Value expected to be '{}', but '{}' given.",
                    expected.join(", "),
                    actual
                ),
                expected,
                actual,
                breadcrumb: breadcrumb.clone(),
            });
        };

        if let Some(fmt_name) = format
            && let Some(checker) = self.formats.get_format(matched, fmt_name)
            && !checker(data)
        {
            return Err(SchemaError::FormatMismatch {
                format: fmt_name.to_owned(),
                value_type: matched.to_owned(),
                breadcrumb: breadcrumb.clone(),
            });
        }

        Ok(())
    }

    fn validate_leaf_keywords(
        &self,
        spec: Option<&OpenApiSpec>,
        data: &Value,
        schema: &Map<String, Value>,
        breadcrumb: &BreadCrumb,
    ) -> Result<(), SchemaError> {
        let mut leaf = Map::new();

        // Numeric keywords: multipleOf, maximum/exclusiveMaximum, minimum/exclusiveMinimum.
        if let Some(m) = schema.get("multipleOf") {
            let Some(m_num) = m.as_f64() else {
                return Err(SchemaError::InvalidSchema {
                    message: "Keyword 'multipleOf' must be a positive number".to_owned(),
                });
            };
            if !m_num.is_finite() || m_num <= 0.0 || !data.is_number() {
                return Err(SchemaError::InvalidSchema {
                    message: "Keyword 'multipleOf' requires a positive number and numeric data".to_owned(),
                });
            }
            leaf.insert("multipleOf".to_owned(), m.clone());
        }

        if let Some(max_val) = schema.get("maximum") {
            if !max_val.is_number() || !data.is_number() {
                return Err(SchemaError::InvalidSchema {
                    message: "Keyword 'maximum' requires numeric data and schema value".to_owned(),
                });
            }
            leaf.insert("maximum".to_owned(), max_val.clone());
            if let Some(excl) = schema.get("exclusiveMaximum")
                && excl.is_boolean()
            {
                leaf.insert("exclusiveMaximum".to_owned(), excl.clone());
            }
        }
        // OpenAPI 3.1 numeric `exclusiveMaximum`.
        if let Some(excl_num) = schema.get("exclusiveMaximum").filter(|v| v.is_number()) {
            if !data.is_number() {
                return Err(SchemaError::InvalidSchema {
                    message: "Keyword 'exclusiveMaximum' requires numeric data".to_owned(),
                });
            }
            leaf.insert("exclusiveMaximum".to_owned(), excl_num.clone());
        }

        if let Some(min_val) = schema.get("minimum") {
            if !min_val.is_number() || !data.is_number() {
                return Err(SchemaError::InvalidSchema {
                    message: "Keyword 'minimum' requires numeric data and schema value".to_owned(),
                });
            }
            leaf.insert("minimum".to_owned(), min_val.clone());
            if let Some(excl) = schema.get("exclusiveMinimum")
                && excl.is_boolean()
            {
                leaf.insert("exclusiveMinimum".to_owned(), excl.clone());
            }
        }
        // OpenAPI 3.1 numeric `exclusiveMinimum`.
        if let Some(excl_num) = schema.get("exclusiveMinimum").filter(|v| v.is_number()) {
            if !data.is_number() {
                return Err(SchemaError::InvalidSchema {
                    message: "Keyword 'exclusiveMinimum' requires numeric data".to_owned(),
                });
            }
            leaf.insert("exclusiveMinimum".to_owned(), excl_num.clone());
        }

        // String keywords: maxLength, minLength, pattern.
        if let Some(ml) = schema.get("maxLength") {
            if !is_non_negative_int(ml) || !data.is_string() {
                return Err(SchemaError::InvalidSchema {
                    message: "Keyword 'maxLength' requires a non-negative integer and string data".to_owned(),
                });
            }
            leaf.insert("maxLength".to_owned(), ml.clone());
        }
        if let Some(ml) = schema.get("minLength") {
            if !is_non_negative_int(ml) || !data.is_string() {
                return Err(SchemaError::InvalidSchema {
                    message: "Keyword 'minLength' requires a non-negative integer and string data".to_owned(),
                });
            }
            leaf.insert("minLength".to_owned(), ml.clone());
        }
        if let Some(pat_val) = schema.get("pattern") {
            let Some(pat_str) = pat_val.as_str() else {
                return Err(SchemaError::InvalidSchema {
                    message: "Keyword 'pattern' must be a string".to_owned(),
                });
            };
            let Some(text) = data.as_str() else {
                return Err(SchemaError::InvalidSchema {
                    message: "Keyword 'pattern' requires string data".to_owned(),
                });
            };
            // Reuse precompiled linear-time regex from the loaded OpenApiSpec only when the spec's
            // regex limits are at least as strict as this validator's limits; otherwise compile
            // under this validator's limits.
            let can_reuse_precompiled = spec.is_some_and(|s| {
                s.limits().max_regex_size_bytes <= self.limits.max_regex_size_bytes
                    && s.limits().max_regex_dfa_size_bytes <= self.limits.max_regex_dfa_size_bytes
            });
            let matched = if can_reuse_precompiled
                && let Some(precompiled) = spec.and_then(|s| s.precompiled_pattern(pat_str))
            {
                match precompiled {
                    Ok(re) => re.is_match(text),
                    Err(e) => {
                        return Err(SchemaError::InvalidSchema {
                            message: format!("Invalid or overly complex regex pattern '{pat_str}': {e}"),
                        });
                    }
                }
            } else {
                let compiled = RegexBuilder::new(pat_str)
                    .size_limit(self.limits.max_regex_size_bytes)
                    .dfa_size_limit(self.limits.max_regex_dfa_size_bytes)
                    .build()
                    .map_err(|e| SchemaError::InvalidSchema {
                        message: format!("Invalid or overly complex regex pattern '{pat_str}': {e}"),
                    })?;
                compiled.is_match(text)
            };
            if !matched {
                return Err(SchemaError::KeywordMismatch {
                    keyword: "pattern".to_owned(),
                    message: format!("Data does not match pattern '{pat_str}'"),
                    breadcrumb: breadcrumb.clone(),
                });
            }
        }

        // Array keywords: maxItems, minItems, uniqueItems.
        if let Some(mi) = schema.get("maxItems") {
            if !is_non_negative_int(mi) || !data.is_array() {
                return Err(SchemaError::InvalidSchema {
                    message: "Keyword 'maxItems' requires a non-negative integer and array data".to_owned(),
                });
            }
            leaf.insert("maxItems".to_owned(), mi.clone());
        }
        if let Some(mi) = schema.get("minItems") {
            if !is_non_negative_int(mi) || !data.is_array() {
                return Err(SchemaError::InvalidSchema {
                    message: "Keyword 'minItems' requires a non-negative integer and array data".to_owned(),
                });
            }
            leaf.insert("minItems".to_owned(), mi.clone());
        }
        if let Some(ui) = schema.get("uniqueItems") {
            let Some(ui_bool) = ui.as_bool() else {
                return Err(SchemaError::InvalidSchema {
                    message: "Keyword 'uniqueItems' must be a boolean".to_owned(),
                });
            };
            if ui_bool {
                if !data.is_array() {
                    return Err(SchemaError::InvalidSchema {
                        message: "Keyword 'uniqueItems' requires array data".to_owned(),
                    });
                }
                leaf.insert("uniqueItems".to_owned(), Value::Bool(true));
            }
        }

        // Object keywords: maxProperties, minProperties.
        if let Some(mp) = schema.get("maxProperties") {
            if !is_non_negative_int(mp) || !data.is_object() {
                return Err(SchemaError::InvalidSchema {
                    message: "Keyword 'maxProperties' requires a non-negative integer and object data"
                        .to_owned(),
                });
            }
            leaf.insert("maxProperties".to_owned(), mp.clone());
        }
        if let Some(mp) = schema.get("minProperties") {
            if !is_non_negative_int(mp) || !data.is_object() {
                return Err(SchemaError::InvalidSchema {
                    message: "Keyword 'minProperties' requires a non-negative integer and object data"
                        .to_owned(),
                });
            }
            leaf.insert("minProperties".to_owned(), mp.clone());
        }

        if leaf.is_empty() {
            return Ok(());
        }

        // Delegate leaf keyword evaluation to `laravel-rust-json-schema-core`.
        // Use Draft 7 strict mode when OpenAPI 3.1 numeric exclusiveMinimum/exclusiveMaximum
        // are present, and Draft 4 / normal mode for OpenAPI 3.0 boolean exclusive bounds.
        let has_numeric_exclusive = leaf.get("exclusiveMinimum").is_some_and(Value::is_number)
            || leaf.get("exclusiveMaximum").is_some_and(Value::is_number);
        let js_limits = JsonSchemaLimits::default()
            .with_max_depth(self.limits.max_schema_depth)
            .with_max_regex_compiled_bytes(self.limits.max_regex_size_bytes);

        let check_mode = if has_numeric_exclusive {
            CheckMode::NORMAL | CheckMode::STRICT | CheckMode::DISABLE_FORMAT
        } else {
            CheckMode::NORMAL | CheckMode::DISABLE_FORMAT
        };
        let mut validator = JsonSchemaValidator::new()
            .with_check_mode(check_mode)
            .with_default_dialect(Draft::Draft7)
            .with_limits(js_limits);
        let leaf_schema = Value::Object(leaf);
        validator
            .check(data, &leaf_schema)
            .map_err(|e| SchemaError::InvalidSchema {
                message: e.to_string(),
            })?;

        if let Some(first_err) = validator.errors().first() {
            // Map OpenAPI 3.0 boolean exclusiveMinimum/exclusiveMaximum back to "minimum"/"maximum"
            // to match `league/openapi-psr7-validator` 0.24's exact keyword names.
            let keyword = match first_err.constraint {
                ConstraintError::ExclusiveMinimum
                    if schema.get("exclusiveMinimum").is_some_and(Value::is_boolean) =>
                {
                    "minimum".to_owned()
                }
                ConstraintError::ExclusiveMaximum
                    if schema.get("exclusiveMaximum").is_some_and(Value::is_boolean) =>
                {
                    "maximum".to_owned()
                }
                other => other.as_str().to_owned(),
            };
            return Err(SchemaError::KeywordMismatch {
                keyword,
                message: first_err.message.clone(),
                breadcrumb: breadcrumb.clone(),
            });
        }

        Ok(())
    }

    fn validate_required(
        &self,
        spec: Option<&OpenApiSpec>,
        doc_id: usize,
        data: &Value,
        schema: &Map<String, Value>,
        req_val: &Value,
        breadcrumb: &BreadCrumb,
    ) -> Result<(), SchemaError> {
        let Some(data_obj) = data.as_object() else {
            return Err(SchemaError::InvalidSchema {
                message: "Keyword 'required' requires object data".to_owned(),
            });
        };
        let Some(req_arr) = req_val.as_array() else {
            return Err(SchemaError::InvalidSchema {
                message: "Keyword 'required' must be an array of strings".to_owned(),
            });
        };

        let mut seen = HashSet::with_capacity(req_arr.len());
        let mut required_names = Vec::with_capacity(req_arr.len());
        for item in req_arr {
            let Some(name) = item.as_str() else {
                return Err(SchemaError::InvalidSchema {
                    message: "Keyword 'required' items must be strings".to_owned(),
                });
            };
            if !seen.insert(name) {
                return Err(SchemaError::InvalidSchema {
                    message: format!("Duplicate required property '{name}' in schema"),
                });
            }
            required_names.push(name);
        }

        let props = schema.get("properties").and_then(Value::as_object);

        for req_prop in required_names {
            if data_obj.contains_key(req_prop) {
                continue;
            }
            // Check readOnly / writeOnly flags on the property schema (resolving $ref if needed).
            if let Some(raw_prop_schema) = props.and_then(|p| p.get(req_prop)) {
                let resolved_prop = match spec {
                    Some(s) => s
                        .resolve_node(DocNodeRef {
                            doc_id,
                            value: raw_prop_schema,
                        })
                        .map(|n| n.value)
                        .unwrap_or(raw_prop_schema),
                    None => raw_prop_schema,
                };
                let is_read_only = raw_prop_schema
                    .get("readOnly")
                    .or_else(|| resolved_prop.get("readOnly"))
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                let is_write_only = raw_prop_schema
                    .get("writeOnly")
                    .or_else(|| resolved_prop.get("writeOnly"))
                    .and_then(Value::as_bool)
                    .unwrap_or(false);

                if (is_write_only && self.strategy == ValidationStrategy::Response)
                    || (is_read_only && self.strategy == ValidationStrategy::Request)
                {
                    continue;
                }
            }

            return Err(SchemaError::KeywordMismatch {
                keyword: "required".to_owned(),
                message: format!("Required property '{req_prop}' must be present in the object"),
                breadcrumb: breadcrumb.with_key(req_prop),
            });
        }

        Ok(())
    }

    fn validate_enum(
        &self,
        data: &Value,
        enum_val: &Value,
        breadcrumb: &BreadCrumb,
    ) -> Result<(), SchemaError> {
        let Some(enum_arr) = enum_val.as_array() else {
            return Err(SchemaError::InvalidSchema {
                message: "Keyword 'enum' must be a non-empty array".to_owned(),
            });
        };
        if enum_arr.is_empty() {
            return Err(SchemaError::InvalidSchema {
                message: "Keyword 'enum' must contain at least one element".to_owned(),
            });
        }
        if !enum_arr.iter().any(|candidate| strict_json_eq(data, candidate)) {
            return Err(SchemaError::KeywordMismatch {
                keyword: "enum".to_owned(),
                message: "Value must be present in the enum".to_owned(),
                breadcrumb: breadcrumb.clone(),
            });
        }
        Ok(())
    }

    fn validate_const(
        &self,
        data: &Value,
        const_val: &Value,
        breadcrumb: &BreadCrumb,
    ) -> Result<(), SchemaError> {
        if !strict_json_eq(data, const_val) {
            return Err(validate_const_mismatch(breadcrumb));
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn validate_items(
        &self,
        spec: Option<&OpenApiSpec>,
        doc_id: usize,
        data: &Value,
        parent_schema: &Map<String, Value>,
        items_schema: &Value,
        breadcrumb: &BreadCrumb,
        depth: usize,
        steps: &mut usize,
    ) -> Result<(), SchemaError> {
        let Some(arr) = data.as_array() else {
            return Err(SchemaError::InvalidSchema {
                message: "Keyword 'items' requires array data".to_owned(),
            });
        };
        if !schema_has_type(parent_schema, "array") {
            return Err(SchemaError::InvalidSchema {
                message: "items MUST be present if the type is array".to_owned(),
            });
        }
        for (idx, item) in arr.iter().enumerate() {
            let child_bc = breadcrumb.with_index(idx);
            self.validate_node_inner(spec, doc_id, item, items_schema, &child_bc, depth + 1, steps)?;
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn validate_properties(
        &self,
        spec: Option<&OpenApiSpec>,
        doc_id: usize,
        data: &Value,
        schema: &Map<String, Value>,
        breadcrumb: &BreadCrumb,
        depth: usize,
        steps: &mut usize,
    ) -> Result<(), SchemaError> {
        let Some(data_obj) = data.as_object() else {
            return Err(SchemaError::InvalidSchema {
                message: "Keyword 'properties' requires object data".to_owned(),
            });
        };
        let properties = schema.get("properties").and_then(Value::as_object);

        if let Some(props) = properties {
            for (prop_name, prop_schema) in props {
                if let Some(prop_val) = data_obj.get(prop_name) {
                    let child_bc = breadcrumb.with_key(prop_name);
                    self.validate_node_inner(
                        spec,
                        doc_id,
                        prop_val,
                        prop_schema,
                        &child_bc,
                        depth + 1,
                        steps,
                    )?;
                }
            }
        }

        if let Some(additional) = schema.get("additionalProperties") {
            match additional {
                Value::Bool(true) => {}
                Value::Bool(false) => {
                    let unexpected: Vec<&str> = data_obj
                        .keys()
                        .filter(|k| !properties.is_some_and(|p| p.contains_key(*k)))
                        .map(String::as_str)
                        .collect();
                    if !unexpected.is_empty() {
                        return Err(SchemaError::KeywordMismatch {
                            keyword: "additionalProperties".to_owned(),
                            message: format!(
                                "Data has additional properties ({}) which are not allowed",
                                unexpected.join(",")
                            ),
                            breadcrumb: breadcrumb.clone(),
                        });
                    }
                }
                Value::Object(_) => {
                    for (prop_name, prop_val) in data_obj {
                        if properties.is_some_and(|p| p.contains_key(prop_name)) {
                            continue;
                        }
                        let child_bc = breadcrumb.with_key(prop_name);
                        self.validate_node_inner(
                            spec,
                            doc_id,
                            prop_val,
                            additional,
                            &child_bc,
                            depth + 1,
                            steps,
                        )?;
                    }
                }
                _ => {
                    return Err(SchemaError::InvalidSchema {
                        message: "Keyword 'additionalProperties' must be a boolean or schema".to_owned(),
                    });
                }
            }
        }

        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn validate_all_of(
        &self,
        spec: Option<&OpenApiSpec>,
        doc_id: usize,
        data: &Value,
        all_of: &Value,
        breadcrumb: &BreadCrumb,
        depth: usize,
        steps: &mut usize,
    ) -> Result<(), SchemaError> {
        let Some(schemas) = all_of.as_array() else {
            return Err(SchemaError::InvalidSchema {
                message: "Keyword 'allOf' must be an array of schemas".to_owned(),
            });
        };
        for sub in schemas {
            self.validate_node_inner(spec, doc_id, data, sub, breadcrumb, depth + 1, steps)?;
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn validate_any_of(
        &self,
        spec: Option<&OpenApiSpec>,
        doc_id: usize,
        data: &Value,
        any_of: &Value,
        breadcrumb: &BreadCrumb,
        depth: usize,
        steps: &mut usize,
    ) -> Result<(), SchemaError> {
        let Some(schemas) = any_of.as_array() else {
            return Err(SchemaError::InvalidSchema {
                message: "Keyword 'anyOf' must be an array of schemas".to_owned(),
            });
        };
        if schemas.is_empty() {
            return Ok(());
        }
        let mut inner = Vec::new();
        for sub in schemas {
            match self.validate_node_inner(spec, doc_id, data, sub, breadcrumb, depth + 1, steps) {
                Ok(()) => return Ok(()),
                Err(e @ (SchemaError::InvalidSchema { .. } | SchemaError::LimitExceeded { .. })) => {
                    return Err(e);
                }
                Err(e) => inner.push(e),
            }
        }
        Err(SchemaError::NotEnoughValidSchemas {
            keyword: "anyOf".to_owned(),
            message: "Data must match at least one schema".to_owned(),
            inner,
            breadcrumb: breadcrumb.clone(),
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn validate_one_of(
        &self,
        spec: Option<&OpenApiSpec>,
        doc_id: usize,
        data: &Value,
        one_of: &Value,
        breadcrumb: &BreadCrumb,
        depth: usize,
        steps: &mut usize,
    ) -> Result<(), SchemaError> {
        let Some(schemas) = one_of.as_array() else {
            return Err(SchemaError::InvalidSchema {
                message: "Keyword 'oneOf' must be an array of schemas".to_owned(),
            });
        };
        if schemas.is_empty() {
            return Ok(());
        }
        let mut inner = Vec::new();
        let mut matched_count = 0usize;
        for sub in schemas {
            match self.validate_node_inner(spec, doc_id, data, sub, breadcrumb, depth + 1, steps) {
                Ok(()) => matched_count += 1,
                Err(e @ (SchemaError::InvalidSchema { .. } | SchemaError::LimitExceeded { .. })) => {
                    return Err(e);
                }
                Err(e) => inner.push(e),
            }
        }
        if matched_count == 1 {
            return Ok(());
        }
        if matched_count == 0 {
            return Err(SchemaError::NotEnoughValidSchemas {
                keyword: "oneOf".to_owned(),
                message: "Data must match exactly one schema, but matched none".to_owned(),
                inner,
                breadcrumb: breadcrumb.clone(),
            });
        }
        Err(SchemaError::TooManyValidSchemas {
            keyword: "oneOf".to_owned(),
            matched_count,
            breadcrumb: breadcrumb.clone(),
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn validate_not(
        &self,
        spec: Option<&OpenApiSpec>,
        doc_id: usize,
        data: &Value,
        not_schema: &Value,
        breadcrumb: &BreadCrumb,
        depth: usize,
        steps: &mut usize,
    ) -> Result<(), SchemaError> {
        match self.validate_node_inner(spec, doc_id, data, not_schema, breadcrumb, depth + 1, steps) {
            Ok(()) => Err(SchemaError::KeywordMismatch {
                keyword: "not".to_owned(),
                message: "Data must not match the schema".to_owned(),
                breadcrumb: breadcrumb.clone(),
            }),
            Err(e @ (SchemaError::InvalidSchema { .. } | SchemaError::LimitExceeded { .. })) => Err(e),
            Err(_) => Ok(()),
        }
    }
}

fn validation_to_schema_err(err: ValidationError) -> SchemaError {
    match err {
        ValidationError::LimitExceeded { limit, detail } => SchemaError::LimitExceeded { limit, detail },
        ValidationError::SchemaMismatch(e) => *e,
        other => SchemaError::InvalidSchema {
            message: other.to_string(),
        },
    }
}

fn schema_has_type(schema: &Map<String, Value>, expected: &str) -> bool {
    match schema.get("type") {
        Some(Value::String(s)) => s == expected,
        Some(Value::Array(arr)) => arr.iter().any(|v| v.as_str() == Some(expected)),
        _ => false,
    }
}

fn is_json_integer(v: &Value) -> bool {
    match v {
        Value::Number(n) => n.is_i64() || n.is_u64(),
        _ => false,
    }
}

fn is_non_negative_int(v: &Value) -> bool {
    v.as_u64().is_some()
}

fn value_type_name(v: &Value) -> &'static str {
    match v {
        Value::Null => "NULL",
        Value::Bool(_) => "boolean",
        Value::Number(n) if n.is_i64() || n.is_u64() => "integer",
        Value::Number(_) => "double",
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    }
}

fn validate_const_mismatch(breadcrumb: &BreadCrumb) -> SchemaError {
    SchemaError::KeywordMismatch {
        keyword: "const".to_owned(),
        message: "Value must match the declared const value".to_owned(),
        breadcrumb: breadcrumb.clone(),
    }
}

fn exact_f64_to_i128(f: f64) -> Option<i128> {
    if !f.is_finite() || f.fract() != 0.0 {
        return None;
    }
    if f == 0.0 {
        return Some(0);
    }
    let bits = f.to_bits();
    let sign = (bits >> 63) != 0;
    let raw_exp = ((bits >> 52) & 0x7ff) as i32;
    let frac = bits & 0x000f_ffff_ffff_ffff;
    if raw_exp == 0 || raw_exp == 0x7ff {
        return None;
    }
    let exp = raw_exp - 1023 - 52;
    let mantissa = (1u128 << 52) | u128::from(frac);
    let mag: u128 = if exp >= 0 {
        let shift = exp as u32;
        if shift >= 75 {
            return None;
        }
        mantissa.checked_shl(shift)?
    } else {
        let shift = (-exp) as u32;
        if shift >= 128 {
            return None;
        }
        let rem_mask = (1u128 << shift) - 1;
        if (mantissa & rem_mask) != 0 {
            return None;
        }
        mantissa >> shift
    };
    if sign {
        if mag == (1u128 << 127) {
            Some(i128::MIN)
        } else if mag < (1u128 << 127) {
            Some(-(mag as i128))
        } else {
            None
        }
    } else if mag < (1u128 << 127) {
        Some(mag as i128)
    } else {
        None
    }
}

fn strict_json_eq(a: &Value, b: &Value) -> bool {
    match (a, b) {
        (Value::Number(na), Value::Number(nb)) => {
            if let (Some(ia), Some(ib)) = (na.as_i64(), nb.as_i64()) {
                return ia == ib;
            }
            if let (Some(ua), Some(ub)) = (na.as_u64(), nb.as_u64()) {
                return ua == ub;
            }
            if let (Some(ia), Some(ub)) = (na.as_i64(), nb.as_u64()) {
                return ia >= 0 && (ia as u64) == ub;
            }
            if let (Some(ua), Some(ib)) = (na.as_u64(), nb.as_i64()) {
                return ib >= 0 && ua == (ib as u64);
            }
            if let (Some(ia), Some(fb)) = (na.as_i64(), nb.as_f64()) {
                return exact_f64_to_i128(fb) == Some(i128::from(ia));
            }
            if let (Some(ua), Some(fb)) = (na.as_u64(), nb.as_f64()) {
                return exact_f64_to_i128(fb) == Some(i128::from(ua));
            }
            if let (Some(fa), Some(ib)) = (na.as_f64(), nb.as_i64()) {
                return exact_f64_to_i128(fa) == Some(i128::from(ib));
            }
            if let (Some(fa), Some(ub)) = (na.as_f64(), nb.as_u64()) {
                return exact_f64_to_i128(fa) == Some(i128::from(ub));
            }
            match (na.as_f64(), nb.as_f64()) {
                (Some(fa), Some(fb)) => fa == fb,
                _ => false,
            }
        }
        (Value::Array(aa), Value::Array(ab)) => {
            aa.len() == ab.len() && aa.iter().zip(ab.iter()).all(|(x, y)| strict_json_eq(x, y))
        }
        (Value::Object(oa), Value::Object(ob)) => {
            oa.len() == ob.len()
                && oa
                    .iter()
                    .all(|(k, va)| ob.get(k).is_some_and(|vb| strict_json_eq(va, vb)))
        }
        _ => a == b,
    }
}

// ---------------------------------------------------------------------------
// Built-in OpenAPI format validators
// ---------------------------------------------------------------------------

fn validate_format_byte(s: &str) -> bool {
    match BASE64_STANDARD.decode(s) {
        Ok(decoded) => BASE64_STANDARD.encode(decoded) == s,
        Err(_) => false,
    }
}

fn validate_format_date(s: &str) -> bool {
    validate_format_date_bytes(s.as_bytes())
}

fn validate_format_date_bytes(bytes: &[u8]) -> bool {
    if bytes.len() != 10 || bytes[4] != b'-' || bytes[7] != b'-' {
        return false;
    }
    let (Some(y), Some(m), Some(d)) = (
        parse_digits(&bytes[0..4]),
        parse_digits(&bytes[5..7]),
        parse_digits(&bytes[8..10]),
    ) else {
        return false;
    };
    is_valid_calendar_date(y, m, d)
}

fn validate_format_datetime(s: &str) -> bool {
    // RFC 3339 date-time: YYYY-MM-DD[T| ]HH:MM:SS(.fraction)?(Z|[+-]HH:MM)
    let bytes = s.as_bytes();
    if bytes.len() < 20 {
        return false;
    }
    if !validate_format_date_bytes(&bytes[..10]) {
        return false;
    }
    if !matches!(bytes[10], b'T' | b't' | b' ') {
        return false;
    }
    if bytes[13] != b':' || bytes[16] != b':' {
        return false;
    }
    let (Some(hour), Some(min), Some(sec)) = (
        parse_digits(&bytes[11..13]),
        parse_digits(&bytes[14..16]),
        parse_digits(&bytes[17..19]),
    ) else {
        return false;
    };
    if hour > 23 || min > 59 || sec > 60 {
        return false;
    }

    let mut pos = 19usize;
    if pos < bytes.len() && bytes[pos] == b'.' {
        pos += 1;
        let start = pos;
        while pos < bytes.len() && bytes[pos].is_ascii_digit() {
            pos += 1;
        }
        if pos == start {
            return false;
        }
    }

    if pos >= bytes.len() {
        return false;
    }
    match bytes[pos] {
        b'Z' | b'z' => pos + 1 == bytes.len(),
        b'+' | b'-' => {
            if pos + 6 != bytes.len() || bytes[pos + 3] != b':' {
                return false;
            }
            let (Some(oh), Some(om)) = (
                parse_digits(&bytes[pos + 1..pos + 3]),
                parse_digits(&bytes[pos + 4..pos + 6]),
            ) else {
                return false;
            };
            oh <= 23 && om <= 59
        }
        _ => false,
    }
}

fn parse_digits(slice: &[u8]) -> Option<u32> {
    if slice.is_empty() || !slice.iter().all(u8::is_ascii_digit) {
        return None;
    }
    std::str::from_utf8(slice).ok()?.parse::<u32>().ok()
}

fn is_valid_calendar_date(year: u32, month: u32, day: u32) -> bool {
    if !(1..=12).contains(&month) || day == 0 {
        return false;
    }
    let leap = (year.is_multiple_of(4) && !year.is_multiple_of(100)) || year.is_multiple_of(400);
    let max_day = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if leap {
                29
            } else {
                28
            }
        }
        _ => return false,
    };
    day <= max_day
}

fn validate_format_email(s: &str) -> bool {
    if s.len() > 320 || s.is_empty() {
        return false;
    }
    let Some((local, domain)) = s.rsplit_once('@') else {
        return false;
    };
    if local.is_empty() || local.len() > 64 || domain.is_empty() || domain.len() > 255 {
        return false;
    }
    if local.starts_with('.') || local.ends_with('.') || local.contains("..") {
        return false;
    }
    let local_ok = local.bytes().all(|b| {
        b.is_ascii_alphanumeric()
            || matches!(
                b,
                b'!' | b'#'
                    | b'$'
                    | b'%'
                    | b'&'
                    | b'\''
                    | b'*'
                    | b'+'
                    | b'-'
                    | b'/'
                    | b'='
                    | b'?'
                    | b'^'
                    | b'_'
                    | b'`'
                    | b'{'
                    | b'|'
                    | b'}'
                    | b'~'
                    | b'.'
            )
    });
    if !local_ok {
        return false;
    }
    // Domain must contain at least one dot and valid hostname labels (matches PHP FILTER_VALIDATE_EMAIL).
    domain.contains('.') && validate_format_hostname(domain)
}

fn validate_format_hostname(s: &str) -> bool {
    if s.is_empty() || s.len() > 253 {
        return false;
    }
    let trimmed = s.strip_suffix('.').unwrap_or(s);
    if trimmed.is_empty() {
        return false;
    }
    for label in trimmed.split('.') {
        if label.is_empty() || label.len() > 63 {
            return false;
        }
        let bytes = label.as_bytes();
        if bytes[0] == b'-' || bytes[bytes.len() - 1] == b'-' {
            return false;
        }
        if !bytes.iter().all(|&b| b.is_ascii_alphanumeric() || b == b'-') {
            return false;
        }
    }
    true
}

fn validate_format_uri(s: &str) -> bool {
    // Matches PHP `StringURI` which delegates to `League\Uri\UriString::parse`.
    uri_string::parse(s).is_ok()
}

fn validate_format_uuid(s: &str) -> bool {
    let bytes = s.as_bytes();
    if bytes.len() != 36 {
        return false;
    }
    for (i, &b) in bytes.iter().enumerate() {
        if matches!(i, 8 | 13 | 18 | 23) {
            if b != b'-' {
                return false;
            }
        } else if !b.is_ascii_hexdigit() {
            return false;
        }
    }
    true
}

fn validate_format_ipv4(s: &str) -> bool {
    s.parse::<Ipv4Addr>().is_ok()
}

fn validate_format_ipv6(s: &str) -> bool {
    s.parse::<Ipv6Addr>().is_ok()
}

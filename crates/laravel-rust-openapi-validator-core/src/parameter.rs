//! OpenAPI parameter deserialization (styles, explode, scalar coercion, and JSON content).
//!
//! PHP equivalent: `League\OpenAPIValidation\PSR7\Validators\SerializedParameter`.

use laravel_rust_json_schema_core::parse_json_bounded;
use serde_json::{Map, Number, Value};

use crate::document::{DocNodeRef, OpenApiSpec};
use crate::error::{BreadCrumb, SchemaError, ValidationError};
use crate::limits::SecurityLimits;

/// Deserializes raw parameter strings or parsed arrays/objects according to an OpenAPI
/// `Parameter` or `Header` specification (`schema` vs `content`, `style`, `explode`, `in`).
///
/// PHP: `League\OpenAPIValidation\PSR7\Validators\SerializedParameter`.
#[derive(Clone, Debug)]
pub(crate) struct SerializedParameter<'a> {
    spec: &'a OpenApiSpec,
    /// Original schema node (retains OpenAPI 3.1 `$ref` sibling keywords for validation).
    raw_schema_node: DocNodeRef<'a>,
    /// Resolved schema target (used for type-directed parameter deserialization).
    resolved_schema_node: DocNodeRef<'a>,
    content_type: Option<String>,
    style: Option<String>,
    explode: Option<bool>,
    location: Option<String>,
}

impl<'a> SerializedParameter<'a> {
    pub(crate) fn from_param_spec(
        spec: &'a OpenApiSpec,
        param_node: DocNodeRef<'a>,
    ) -> Result<Self, ValidationError> {
        let obj = param_node
            .value
            .as_object()
            .ok_or_else(|| ValidationError::InvalidSchema {
                message: "OpenAPI parameter or header specification must be an object".to_owned(),
            })?;

        let style = obj.get("style").and_then(Value::as_str).map(ToOwned::to_owned);
        let explode = obj.get("explode").and_then(Value::as_bool);
        let location = obj.get("in").and_then(Value::as_str).map(ToOwned::to_owned);
        let content_map = obj.get("content").and_then(Value::as_object);

        if let Some(raw_schema) = obj.get("schema") {
            if content_map.is_some_and(|c| !c.is_empty()) {
                return Err(ValidationError::InvalidSchema {
                    message: "Parameter cannot define both 'schema' and non-empty 'content'".to_owned(),
                });
            }
            let raw_schema_node = DocNodeRef {
                doc_id: param_node.doc_id,
                value: raw_schema,
            };
            let resolved_schema_node = spec.resolve_node(raw_schema_node)?;
            return Ok(Self {
                spec,
                raw_schema_node,
                resolved_schema_node,
                content_type: None,
                style,
                explode,
                location,
            });
        }

        let Some(content) = content_map else {
            return Err(ValidationError::InvalidSchema {
                message: "Parameter must define either 'schema' or a single 'content' entry".to_owned(),
            });
        };
        if content.len() != 1 {
            return Err(ValidationError::InvalidSchema {
                message: "Parameter 'content' must contain exactly one media type entry".to_owned(),
            });
        }
        let Some((media_type, raw_mt)) = content.iter().next() else {
            return Err(ValidationError::InvalidSchema {
                message: "Parameter 'content' is empty".to_owned(),
            });
        };
        let mt_node = spec.resolve_node(DocNodeRef {
            doc_id: param_node.doc_id,
            value: raw_mt,
        })?;
        let raw_schema = mt_node
            .value
            .get("schema")
            .ok_or_else(|| ValidationError::InvalidSchema {
                message: format!("Parameter content '{media_type}' is missing a 'schema'"),
            })?;
        let raw_schema_node = DocNodeRef {
            doc_id: mt_node.doc_id,
            value: raw_schema,
        };
        let resolved_schema_node = spec.resolve_node(raw_schema_node)?;

        Ok(Self {
            spec,
            raw_schema_node,
            resolved_schema_node,
            content_type: Some(media_type.clone()),
            style,
            explode,
            location,
        })
    }

    pub(crate) fn from_schema_node(spec: &'a OpenApiSpec, raw_schema_node: DocNodeRef<'a>) -> Self {
        let resolved_schema_node = spec.resolve_node(raw_schema_node).unwrap_or(raw_schema_node);
        Self {
            spec,
            raw_schema_node,
            resolved_schema_node,
            content_type: None,
            style: None,
            explode: None,
            location: None,
        }
    }

    pub(crate) fn schema_node(&self) -> DocNodeRef<'a> {
        self.raw_schema_node
    }

    pub(crate) fn deserialize(&self, value: &Value, limits: &SecurityLimits) -> Result<Value, SchemaError> {
        if let Some(ct) = &self.content_type
            && is_json_media_type(ct)
        {
            let Some(s) = value.as_str() else {
                return Err(SchemaError::TypeMismatch {
                    expected: vec!["string".to_owned()],
                    actual: value_kind(value).to_owned(),
                    message: format!(
                        "Value expected to be 'string', but '{}' given.",
                        value_kind(value)
                    ),
                    breadcrumb: BreadCrumb::new(),
                });
            };
            if s.len() > limits.max_body_bytes {
                return Err(SchemaError::LimitExceeded {
                    limit: "max_body_bytes",
                    detail: format!(
                        "JSON parameter value size {} exceeds limit of {}",
                        s.len(),
                        limits.max_body_bytes
                    ),
                });
            }
            let decoded = parse_json_bounded(s, limits.max_json_depth).map_err(|_| {
                SchemaError::ContentTypeMismatch {
                    content_type: ct.clone(),
                    breadcrumb: BreadCrumb::new(),
                }
            })?;
            return Ok(decoded);
        }

        let schema_type = schema_primary_type(self.raw_schema_node.value)
            .or_else(|| schema_primary_type(self.resolved_schema_node.value));
        self.cast_to_schema_type(value, schema_type, self.resolved_schema_node, 0, limits)
    }

    fn cast_to_schema_type(
        &self,
        value: &Value,
        schema_type: Option<&str>,
        schema_node: DocNodeRef<'a>,
        depth: usize,
        limits: &SecurityLimits,
    ) -> Result<Value, SchemaError> {
        if depth > limits.max_schema_depth {
            return Err(SchemaError::LimitExceeded {
                limit: "max_schema_depth",
                detail: format!(
                    "parameter deserialization depth exceeded limit of {}",
                    limits.max_schema_depth
                ),
            });
        }

        match schema_type {
            Some("boolean") => {
                if let Some(b) = value.as_bool() {
                    return Ok(Value::Bool(b));
                }
                if let Some(s) = scalar_to_string(value) {
                    if s.eq_ignore_ascii_case("true") {
                        return Ok(Value::Bool(true));
                    }
                    if s.eq_ignore_ascii_case("false") {
                        return Ok(Value::Bool(false));
                    }
                    if s == "1" {
                        return Ok(Value::Bool(true));
                    }
                    if s == "0" {
                        return Ok(Value::Bool(false));
                    }
                }
                Ok(value.clone())
            }
            Some("integer") => {
                if value.is_i64() || value.is_u64() {
                    return Ok(value.clone());
                }
                if let Some(s) = value.as_str()
                    && is_signed_int_string(s)
                    && let Ok(i) = s.parse::<i64>()
                {
                    return Ok(Value::Number(Number::from(i)));
                }
                Ok(value.clone())
            }
            Some("number") => {
                if value.is_number() {
                    return Ok(value.clone());
                }
                if let Some(s) = value.as_str() {
                    let trimmed = s.trim();
                    if is_numeric_string(trimmed) {
                        if let Ok(i) = trimmed.parse::<i64>() {
                            return Ok(Value::Number(Number::from(i)));
                        }
                        if let Ok(f) = trimmed.parse::<f64>()
                            && let Some(n) = Number::from_f64(f)
                        {
                            return Ok(Value::Number(n));
                        }
                    }
                }
                Ok(value.clone())
            }
            Some("array") if value.is_string() || value.is_array() => {
                self.convert_to_serialization_style(value, Some(schema_node), depth, limits)
            }
            Some("object") if value.is_object() || value.is_array() => {
                self.convert_to_serialization_style(value, Some(schema_node), depth, limits)
            }
            _ => Ok(value.clone()),
        }
    }

    fn convert_to_serialization_style(
        &self,
        value: &Value,
        schema_node: Option<DocNodeRef<'a>>,
        depth: usize,
        limits: &SecurityLimits,
    ) -> Result<Value, SchemaError> {
        if self.location.as_deref() == Some("path") {
            self.convert_for_path(value, schema_node, depth, limits)
        } else {
            self.convert_for_query(value, schema_node, depth, limits)
        }
    }

    fn convert_for_path(
        &self,
        value: &Value,
        schema_node: Option<DocNodeRef<'a>>,
        depth: usize,
        limits: &SecurityLimits,
    ) -> Result<Value, SchemaError> {
        let Some(raw) = value.as_str() else {
            return Err(SchemaError::TypeMismatch {
                expected: vec!["iterable".to_owned()],
                actual: value_kind(value).to_owned(),
                message: format!(
                    "Value expected to be 'iterable', but '{}' given.",
                    value_kind(value)
                ),
                breadcrumb: BreadCrumb::new(),
            });
        };

        let raw_items: Vec<&str> = match self.style.as_deref() {
            None | Some("simple") => raw.split(',').collect(),
            Some("label") => {
                let Some(stripped) = raw.strip_prefix('.') else {
                    return Err(SchemaError::TypeMismatch {
                        expected: vec!["label-array".to_owned()],
                        actual: "string".to_owned(),
                        message: "Value expected to be 'label-array', but 'string' given.".to_owned(),
                        breadcrumb: BreadCrumb::new(),
                    });
                };
                if self.explode == Some(true) {
                    stripped.split('.').collect()
                } else {
                    stripped.split(',').collect()
                }
            }
            Some("matrix") => {
                let Some(stripped) = raw.strip_prefix(';') else {
                    return Err(SchemaError::TypeMismatch {
                        expected: vec!["matrix-array".to_owned()],
                        actual: "string".to_owned(),
                        message: "Value expected to be 'matrix-array', but 'string' given.".to_owned(),
                        breadcrumb: BreadCrumb::new(),
                    });
                };
                if self.explode == Some(true) {
                    let mut out = Vec::new();
                    for part in stripped.split(';') {
                        let Some((_, val)) = part.split_once('=') else {
                            return Err(SchemaError::TypeMismatch {
                                expected: vec!["matrix-array".to_owned()],
                                actual: "array".to_owned(),
                                message: "Value expected to be 'matrix-array', but 'array' given.".to_owned(),
                                breadcrumb: BreadCrumb::new(),
                            });
                        };
                        out.push(val);
                    }
                    out
                } else {
                    let Some((_, rhs)) = stripped.split_once('=') else {
                        return Err(SchemaError::TypeMismatch {
                            expected: vec!["matrix-array".to_owned()],
                            actual: "string".to_owned(),
                            message: "Value expected to be 'matrix-array', but 'string' given.".to_owned(),
                            breadcrumb: BreadCrumb::new(),
                        });
                    };
                    rhs.split(',').collect()
                }
            }
            _ => {
                return Err(SchemaError::TypeMismatch {
                    expected: vec!["iterable".to_owned()],
                    actual: "string".to_owned(),
                    message: "Value expected to be 'iterable', but 'string' given.".to_owned(),
                    breadcrumb: BreadCrumb::new(),
                });
            }
        };

        let items_schema = schema_node.and_then(|sn| self.resolve_items_schema(sn));
        let item_type = items_schema.and_then(|is| schema_primary_type(is.value));
        let mut out = Vec::with_capacity(raw_items.len());
        for raw_item in raw_items {
            let v = Value::String(raw_item.to_owned());
            let cast = match items_schema {
                Some(is) => self.cast_to_schema_type(&v, item_type, is, depth + 1, limits)?,
                None => v,
            };
            out.push(cast);
        }
        Ok(Value::Array(out))
    }

    fn convert_for_query(
        &self,
        value: &Value,
        schema_node: Option<DocNodeRef<'a>>,
        depth: usize,
        limits: &SecurityLimits,
    ) -> Result<Value, SchemaError> {
        let delimiter = match self.style.as_deref() {
            Some("form") => Some(','),
            Some("spaceDelimited") => Some(' '),
            Some("pipeDelimited") => Some('|'),
            _ => None,
        };

        if let Some(delim) = delimiter {
            let raw_items: Vec<Value> = if self.explode == Some(false) {
                match value {
                    Value::String(s) => s.split(delim).map(|p| Value::String(p.to_owned())).collect(),
                    Value::Array(arr) => arr.clone(),
                    _ => {
                        return Err(SchemaError::TypeMismatch {
                            expected: vec!["iterable".to_owned()],
                            actual: value_kind(value).to_owned(),
                            message: format!(
                                "Value expected to be 'iterable', but '{}' given.",
                                value_kind(value)
                            ),
                            breadcrumb: BreadCrumb::new(),
                        });
                    }
                }
            } else {
                match value {
                    Value::Array(arr) => arr.clone(),
                    _ => {
                        return Err(SchemaError::TypeMismatch {
                            expected: vec!["iterable".to_owned()],
                            actual: value_kind(value).to_owned(),
                            message: format!(
                                "Value expected to be 'iterable', but '{}' given.",
                                value_kind(value)
                            ),
                            breadcrumb: BreadCrumb::new(),
                        });
                    }
                }
            };

            let items_schema = schema_node.and_then(|sn| self.resolve_items_schema(sn));
            let item_type = items_schema.and_then(|is| schema_primary_type(is.value));
            let mut out = Vec::with_capacity(raw_items.len());
            for item in raw_items {
                let cast = match items_schema {
                    Some(is) => self.cast_to_schema_type(&item, item_type, is, depth + 1, limits)?,
                    None => item,
                };
                out.push(cast);
            }
            return Ok(Value::Array(out));
        }

        if self.style.as_deref() == Some("deepObject")
            && let Some(sn) = schema_node
        {
            match value {
                Value::Object(map) => {
                    let mut out = Map::with_capacity(map.len());
                    for (k, v) in map {
                        let child_schema = self.resolve_child_schema(sn, k);
                        let converted = if v.is_object() || v.is_array() {
                            self.convert_to_serialization_style(v, child_schema, depth + 1, limits)?
                        } else if let Some(cs) = child_schema {
                            let ct = schema_primary_type(cs.value);
                            self.cast_to_schema_type(v, ct, cs, depth + 1, limits)?
                        } else {
                            v.clone()
                        };
                        out.insert(k.clone(), converted);
                    }
                    return Ok(Value::Object(out));
                }
                Value::Array(arr) => {
                    let items_schema = self.resolve_items_schema(sn);
                    let mut out = Vec::with_capacity(arr.len());
                    for item in arr {
                        let converted = if item.is_object() || item.is_array() {
                            self.convert_to_serialization_style(item, items_schema, depth + 1, limits)?
                        } else if let Some(is) = items_schema {
                            let it = schema_primary_type(is.value);
                            self.cast_to_schema_type(item, it, is, depth + 1, limits)?
                        } else {
                            item.clone()
                        };
                        out.push(converted);
                    }
                    return Ok(Value::Array(out));
                }
                _ => {}
            }
        }

        Ok(value.clone())
    }

    fn resolve_items_schema(&self, schema_node: DocNodeRef<'a>) -> Option<DocNodeRef<'a>> {
        let raw_items = schema_node.value.get("items")?;
        self.spec
            .resolve_node(DocNodeRef {
                doc_id: schema_node.doc_id,
                value: raw_items,
            })
            .ok()
    }

    fn resolve_child_schema(&self, schema_node: DocNodeRef<'a>, key: &str) -> Option<DocNodeRef<'a>> {
        let primary = schema_primary_type(schema_node.value);
        if primary == Some("object") {
            if let Some(raw_prop) = schema_node
                .value
                .get("properties")
                .and_then(Value::as_object)
                .and_then(|p| p.get(key))
            {
                return self
                    .spec
                    .resolve_node(DocNodeRef {
                        doc_id: schema_node.doc_id,
                        value: raw_prop,
                    })
                    .ok();
            }
            if let Some(raw_add) = schema_node
                .value
                .get("additionalProperties")
                .filter(|v| v.is_object())
            {
                return self
                    .spec
                    .resolve_node(DocNodeRef {
                        doc_id: schema_node.doc_id,
                        value: raw_add,
                    })
                    .ok();
            }
        }
        if primary == Some("array") {
            return self.resolve_items_schema(schema_node);
        }
        None
    }
}

pub(crate) fn is_json_media_type(media_type: &str) -> bool {
    let lower = media_type.to_ascii_lowercase();
    lower.starts_with("application/") && lower.ends_with("json")
}

fn schema_primary_type(schema: &Value) -> Option<&str> {
    match schema.get("type") {
        Some(Value::String(s)) => Some(s.as_str()),
        Some(Value::Array(arr)) => arr.iter().filter_map(Value::as_str).find(|&s| s != "null"),
        _ => None,
    }
}

fn scalar_to_string(v: &Value) -> Option<String> {
    match v {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}

fn is_signed_int_string(s: &str) -> bool {
    let digits = s.strip_prefix('+').or_else(|| s.strip_prefix('-')).unwrap_or(s);
    !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit())
}

fn is_numeric_string(s: &str) -> bool {
    if s.is_empty() {
        return false;
    }
    let body = s.strip_prefix('+').or_else(|| s.strip_prefix('-')).unwrap_or(s);
    if body.is_empty() {
        return false;
    }
    let (mantissa, exp) = match body.find(['e', 'E']) {
        Some(idx) => (&body[..idx], Some(&body[idx + 1..])),
        None => (body, None),
    };
    let mantissa_ok = match mantissa.split_once('.') {
        Some((int_part, frac_part)) => {
            (!int_part.is_empty() || !frac_part.is_empty())
                && int_part.bytes().all(|b| b.is_ascii_digit())
                && frac_part.bytes().all(|b| b.is_ascii_digit())
        }
        None => !mantissa.is_empty() && mantissa.bytes().all(|b| b.is_ascii_digit()),
    };
    if !mantissa_ok {
        return false;
    }
    if let Some(exp_str) = exp {
        let exp_digits = exp_str
            .strip_prefix('+')
            .or_else(|| exp_str.strip_prefix('-'))
            .unwrap_or(exp_str);
        return !exp_digits.is_empty() && exp_digits.bytes().all(|b| b.is_ascii_digit());
    }
    true
}

fn value_kind(v: &Value) -> &'static str {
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

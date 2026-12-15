//! Message validators for headers, cookies, path, query, security, and bodies.
//!
//! PHP equivalents: `League\OpenAPIValidation\PSR7\Validators\*`.

use std::cell::Cell;
use std::collections::BTreeMap;

use laravel_rust_json_schema_core::parse_json_bounded;
use serde_json::{Map, Value};

use crate::address::ValidationAddress;
use crate::document::{DocNodeRef, OpenApiSpec};
use crate::error::{
    BodyErrorKind, BreadCrumb, HeaderErrorKind, ParameterErrorKind, SchemaError, ValidationError,
};
use crate::http_message::{
    HttpRequest, HttpResponse, HttpServerRequest, UploadedFileNode, parse_cookie_header, parse_query_string,
};
use crate::limits::SecurityLimits;
use crate::parameter::{SerializedParameter, is_json_media_type};
use crate::path_finder::{SpecFinder, extract_uri_path, extract_uri_query};
use crate::schema::{FormatRegistry, SchemaValidator, ValidationStrategy};

pub(crate) struct ValidationContext<'a> {
    pub(crate) spec: &'a OpenApiSpec,
    pub(crate) formats: &'a FormatRegistry,
    pub(crate) limits: &'a SecurityLimits,
    steps: Cell<usize>,
}

impl<'a> ValidationContext<'a> {
    pub(crate) fn new(
        spec: &'a OpenApiSpec,
        formats: &'a FormatRegistry,
        limits: &'a SecurityLimits,
    ) -> Self {
        Self {
            spec,
            formats,
            limits,
            steps: Cell::new(0),
        }
    }

    pub(crate) fn finder(&self) -> SpecFinder<'a> {
        SpecFinder::new(self.spec)
    }

    pub(crate) fn schema_validator(&self, strategy: ValidationStrategy) -> SchemaValidator {
        SchemaValidator::new(strategy)
            .with_formats(self.formats.clone())
            .with_limits(self.limits.clone())
    }

    /// Validates a schema node while charging steps against the shared per-message step budget.
    pub(crate) fn validate_schema(
        &self,
        validator: &SchemaValidator,
        data: &Value,
        schema_node: DocNodeRef<'_>,
        breadcrumb: &BreadCrumb,
    ) -> Result<(), SchemaError> {
        let mut steps = self.steps.get();
        let res =
            validator.validate_in_spec_with_budget(self.spec, data, schema_node, breadcrumb, &mut steps);
        self.steps.set(steps);
        res
    }
}

pub(crate) fn validate_server_request_parts(
    ctx: &ValidationContext<'_>,
    addr: &ValidationAddress,
    req: &HttpServerRequest,
) -> Result<(), ValidationError> {
    validate_headers(ctx, addr, req.as_request().headers(), ValidationStrategy::Request)?;
    validate_server_request_cookies(ctx, addr, req)?;
    validate_body(
        ctx,
        addr,
        req.as_request().headers(),
        req.body_bytes(),
        Some(req),
        ValidationStrategy::Request,
    )?;
    validate_server_request_query(ctx, addr, req)?;
    validate_path_params(ctx, addr, req.uri())?;
    validate_security(ctx, addr, req)?;
    Ok(())
}

pub(crate) fn validate_request_parts(
    ctx: &ValidationContext<'_>,
    addr: &ValidationAddress,
    req: &HttpRequest,
) -> Result<(), ValidationError> {
    validate_headers(ctx, addr, req.headers(), ValidationStrategy::Request)?;
    validate_request_cookies(ctx, addr, req)?;
    validate_body(
        ctx,
        addr,
        req.headers(),
        req.body_bytes(),
        None,
        ValidationStrategy::Request,
    )?;
    validate_request_query(ctx, addr, req)?;
    if addr.callback().is_none() {
        validate_path_params(ctx, addr, req.uri())?;
    }
    Ok(())
}

pub(crate) fn validate_response_parts(
    ctx: &ValidationContext<'_>,
    addr: &ValidationAddress,
    res: &HttpResponse,
) -> Result<(), ValidationError> {
    // Ensure response status code exists in the spec before validating headers/body.
    let _ = ctx.finder().find_response_spec(addr)?;
    validate_headers(ctx, addr, res.headers(), ValidationStrategy::Response)?;
    validate_body(
        ctx,
        addr,
        res.headers(),
        res.body_bytes(),
        None,
        ValidationStrategy::Response,
    )?;
    Ok(())
}

fn validate_headers(
    ctx: &ValidationContext<'_>,
    addr: &ValidationAddress,
    headers: &[(String, String)],
    strategy: ValidationStrategy,
) -> Result<(), ValidationError> {
    let header_specs = ctx.finder().find_header_specs(addr)?;
    let validator = ctx.schema_validator(strategy);

    for (header_name, spec_node) in header_specs {
        let required = spec_node
            .value
            .get("required")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let values: Vec<&str> = headers
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case(&header_name))
            .map(|(_, v)| v.as_str())
            .collect();

        if required && values.is_empty() {
            return Err(ValidationError::InvalidHeaders {
                address: Box::new(addr.clone()),
                header: header_name,
                part: None,
                kind: HeaderErrorKind::MissingRequired,
            });
        }

        if values.is_empty() {
            continue;
        }

        let param = SerializedParameter::from_param_spec(ctx.spec, spec_node)?;
        for val in values {
            let deserialized = param
                .deserialize(&Value::String(val.to_owned()), ctx.limits)
                .map_err(|e| map_header_schema_err(addr, &header_name, None, e))?;
            ctx.validate_schema(&validator, &deserialized, param.schema_node(), &BreadCrumb::new())
                .map_err(|e| map_header_schema_err(addr, &header_name, None, e))?;
        }
    }

    Ok(())
}

fn validate_server_request_cookies(
    ctx: &ValidationContext<'_>,
    addr: &ValidationAddress,
    req: &HttpServerRequest,
) -> Result<(), ValidationError> {
    let specs = ctx.finder().find_parameters_by_in(addr, "cookie")?;
    let mut cookies = Map::new();
    for (k, v) in req.cookies() {
        cookies.insert(k.clone(), Value::String(v.clone()));
    }
    validate_param_map(ctx, addr, &specs, &cookies, ParamKind::Cookie)
}

fn validate_request_cookies(
    ctx: &ValidationContext<'_>,
    addr: &ValidationAddress,
    req: &HttpRequest,
) -> Result<(), ValidationError> {
    let specs = ctx.finder().find_parameters_by_in(addr, "cookie")?;
    let raw_headers = req.header_values("Cookie");
    let parsed = parse_cookie_header(&raw_headers);

    for (name, spec_node) in &specs {
        let required = spec_node
            .value
            .get("required")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        if required && !parsed.contains_key(name) {
            return Err(ValidationError::InvalidCookies {
                address: Box::new(addr.clone()),
                cookie: name.clone(),
                kind: ParameterErrorKind::MissingRequired,
            });
        }
    }

    let validator = ctx.schema_validator(ValidationStrategy::Request);
    for (name, val) in &parsed {
        let Some(&spec_node) = specs.get(name) else {
            continue;
        };
        let param = SerializedParameter::from_param_spec(ctx.spec, spec_node)?;
        let deserialized = param
            .deserialize(&Value::String(val.clone()), ctx.limits)
            .map_err(|e| map_param_schema_err(addr, name, ParamKind::Cookie, e))?;
        ctx.validate_schema(&validator, &deserialized, param.schema_node(), &BreadCrumb::new())
            .map_err(|e| map_param_schema_err(addr, name, ParamKind::Cookie, e))?;
    }

    Ok(())
}

fn validate_server_request_query(
    ctx: &ValidationContext<'_>,
    addr: &ValidationAddress,
    req: &HttpServerRequest,
) -> Result<(), ValidationError> {
    let specs = ctx.finder().find_parameters_by_in(addr, "query")?;
    let query_map = match req.explicit_query_params() {
        Some(explicit) => explicit.clone(),
        None => {
            let raw_query = extract_uri_query(req.uri());
            parse_query_string(&raw_query, ctx.limits)?
        }
    };
    validate_param_map(ctx, addr, &specs, &query_map, ParamKind::Query)
}

fn validate_request_query(
    ctx: &ValidationContext<'_>,
    addr: &ValidationAddress,
    req: &HttpRequest,
) -> Result<(), ValidationError> {
    let specs = ctx.finder().find_parameters_by_in(addr, "query")?;
    let raw_query = extract_uri_query(req.uri());
    let query_map = parse_query_string(&raw_query, ctx.limits)?;
    validate_param_map(ctx, addr, &specs, &query_map, ParamKind::Query)
}

fn validate_path_params(
    ctx: &ValidationContext<'_>,
    addr: &ValidationAddress,
    uri: &str,
) -> Result<(), ValidationError> {
    let specs = ctx.finder().find_parameters_by_in(addr, "path")?;
    let path = extract_uri_path(uri);
    let parsed_path_params = ctx
        .finder()
        .extract_params_for_operation(addr.operation(), &path)?;
    let mut map = Map::new();
    for (k, v) in parsed_path_params {
        map.insert(k, Value::String(v));
    }
    validate_param_map(ctx, addr, &specs, &map, ParamKind::Path)
}

#[derive(Clone, Copy)]
enum ParamKind {
    Path,
    Query,
    Cookie,
}

fn validate_param_map(
    ctx: &ValidationContext<'_>,
    addr: &ValidationAddress,
    specs: &BTreeMap<String, DocNodeRef<'_>>,
    params: &Map<String, Value>,
    kind: ParamKind,
) -> Result<(), ValidationError> {
    // 1. Check required parameters first (matches PHP ArrayValidator).
    for (name, spec_node) in specs {
        let required = spec_node
            .value
            .get("required")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        if required && !params.contains_key(name) {
            return Err(make_param_error(
                addr,
                name,
                kind,
                ParameterErrorKind::MissingRequired,
            ));
        }
    }

    // 2. Validate provided parameters that have a spec.
    let validator = ctx.schema_validator(ValidationStrategy::Request);
    for (name, val) in params {
        let Some(&spec_node) = specs.get(name) else {
            continue;
        };
        let param = SerializedParameter::from_param_spec(ctx.spec, spec_node)?;
        let deserialized = param
            .deserialize(val, ctx.limits)
            .map_err(|e| map_param_schema_err(addr, name, kind, e))?;
        ctx.validate_schema(
            &validator,
            &deserialized,
            param.schema_node(),
            &BreadCrumb::root_key(name),
        )
        .map_err(|e| map_param_schema_err(addr, name, kind, e))?;
    }

    Ok(())
}

fn make_param_error(
    addr: &ValidationAddress,
    name: &str,
    kind: ParamKind,
    detail: ParameterErrorKind,
) -> ValidationError {
    match kind {
        ParamKind::Path => ValidationError::InvalidPath {
            address: Box::new(addr.clone()),
            parameter: name.to_owned(),
            kind: detail,
        },
        ParamKind::Query => ValidationError::InvalidQueryArgs {
            address: Box::new(addr.clone()),
            parameter: name.to_owned(),
            kind: detail,
        },
        ParamKind::Cookie => ValidationError::InvalidCookies {
            address: Box::new(addr.clone()),
            cookie: name.to_owned(),
            kind: detail,
        },
    }
}

fn map_param_schema_err(
    addr: &ValidationAddress,
    name: &str,
    kind: ParamKind,
    err: SchemaError,
) -> ValidationError {
    match err {
        SchemaError::InvalidSchema { message } => ValidationError::InvalidSchema { message },
        SchemaError::LimitExceeded { limit, detail } => ValidationError::LimitExceeded { limit, detail },
        other => make_param_error(
            addr,
            name,
            kind,
            ParameterErrorKind::SchemaMismatch(Box::new(other)),
        ),
    }
}

fn map_header_schema_err(
    addr: &ValidationAddress,
    header: &str,
    part: Option<&str>,
    err: SchemaError,
) -> ValidationError {
    match err {
        SchemaError::InvalidSchema { message } => ValidationError::InvalidSchema { message },
        SchemaError::LimitExceeded { limit, detail } => ValidationError::LimitExceeded { limit, detail },
        other => ValidationError::InvalidHeaders {
            address: Box::new(addr.clone()),
            header: header.to_owned(),
            part: part.map(ToOwned::to_owned),
            kind: HeaderErrorKind::SchemaMismatch(Box::new(other)),
        },
    }
}

fn map_body_schema_err(
    addr: &ValidationAddress,
    content_type: &str,
    part: Option<&str>,
    err: SchemaError,
) -> ValidationError {
    match err {
        SchemaError::InvalidSchema { message } => ValidationError::InvalidSchema { message },
        SchemaError::LimitExceeded { limit, detail } => ValidationError::LimitExceeded { limit, detail },
        other => ValidationError::InvalidBody {
            address: Box::new(addr.clone()),
            content_type: content_type.to_owned(),
            part: part.map(ToOwned::to_owned),
            kind: BodyErrorKind::SchemaMismatch(Box::new(other)),
        },
    }
}

// ---------------------------------------------------------------------------
// Security validation
// ---------------------------------------------------------------------------

fn validate_security(
    ctx: &ValidationContext<'_>,
    addr: &ValidationAddress,
    req: &HttpServerRequest,
) -> Result<(), ValidationError> {
    let requirements = ctx.finder().find_security_requirements(addr)?;
    if requirements.is_empty() {
        return Ok(());
    }

    // OR union: any SecurityRequirement entry may satisfy the operation.
    for req_node in requirements {
        match validate_security_requirement(ctx, addr, req, req_node) {
            Ok(()) => return Ok(()),
            Err(e @ (ValidationError::InvalidSchema { .. } | ValidationError::LimitExceeded { .. })) => {
                return Err(e);
            }
            Err(_) => continue,
        }
    }

    Err(ValidationError::InvalidSecurity {
        address: Box::new(addr.clone()),
        scheme: None,
        source: None,
    })
}

fn validate_security_requirement(
    ctx: &ValidationContext<'_>,
    addr: &ValidationAddress,
    req: &HttpServerRequest,
    req_node: DocNodeRef<'_>,
) -> Result<(), ValidationError> {
    let Some(req_map) = req_node.value.as_object() else {
        return Err(ValidationError::InvalidSchema {
            message: "Security requirement entry must be an object".to_owned(),
        });
    };

    // Empty `{}` entry in OpenAPI security array means anonymous access is permitted.
    if req_map.is_empty() {
        return Ok(());
    }

    // AND union: all schemes in this object must be satisfied.
    for scheme_name in req_map.keys() {
        let Some(scheme_node) = ctx.finder().find_security_scheme(scheme_name)? else {
            return Err(ValidationError::InvalidSchema {
                message: format!("Mentioned security scheme '{scheme_name}' not found in the given spec"),
            });
        };

        let scheme_type = scheme_node
            .value
            .get("type")
            .and_then(Value::as_str)
            .unwrap_or("");
        let result = match scheme_type {
            "http" => validate_http_security_scheme(addr, req, scheme_node.value),
            "apiKey" => validate_api_key_security_scheme(ctx, addr, req, scheme_node.value),
            other => {
                return Err(ValidationError::InvalidSchema {
                    message: format!("Unsupported security scheme type '{other}' for scheme '{scheme_name}'"),
                });
            }
        };
        if let Err(err) = result {
            if matches!(
                err,
                ValidationError::InvalidSchema { .. } | ValidationError::LimitExceeded { .. }
            ) {
                return Err(err);
            }
            return Err(ValidationError::InvalidSecurity {
                address: Box::new(addr.clone()),
                scheme: Some(scheme_name.clone()),
                source: Some(Box::new(err)),
            });
        }
    }

    Ok(())
}

fn validate_http_security_scheme(
    addr: &ValidationAddress,
    req: &HttpServerRequest,
    scheme: &Value,
) -> Result<(), ValidationError> {
    // Validate that the HTTP scheme itself is supported BEFORE checking header presence so
    // unsupported schemes (e.g. `digest`) always fail closed with InvalidSchema even when
    // `Authorization` is absent (and cannot fall through to an anonymous `{}` OR branch).
    let expected_prefix = match scheme.get("scheme").and_then(Value::as_str) {
        Some(s) if s.eq_ignore_ascii_case("basic") => ("basic", "Basic "),
        Some(s) if s.eq_ignore_ascii_case("bearer") => ("bearer", "Bearer "),
        other => {
            return Err(ValidationError::InvalidSchema {
                message: format!("Unsupported HTTP security scheme '{}'", other.unwrap_or("")),
            });
        }
    };

    let auth_values = req.header_values("Authorization");
    let Some(&first_auth) = auth_values.first() else {
        return Err(ValidationError::InvalidHeaders {
            address: Box::new(addr.clone()),
            header: "Authorization".to_owned(),
            part: None,
            kind: HeaderErrorKind::MissingRequired,
        });
    };

    if !first_auth.starts_with(expected_prefix.1) {
        return Err(ValidationError::InvalidSecurity {
            address: Box::new(addr.clone()),
            scheme: Some(expected_prefix.0.to_owned()),
            source: None,
        });
    }

    Ok(())
}

fn validate_api_key_security_scheme(
    ctx: &ValidationContext<'_>,
    addr: &ValidationAddress,
    req: &HttpServerRequest,
    scheme: &Value,
) -> Result<(), ValidationError> {
    let location = scheme.get("in").and_then(Value::as_str).unwrap_or("");
    let name = scheme.get("name").and_then(Value::as_str).unwrap_or("");
    if name.is_empty() {
        return Err(ValidationError::InvalidSchema {
            message: "apiKey security scheme must specify a non-empty 'name'".to_owned(),
        });
    }

    match location {
        "query" => {
            let query_map = match req.explicit_query_params() {
                Some(explicit) => explicit.clone(),
                None => parse_query_string(&extract_uri_query(req.uri()), ctx.limits)?,
            };
            if !query_map.contains_key(name) {
                return Err(ValidationError::InvalidQueryArgs {
                    address: Box::new(addr.clone()),
                    parameter: name.to_owned(),
                    kind: ParameterErrorKind::MissingRequired,
                });
            }
        }
        "header" => {
            if !req.has_header(name) {
                return Err(ValidationError::InvalidHeaders {
                    address: Box::new(addr.clone()),
                    header: name.to_owned(),
                    part: None,
                    kind: HeaderErrorKind::MissingRequired,
                });
            }
        }
        "cookie" => {
            if !req.cookies().contains_key(name) {
                return Err(ValidationError::InvalidCookies {
                    address: Box::new(addr.clone()),
                    cookie: name.to_owned(),
                    kind: ParameterErrorKind::MissingRequired,
                });
            }
        }
        other => {
            return Err(ValidationError::InvalidSchema {
                message: format!("Unsupported apiKey security scheme location '{other}'"),
            });
        }
    }

    Ok(())
}

// ---------------------------------------------------------------------------
// Body validation (JSON, raw unipart, form-urlencoded, multipart)
// ---------------------------------------------------------------------------

fn validate_body(
    ctx: &ValidationContext<'_>,
    addr: &ValidationAddress,
    headers: &[(String, String)],
    body: &[u8],
    server_req: Option<&HttpServerRequest>,
    strategy: ValidationStrategy,
) -> Result<(), ValidationError> {
    // Enforce the body size cap before content lookup so undeclared/empty-content routes
    // cannot bypass `max_body_bytes` during direct core validation.
    if body.len() > ctx.limits.max_body_bytes {
        return Err(ValidationError::LimitExceeded {
            limit: "max_body_bytes",
            detail: format!(
                "HTTP body size {} bytes exceeds limit of {} bytes",
                body.len(),
                ctx.limits.max_body_bytes
            ),
        });
    }

    let media_type_specs = ctx.finder().find_body_content_specs(addr)?;
    if media_type_specs.is_empty() {
        return Ok(());
    }

    let raw_content_type = headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("Content-Type"))
        .map(|(_, v)| v.as_str());
    let Some(full_ct) = raw_content_type else {
        return Err(ValidationError::InvalidHeaders {
            address: Box::new(addr.clone()),
            header: "Content-Type".to_owned(),
            part: None,
            kind: HeaderErrorKind::MissingRequired,
        });
    };

    let content_type = full_ct.split(';').next().unwrap_or("").trim();
    if content_type.is_empty() {
        return Err(ValidationError::InvalidHeaders {
            address: Box::new(addr.clone()),
            header: "Content-Type".to_owned(),
            part: None,
            kind: HeaderErrorKind::MissingRequired,
        });
    }

    let Some(mt_node) = match_media_type_spec(&media_type_specs, content_type) else {
        return Err(ValidationError::InvalidHeaders {
            address: Box::new(addr.clone()),
            header: "Content-Type".to_owned(),
            part: None,
            kind: HeaderErrorKind::UnexpectedContentType {
                content_type: content_type.to_owned(),
            },
        });
    };

    let Some(raw_schema) = mt_node.value.get("schema") else {
        return Ok(());
    };
    let raw_schema_node = DocNodeRef {
        doc_id: mt_node.doc_id,
        value: raw_schema,
    };
    // Verify `$ref` chain integrity up front while retaining `raw_schema_node` so OpenAPI 3.1
    // sibling keywords alongside a top-level `$ref` are evaluated conjunctively.
    let resolved_schema_node = ctx.spec.resolve_node(raw_schema_node)?;

    let lower_ct = content_type.to_ascii_lowercase();
    if lower_ct.starts_with("multipart/") {
        validate_multipart_body(
            ctx,
            addr,
            mt_node,
            raw_schema_node,
            resolved_schema_node,
            full_ct,
            content_type,
            body,
            server_req,
            strategy,
        )
    } else if lower_ct == "application/x-www-form-urlencoded" {
        validate_form_urlencoded_body(
            ctx,
            addr,
            raw_schema_node,
            resolved_schema_node,
            content_type,
            body,
            strategy,
        )
    } else {
        validate_unipart_body(ctx, addr, raw_schema_node, content_type, body, strategy)
    }
}

fn match_media_type_spec<'a>(
    specs: &BTreeMap<String, DocNodeRef<'a>>,
    media_type: &str,
) -> Option<DocNodeRef<'a>> {
    let normalized = media_type.trim().to_ascii_lowercase();
    let (main_type, sub_type) = normalized.split_once('/')?;
    if main_type.is_empty() || sub_type.is_empty() {
        return None;
    }
    let wildcard = format!("{main_type}/*");
    for candidate in [normalized.as_str(), wildcard.as_str(), "*/*"] {
        if let Some((_, &node)) = specs
            .iter()
            .find(|(k, _)| k.trim().eq_ignore_ascii_case(candidate))
        {
            return Some(node);
        }
    }
    None
}

fn validate_unipart_body(
    ctx: &ValidationContext<'_>,
    addr: &ValidationAddress,
    schema_node: DocNodeRef<'_>,
    content_type: &str,
    body: &[u8],
    strategy: ValidationStrategy,
) -> Result<(), ValidationError> {
    let body_value = if is_json_media_type(content_type) {
        let text = std::str::from_utf8(body).map_err(|e| ValidationError::InvalidBody {
            address: Box::new(addr.clone()),
            content_type: content_type.to_owned(),
            part: None,
            kind: BodyErrorKind::InvalidJson { error: e.to_string() },
        })?;
        parse_json_bounded(text, ctx.limits.max_json_depth).map_err(|e| ValidationError::InvalidBody {
            address: Box::new(addr.clone()),
            content_type: content_type.to_owned(),
            part: None,
            kind: BodyErrorKind::InvalidJson { error: e.to_string() },
        })?
    } else {
        Value::String(String::from_utf8_lossy(body).into_owned())
    };

    let validator = ctx.schema_validator(strategy);
    ctx.validate_schema(&validator, &body_value, schema_node, &BreadCrumb::new())
        .map_err(|e| map_body_schema_err(addr, content_type, None, e))
}

fn validate_form_urlencoded_body(
    ctx: &ValidationContext<'_>,
    addr: &ValidationAddress,
    raw_schema_node: DocNodeRef<'_>,
    resolved_schema_node: DocNodeRef<'_>,
    content_type: &str,
    body: &[u8],
    strategy: ValidationStrategy,
) -> Result<(), ValidationError> {
    ensure_object_schema(raw_schema_node.value, resolved_schema_node.value)?;
    let text = String::from_utf8_lossy(body);
    let parsed = parse_query_string(&text, ctx.limits)?;
    let deserialized = deserialize_body_object(ctx, parsed, raw_schema_node, resolved_schema_node)
        .map_err(|e| map_body_schema_err(addr, content_type, None, e))?;

    let validator = ctx.schema_validator(strategy);
    ctx.validate_schema(
        &validator,
        &Value::Object(deserialized),
        raw_schema_node,
        &BreadCrumb::new(),
    )
    .map_err(|e| map_body_schema_err(addr, content_type, None, e))
}

#[allow(clippy::too_many_arguments)]
fn validate_multipart_body(
    ctx: &ValidationContext<'_>,
    addr: &ValidationAddress,
    mt_node: DocNodeRef<'_>,
    raw_schema_node: DocNodeRef<'_>,
    resolved_schema_node: DocNodeRef<'_>,
    full_ct: &str,
    content_type: &str,
    body: &[u8],
    server_req: Option<&HttpServerRequest>,
    strategy: ValidationStrategy,
) -> Result<(), ValidationError> {
    ensure_object_schema(raw_schema_node.value, resolved_schema_node.value)?;

    // Only use pre-parsed PSR-7 / server-request fields when raw wire body is empty AND the caller
    // explicitly supplied parsed body or uploaded files. Empty wire bodies (including responses)
    // must go through `validate_plain_multipart` so invalid/empty framing is rejected.
    if body.is_empty()
        && let Some(req) = server_req
        && (req.explicit_parsed_body().is_some() || !req.files().is_empty())
    {
        let mut combined = req.explicit_parsed_body().cloned().unwrap_or_default();
        for (name, file_node) in req.files() {
            combined.insert(name.clone(), normalize_uploaded_file_node(file_node));
        }
        let deserialized = deserialize_body_object(ctx, combined, raw_schema_node, resolved_schema_node)
            .map_err(|e| map_body_schema_err(addr, content_type, None, e))?;
        let validator = ctx.schema_validator(strategy);
        ctx.validate_schema(
            &validator,
            &Value::Object(deserialized),
            raw_schema_node,
            &BreadCrumb::new(),
        )
        .map_err(|e| map_body_schema_err(addr, content_type, None, e))?;
        return Ok(());
    }

    validate_plain_multipart(
        ctx,
        addr,
        mt_node,
        raw_schema_node,
        resolved_schema_node,
        full_ct,
        content_type,
        body,
        strategy,
    )
}

#[allow(clippy::too_many_arguments)]
fn validate_plain_multipart(
    ctx: &ValidationContext<'_>,
    addr: &ValidationAddress,
    mt_node: DocNodeRef<'_>,
    raw_schema_node: DocNodeRef<'_>,
    resolved_schema_node: DocNodeRef<'_>,
    full_ct: &str,
    content_type: &str,
    body: &[u8],
    strategy: ValidationStrategy,
) -> Result<(), ValidationError> {
    let boundary = extract_multipart_boundary(full_ct).ok_or_else(|| ValidationError::InvalidBody {
        address: Box::new(addr.clone()),
        content_type: content_type.to_owned(),
        part: None,
        kind: BodyErrorKind::InvalidMultipart {
            message: "Missing multipart boundary parameter in Content-Type".to_owned(),
        },
    })?;

    let parts = parse_multipart_parts(body, &boundary, ctx.limits).map_err(|e| match e {
        ValidationError::LimitExceeded { .. } => e,
        other => ValidationError::InvalidBody {
            address: Box::new(addr.clone()),
            content_type: content_type.to_owned(),
            part: None,
            kind: BodyErrorKind::InvalidMultipart {
                message: other.to_string(),
            },
        },
    })?;

    let mut data_map = Map::new();
    for (idx, part) in parts.iter().enumerate() {
        let part_ct = part.header("Content-Type").unwrap_or("");
        let part_val = if !part_ct.is_empty() && is_json_media_type(strip_ct_params(part_ct)) {
            let text = std::str::from_utf8(&part.body).map_err(|e| ValidationError::InvalidBody {
                address: Box::new(addr.clone()),
                content_type: content_type.to_owned(),
                part: part.name.clone(),
                kind: BodyErrorKind::InvalidJson { error: e.to_string() },
            })?;
            parse_json_bounded(text, ctx.limits.max_json_depth).map_err(|e| ValidationError::InvalidBody {
                address: Box::new(addr.clone()),
                content_type: content_type.to_owned(),
                part: part.name.clone(),
                kind: BodyErrorKind::InvalidJson { error: e.to_string() },
            })?
        } else {
            Value::String(String::from_utf8_lossy(&part.body).into_owned())
        };

        let key = part.name.clone().unwrap_or_else(|| format!("____{idx}"));
        data_map.insert(key, part_val);
    }

    let deserialized = deserialize_body_object(ctx, data_map, raw_schema_node, resolved_schema_node)
        .map_err(|e| map_body_schema_err(addr, content_type, None, e))?;

    let validator = ctx.schema_validator(strategy);
    ctx.validate_schema(
        &validator,
        &Value::Object(deserialized),
        raw_schema_node,
        &BreadCrumb::new(),
    )
    .map_err(|e| map_body_schema_err(addr, content_type, None, e))?;

    // Validate `encoding` rules (part content types and part headers).
    if let Some(encodings) = mt_node.value.get("encoding").and_then(Value::as_object) {
        let props = resolved_schema_node
            .value
            .get("properties")
            .and_then(Value::as_object);
        for (part_name, raw_encoding) in encodings {
            let enc_node = ctx.spec.resolve_node(DocNodeRef {
                doc_id: mt_node.doc_id,
                value: raw_encoding,
            })?;
            let matching_parts: Vec<&MultipartPart> = parts
                .iter()
                .filter(|p| p.name.as_deref() == Some(part_name.as_str()))
                .collect();

            let part_schema_node = props.and_then(|p| p.get(part_name)).map(|raw_ps| {
                ctx.spec
                    .resolve_node(DocNodeRef {
                        doc_id: resolved_schema_node.doc_id,
                        value: raw_ps,
                    })
                    .unwrap_or(DocNodeRef {
                        doc_id: resolved_schema_node.doc_id,
                        value: raw_ps,
                    })
            });

            let expected_cts =
                detect_encoding_content_types(enc_node.value, part_schema_node.map(|n| n.value));

            for part in matching_parts {
                let actual_ct = part.header("Content-Type").unwrap_or("");
                if !expected_cts.is_empty() {
                    let matched = expected_cts
                        .iter()
                        .any(|exp| !actual_ct.is_empty() && content_type_matches(exp, actual_ct));
                    if !matched {
                        return Err(ValidationError::InvalidBody {
                            address: Box::new(addr.clone()),
                            content_type: actual_ct.to_owned(),
                            part: Some(part_name.clone()),
                            kind: BodyErrorKind::UnexpectedPartContentType {
                                content_type: actual_ct.to_owned(),
                            },
                        });
                    }
                }

                if let Some(enc_headers) = enc_node.value.get("headers").and_then(Value::as_object) {
                    for (hdr_name, raw_hdr_spec) in enc_headers {
                        let hdr_spec = ctx.spec.resolve_node(DocNodeRef {
                            doc_id: enc_node.doc_id,
                            value: raw_hdr_spec,
                        })?;
                        let Some(actual_val) = part.header(hdr_name) else {
                            return Err(ValidationError::InvalidHeaders {
                                address: Box::new(addr.clone()),
                                header: hdr_name.clone(),
                                part: Some(part_name.clone()),
                                kind: HeaderErrorKind::MissingRequired,
                            });
                        };
                        let param = SerializedParameter::from_param_spec(ctx.spec, hdr_spec)?;
                        let deserialized_hdr = param
                            .deserialize(&Value::String(actual_val.to_owned()), ctx.limits)
                            .map_err(|e| map_header_schema_err(addr, hdr_name, Some(part_name), e))?;
                        ctx.validate_schema(
                            &validator,
                            &deserialized_hdr,
                            param.schema_node(),
                            &BreadCrumb::new(),
                        )
                        .map_err(|e| map_header_schema_err(addr, hdr_name, Some(part_name), e))?;
                    }
                }
            }
        }
    }

    Ok(())
}

fn ensure_object_schema(raw_schema: &Value, resolved_schema: &Value) -> Result<(), ValidationError> {
    let has_object_type = |schema: &Value| match schema.get("type") {
        Some(Value::String(s)) => s == "object",
        Some(Value::Array(arr)) => arr.iter().any(|v| v.as_str() == Some("object")),
        _ => false,
    };
    if !has_object_type(raw_schema) && !has_object_type(resolved_schema) {
        return Err(ValidationError::SchemaMismatch(Box::new(
            SchemaError::TypeMismatch {
                expected: vec!["object".to_owned()],
                actual: raw_schema
                    .get("type")
                    .or_else(|| resolved_schema.get("type"))
                    .and_then(Value::as_str)
                    .unwrap_or("NULL")
                    .to_owned(),
                message: "Value expected to be 'object'".to_owned(),
                breadcrumb: BreadCrumb::new(),
            },
        )));
    }
    Ok(())
}

fn deserialize_body_object(
    ctx: &ValidationContext<'_>,
    mut body: Map<String, Value>,
    raw_schema_node: DocNodeRef<'_>,
    resolved_schema_node: DocNodeRef<'_>,
) -> Result<Map<String, Value>, SchemaError> {
    // Collect properties from both resolved `$ref` target and OpenAPI 3.1 sibling `properties`
    // (siblings take precedence when both declare the same property).
    let mut prop_nodes: BTreeMap<&str, DocNodeRef<'_>> = BTreeMap::new();
    for node in [resolved_schema_node, raw_schema_node] {
        if let Some(props) = node.value.get("properties").and_then(Value::as_object) {
            for (prop_name, raw_prop_schema) in props {
                prop_nodes.insert(
                    prop_name.as_str(),
                    DocNodeRef {
                        doc_id: node.doc_id,
                        value: raw_prop_schema,
                    },
                );
            }
        }
    }

    for (prop_name, raw_prop_node) in prop_nodes {
        let Some(existing) = body.get(prop_name).cloned() else {
            continue;
        };
        let param = SerializedParameter::from_schema_node(ctx.spec, raw_prop_node);
        let cast = param.deserialize(&existing, ctx.limits)?;
        body.insert(prop_name.to_owned(), cast);
    }
    Ok(body)
}

fn normalize_uploaded_file_node(node: &UploadedFileNode) -> Value {
    match node {
        UploadedFileNode::File(_) => Value::String("~~~binary~~~".to_owned()),
        UploadedFileNode::Map(map) => {
            let mut out = Map::new();
            for (k, v) in map {
                out.insert(k.clone(), normalize_uploaded_file_node(v));
            }
            Value::Object(out)
        }
        UploadedFileNode::List(list) => Value::Array(list.iter().map(normalize_uploaded_file_node).collect()),
    }
}

fn detect_encoding_content_types(encoding: &Value, part_schema: Option<&Value>) -> Vec<String> {
    if let Some(ct) = encoding.get("contentType").and_then(Value::as_str)
        && !ct.trim().is_empty()
    {
        return ct
            .split(',')
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
            .collect();
    }
    if let Some(ps) = part_schema {
        let ty = ps.get("type").and_then(Value::as_str).unwrap_or("");
        let fmt = ps.get("format").and_then(Value::as_str).unwrap_or("");
        match ty {
            "string" if fmt == "binary" || fmt == "base64" => {
                return vec!["application/octet-stream".to_owned()];
            }
            "string" | "integer" | "number" | "boolean" => return vec!["text/plain".to_owned()],
            "object" | "array" => return vec!["application/json".to_owned()],
            _ => {}
        }
    }
    Vec::new()
}

fn strip_ct_params(ct: &str) -> &str {
    ct.split(';').next().unwrap_or("").trim()
}

fn content_type_matches(expected: &str, actual: &str) -> bool {
    let (exp_type, exp_params) = normalize_content_type_parts(expected);
    let (act_type, act_params) = normalize_content_type_parts(actual);

    if exp_type.contains('*') {
        // Simple glob match (e.g., `image/*`, `*/*`) without dynamic regex compilation.
        if !wildcard_match(&exp_type, &act_type) {
            return false;
        }
    } else if exp_type != act_type {
        return false;
    }

    for (k, v) in exp_params {
        if act_params.get(&k) != Some(&v) {
            return false;
        }
    }
    true
}

fn wildcard_match(pattern: &str, text: &str) -> bool {
    let parts: Vec<&str> = pattern.split('*').collect();
    if parts.len() == 1 {
        return pattern == text;
    }
    let mut remainder = text;
    for (idx, part) in parts.iter().enumerate() {
        if part.is_empty() {
            continue;
        }
        if idx == 0 {
            let Some(after) = remainder.strip_prefix(part) else {
                return false;
            };
            remainder = after;
        } else if idx + 1 == parts.len() {
            return remainder.ends_with(part);
        } else {
            let Some(pos) = remainder.find(part) else {
                return false;
            };
            remainder = &remainder[pos + part.len()..];
        }
    }
    true
}

fn normalize_content_type_parts(ct: &str) -> (String, BTreeMap<String, String>) {
    let mut iter = ct.split(';').map(str::trim);
    let main = iter.next().unwrap_or("").to_ascii_lowercase();
    let mut params = BTreeMap::new();
    for part in iter {
        if part.is_empty() {
            continue;
        }
        if let Some((k, v)) = part.split_once('=') {
            let key = k.trim().to_ascii_lowercase();
            let mut val = v.trim().to_owned();
            if val.len() >= 2 && val.starts_with('"') && val.ends_with('"') {
                val = val[1..val.len() - 1].replace('\\', "");
            }
            if key == "charset" {
                val = val.to_ascii_lowercase();
            }
            params.insert(key, val);
        }
    }
    (main, params)
}

// ---------------------------------------------------------------------------
// Bounded RFC 2046 / RFC 7578 multipart parser
// ---------------------------------------------------------------------------

struct MultipartPart {
    name: Option<String>,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl MultipartPart {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

fn extract_multipart_boundary(content_type: &str) -> Option<String> {
    for param in content_type.split(';').skip(1) {
        if let Some((k, v)) = param.trim().split_once('=')
            && k.trim().eq_ignore_ascii_case("boundary")
        {
            let mut val = v.trim().to_owned();
            if val.len() >= 2 && val.starts_with('"') && val.ends_with('"') {
                val = val[1..val.len() - 1].to_owned();
            }
            if !val.is_empty() {
                return Some(val);
            }
        }
    }
    None
}

struct MultipartDelimiter {
    line_start: usize,
    is_closing: bool,
    next_part_start: usize,
}

fn is_valid_rfc2046_boundary(boundary: &str) -> bool {
    let bytes = boundary.as_bytes();
    if bytes.is_empty() || bytes.len() > 70 {
        return false;
    }
    if bytes.last() == Some(&b' ') {
        return false;
    }
    bytes.iter().all(|&b| {
        b.is_ascii_alphanumeric()
            || matches!(
                b,
                b' ' | b'\'' | b'(' | b')' | b'+' | b'_' | b',' | b'-' | b'.' | b'/' | b':' | b'=' | b'?'
            )
    })
}

fn find_multipart_delimiter(
    body: &[u8],
    from: usize,
    delimiter: &[u8],
    allow_at_zero: bool,
) -> Option<MultipartDelimiter> {
    let mut search_pos = from;
    while search_pos + delimiter.len() <= body.len() {
        let rel = find_bytes(&body[search_pos..], delimiter)?;
        let pos = search_pos + rel;

        // Per RFC 2046 §5.1.1, a boundary delimiter MUST begin on a new line (or byte 0 for the
        // opening delimiter). Delimiter text appearing mid-line inside part data is ignored.
        let line_start = if pos == 0 {
            if !allow_at_zero {
                search_pos = pos + 1;
                continue;
            }
            0
        } else if pos >= 2 && &body[pos - 2..pos] == b"\r\n" {
            let ls = pos - 2;
            if ls < from {
                // Delimiter immediately follows the previous delimiter's CRLF without any part
                // content (`--BOUND\r\n--BOUND--`); return so caller rejects overlapping framing.
                return Some(MultipartDelimiter {
                    line_start: ls,
                    is_closing: body[pos + delimiter.len()..].starts_with(b"--"),
                    next_part_start: pos + delimiter.len(),
                });
            }
            ls
        } else {
            search_pos = pos + 1;
            continue;
        };

        let after = pos + delimiter.len();
        if body[after..].starts_with(b"--") {
            let mut tail = after + 2;
            while tail < body.len() && matches!(body[tail], b' ' | b'\t') {
                tail += 1;
            }
            let valid_end = tail == body.len() || body[tail..].starts_with(b"\r\n");
            if valid_end {
                return Some(MultipartDelimiter {
                    line_start,
                    is_closing: true,
                    next_part_start: tail,
                });
            }
            search_pos = pos + 1;
            continue;
        }

        let mut tail = after;
        while tail < body.len() && matches!(body[tail], b' ' | b'\t') {
            tail += 1;
        }
        if body[tail..].starts_with(b"\r\n") {
            return Some(MultipartDelimiter {
                line_start,
                is_closing: false,
                next_part_start: tail + 2,
            });
        }

        search_pos = pos + 1;
    }
    None
}

fn parse_multipart_parts(
    body: &[u8],
    boundary: &str,
    limits: &SecurityLimits,
) -> Result<Vec<MultipartPart>, ValidationError> {
    if body.len() > limits.max_body_bytes {
        return Err(ValidationError::LimitExceeded {
            limit: "max_body_bytes",
            detail: format!(
                "multipart body size {} exceeds limit of {}",
                body.len(),
                limits.max_body_bytes
            ),
        });
    }

    if !is_valid_rfc2046_boundary(boundary) {
        return Err(ValidationError::InvalidSchema {
            message: "Invalid RFC 2046 multipart boundary parameter".to_owned(),
        });
    }

    let delimiter = format!("--{boundary}").into_bytes();
    let mut parts = Vec::new();

    let Some(first) = find_multipart_delimiter(body, 0, &delimiter, true) else {
        return Err(ValidationError::InvalidSchema {
            message: "Multipart boundary not found in body".to_owned(),
        });
    };
    if first.is_closing {
        return Ok(parts);
    }

    let mut cursor = first.next_part_start;
    loop {
        if parts.len() >= limits.max_multipart_parts {
            return Err(ValidationError::LimitExceeded {
                limit: "max_multipart_parts",
                detail: format!(
                    "multipart part count exceeded limit of {}",
                    limits.max_multipart_parts
                ),
            });
        }

        let Some(next) = find_multipart_delimiter(body, cursor, &delimiter, false) else {
            return Err(ValidationError::InvalidSchema {
                message: "Unterminated multipart message (missing closing boundary delimiter)".to_owned(),
            });
        };

        let Some(part_slice) = body.get(cursor..next.line_start) else {
            return Err(ValidationError::InvalidSchema {
                message: "Overlapping or malformed multipart boundary framing".to_owned(),
            });
        };

        let Some(idx) = find_bytes(part_slice, b"\r\n\r\n") else {
            return Err(ValidationError::InvalidSchema {
                message: "Multipart part is missing CRLF header/body separator".to_owned(),
            });
        };
        let (hdr_bytes, body_bytes) = (&part_slice[..idx], &part_slice[idx + 4..]);

        let hdr_str = std::str::from_utf8(hdr_bytes).map_err(|_| ValidationError::InvalidSchema {
            message: "Multipart part headers must be valid UTF-8".to_owned(),
        })?;
        let mut headers = Vec::new();
        for line in hdr_str.split("\r\n") {
            if line.is_empty() {
                continue;
            }
            if line.contains('\n') || line.contains('\r') {
                return Err(ValidationError::InvalidSchema {
                    message: "Multipart part header contains bare CR or LF".to_owned(),
                });
            }
            if headers.len() >= limits.max_multipart_headers_per_part {
                return Err(ValidationError::LimitExceeded {
                    limit: "max_multipart_headers_per_part",
                    detail: format!(
                        "multipart part header count exceeded limit of {}",
                        limits.max_multipart_headers_per_part
                    ),
                });
            }
            let Some((k, v)) = line.split_once(':') else {
                return Err(ValidationError::InvalidSchema {
                    message: "Malformed multipart part header line".to_owned(),
                });
            };
            headers.push((k.trim().to_owned(), v.trim().to_owned()));
        }

        let name = headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("Content-Disposition"))
            .and_then(|(_, v)| extract_disposition_name(v));

        parts.push(MultipartPart {
            name,
            headers,
            body: body_bytes.to_vec(),
        });

        if next.is_closing {
            break;
        }
        cursor = next.next_part_start;
    }

    Ok(parts)
}

fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn extract_disposition_name(value: &str) -> Option<String> {
    for param in value.split(';').skip(1) {
        if let Some((k, v)) = param.trim().split_once('=')
            && k.trim().eq_ignore_ascii_case("name")
        {
            let mut val = v.trim().to_owned();
            if val.len() >= 2 && val.starts_with('"') && val.ends_with('"') {
                val = val[1..val.len() - 1].to_owned();
            }
            return Some(val);
        }
    }
    None
}

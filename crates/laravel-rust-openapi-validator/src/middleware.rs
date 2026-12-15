//! Laravel for Rust HTTP middleware for OpenAPI request and response validation.
//!
//! PHP equivalent: `League\OpenAPIValidation\PSR15\ValidationMiddleware`.

use std::future::poll_fn;
use std::path::Path;
use std::pin::Pin;

use laravel::axum::body::{Body, HttpBody as _};
use laravel::http::{Middleware, Next, Request, Response, StatusCode, header};
use laravel_rust_openapi_builder::OpenApiDocument;
use laravel_rust_openapi_validator_core::{
    BodyErrorKind, BreadCrumb, FormatRegistry, HeaderErrorKind, HttpResponse, HttpServerRequest, OpenApiSpec,
    OperationAddress, PathFinder, ResponseValidator, SchemaError, SecurityLimits, ServerRequestValidator,
    ValidationAddress, ValidationError, ValidatorBuilder, parse_cookie_header,
};
use serde_json::json;

use crate::builder_integration::spec_from_builder_with_limits;
use crate::config::OpenApiValidatorConfig;

/// Validates incoming Laravel HTTP requests and/or outgoing responses against an OpenAPI 3.0 or 3.1
/// document.
///
/// When request validation succeeds, the matched [`OperationAddress`] is inserted into the
/// request's extensions and can be read in handlers via [`matched_operation`]. Request and
/// response bodies are read with an explicit byte cap (`SecurityLimits::max_body_bytes`) and
/// restored before continuing.
///
/// PHP equivalent: `League\OpenAPIValidation\PSR15\ValidationMiddleware`.
///
/// ```
/// use laravel::routing::Router;
/// use laravel_rust_openapi_builder::{HttpMethod, OpenApiDocument};
/// use laravel_rust_openapi_validator::ValidateOpenApi;
///
/// fn register(router: &mut Router) -> Result<(), laravel_rust_openapi_validator::ValidationError> {
///     let doc = OpenApiDocument::new("Library", "1.0")
///         .route(HttpMethod::Get, "/books", "Books", "List books");
///     let middleware = ValidateOpenApi::from_document(&doc)?;
///     router.get("/books", || async { "ok" }).middleware(middleware);
///     Ok(())
/// }
/// ```
#[derive(Clone, Debug)]
pub struct ValidateOpenApi {
    spec: OpenApiSpec,
    request_validator: ServerRequestValidator,
    response_validator: ResponseValidator,
    validate_requests: bool,
    validate_responses: bool,
    include_error_details: bool,
    allow_unmatched_routes: bool,
    limits: SecurityLimits,
    formats: FormatRegistry,
}

impl ValidateOpenApi {
    /// Creates middleware from a pre-parsed [`OpenApiSpec`] with default limits and formats.
    #[must_use]
    pub fn from_spec(spec: OpenApiSpec) -> Self {
        let limits = spec.limits().clone();
        let formats = FormatRegistry::with_defaults();
        Self::build_from_parts(spec, limits, formats, true, true, false, false)
    }

    /// Creates middleware from a [`laravel_rust_openapi_builder::OpenApiDocument`].
    pub fn from_document(doc: &OpenApiDocument) -> Result<Self, ValidationError> {
        let spec = spec_from_builder_with_limits(doc, SecurityLimits::default())?;
        Ok(Self::from_spec(spec))
    }

    /// Creates middleware from an OpenAPI YAML string.
    pub fn from_yaml(yaml: &str) -> Result<Self, ValidationError> {
        let spec = OpenApiSpec::from_yaml_str(yaml)?;
        Ok(Self::from_spec(spec))
    }

    /// Creates middleware from an OpenAPI JSON string.
    pub fn from_json(json: &str) -> Result<Self, ValidationError> {
        let spec = OpenApiSpec::from_json_str(json)?;
        Ok(Self::from_spec(spec))
    }

    /// Creates middleware from a local OpenAPI YAML file.
    pub fn from_yaml_file(path: impl AsRef<Path>) -> Result<Self, ValidationError> {
        let spec = OpenApiSpec::from_yaml_file(path, SecurityLimits::default())?;
        Ok(Self::from_spec(spec))
    }

    /// Creates middleware from a local OpenAPI JSON file.
    pub fn from_json_file(path: impl AsRef<Path>) -> Result<Self, ValidationError> {
        let spec = OpenApiSpec::from_json_file(path, SecurityLimits::default())?;
        Ok(Self::from_spec(spec))
    }

    /// Creates middleware from an [`OpenApiValidatorConfig`] whose `spec_path` is set.
    pub fn from_config(config: &OpenApiValidatorConfig) -> Result<Self, ValidationError> {
        let Some(path) = &config.spec_path else {
            return Err(ValidationError::InvalidSchema {
                message: "openapi_validator.spec_path is not configured".to_owned(),
            });
        };
        let limits = config.to_security_limits();
        let is_json = path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|ext| ext.eq_ignore_ascii_case("json"));
        let spec = if is_json {
            OpenApiSpec::from_json_file(path, limits.clone())?
        } else {
            OpenApiSpec::from_yaml_file(path, limits.clone())?
        };
        Ok(Self::build_from_parts(
            spec,
            limits,
            FormatRegistry::with_defaults(),
            config.validate_requests,
            config.validate_responses,
            config.include_error_details,
            false,
        ))
    }

    /// Enables or disables incoming request validation (default `true`).
    #[must_use]
    pub fn validate_requests(mut self, enabled: bool) -> Self {
        self.validate_requests = enabled;
        self
    }

    /// Enables or disables outgoing response validation (default `true`).
    #[must_use]
    pub fn validate_responses(mut self, enabled: bool) -> Self {
        self.validate_responses = enabled;
        self
    }

    /// Controls whether JSON error bodies and warning logs include verbose schema details
    /// (default `false` so internal schema details and dynamic response keys are not exposed in production).
    #[must_use]
    pub fn include_error_details(mut self, include: bool) -> Self {
        self.include_error_details = include;
        self
    }

    /// Controls whether response-only validation (`validate_requests(false)`) allows routes that
    /// do not match any operation in the OpenAPI document to pass through unvalidated
    /// (default `false`: unmatched routes fail closed).
    #[must_use]
    pub fn allow_unmatched_routes(mut self, allow: bool) -> Self {
        self.allow_unmatched_routes = allow;
        self
    }

    /// Overrides the [`SecurityLimits`] enforced by this middleware.
    #[must_use]
    pub fn with_limits(self, limits: SecurityLimits) -> Self {
        Self::build_from_parts(
            self.spec,
            limits,
            self.formats,
            self.validate_requests,
            self.validate_responses,
            self.include_error_details,
            self.allow_unmatched_routes,
        )
    }

    /// Overrides the [`FormatRegistry`] used for schema format assertions.
    #[must_use]
    pub fn with_formats(self, formats: FormatRegistry) -> Self {
        Self::build_from_parts(
            self.spec,
            self.limits,
            formats,
            self.validate_requests,
            self.validate_responses,
            self.include_error_details,
            self.allow_unmatched_routes,
        )
    }

    /// Returns the loaded [`OpenApiSpec`].
    #[must_use]
    pub fn spec(&self) -> &OpenApiSpec {
        &self.spec
    }

    fn build_from_parts(
        spec: OpenApiSpec,
        limits: SecurityLimits,
        formats: FormatRegistry,
        validate_requests: bool,
        validate_responses: bool,
        include_error_details: bool,
        allow_unmatched_routes: bool,
    ) -> Self {
        let builder = ValidatorBuilder::new()
            .from_spec(spec.clone())
            .with_limits(limits.clone())
            .with_formats(formats.clone());
        // Building from a precreated spec with ValidatorBuilder never performs I/O or parsing.
        let request_validator = match builder.build_server_request_validator() {
            Ok(v) => v,
            Err(_) => unreachable!("precreated spec always builds validator"),
        };
        let response_validator = match builder.build_response_validator() {
            Ok(v) => v,
            Err(_) => unreachable!("precreated spec always builds validator"),
        };
        Self {
            spec,
            request_validator,
            response_validator,
            validate_requests,
            validate_responses,
            include_error_details,
            allow_unmatched_routes,
            limits,
            formats,
        }
    }

    fn request_error_response(&self, err: &ValidationError) -> Response {
        let status = match err {
            ValidationError::NoPath { .. } | ValidationError::NoOperation { .. } => StatusCode::NOT_FOUND,
            ValidationError::InvalidSecurity { .. } => StatusCode::UNAUTHORIZED,
            ValidationError::LimitExceeded {
                limit: "max_body_bytes",
                ..
            } => StatusCode::PAYLOAD_TOO_LARGE,
            ValidationError::InvalidHeaders {
                kind: HeaderErrorKind::UnexpectedContentType { .. },
                ..
            } => StatusCode::UNSUPPORTED_MEDIA_TYPE,
            _ => StatusCode::BAD_REQUEST,
        };
        self.json_error_response(status, "Request failed OpenAPI validation", err)
    }

    fn response_error_response(
        &self,
        op: Option<&OperationAddress>,
        status: Option<u16>,
        err: &ValidationError,
    ) -> Response {
        let op_label = op.map(ToString::to_string);
        let constraint = schema_constraint_name(err);
        if self.include_error_details {
            let mut detail = err.verbose_message();
            if detail.len() > 512 {
                let mut end = 512;
                while !detail.is_char_boundary(end) {
                    end -= 1;
                }
                detail.truncate(end);
                detail.push_str("...");
            }
            tracing::warn!(
                operation = op_label.as_deref().unwrap_or("<unmatched>"),
                status = status.unwrap_or(0),
                error_kind = err.php_class_name(),
                constraint = constraint.unwrap_or("none"),
                detail = %detail,
                "response failed OpenAPI validation"
            );
        } else {
            tracing::warn!(
                operation = op_label.as_deref().unwrap_or("<unmatched>"),
                status = status.unwrap_or(0),
                error_kind = err.php_class_name(),
                constraint = constraint.unwrap_or("none"),
                "response failed OpenAPI validation"
            );
        }
        self.json_error_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            "Response failed OpenAPI validation",
            err,
        )
    }

    fn json_error_response(&self, status: StatusCode, summary: &str, err: &ValidationError) -> Response {
        let payload = if self.include_error_details {
            json!({
                "message": summary,
                "error": err.verbose_message(),
                "pointer": err.json_pointer(),
            })
        } else {
            json!({ "message": summary })
        };
        let body_bytes = payload.to_string().into_bytes();
        let mut resp = Response::new(Body::from(body_bytes));
        *resp.status_mut() = status;
        resp.headers_mut().insert(
            header::CONTENT_TYPE,
            header::HeaderValue::from_static("application/json"),
        );
        resp
    }
}

impl Middleware for ValidateOpenApi {
    async fn handle(&self, request: Request, next: Next) -> laravel::Result<Response> {
        let mut http_req = request.into_http();
        let method = http_req.method().as_str().to_owned();
        let uri = http_req.uri().to_string();

        let mut matched_op: Option<OperationAddress> = None;

        if self.validate_requests {
            let body = std::mem::take(http_req.body_mut());
            let bytes = match read_body_bounded(body, self.limits.max_body_bytes).await {
                Ok(b) => b,
                Err(BodyReadError::TooLarge) => {
                    let err = ValidationError::LimitExceeded {
                        limit: "max_body_bytes",
                        detail: format!(
                            "request body exceeded limit of {} bytes",
                            self.limits.max_body_bytes
                        ),
                    };
                    return Ok(self.json_error_response(
                        StatusCode::PAYLOAD_TOO_LARGE,
                        "Request failed OpenAPI validation",
                        &err,
                    ));
                }
                Err(BodyReadError::UnsupportedTrailers) => {
                    let err = ValidationError::InvalidBody {
                        address: Box::new(ValidationAddress::Operation(OperationAddress::new(&uri, &method))),
                        content_type: String::new(),
                        part: None,
                        kind: BodyErrorKind::InvalidMultipart {
                            message: "HTTP trailers are not supported by OpenAPI body validation".to_owned(),
                        },
                    };
                    return Ok(self.request_error_response(&err));
                }
                Err(BodyReadError::StreamError) => {
                    let err = ValidationError::InvalidBody {
                        address: Box::new(ValidationAddress::Operation(OperationAddress::new(&uri, &method))),
                        content_type: String::new(),
                        part: None,
                        kind: BodyErrorKind::InvalidMultipart {
                            message: "Failed to read request body stream".to_owned(),
                        },
                    };
                    return Ok(self.request_error_response(&err));
                }
            };

            let mut core_req = HttpServerRequest::new(method.clone(), uri.clone());
            let mut cookie_headers = Vec::new();
            for (name, val) in http_req.headers() {
                let Ok(s) = val.to_str() else {
                    let err = ValidationError::InvalidHeaders {
                        address: Box::new(ValidationAddress::Operation(OperationAddress::new(&uri, &method))),
                        header: name.as_str().to_owned(),
                        part: None,
                        kind: HeaderErrorKind::SchemaMismatch(Box::new(SchemaError::KeywordMismatch {
                            keyword: "header".to_owned(),
                            message: "Header value contains non-ASCII or unrepresentable bytes".to_owned(),
                            breadcrumb: BreadCrumb::new(),
                        })),
                    };
                    return Ok(self.request_error_response(&err));
                };
                if name.as_str().eq_ignore_ascii_case("cookie") {
                    cookie_headers.push(s.to_owned());
                }
                core_req = core_req.header(name.as_str().to_owned(), s.to_owned());
            }
            if !cookie_headers.is_empty() {
                let refs: Vec<&str> = cookie_headers.iter().map(String::as_str).collect();
                core_req = core_req.cookie_params(parse_cookie_header(&refs));
            }
            core_req = core_req.body(bytes.clone());

            match self.request_validator.validate(&core_req) {
                Ok(op) => {
                    http_req.extensions_mut().insert(op.clone());
                    matched_op = Some(op);
                }
                Err(err) => {
                    return Ok(self.request_error_response(&err));
                }
            }

            *http_req.body_mut() = Body::from(bytes);
        } else if self.validate_responses {
            let finder = PathFinder::new(&self.spec, &uri, &method);
            let matches = match finder.search() {
                Ok(m) => m,
                Err(err) => {
                    return Ok(self.response_error_response(None, None, &err));
                }
            };
            match matches.len() {
                0 => {
                    if !self.allow_unmatched_routes {
                        let err = ValidationError::NoOperation {
                            path: finder.path().to_owned(),
                            method: finder.method().to_owned(),
                        };
                        return Ok(self.response_error_response(None, None, &err));
                    }
                }
                1 => {
                    let op = matches.into_iter().next().unwrap_or_else(|| unreachable!());
                    http_req.extensions_mut().insert(op.clone());
                    matched_op = Some(op);
                }
                _ => {
                    let err = ValidationError::MultipleOperationsMismatch { matched: matches };
                    return Ok(self.response_error_response(None, None, &err));
                }
            }
        }

        let response = next.run(Request::from_http(http_req)).await;

        if !self.validate_responses {
            return Ok(response);
        }

        let Some(op) = matched_op else {
            return Ok(response);
        };

        let mut http_res = response.into_http();
        let status = http_res.status().as_u16();
        let body = std::mem::take(http_res.body_mut());
        let bytes = match read_body_bounded(body, self.limits.max_body_bytes).await {
            Ok(b) => b,
            Err(BodyReadError::TooLarge) => {
                let err = ValidationError::LimitExceeded {
                    limit: "max_body_bytes",
                    detail: format!(
                        "response body exceeded limit of {} bytes",
                        self.limits.max_body_bytes
                    ),
                };
                return Ok(self.response_error_response(Some(&op), Some(status), &err));
            }
            Err(BodyReadError::UnsupportedTrailers) => {
                let err = ValidationError::InvalidBody {
                    address: Box::new(ValidationAddress::Operation(op.clone())),
                    content_type: String::new(),
                    part: None,
                    kind: BodyErrorKind::InvalidMultipart {
                        message: "HTTP response trailers are not supported by OpenAPI validation".to_owned(),
                    },
                };
                return Ok(self.response_error_response(Some(&op), Some(status), &err));
            }
            Err(BodyReadError::StreamError) => {
                let err = ValidationError::InvalidBody {
                    address: Box::new(ValidationAddress::Operation(op.clone())),
                    content_type: String::new(),
                    part: None,
                    kind: BodyErrorKind::InvalidMultipart {
                        message: "Failed to read response body stream".to_owned(),
                    },
                };
                return Ok(self.response_error_response(Some(&op), Some(status), &err));
            }
        };

        let mut core_res = HttpResponse::new(status);
        for (name, val) in http_res.headers() {
            let Ok(s) = val.to_str() else {
                let err = ValidationError::InvalidHeaders {
                    address: Box::new(ValidationAddress::Operation(op.clone())),
                    header: name.as_str().to_owned(),
                    part: None,
                    kind: HeaderErrorKind::SchemaMismatch(Box::new(SchemaError::KeywordMismatch {
                        keyword: "header".to_owned(),
                        message: "Response header value contains non-ASCII or unrepresentable bytes"
                            .to_owned(),
                        breadcrumb: BreadCrumb::new(),
                    })),
                };
                return Ok(self.response_error_response(Some(&op), Some(status), &err));
            };
            core_res = core_res.header(name.as_str().to_owned(), s.to_owned());
        }
        core_res = core_res.body(bytes.clone());

        if let Err(err) = self.response_validator.validate(&op, &core_res) {
            return Ok(self.response_error_response(Some(&op), Some(status), &err));
        }

        *http_res.body_mut() = Body::from(bytes);
        Ok(Response::from_http(http_res))
    }
}

/// Borrows the [`OperationAddress`] matched by [`ValidateOpenApi`] on the current request.
#[must_use]
pub fn matched_operation(request: &Request) -> Option<&OperationAddress> {
    request.extension::<OperationAddress>()
}

enum BodyReadError {
    TooLarge,
    UnsupportedTrailers,
    StreamError,
}

async fn read_body_bounded(mut body: Body, max_bytes: usize) -> Result<Vec<u8>, BodyReadError> {
    let mut bytes = Vec::new();
    while let Some(frame) = poll_fn(|cx| Pin::new(&mut body).poll_frame(cx)).await {
        let frame = frame.map_err(|_| BodyReadError::StreamError)?;
        let Ok(chunk) = frame.into_data() else {
            return Err(BodyReadError::UnsupportedTrailers);
        };
        if chunk.len() > max_bytes.saturating_sub(bytes.len()) {
            return Err(BodyReadError::TooLarge);
        }
        bytes.extend_from_slice(&chunk);
    }
    Ok(bytes)
}

fn schema_constraint_name(err: &ValidationError) -> Option<&str> {
    match err.schema_error()? {
        SchemaError::KeywordMismatch { keyword, .. } => Some(keyword.as_str()),
        SchemaError::FormatMismatch { format, .. } => Some(format.as_str()),
        SchemaError::TypeMismatch { .. } => Some("type"),
        SchemaError::ContentTypeMismatch { .. } => Some("content"),
        SchemaError::NotEnoughValidSchemas { .. } | SchemaError::TooManyValidSchemas { .. } => {
            Some("composition")
        }
        SchemaError::InvalidSchema { .. } => Some("schema"),
        SchemaError::LimitExceeded { limit, .. } => Some(limit),
        _ => None,
    }
}

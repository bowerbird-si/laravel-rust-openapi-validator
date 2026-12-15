//! Testing helpers that assert Laravel [`TestResponse`] values match an OpenAPI document.

use std::path::Path;

use laravel::testing::TestResponse;
use laravel_rust_openapi_builder::OpenApiDocument;
use laravel_rust_openapi_validator_core::{
    BreadCrumb, FormatRegistry, HeaderErrorKind, HttpResponse, OpenApiSpec, OperationAddress, PathFinder,
    ResponseValidator, SchemaError, SecurityLimits, ValidationAddress, ValidationError, ValidatorBuilder,
};

use crate::builder_integration::spec_from_builder_with_limits;

/// Asserts that Laravel [`TestResponse`] or framework-free [`HttpResponse`] values conform to an
/// OpenAPI 3.0 or 3.1 document.
///
/// ```
/// use laravel_rust_openapi_builder::{HttpMethod, OpenApiDocument};
/// use laravel_rust_openapi_validator::testing::OpenApiResponseAssert;
///
/// let doc = OpenApiDocument::new("Library", "1.0")
///     .route(HttpMethod::Get, "/books", "Books", "List books");
/// let _assert = OpenApiResponseAssert::from_document(&doc)?;
/// # Ok::<(), laravel_rust_openapi_validator::ValidationError>(())
/// ```
#[derive(Clone, Debug)]
pub struct OpenApiResponseAssert {
    spec: OpenApiSpec,
    validator: ResponseValidator,
    limits: SecurityLimits,
    formats: FormatRegistry,
}

impl OpenApiResponseAssert {
    /// Creates an assertion helper from a pre-parsed [`OpenApiSpec`].
    #[must_use]
    pub fn from_spec(spec: OpenApiSpec) -> Self {
        let limits = spec.limits().clone();
        let formats = FormatRegistry::with_defaults();
        Self::build(spec, limits, formats)
    }

    /// Creates an assertion helper from a [`laravel_rust_openapi_builder::OpenApiDocument`].
    pub fn from_document(doc: &OpenApiDocument) -> Result<Self, ValidationError> {
        let spec = spec_from_builder_with_limits(doc, SecurityLimits::default())?;
        Ok(Self::from_spec(spec))
    }

    /// Creates an assertion helper from an OpenAPI YAML string.
    pub fn from_yaml(yaml: &str) -> Result<Self, ValidationError> {
        let spec = OpenApiSpec::from_yaml_str(yaml)?;
        Ok(Self::from_spec(spec))
    }

    /// Creates an assertion helper from an OpenAPI JSON string.
    pub fn from_json(json: &str) -> Result<Self, ValidationError> {
        let spec = OpenApiSpec::from_json_str(json)?;
        Ok(Self::from_spec(spec))
    }

    /// Creates an assertion helper from a local OpenAPI YAML file.
    pub fn from_yaml_file(path: impl AsRef<Path>) -> Result<Self, ValidationError> {
        let spec = OpenApiSpec::from_yaml_file(path, SecurityLimits::default())?;
        Ok(Self::from_spec(spec))
    }

    /// Overrides the [`SecurityLimits`] enforced during response validation.
    #[must_use]
    pub fn with_limits(self, limits: SecurityLimits) -> Self {
        Self::build(self.spec, limits, self.formats)
    }

    /// Overrides the [`FormatRegistry`] used during response validation.
    #[must_use]
    pub fn with_formats(self, formats: FormatRegistry) -> Self {
        Self::build(self.spec, self.limits, formats)
    }

    /// Validates a [`TestResponse`] for the given HTTP `method` and request `path`.
    ///
    /// Returns [`ValidationError::NoOperation`] if no operation matches, or
    /// [`ValidationError::MultipleOperationsMismatch`] if multiple equal-specificity templates
    /// match (use [`validate_operation_response`](Self::validate_operation_response) to target a
    /// specific operation).
    ///
    /// Note: `laravel-rust` 0.3's [`TestResponse`] exposes response bodies only via lossy UTF-8
    /// [`TestResponse::text`]. For byte-exact validation of non-UTF-8 payloads, validate via
    /// [`ValidateOpenApi`](crate::ValidateOpenApi) middleware or
    /// [`validate_http_response`](Self::validate_http_response).
    pub fn validate_test_response(
        &self,
        method: &str,
        path: &str,
        response: &TestResponse,
    ) -> Result<(), ValidationError> {
        let op = self.resolve_unique_operation(method, path)?;
        self.validate_operation_response(&op, response)
    }

    /// Validates a framework-free [`HttpResponse`] with exact raw body bytes for `(method, path)`.
    pub fn validate_http_response(
        &self,
        method: &str,
        path: &str,
        response: &HttpResponse,
    ) -> Result<(), ValidationError> {
        let op = self.resolve_unique_operation(method, path)?;
        self.validator.validate(&op, response)
    }

    /// Validates a [`TestResponse`] against an explicit [`OperationAddress`].
    pub fn validate_operation_response(
        &self,
        operation: &OperationAddress,
        response: &TestResponse,
    ) -> Result<(), ValidationError> {
        let core_res = test_response_to_core(operation, response)?;
        self.validator.validate(operation, &core_res)
    }

    /// Asserts that a byte-exact [`HttpResponse`] conforms to the OpenAPI operation matching
    /// `(method, path)`.
    ///
    /// # Panics
    ///
    /// Panics with the verbose OpenAPI validation failure message if validation fails.
    #[track_caller]
    pub fn assert_http_response(&self, method: &str, path: &str, response: &HttpResponse) {
        if let Err(err) = self.validate_http_response(method, path, response) {
            panic!(
                "response for {} {} failed OpenAPI validation: {}",
                method,
                path,
                err.verbose_message()
            );
        }
    }

    fn resolve_unique_operation(
        &self,
        method: &str,
        path: &str,
    ) -> Result<OperationAddress, ValidationError> {
        let finder = PathFinder::new(&self.spec, path, method);
        let matches = finder.search()?;
        match matches.len() {
            0 => Err(ValidationError::NoOperation {
                path: finder.path().to_owned(),
                method: finder.method().to_owned(),
            }),
            1 => Ok(matches.into_iter().next().unwrap_or_else(|| unreachable!())),
            _ => Err(ValidationError::MultipleOperationsMismatch { matched: matches }),
        }
    }

    /// Asserts that `response` conforms to the OpenAPI operation matching `(method, path)`.
    ///
    /// # Panics
    ///
    /// Panics with the verbose OpenAPI validation failure message if validation fails.
    #[track_caller]
    pub fn assert_test_response(&self, method: &str, path: &str, response: &TestResponse) {
        if let Err(err) = self.validate_test_response(method, path, response) {
            panic!(
                "response for {} {} failed OpenAPI validation: {}",
                method,
                path,
                err.verbose_message()
            );
        }
    }

    /// Asserts that `response` conforms to `operation`.
    ///
    /// # Panics
    ///
    /// Panics with the verbose OpenAPI validation failure message if validation fails.
    #[track_caller]
    pub fn assert_operation_response(&self, operation: &OperationAddress, response: &TestResponse) {
        if let Err(err) = self.validate_operation_response(operation, response) {
            panic!(
                "response for {} failed OpenAPI validation: {}",
                operation,
                err.verbose_message()
            );
        }
    }

    fn build(spec: OpenApiSpec, limits: SecurityLimits, formats: FormatRegistry) -> Self {
        let builder = ValidatorBuilder::new()
            .from_spec(spec.clone())
            .with_limits(limits.clone())
            .with_formats(formats.clone());
        let validator = match builder.build_response_validator() {
            Ok(v) => v,
            Err(_) => unreachable!("precreated spec always builds response validator"),
        };
        Self {
            spec,
            validator,
            limits,
            formats,
        }
    }
}

/// Extension trait adding OpenAPI response validation assertions directly to Laravel's
/// [`TestResponse`].
pub trait TestResponseOpenApiExt {
    /// Validates this response against `spec` for `(method, path)`.
    fn validate_openapi(&self, spec: &OpenApiSpec, method: &str, path: &str) -> Result<(), ValidationError>;

    /// Asserts that this response conforms to `spec` for `(method, path)`.
    #[track_caller]
    fn assert_valid_openapi(&self, spec: &OpenApiSpec, method: &str, path: &str) -> &Self;

    /// Asserts that this response conforms to a `laravel-rust-openapi-builder` [`OpenApiDocument`].
    #[track_caller]
    fn assert_valid_openapi_document(&self, doc: &OpenApiDocument, method: &str, path: &str) -> &Self;
}

impl TestResponseOpenApiExt for TestResponse {
    fn validate_openapi(&self, spec: &OpenApiSpec, method: &str, path: &str) -> Result<(), ValidationError> {
        OpenApiResponseAssert::from_spec(spec.clone()).validate_test_response(method, path, self)
    }

    #[track_caller]
    fn assert_valid_openapi(&self, spec: &OpenApiSpec, method: &str, path: &str) -> &Self {
        OpenApiResponseAssert::from_spec(spec.clone()).assert_test_response(method, path, self);
        self
    }

    #[track_caller]
    fn assert_valid_openapi_document(&self, doc: &OpenApiDocument, method: &str, path: &str) -> &Self {
        let asserter = match OpenApiResponseAssert::from_document(doc) {
            Ok(a) => a,
            Err(err) => panic!("failed to load OpenApiDocument for test assertion: {err}"),
        };
        asserter.assert_test_response(method, path, self);
        self
    }
}

fn test_response_to_core(
    operation: &OperationAddress,
    response: &TestResponse,
) -> Result<HttpResponse, ValidationError> {
    let mut core = HttpResponse::new(response.status().as_u16());
    for (name, val) in response.headers() {
        let Ok(s) = val.to_str() else {
            return Err(ValidationError::InvalidHeaders {
                address: Box::new(ValidationAddress::Operation(operation.clone())),
                header: name.as_str().to_owned(),
                part: None,
                kind: HeaderErrorKind::SchemaMismatch(Box::new(SchemaError::KeywordMismatch {
                    keyword: "header".to_owned(),
                    message: "Response header value contains non-ASCII or unrepresentable bytes".to_owned(),
                    breadcrumb: BreadCrumb::new(),
                })),
            });
        };
        core = core.header(name.as_str().to_owned(), s.to_owned());
    }
    Ok(core.body(response.text().into_bytes()))
}

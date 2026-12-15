//! Rust port of [`league/openapi-psr7-validator`](https://github.com/thephpleague/openapi-psr7-validator):
//! OpenAPI 3.0 and 3.1 HTTP request and response validation for Laravel for Rust.
//! Community package, not affiliated with Laravel.
//!
//! # Quick start
//!
//! Validate incoming requests and outgoing responses against an OpenAPI document generated with
//! `laravel-rust-openapi-builder` (or loaded from YAML/JSON):
//!
//! ```
//! use laravel_rust_openapi_builder::{HttpMethod, OpenApiDocument};
//! use laravel_rust_openapi_validator::{
//!     HttpServerRequest, ValidatorBuilder, spec_from_builder,
//! };
//!
//! let doc = OpenApiDocument::new("Library", "1.0")
//!     .route(HttpMethod::Get, "/books", "Books", "List books");
//! let spec = spec_from_builder(&doc)?;
//! let validator = ValidatorBuilder::new()
//!     .from_spec(spec)
//!     .build_server_request_validator()?;
//! let matched = validator.validate(&HttpServerRequest::new("GET", "/books"))?;
//! assert_eq!(matched.path(), "/books");
//! # Ok::<(), laravel_rust_openapi_validator::ValidationError>(())
//! ```

#![forbid(unsafe_code)]
#![deny(missing_docs)]

mod builder_integration;
mod config;
mod middleware;
mod provider;
pub mod testing;

pub use builder_integration::{spec_from_builder, spec_from_builder_with_limits};
pub use config::{
    ConfigError, DEFAULT_MAX_BODY_BYTES, DEFAULT_MAX_DOCUMENT_BYTES, DEFAULT_MAX_MULTIPART_PARTS,
    DEFAULT_MAX_REF_DEPTH, OpenApiValidatorConfig, parse_bool_flag,
};
pub use middleware::{ValidateOpenApi, matched_operation};
pub use provider::OpenApiValidatorServiceProvider;

pub use laravel_rust_openapi_validator_core::{
    BodyErrorKind, BreadCrumb, BreadCrumbSegment, CallbackAddress, CallbackRequestValidator,
    CallbackResponseAddress, CallbackResponseValidator, FormatChecker, FormatRegistry, HeaderErrorKind,
    HttpRequest, HttpResponse, HttpServerRequest, MemorySpecCache, OpenApiSpec, OperationAddress,
    ParameterErrorKind, PathFinder, RequestValidator, ResponseAddress, ResponseValidator,
    RoutedServerRequestValidator, SchemaError, SchemaValidator, SecurityLimits, ServerRequestValidator,
    SpecCache, UploadedFileInfo, UploadedFileNode, ValidationAddress, ValidationError, ValidationMiddleware,
    ValidationStrategy, ValidatorBuilder, parse_cookie_header, parse_query_string,
};

/// The version of this crate.
///
/// ```
/// assert!(!laravel_rust_openapi_validator::version().is_empty());
/// ```
#[must_use]
pub fn version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

#[cfg(test)]
mod tests {
    #[test]
    fn version_is_set() {
        assert_eq!(super::version(), env!("CARGO_PKG_VERSION"));
    }
}

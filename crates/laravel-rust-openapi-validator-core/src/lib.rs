//! Rust port of [`league/openapi-psr7-validator`](https://github.com/thephpleague/openapi-psr7-validator):
//! framework-free OpenAPI 3.0 and 3.1 HTTP request and response validation.
//! Community package, not affiliated with Laravel.
//!
//! ```
//! use laravel_rust_openapi_validator_core::{HttpServerRequest, ValidatorBuilder};
//!
//! let yaml = r#"
//! openapi: 3.0.2
//! info:
//!   title: Example API
//!   version: 1.0.0
//! paths:
//!   /ping:
//!     get:
//!       responses:
//!         '200':
//!           description: OK
//! "#;
//!
//! let validator = ValidatorBuilder::new()
//!     .from_yaml(yaml)
//!     .build_server_request_validator()?;
//! let matched = validator.validate(&HttpServerRequest::new("GET", "/ping"))?;
//! assert_eq!(matched.path(), "/ping");
//! # Ok::<(), laravel_rust_openapi_validator_core::ValidationError>(())
//! ```

#![forbid(unsafe_code)]
#![deny(missing_docs)]

mod address;
mod builder;
mod document;
mod error;
mod http_message;
mod limits;
mod parameter;
mod path_finder;
mod schema;
mod validators;

pub use address::{
    CallbackAddress, CallbackResponseAddress, OperationAddress, ResponseAddress, ValidationAddress,
};
pub use builder::{
    CallbackRequestValidator, CallbackResponseValidator, MemorySpecCache, RequestValidator,
    ResponseValidator, RoutedServerRequestValidator, ServerRequestValidator, SpecCache, ValidationMiddleware,
    ValidatorBuilder,
};
pub use document::OpenApiSpec;
pub use error::{
    BodyErrorKind, BreadCrumb, BreadCrumbSegment, HeaderErrorKind, ParameterErrorKind, SchemaError,
    ValidationError,
};
pub use http_message::{
    HttpRequest, HttpResponse, HttpServerRequest, UploadedFileInfo, UploadedFileNode, parse_cookie_header,
    parse_query_string,
};
pub use limits::SecurityLimits;
pub use path_finder::PathFinder;
pub use schema::{FormatChecker, FormatRegistry, SchemaValidator, ValidationStrategy};

/// The version of this crate.
///
/// ```
/// assert!(!laravel_rust_openapi_validator_core::version().is_empty());
/// ```
#[must_use]
pub fn version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

//! Error types and breadcrumbs for OpenAPI validation.
//!
//! PHP equivalents: `League\OpenAPIValidation\PSR7\Exception\*`,
//! `League\OpenAPIValidation\PSR15\Exception\*`, and `League\OpenAPIValidation\Schema\Exception\*`.

use std::fmt;

use thiserror::Error;

use crate::address::{OperationAddress, ValidationAddress};

/// A single segment in a [`BreadCrumb`] data path.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum BreadCrumbSegment {
    /// Object property or parameter name.
    Key(String),
    /// Array element index.
    Index(usize),
}

impl fmt::Display for BreadCrumbSegment {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Key(k) => f.write_str(k),
            Self::Index(i) => write!(f, "{i}"),
        }
    }
}

/// Tracks the nested path to the failing value during schema validation.
///
/// PHP: `League\OpenAPIValidation\Schema\BreadCrumb`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct BreadCrumb {
    segments: Vec<BreadCrumbSegment>,
}

impl BreadCrumb {
    /// Creates an empty breadcrumb at the root of the validated value.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates a breadcrumb starting at a named root parameter or property.
    #[must_use]
    pub fn root_key(key: impl Into<String>) -> Self {
        Self {
            segments: vec![BreadCrumbSegment::Key(key.into())],
        }
    }

    /// Returns a new breadcrumb with an object key appended.
    #[must_use]
    pub fn with_key(&self, key: impl Into<String>) -> Self {
        let mut next = self.clone();
        next.segments.push(BreadCrumbSegment::Key(key.into()));
        next
    }

    /// Returns a new breadcrumb with an array index appended.
    #[must_use]
    pub fn with_index(&self, index: usize) -> Self {
        let mut next = self.clone();
        next.segments.push(BreadCrumbSegment::Index(index));
        next
    }

    /// Returns the ordered breadcrumb segments.
    #[must_use]
    pub fn segments(&self) -> &[BreadCrumbSegment] {
        &self.segments
    }

    /// Returns `true` if the breadcrumb is at the root (no segments).
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.segments.is_empty()
    }

    /// Formats the breadcrumb as PHP's `implode('->', $breadCrumb->buildChain())`.
    #[must_use]
    pub fn to_arrow_path(&self) -> String {
        self.segments
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join("->")
    }

    /// Formats the breadcrumb as an RFC 6901 JSON Pointer (for example, `"/rows/1/score"`).
    #[must_use]
    pub fn to_json_pointer(&self) -> String {
        let mut out = String::new();
        for seg in &self.segments {
            out.push('/');
            match seg {
                BreadCrumbSegment::Key(k) => {
                    for ch in k.chars() {
                        match ch {
                            '~' => out.push_str("~0"),
                            '/' => out.push_str("~1"),
                            _ => out.push(ch),
                        }
                    }
                }
                BreadCrumbSegment::Index(i) => {
                    out.push_str(&i.to_string());
                }
            }
        }
        out
    }
}

impl fmt::Display for BreadCrumb {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_arrow_path())
    }
}

/// Errors produced during OpenAPI schema keyword and format validation.
///
/// PHP: `League\OpenAPIValidation\Schema\Exception\SchemaMismatch` and subclasses.
#[derive(Clone, Debug, Error, PartialEq, Eq)]
#[non_exhaustive]
pub enum SchemaError {
    /// A schema keyword constraint failed.
    ///
    /// PHP: `KeywordMismatch`.
    #[error("Keyword validation failed: {message}")]
    KeywordMismatch {
        /// The OpenAPI / JSON Schema keyword name (for example, `"minimum"`, `"required"`).
        keyword: String,
        /// Human-readable reason for the mismatch.
        message: String,
        /// Data path where the mismatch occurred.
        breadcrumb: BreadCrumb,
    },

    /// The value's runtime type did not match the schema `type`.
    ///
    /// PHP: `TypeMismatch`.
    #[error("{message}")]
    TypeMismatch {
        /// Expected OpenAPI type names.
        expected: Vec<String>,
        /// Observed value type name.
        actual: String,
        /// Human-readable message.
        message: String,
        /// Data path where the mismatch occurred.
        breadcrumb: BreadCrumb,
    },

    /// The value did not match the schema `format`.
    ///
    /// PHP: `FormatMismatch`.
    #[error("Value does not match format {format} of type {value_type}")]
    FormatMismatch {
        /// The format name (for example, `"uuid"`, `"date-time"`).
        format: String,
        /// The matched OpenAPI type (for example, `"string"`).
        value_type: String,
        /// Data path where the mismatch occurred.
        breadcrumb: BreadCrumb,
    },

    /// A parameter's `content` value did not match its declared media type (for example, invalid JSON).
    ///
    /// PHP: `ContentTypeMismatch`.
    #[error("Value does not match content-type {content_type}")]
    ContentTypeMismatch {
        /// Expected media type.
        content_type: String,
        /// Data path where the mismatch occurred.
        breadcrumb: BreadCrumb,
    },

    /// `anyOf` or `oneOf` matched zero sub-schemas.
    ///
    /// PHP: `NotEnoughValidSchemas`.
    #[error("Keyword validation failed: {message}")]
    NotEnoughValidSchemas {
        /// Either `"anyOf"` or `"oneOf"`.
        keyword: String,
        /// Human-readable message.
        message: String,
        /// Individual sub-schema validation failures.
        inner: Vec<SchemaError>,
        /// Data path where the mismatch occurred.
        breadcrumb: BreadCrumb,
    },

    /// `oneOf` matched more than one sub-schema.
    ///
    /// PHP: `TooManyValidSchemas`.
    #[error("Keyword validation failed: Data must match exactly one schema, but matched {matched_count}")]
    TooManyValidSchemas {
        /// Keyword name (`"oneOf"`).
        keyword: String,
        /// Number of sub-schemas that matched.
        matched_count: usize,
        /// Data path where the mismatch occurred.
        breadcrumb: BreadCrumb,
    },

    /// The OpenAPI schema itself is malformed or unsupported.
    ///
    /// PHP: `InvalidSchema`.
    #[error("{message}")]
    InvalidSchema {
        /// Description of the schema defect.
        message: String,
    },

    /// A configured security or resource limit was exceeded during schema evaluation.
    #[error("Security limit '{limit}' exceeded: {detail}")]
    LimitExceeded {
        /// Name of the limit that was hit.
        limit: &'static str,
        /// Detail about what exceeded the limit.
        detail: String,
    },
}

impl SchemaError {
    /// Returns the breadcrumb associated with this schema error, if any.
    #[must_use]
    pub fn breadcrumb(&self) -> Option<&BreadCrumb> {
        match self {
            Self::KeywordMismatch { breadcrumb, .. }
            | Self::TypeMismatch { breadcrumb, .. }
            | Self::FormatMismatch { breadcrumb, .. }
            | Self::ContentTypeMismatch { breadcrumb, .. }
            | Self::NotEnoughValidSchemas { breadcrumb, .. }
            | Self::TooManyValidSchemas { breadcrumb, .. } => Some(breadcrumb),
            Self::InvalidSchema { .. } | Self::LimitExceeded { .. } => None,
        }
    }

    /// Returns the OpenAPI keyword name associated with this error, if applicable.
    #[must_use]
    pub fn keyword(&self) -> Option<&str> {
        match self {
            Self::KeywordMismatch { keyword, .. }
            | Self::NotEnoughValidSchemas { keyword, .. }
            | Self::TooManyValidSchemas { keyword, .. } => Some(keyword),
            Self::TypeMismatch { .. } | Self::FormatMismatch { .. } => Some("type"),
            Self::ContentTypeMismatch { .. } | Self::InvalidSchema { .. } | Self::LimitExceeded { .. } => {
                None
            }
        }
    }

    /// Hydrates an empty breadcrumb on this error with the provided one (matches PHP `hydrateDataBreadCrumb`).
    #[must_use]
    pub fn hydrate_breadcrumb(mut self, bc: &BreadCrumb) -> Self {
        match &mut self {
            Self::KeywordMismatch { breadcrumb, .. }
            | Self::TypeMismatch { breadcrumb, .. }
            | Self::FormatMismatch { breadcrumb, .. }
            | Self::ContentTypeMismatch { breadcrumb, .. }
            | Self::NotEnoughValidSchemas { breadcrumb, .. }
            | Self::TooManyValidSchemas { breadcrumb, .. } => {
                if breadcrumb.is_empty() && !bc.is_empty() {
                    *breadcrumb = bc.clone();
                }
            }
            Self::InvalidSchema { .. } | Self::LimitExceeded { .. } => {}
        }
        self
    }

    /// Replaces the breadcrumb unconditionally.
    #[must_use]
    pub fn with_breadcrumb(mut self, bc: BreadCrumb) -> Self {
        match &mut self {
            Self::KeywordMismatch { breadcrumb, .. }
            | Self::TypeMismatch { breadcrumb, .. }
            | Self::FormatMismatch { breadcrumb, .. }
            | Self::ContentTypeMismatch { breadcrumb, .. }
            | Self::NotEnoughValidSchemas { breadcrumb, .. }
            | Self::TooManyValidSchemas { breadcrumb, .. } => {
                *breadcrumb = bc;
            }
            Self::InvalidSchema { .. } | Self::LimitExceeded { .. } => {}
        }
        self
    }

    /// Returns the short upstream PHP class name equivalent for conformance comparison.
    #[must_use]
    pub fn php_class_name(&self) -> &'static str {
        match self {
            Self::KeywordMismatch { .. } => "KeywordMismatch",
            Self::TypeMismatch { .. } => "TypeMismatch",
            Self::FormatMismatch { .. } => "FormatMismatch",
            Self::ContentTypeMismatch { .. } => "ContentTypeMismatch",
            Self::NotEnoughValidSchemas { .. } => "NotEnoughValidSchemas",
            Self::TooManyValidSchemas { .. } => "TooManyValidSchemas",
            Self::InvalidSchema { .. } => "InvalidSchema",
            Self::LimitExceeded { .. } => "LimitExceeded",
        }
    }
}

/// Cause of a parameter (query, path, or cookie) validation error.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ParameterErrorKind {
    /// A required parameter was missing.
    MissingRequired,
    /// The parameter's value failed schema validation.
    SchemaMismatch(Box<SchemaError>),
}

/// Cause of a header validation error.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum HeaderErrorKind {
    /// A required header was missing.
    MissingRequired,
    /// The `Content-Type` header did not match any media type in the spec.
    UnexpectedContentType {
        /// Observed content type without parameters.
        content_type: String,
    },
    /// A header value failed schema validation.
    SchemaMismatch(Box<SchemaError>),
}

/// Cause of a body validation error.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum BodyErrorKind {
    /// JSON body failed to parse.
    InvalidJson {
        /// Underlying JSON parse error message.
        error: String,
    },
    /// Multipart body failed to parse or violated multipart structure.
    InvalidMultipart {
        /// Description of the multipart error.
        message: String,
    },
    /// Multipart part's `Content-Type` did not match the declared `encoding.contentType`.
    UnexpectedPartContentType {
        /// Observed part content type (empty if missing).
        content_type: String,
    },
    /// The decoded body failed schema validation.
    SchemaMismatch(Box<SchemaError>),
}

/// Top-level validation error for HTTP requests, responses, callbacks, and OpenAPI documents.
///
/// PHP: `League\OpenAPIValidation\PSR7\Exception\ValidationFailed` and subclasses.
#[derive(Clone, Debug, Error)]
#[non_exhaustive]
pub enum ValidationError {
    /// No path in the OpenAPI document matched the request URI path.
    ///
    /// PHP: `NoPath`.
    #[error("OpenAPI spec contains no such operation [{path}]")]
    NoPath {
        /// Request path.
        path: String,
    },

    /// No operation in the OpenAPI document matched the request path and method.
    ///
    /// PHP: `NoOperation`.
    #[error("OpenAPI spec contains no such operation [{path},{method}]")]
    NoOperation {
        /// Request path.
        path: String,
        /// Lowercase HTTP method.
        method: String,
    },

    /// No response definition matched the HTTP status code (exact, `NXX`, or `default`).
    ///
    /// PHP: `NoResponseCode`.
    #[error("OpenAPI spec contains no such operation [{path},{method},{response_code}]")]
    NoResponseCode {
        /// Operation path template.
        path: String,
        /// Lowercase HTTP method.
        method: String,
        /// Unmatched HTTP status code.
        response_code: u16,
    },

    /// No callback matched the given callback name and HTTP method on the operation.
    ///
    /// PHP: `NoCallback`.
    #[error("OpenAPI spec contains no such callback [{path},{method},{callback_name},{callback_method}]")]
    NoCallback {
        /// Parent operation path template.
        path: String,
        /// Parent operation lowercase HTTP method.
        method: String,
        /// Callback name.
        callback_name: String,
        /// Callback lowercase HTTP method.
        callback_method: String,
    },

    /// Multiple OpenAPI operations matched the request path and method, and none validated cleanly.
    ///
    /// PHP: `MultipleOperationsMismatchForRequest`.
    #[error("The given request matched multiple operations, but none validated cleanly")]
    MultipleOperationsMismatch {
        /// Candidate operation addresses that matched the path and method.
        matched: Vec<OperationAddress>,
    },

    /// The concrete path did not match the expected operation path template.
    ///
    /// PHP: `InvalidPath::becausePathDoesNotMatchPattern`.
    #[error("Path \"{path}\" does not match pattern for {address}")]
    PathPatternMismatch {
        /// Target operation address.
        address: Box<OperationAddress>,
        /// Concrete request path.
        path: String,
    },

    /// A path parameter failed validation.
    ///
    /// PHP: `InvalidPath`.
    #[error("Value for parameter \"{parameter}\" is invalid for {address}")]
    InvalidPath {
        /// Target address.
        address: Box<ValidationAddress>,
        /// Parameter name.
        parameter: String,
        /// Failure detail.
        kind: ParameterErrorKind,
    },

    /// A query argument failed validation.
    ///
    /// PHP: `InvalidQueryArgs`.
    #[error("Query argument \"{parameter}\" failed validation for {address}")]
    InvalidQueryArgs {
        /// Target address.
        address: Box<ValidationAddress>,
        /// Query parameter name.
        parameter: String,
        /// Failure detail.
        kind: ParameterErrorKind,
    },

    /// A request, response, or multipart part header failed validation.
    ///
    /// PHP: `InvalidHeaders`.
    #[error("Header \"{header}\" failed validation for {address}")]
    InvalidHeaders {
        /// Target address.
        address: Box<ValidationAddress>,
        /// Header name.
        header: String,
        /// Optional multipart part name if this error occurred on a part header.
        part: Option<String>,
        /// Failure detail.
        kind: HeaderErrorKind,
    },

    /// A cookie parameter failed validation.
    ///
    /// PHP: `InvalidCookies`.
    #[error("Cookie \"{cookie}\" failed validation for {address}")]
    InvalidCookies {
        /// Target address.
        address: Box<ValidationAddress>,
        /// Cookie name.
        cookie: String,
        /// Failure detail.
        kind: ParameterErrorKind,
    },

    /// A request or response body failed validation.
    ///
    /// PHP: `InvalidBody`.
    #[error("Body does not match schema for content-type \"{content_type}\" for {address}")]
    InvalidBody {
        /// Target address.
        address: Box<ValidationAddress>,
        /// Media type (without parameters).
        content_type: String,
        /// Optional multipart part name if this error occurred on a specific part.
        part: Option<String>,
        /// Failure detail.
        kind: BodyErrorKind,
    },

    /// The request did not satisfy any security requirement for the operation.
    ///
    /// PHP: `InvalidSecurity`.
    #[error("None of security schemas did match for {address}")]
    InvalidSecurity {
        /// Target address.
        address: Box<ValidationAddress>,
        /// Optional security scheme name if a specific scheme failed.
        scheme: Option<String>,
        /// Optional underlying cause.
        source: Option<Box<ValidationError>>,
    },

    /// Middleware wrapper for a server request validation failure.
    ///
    /// PHP: `League\OpenAPIValidation\PSR15\Exception\InvalidServerRequestMessage`.
    #[error("Server Request message failed validation: {source}")]
    InvalidServerRequestMessage {
        /// Underlying request validation failure.
        #[source]
        source: Box<ValidationError>,
    },

    /// Middleware wrapper for a client request validation failure.
    ///
    /// PHP: `League\OpenAPIValidation\PSR15\Exception\InvalidRequestMessage`.
    #[error("Request message failed validation: {source}")]
    InvalidRequestMessage {
        /// Underlying request validation failure.
        #[source]
        source: Box<ValidationError>,
    },

    /// Middleware wrapper for a response validation failure.
    ///
    /// PHP: `League\OpenAPIValidation\PSR15\Exception\InvalidResponseMessage`.
    #[error("Response message failed validation: {source}")]
    InvalidResponseMessage {
        /// Underlying response validation failure.
        #[source]
        source: Box<ValidationError>,
    },

    /// The OpenAPI document or a schema within it is invalid.
    ///
    /// PHP: `InvalidSchema`.
    #[error("{message}")]
    InvalidSchema {
        /// Reason the OpenAPI document or schema is invalid.
        message: String,
    },

    /// Direct schema validation mismatch (for example, when using [`crate::SchemaValidator`] directly).
    #[error(transparent)]
    SchemaMismatch(Box<SchemaError>),

    /// A configured security or resource limit was exceeded.
    #[error("Security limit '{limit}' exceeded: {detail}")]
    LimitExceeded {
        /// Name of the limit that was hit.
        limit: &'static str,
        /// Detail about what exceeded the limit.
        detail: String,
    },

    /// An I/O error occurred while reading a local OpenAPI file or `$ref` target.
    #[error("I/O error: {message}")]
    Io {
        /// Error detail.
        message: String,
    },
}

impl From<SchemaError> for ValidationError {
    fn from(value: SchemaError) -> Self {
        Self::SchemaMismatch(Box::new(value))
    }
}

impl ValidationError {
    /// Returns the operation or response address associated with this error, if any.
    #[must_use]
    pub fn address(&self) -> Option<&ValidationAddress> {
        match self {
            Self::InvalidPath { address, .. }
            | Self::InvalidQueryArgs { address, .. }
            | Self::InvalidHeaders { address, .. }
            | Self::InvalidCookies { address, .. }
            | Self::InvalidBody { address, .. }
            | Self::InvalidSecurity { address, .. } => Some(address.as_ref()),
            Self::InvalidServerRequestMessage { source }
            | Self::InvalidRequestMessage { source }
            | Self::InvalidResponseMessage { source } => source.address(),
            _ => None,
        }
    }

    /// Returns the innermost [`SchemaError`], if this failure was caused by a schema mismatch.
    #[must_use]
    pub fn schema_error(&self) -> Option<&SchemaError> {
        match self {
            Self::SchemaMismatch(e) => Some(e.as_ref()),
            Self::InvalidPath {
                kind: ParameterErrorKind::SchemaMismatch(e),
                ..
            }
            | Self::InvalidQueryArgs {
                kind: ParameterErrorKind::SchemaMismatch(e),
                ..
            }
            | Self::InvalidCookies {
                kind: ParameterErrorKind::SchemaMismatch(e),
                ..
            }
            | Self::InvalidHeaders {
                kind: HeaderErrorKind::SchemaMismatch(e),
                ..
            }
            | Self::InvalidBody {
                kind: BodyErrorKind::SchemaMismatch(e),
                ..
            } => Some(e.as_ref()),
            Self::InvalidServerRequestMessage { source }
            | Self::InvalidRequestMessage { source }
            | Self::InvalidResponseMessage { source } => source.schema_error(),
            Self::InvalidSecurity {
                source: Some(src), ..
            } => src.schema_error(),
            _ => None,
        }
    }

    /// Returns the breadcrumb of the failing value, if any.
    #[must_use]
    pub fn breadcrumb(&self) -> Option<&BreadCrumb> {
        self.schema_error().and_then(SchemaError::breadcrumb)
    }

    /// Returns the RFC 6901 JSON Pointer of the failing value, if any.
    #[must_use]
    pub fn json_pointer(&self) -> Option<String> {
        self.breadcrumb().map(BreadCrumb::to_json_pointer)
    }

    /// Formats a verbose message including the failing schema reason and breadcrumb chain.
    ///
    /// PHP: `AddressValidationFailed::getVerboseMessage()`.
    #[must_use]
    pub fn verbose_message(&self) -> String {
        if let Some(schema_err) = self.schema_error() {
            let chain = schema_err
                .breadcrumb()
                .map(BreadCrumb::to_arrow_path)
                .unwrap_or_default();
            let reason = schema_err.to_string();
            let trimmed = reason.trim_end_matches('.');
            format!("{self}. [{trimmed} in {chain}]")
        } else {
            self.to_string()
        }
    }

    /// Returns the short upstream PHP exception class name equivalent for conformance comparison.
    #[must_use]
    pub fn php_class_name(&self) -> &'static str {
        match self {
            Self::NoPath { .. } => "NoPath",
            Self::NoOperation { .. } => "NoOperation",
            Self::NoResponseCode { .. } => "NoResponseCode",
            Self::NoCallback { .. } => "NoCallback",
            Self::MultipleOperationsMismatch { .. } => "MultipleOperationsMismatchForRequest",
            Self::PathPatternMismatch { .. } | Self::InvalidPath { .. } => "InvalidPath",
            Self::InvalidQueryArgs { .. } => "InvalidQueryArgs",
            Self::InvalidHeaders { .. } => "InvalidHeaders",
            Self::InvalidCookies { .. } => "InvalidCookies",
            Self::InvalidBody { .. } => "InvalidBody",
            Self::InvalidSecurity { .. } => "InvalidSecurity",
            Self::InvalidServerRequestMessage { .. } => "InvalidServerRequestMessage",
            Self::InvalidRequestMessage { .. } => "InvalidRequestMessage",
            Self::InvalidResponseMessage { .. } => "InvalidResponseMessage",
            Self::InvalidSchema { .. } => "InvalidSchema",
            Self::SchemaMismatch(e) => e.php_class_name(),
            Self::LimitExceeded { .. } => "LimitExceeded",
            Self::Io { .. } => "Io",
        }
    }
}

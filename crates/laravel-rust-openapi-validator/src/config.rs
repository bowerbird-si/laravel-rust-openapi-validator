//! Typed configuration for OpenAPI request and response validation in Laravel for Rust.

use std::path::PathBuf;

use laravel::config::{Env, Section};
use laravel_rust_openapi_validator_core::SecurityLimits;
use thiserror::Error;

/// Default maximum OpenAPI document size in bytes (4 MiB).
pub const DEFAULT_MAX_DOCUMENT_BYTES: usize = 4 * 1024 * 1024;
/// Default maximum HTTP request or response body size in bytes (4 MiB).
pub const DEFAULT_MAX_BODY_BYTES: usize = 4 * 1024 * 1024;
/// Default maximum number of parts accepted in a `multipart/*` body.
pub const DEFAULT_MAX_MULTIPART_PARTS: usize = 128;
/// Default maximum `$ref` resolution depth.
pub const DEFAULT_MAX_REF_DEPTH: usize = 32;

/// Parses a boolean flag from an environment variable string.
///
/// Accepts `"1"`, `"true"`, `"on"`, `"yes"` (ASCII case-insensitive) as `Some(true)` and
/// `"0"`, `"false"`, `"off"`, `"no"`, `""` as `Some(false)`. Returns `None` for any other text.
#[must_use]
pub fn parse_bool_flag(raw: &str) -> Option<bool> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "on" | "yes" => Some(true),
        "0" | "false" | "off" | "no" | "" => Some(false),
        _ => None,
    }
}

fn read_bool_env(env: &Env, name: &str) -> Option<bool> {
    let raw: String = env.get(name)?;
    parse_bool_flag(&raw)
}

fn read_usize_env(env: &Env, name: &str) -> Option<usize> {
    let raw: String = env.get(name)?;
    raw.trim().parse::<usize>().ok()
}

fn read_path_env(env: &Env, name: &str) -> Option<PathBuf> {
    let raw: String = env.get(name)?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(PathBuf::from(trimmed))
    }
}

fn read_spec_path(env: &Env) -> Option<PathBuf> {
    read_path_env(env, "OPENAPI_VALIDATOR_SPEC_PATH")
}

fn read_ref_root(env: &Env) -> Option<PathBuf> {
    read_path_env(env, "OPENAPI_VALIDATOR_REF_ROOT")
}

fn read_validate_requests(env: &Env) -> Option<bool> {
    read_bool_env(env, "OPENAPI_VALIDATOR_VALIDATE_REQUESTS")
}

fn read_validate_responses(env: &Env) -> Option<bool> {
    read_bool_env(env, "OPENAPI_VALIDATOR_VALIDATE_RESPONSES")
}

fn read_include_error_details(env: &Env) -> Option<bool> {
    read_bool_env(env, "OPENAPI_VALIDATOR_INCLUDE_ERROR_DETAILS")
}

fn read_max_document_bytes(env: &Env) -> Option<usize> {
    read_usize_env(env, "OPENAPI_VALIDATOR_MAX_DOCUMENT_BYTES")
}

fn read_max_body_bytes(env: &Env) -> Option<usize> {
    read_usize_env(env, "OPENAPI_VALIDATOR_MAX_BODY_BYTES")
}

fn read_max_multipart_parts(env: &Env) -> Option<usize> {
    read_usize_env(env, "OPENAPI_VALIDATOR_MAX_MULTIPART_PARTS")
}

fn read_max_ref_depth(env: &Env) -> Option<usize> {
    read_usize_env(env, "OPENAPI_VALIDATOR_MAX_REF_DEPTH")
}

/// Invalid configuration setting for OpenAPI validation.
#[derive(Clone, Debug, PartialEq, Eq, Error)]
#[non_exhaustive]
#[error("{message}")]
pub struct ConfigError {
    message: String,
}

impl ConfigError {
    pub(crate) fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

/// Application settings for OpenAPI validation, read from `OPENAPI_VALIDATOR_*` environment
/// variables.
///
/// ```
/// use laravel::Application;
/// use laravel_rust_openapi_validator::OpenApiValidatorConfig;
///
/// let _builder = Application::configure().with_config(|config, _env| {
///     let cfg = config.section_mut::<OpenApiValidatorConfig>();
///     cfg.validate_requests = true;
///     cfg.validate_responses = true;
/// });
/// ```
#[derive(Clone, Debug, PartialEq, Eq, Section)]
#[non_exhaustive]
pub struct OpenApiValidatorConfig {
    /// Optional local path to an OpenAPI YAML or JSON file (`OPENAPI_VALIDATOR_SPEC_PATH`).
    #[env(with = read_spec_path)]
    pub spec_path: Option<PathBuf>,

    /// Optional canonical directory confining relative file `$ref` loading
    /// (`OPENAPI_VALIDATOR_REF_ROOT`). Defaults to `spec_path`'s parent directory.
    #[env(with = read_ref_root)]
    pub ref_root: Option<PathBuf>,

    /// Whether [`crate::ValidateOpenApi`] validates incoming requests
    /// (`OPENAPI_VALIDATOR_VALIDATE_REQUESTS`, default `true`).
    #[env(with = read_validate_requests, default = true)]
    pub validate_requests: bool,

    /// Whether [`crate::ValidateOpenApi`] validates outgoing responses
    /// (`OPENAPI_VALIDATOR_VALIDATE_RESPONSES`, default `true`).
    #[env(with = read_validate_responses, default = true)]
    pub validate_responses: bool,

    /// Whether JSON error responses include detailed schema pointer diagnostics
    /// (`OPENAPI_VALIDATOR_INCLUDE_ERROR_DETAILS`, default `false`).
    #[env(with = read_include_error_details, default = false)]
    pub include_error_details: bool,

    /// Maximum OpenAPI document size in bytes (`OPENAPI_VALIDATOR_MAX_DOCUMENT_BYTES`).
    #[env(with = read_max_document_bytes, default = DEFAULT_MAX_DOCUMENT_BYTES)]
    pub max_document_bytes: usize,

    /// Maximum HTTP request or response body size in bytes (`OPENAPI_VALIDATOR_MAX_BODY_BYTES`).
    #[env(with = read_max_body_bytes, default = DEFAULT_MAX_BODY_BYTES)]
    pub max_body_bytes: usize,

    /// Maximum number of multipart parts accepted (`OPENAPI_VALIDATOR_MAX_MULTIPART_PARTS`).
    #[env(with = read_max_multipart_parts, default = DEFAULT_MAX_MULTIPART_PARTS)]
    pub max_multipart_parts: usize,

    /// Maximum `$ref` resolution depth (`OPENAPI_VALIDATOR_MAX_REF_DEPTH`).
    #[env(with = read_max_ref_depth, default = DEFAULT_MAX_REF_DEPTH)]
    pub max_ref_depth: usize,
}

impl OpenApiValidatorConfig {
    /// Checks that configured numeric bounds are non-zero.
    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.max_document_bytes == 0 {
            return Err(ConfigError::new(
                "openapi_validator.max_document_bytes must be greater than zero",
            ));
        }
        if self.max_body_bytes == 0 {
            return Err(ConfigError::new(
                "openapi_validator.max_body_bytes must be greater than zero",
            ));
        }
        if self.max_multipart_parts == 0 {
            return Err(ConfigError::new(
                "openapi_validator.max_multipart_parts must be greater than zero",
            ));
        }
        if self.max_ref_depth == 0 {
            return Err(ConfigError::new(
                "openapi_validator.max_ref_depth must be greater than zero",
            ));
        }
        Ok(())
    }

    /// Converts these settings into core [`SecurityLimits`].
    #[must_use]
    pub fn to_security_limits(&self) -> SecurityLimits {
        let mut limits = SecurityLimits::new()
            .with_max_document_bytes(self.max_document_bytes)
            .with_max_body_bytes(self.max_body_bytes)
            .with_max_multipart_parts(self.max_multipart_parts)
            .with_max_ref_depth(self.max_ref_depth);
        if let Some(root) = &self.ref_root {
            limits = limits.with_allowed_ref_root(root);
        }
        limits
    }
}

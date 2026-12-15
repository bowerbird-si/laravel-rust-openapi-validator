//! OpenAPI validator builder, caching, message validators, and framework-free middleware.
//!
//! PHP equivalents: `ValidatorBuilder`, `ServerRequestValidator`, `RequestValidator`,
//! `RoutedServerRequestValidator`, `ResponseValidator`, `CallbackRequestValidator`,
//! `CallbackResponseValidator`, `ValidationMiddlewareBuilder`, and `ValidationMiddleware`.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use crate::address::{
    CallbackAddress, CallbackResponseAddress, OperationAddress, ResponseAddress, ValidationAddress,
};
use crate::document::OpenApiSpec;
use crate::error::ValidationError;
use crate::http_message::{HttpRequest, HttpResponse, HttpServerRequest};
use crate::limits::SecurityLimits;
use crate::path_finder::PathFinder;
use crate::schema::FormatRegistry;
use crate::validators::{
    ValidationContext, validate_request_parts, validate_response_parts, validate_server_request_parts,
};

/// Cache abstraction for storing parsed [`OpenApiSpec`] instances across validator builds.
///
/// PHP equivalent: PSR-6 `CacheItemPoolInterface` passed to `ValidatorBuilder::setCache()`.
pub trait SpecCache: Send + Sync {
    /// Looks up a cached [`OpenApiSpec`] by key.
    fn get(&self, key: &str) -> Option<OpenApiSpec>;
    /// Stores a parsed [`OpenApiSpec`] under `key` with an optional time-to-live.
    fn put(&self, key: &str, spec: OpenApiSpec, ttl: Option<Duration>);
}

const DEFAULT_MAX_CACHE_ENTRIES: usize = 64;

#[derive(Clone, Debug)]
struct CacheEntry {
    spec: OpenApiSpec,
    expires_at: Option<Instant>,
    seq: u64,
}

#[derive(Debug, Default)]
struct CacheInner {
    entries: HashMap<String, CacheEntry>,
    next_seq: u64,
}

/// Thread-safe, capacity-bounded in-memory implementation of [`SpecCache`].
///
/// Expired entries are actively evicted on lookup and insertion, and the oldest entry is evicted
/// when capacity (`max_entries`, default 64) is reached.
#[derive(Clone, Debug)]
pub struct MemorySpecCache {
    inner: Arc<RwLock<CacheInner>>,
    max_entries: usize,
}

impl Default for MemorySpecCache {
    fn default() -> Self {
        Self::with_max_entries(DEFAULT_MAX_CACHE_ENTRIES)
    }
}

impl MemorySpecCache {
    /// Creates an empty in-memory spec cache with the default capacity (64 entries).
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates an empty in-memory spec cache bounded to at most `max_entries` entries (minimum 1).
    #[must_use]
    pub fn with_max_entries(max_entries: usize) -> Self {
        Self {
            inner: Arc::new(RwLock::new(CacheInner::default())),
            max_entries: max_entries.max(1),
        }
    }

    /// Returns the maximum number of cached specs retained by this cache.
    #[must_use]
    pub fn max_entries(&self) -> usize {
        self.max_entries
    }

    /// Returns the number of cached entries currently stored.
    #[must_use]
    pub fn len(&self) -> usize {
        self.inner.read().map(|g| g.entries.len()).unwrap_or(0)
    }

    /// Returns `true` if no specs are cached.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl SpecCache for MemorySpecCache {
    fn get(&self, key: &str) -> Option<OpenApiSpec> {
        let now = Instant::now();
        let expired = {
            let guard = self.inner.read().ok()?;
            let entry = guard.entries.get(key)?;
            if entry.expires_at.is_some_and(|exp| now >= exp) {
                true
            } else {
                return Some(entry.spec.clone());
            }
        };
        if expired
            && let Ok(mut guard) = self.inner.write()
            && let Some(entry) = guard.entries.get(key)
            && entry.expires_at.is_some_and(|exp| Instant::now() >= exp)
        {
            guard.entries.remove(key);
        }
        None
    }

    fn put(&self, key: &str, spec: OpenApiSpec, ttl: Option<Duration>) {
        if let Ok(mut guard) = self.inner.write() {
            let now = Instant::now();
            guard
                .entries
                .retain(|_, entry| entry.expires_at.is_none_or(|exp| now < exp));

            if !guard.entries.contains_key(key)
                && guard.entries.len() >= self.max_entries
                && let Some(oldest_key) = guard
                    .entries
                    .iter()
                    .min_by_key(|(_, entry)| entry.seq)
                    .map(|(k, _)| k.clone())
            {
                guard.entries.remove(&oldest_key);
            }

            let seq = guard.next_seq;
            guard.next_seq = guard.next_seq.wrapping_add(1);
            let expires_at = ttl.map(|d| now + d);
            guard.entries.insert(
                key.to_owned(),
                CacheEntry {
                    spec,
                    expires_at,
                    seq,
                },
            );
        }
    }
}

type SpecFactoryFn = Arc<dyn Fn() -> Result<OpenApiSpec, ValidationError> + Send + Sync>;

#[derive(Clone)]
enum SpecSource {
    Yaml(String),
    YamlFile(PathBuf),
    Json(String),
    JsonFile(PathBuf),
    Precreated(OpenApiSpec),
    Factory(SpecFactoryFn),
}

/// Builds request, server request, routed request, response, callback, and middleware validators
/// from an OpenAPI 3.0 or 3.1 document.
///
/// PHP: `League\OpenAPIValidation\PSR7\ValidatorBuilder` and
/// `League\OpenAPIValidation\PSR15\ValidationMiddlewareBuilder`.
#[derive(Clone, Default)]
pub struct ValidatorBuilder {
    source: Option<SpecSource>,
    limits: SecurityLimits,
    formats: FormatRegistry,
    cache: Option<Arc<dyn SpecCache>>,
    cache_ttl: Option<Duration>,
    cache_key: Option<String>,
}

impl ValidatorBuilder {
    /// Creates a new `ValidatorBuilder` with default [`SecurityLimits`] and built-in formats.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Configures an OpenAPI YAML string source (PHP: `ValidatorBuilder::fromYaml`).
    #[must_use]
    pub fn from_yaml(mut self, yaml: impl Into<String>) -> Self {
        self.source = Some(SpecSource::Yaml(yaml.into()));
        self
    }

    /// Configures an OpenAPI local YAML file source (PHP: `ValidatorBuilder::fromYamlFile`).
    #[must_use]
    pub fn from_yaml_file(mut self, path: impl AsRef<Path>) -> Self {
        self.source = Some(SpecSource::YamlFile(path.as_ref().to_path_buf()));
        self
    }

    /// Configures an OpenAPI JSON string source (PHP: `ValidatorBuilder::fromJson`).
    #[must_use]
    pub fn from_json(mut self, json: impl Into<String>) -> Self {
        self.source = Some(SpecSource::Json(json.into()));
        self
    }

    /// Configures an OpenAPI local JSON file source (PHP: `ValidatorBuilder::fromJsonFile`).
    #[must_use]
    pub fn from_json_file(mut self, path: impl AsRef<Path>) -> Self {
        self.source = Some(SpecSource::JsonFile(path.as_ref().to_path_buf()));
        self
    }

    /// Configures a pre-parsed [`OpenApiSpec`] source (PHP: `ValidatorBuilder::fromSchema`).
    #[must_use]
    pub fn from_spec(mut self, spec: OpenApiSpec) -> Self {
        self.source = Some(SpecSource::Precreated(spec));
        self
    }

    /// Configures a lazy factory producing an [`OpenApiSpec`] on demand
    /// (PHP: `ValidatorBuilder::setSchemaFactory`).
    #[must_use]
    pub fn from_spec_factory<F>(mut self, factory: F) -> Self
    where
        F: Fn() -> Result<OpenApiSpec, ValidationError> + Send + Sync + 'static,
    {
        self.source = Some(SpecSource::Factory(Arc::new(factory)));
        self
    }

    /// Configures resource and security limits enforced during loading and validation.
    #[must_use]
    pub fn with_limits(mut self, limits: SecurityLimits) -> Self {
        self.limits = limits;
        self
    }

    /// Restricts relative file `$ref` resolution to files within `root`.
    #[must_use]
    pub fn with_ref_root(mut self, root: impl AsRef<Path>) -> Self {
        self.limits = self.limits.with_allowed_ref_root(root);
        self
    }

    /// Configures a custom [`FormatRegistry`].
    #[must_use]
    pub fn with_formats(mut self, formats: FormatRegistry) -> Self {
        self.formats = formats;
        self
    }

    /// Configures a parsed-spec cache with optional TTL (PHP: `ValidatorBuilder::setCache`).
    #[must_use]
    pub fn with_cache(mut self, cache: Arc<dyn SpecCache>, ttl: Option<Duration>) -> Self {
        self.cache = Some(cache);
        self.cache_ttl = ttl;
        self
    }

    /// Overrides the derived cache key (PHP: `ValidatorBuilder::overrideCacheKey`).
    #[must_use]
    pub fn override_cache_key(mut self, key: impl Into<String>) -> Self {
        self.cache_key = Some(key.into());
        self
    }

    /// Builds a [`ServerRequestValidator`] (PHP: `ValidatorBuilder::getServerRequestValidator`).
    pub fn build_server_request_validator(&self) -> Result<ServerRequestValidator, ValidationError> {
        Ok(ServerRequestValidator {
            spec: self.load_or_cache_spec()?,
            formats: self.formats.clone(),
            limits: self.limits.clone(),
        })
    }

    /// Builds a [`RequestValidator`] (PHP: `ValidatorBuilder::getRequestValidator`).
    pub fn build_request_validator(&self) -> Result<RequestValidator, ValidationError> {
        Ok(RequestValidator {
            spec: self.load_or_cache_spec()?,
            formats: self.formats.clone(),
            limits: self.limits.clone(),
        })
    }

    /// Builds a [`RoutedServerRequestValidator`] (PHP: `ValidatorBuilder::getRoutedRequestValidator`).
    pub fn build_routed_request_validator(&self) -> Result<RoutedServerRequestValidator, ValidationError> {
        Ok(RoutedServerRequestValidator {
            spec: self.load_or_cache_spec()?,
            formats: self.formats.clone(),
            limits: self.limits.clone(),
        })
    }

    /// Builds a [`ResponseValidator`] (PHP: `ValidatorBuilder::getResponseValidator`).
    pub fn build_response_validator(&self) -> Result<ResponseValidator, ValidationError> {
        Ok(ResponseValidator {
            spec: self.load_or_cache_spec()?,
            formats: self.formats.clone(),
            limits: self.limits.clone(),
        })
    }

    /// Builds a [`CallbackRequestValidator`] (PHP: `ValidatorBuilder::getCallbackRequestValidator`).
    pub fn build_callback_request_validator(&self) -> Result<CallbackRequestValidator, ValidationError> {
        Ok(CallbackRequestValidator {
            spec: self.load_or_cache_spec()?,
            formats: self.formats.clone(),
            limits: self.limits.clone(),
        })
    }

    /// Builds a [`CallbackResponseValidator`] (PHP: `ValidatorBuilder::getCallbackResponseValidator`).
    pub fn build_callback_response_validator(&self) -> Result<CallbackResponseValidator, ValidationError> {
        Ok(CallbackResponseValidator {
            spec: self.load_or_cache_spec()?,
            formats: self.formats.clone(),
            limits: self.limits.clone(),
        })
    }

    /// Builds a framework-free [`ValidationMiddleware`]
    /// (PHP: `ValidationMiddlewareBuilder::getValidationMiddleware`).
    pub fn build_middleware(&self) -> Result<ValidationMiddleware, ValidationError> {
        let spec = self.load_or_cache_spec()?;
        Ok(ValidationMiddleware::new(
            ServerRequestValidator {
                spec: spec.clone(),
                formats: self.formats.clone(),
                limits: self.limits.clone(),
            },
            ResponseValidator {
                spec,
                formats: self.formats.clone(),
                limits: self.limits.clone(),
            },
        ))
    }

    fn load_or_cache_spec(&self) -> Result<OpenApiSpec, ValidationError> {
        let Some(source) = &self.source else {
            return Err(ValidationError::InvalidSchema {
                message: "No OpenAPI source configured on ValidatorBuilder".to_owned(),
            });
        };

        if let Some(cache) = &self.cache {
            let key = self.derive_cache_key(source)?;
            if let Some(hit) = cache.get(&key) {
                return Ok(hit);
            }
            let spec = self.load_spec(source)?;
            cache.put(&key, spec.clone(), self.cache_ttl);
            return Ok(spec);
        }

        self.load_spec(source)
    }

    fn derive_cache_key(&self, source: &SpecSource) -> Result<String, ValidationError> {
        let scope = self.loader_cache_scope(source);
        if let Some(key) = &self.cache_key {
            return Ok(format!("{key}:{scope:016x}"));
        }
        match source {
            SpecSource::Yaml(s) => Ok(format!(
                "openapi_yaml_{:016x}_{scope:016x}",
                fnv1a_64(s.as_bytes())
            )),
            SpecSource::Json(s) => Ok(format!(
                "openapi_json_{:016x}_{scope:016x}",
                fnv1a_64(s.as_bytes())
            )),
            SpecSource::YamlFile(p) => {
                let canon = std::fs::canonicalize(p).unwrap_or_else(|_| p.clone());
                Ok(format!(
                    "openapi_yaml_file_{:016x}_{scope:016x}",
                    fnv1a_64(canon.to_string_lossy().as_bytes())
                ))
            }
            SpecSource::JsonFile(p) => {
                let canon = std::fs::canonicalize(p).unwrap_or_else(|_| p.clone());
                Ok(format!(
                    "openapi_json_file_{:016x}_{scope:016x}",
                    fnv1a_64(canon.to_string_lossy().as_bytes())
                ))
            }
            SpecSource::Precreated(_) | SpecSource::Factory(_) => Err(ValidationError::InvalidSchema {
                message: "Provide an explicit cache key via override_cache_key() when caching a precreated or factory spec"
                    .to_owned(),
            }),
        }
    }

    fn loader_cache_scope(&self, source: &SpecSource) -> u64 {
        let kind_tag = match source {
            SpecSource::Yaml(_) => "yaml",
            SpecSource::YamlFile(_) => "yaml_file",
            SpecSource::Json(_) => "json",
            SpecSource::JsonFile(_) => "json_file",
            SpecSource::Precreated(_) => "precreated",
            SpecSource::Factory(_) => "factory",
        };
        let ref_root = self
            .limits
            .allowed_ref_root
            .as_ref()
            .map(|p| {
                std::fs::canonicalize(p)
                    .unwrap_or_else(|_| p.clone())
                    .to_string_lossy()
                    .into_owned()
            })
            .unwrap_or_default();
        let descriptor = format!(
            "{kind_tag}|{}|{}|{}|{}|{}|{}|{}|{}|{ref_root}",
            self.limits.max_document_bytes,
            self.limits.max_document_nodes,
            self.limits.max_yaml_alias_expansions,
            self.limits.max_ref_depth,
            self.limits.max_ref_files,
            self.limits.max_json_depth,
            self.limits.max_regex_size_bytes,
            self.limits.max_regex_dfa_size_bytes,
        );
        fnv1a_64(descriptor.as_bytes())
    }

    fn load_spec(&self, source: &SpecSource) -> Result<OpenApiSpec, ValidationError> {
        match source {
            SpecSource::Yaml(s) => OpenApiSpec::from_yaml_str_with_limits(s, self.limits.clone()),
            SpecSource::YamlFile(p) => OpenApiSpec::from_yaml_file(p, self.limits.clone()),
            SpecSource::Json(s) => OpenApiSpec::from_json_str_with_limits(s, self.limits.clone()),
            SpecSource::JsonFile(p) => OpenApiSpec::from_json_file(p, self.limits.clone()),
            SpecSource::Precreated(spec) => Ok(spec.clone()),
            SpecSource::Factory(factory) => factory(),
        }
    }
}

fn fnv1a_64(bytes: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in bytes {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    hash
}

/// Validates incoming HTTP server requests against an OpenAPI document.
///
/// PHP: `League\OpenAPIValidation\PSR7\ServerRequestValidator`.
#[derive(Clone, Debug)]
pub struct ServerRequestValidator {
    spec: OpenApiSpec,
    formats: FormatRegistry,
    limits: SecurityLimits,
}

impl ServerRequestValidator {
    /// Returns the loaded [`OpenApiSpec`] (PHP: `getSchema()`).
    #[must_use]
    pub fn spec(&self) -> &OpenApiSpec {
        &self.spec
    }

    /// Validates `request`, returning the matched [`OperationAddress`].
    ///
    /// PHP: `ServerRequestValidator::validate(ServerRequestInterface $request): OperationAddress`.
    pub fn validate(&self, request: &HttpServerRequest) -> Result<OperationAddress, ValidationError> {
        let finder = PathFinder::new(&self.spec, request.uri(), request.method());
        let matches = finder.search()?;

        if matches.is_empty() {
            return Err(ValidationError::NoOperation {
                path: finder.path().to_owned(),
                method: finder.method().to_owned(),
            });
        }

        let ctx = ValidationContext::new(&self.spec, &self.formats, &self.limits);

        if matches.len() == 1 {
            let addr = matches[0].clone();
            validate_server_request_parts(&ctx, &ValidationAddress::Operation(addr.clone()), request)?;
            return Ok(addr);
        }

        for addr in &matches {
            match validate_server_request_parts(&ctx, &ValidationAddress::Operation(addr.clone()), request) {
                Ok(()) => return Ok(addr.clone()),
                Err(e @ ValidationError::LimitExceeded { .. }) => return Err(e),
                Err(_) => continue,
            }
        }

        Err(ValidationError::MultipleOperationsMismatch { matched: matches })
    }
}

/// Validates outgoing or generic HTTP requests against an OpenAPI document.
///
/// PHP: `League\OpenAPIValidation\PSR7\RequestValidator`.
#[derive(Clone, Debug)]
pub struct RequestValidator {
    spec: OpenApiSpec,
    formats: FormatRegistry,
    limits: SecurityLimits,
}

impl RequestValidator {
    /// Returns the loaded [`OpenApiSpec`] (PHP: `getSchema()`).
    #[must_use]
    pub fn spec(&self) -> &OpenApiSpec {
        &self.spec
    }

    /// Validates `request`, distinguishing [`ValidationError::NoPath`] from
    /// [`ValidationError::NoOperation`], and returning the matched [`OperationAddress`].
    ///
    /// PHP: `RequestValidator::validate(RequestInterface $request): OperationAddress`.
    pub fn validate(&self, request: &HttpRequest) -> Result<OperationAddress, ValidationError> {
        let finder = PathFinder::new(&self.spec, request.uri(), request.method());
        let matches = finder.search()?;

        if matches.is_empty() {
            if finder.has_path_matches()? {
                return Err(ValidationError::NoOperation {
                    path: finder.path().to_owned(),
                    method: finder.method().to_owned(),
                });
            }
            return Err(ValidationError::NoPath {
                path: finder.path().to_owned(),
            });
        }

        let ctx = ValidationContext::new(&self.spec, &self.formats, &self.limits);

        if matches.len() == 1 {
            let addr = matches[0].clone();
            validate_request_parts(&ctx, &ValidationAddress::Operation(addr.clone()), request)?;
            return Ok(addr);
        }

        for addr in &matches {
            match validate_request_parts(&ctx, &ValidationAddress::Operation(addr.clone()), request) {
                Ok(()) => return Ok(addr.clone()),
                Err(e @ ValidationError::LimitExceeded { .. }) => return Err(e),
                Err(_) => continue,
            }
        }

        Err(ValidationError::MultipleOperationsMismatch { matched: matches })
    }
}

/// Validates a server request against a caller-supplied [`OperationAddress`] without path search.
///
/// PHP: `League\OpenAPIValidation\PSR7\RoutedServerRequestValidator`.
#[derive(Clone, Debug)]
pub struct RoutedServerRequestValidator {
    spec: OpenApiSpec,
    formats: FormatRegistry,
    limits: SecurityLimits,
}

impl RoutedServerRequestValidator {
    /// Returns the loaded [`OpenApiSpec`] (PHP: `getSchema()`).
    #[must_use]
    pub fn spec(&self) -> &OpenApiSpec {
        &self.spec
    }

    /// Validates `request` against `address`.
    ///
    /// PHP: `RoutedServerRequestValidator::validate(OperationAddress $opAddr, ServerRequestInterface $req)`.
    pub fn validate(
        &self,
        address: &OperationAddress,
        request: &HttpServerRequest,
    ) -> Result<(), ValidationError> {
        let ctx = ValidationContext::new(&self.spec, &self.formats, &self.limits);
        validate_server_request_parts(&ctx, &ValidationAddress::Operation(address.clone()), request)
    }
}

/// Validates HTTP responses against an OpenAPI operation's response definitions.
///
/// PHP: `League\OpenAPIValidation\PSR7\ResponseValidator`.
#[derive(Clone, Debug)]
pub struct ResponseValidator {
    spec: OpenApiSpec,
    formats: FormatRegistry,
    limits: SecurityLimits,
}

impl ResponseValidator {
    /// Returns the loaded [`OpenApiSpec`] (PHP: `getSchema()`).
    #[must_use]
    pub fn spec(&self) -> &OpenApiSpec {
        &self.spec
    }

    /// Validates `response` against `operation`.
    ///
    /// PHP: `ResponseValidator::validate(OperationAddress $opAddr, ResponseInterface $response)`.
    pub fn validate(
        &self,
        operation: &OperationAddress,
        response: &HttpResponse,
    ) -> Result<(), ValidationError> {
        let ctx = ValidationContext::new(&self.spec, &self.formats, &self.limits);
        let resp_addr = ResponseAddress::from_operation(operation.clone(), response.status());
        validate_response_parts(&ctx, &ValidationAddress::Response(resp_addr), response)
    }
}

/// Validates OpenAPI callback requests.
///
/// PHP: `League\OpenAPIValidation\PSR7\CallbackRequestValidator`.
#[derive(Clone, Debug)]
pub struct CallbackRequestValidator {
    spec: OpenApiSpec,
    formats: FormatRegistry,
    limits: SecurityLimits,
}

impl CallbackRequestValidator {
    /// Returns the loaded [`OpenApiSpec`] (PHP: `getSchema()`).
    #[must_use]
    pub fn spec(&self) -> &OpenApiSpec {
        &self.spec
    }

    /// Validates `request` against `callback`.
    ///
    /// PHP: `CallbackRequestValidator::validate(CallbackAddress $addr, RequestInterface $request)`.
    pub fn validate(&self, callback: &CallbackAddress, request: &HttpRequest) -> Result<(), ValidationError> {
        let ctx = ValidationContext::new(&self.spec, &self.formats, &self.limits);
        validate_request_parts(&ctx, &ValidationAddress::Callback(callback.clone()), request)
    }
}

/// Validates OpenAPI callback responses.
///
/// PHP: `League\OpenAPIValidation\PSR7\CallbackResponseValidator`.
#[derive(Clone, Debug)]
pub struct CallbackResponseValidator {
    spec: OpenApiSpec,
    formats: FormatRegistry,
    limits: SecurityLimits,
}

impl CallbackResponseValidator {
    /// Returns the loaded [`OpenApiSpec`] (PHP: `getSchema()`).
    #[must_use]
    pub fn spec(&self) -> &OpenApiSpec {
        &self.spec
    }

    /// Validates `response` against `callback`.
    ///
    /// PHP: `CallbackResponseValidator::validate(CallbackAddress $addr, ResponseInterface $response)`.
    pub fn validate(
        &self,
        callback: &CallbackAddress,
        response: &HttpResponse,
    ) -> Result<(), ValidationError> {
        let ctx = ValidationContext::new(&self.spec, &self.formats, &self.limits);
        let cb_resp = CallbackResponseAddress::from_callback(callback.clone(), response.status());
        validate_response_parts(&ctx, &ValidationAddress::CallbackResponse(cb_resp), response)
    }
}

/// Framework-free request/response validation middleware matching PHP's PSR-15
/// `ValidationMiddleware`: validates the incoming server request, delegates to a handler, and
/// validates the returned response against the matched [`OperationAddress`].
///
/// PHP: `League\OpenAPIValidation\PSR15\ValidationMiddleware`.
#[derive(Clone, Debug)]
pub struct ValidationMiddleware {
    request_validator: ServerRequestValidator,
    response_validator: ResponseValidator,
}

impl ValidationMiddleware {
    /// Creates a new `ValidationMiddleware` from request and response validators.
    #[must_use]
    pub fn new(request_validator: ServerRequestValidator, response_validator: ResponseValidator) -> Self {
        Self {
            request_validator,
            response_validator,
        }
    }

    /// Processes `request` through `handler`, wrapping request errors in
    /// [`ValidationError::InvalidServerRequestMessage`] and response errors in
    /// [`ValidationError::InvalidResponseMessage`].
    ///
    /// PHP: `ValidationMiddleware::process(ServerRequestInterface $request, RequestHandlerInterface $handler)`.
    pub fn process<F>(&self, request: &HttpServerRequest, handler: F) -> Result<HttpResponse, ValidationError>
    where
        F: FnOnce(&HttpServerRequest) -> HttpResponse,
    {
        let matched_op = self
            .request_validator
            .validate(request)
            .map_err(|e| ValidationError::InvalidServerRequestMessage { source: Box::new(e) })?;

        let response = handler(request);

        self.response_validator
            .validate(&matched_op, &response)
            .map_err(|e| ValidationError::InvalidResponseMessage { source: Box::new(e) })?;

        Ok(response)
    }
}

//! Resource limits and trust boundaries for OpenAPI document loading and HTTP validation.

use std::path::{Path, PathBuf};

/// Security and resource limits enforced during document loading and HTTP message validation.
///
/// All limits have conservative defaults suitable for validating untrusted HTTP requests
/// against configuration-supplied OpenAPI documents.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct SecurityLimits {
    /// Maximum OpenAPI YAML or JSON document size in bytes. Default: 4 MiB.
    pub max_document_bytes: usize,
    /// Maximum number of YAML/JSON nodes parsed in a single OpenAPI document. Default: 100,000.
    pub max_document_nodes: usize,
    /// Maximum number of YAML alias expansions per document. Default: 128.
    pub max_yaml_alias_expansions: usize,
    /// Maximum `$ref` resolution depth. Default: 32.
    pub max_ref_depth: usize,
    /// Maximum number of external local files loaded via relative `$ref`. Default: 64.
    pub max_ref_files: usize,
    /// Maximum HTTP request or response body size in bytes. Default: 4 MiB.
    pub max_body_bytes: usize,
    /// Maximum nesting depth for JSON documents and request/response bodies. Default: 64.
    pub max_json_depth: usize,
    /// Maximum number of parts accepted in a `multipart/*` body. Default: 128.
    pub max_multipart_parts: usize,
    /// Maximum number of headers per multipart part. Default: 64.
    pub max_multipart_headers_per_part: usize,
    /// Maximum number of query or form parameters parsed from a message. Default: 256.
    pub max_query_params: usize,
    /// Maximum compiled regex size in bytes for `pattern` keywords. Default: 1 MiB.
    pub max_regex_size_bytes: usize,
    /// Maximum regex DFA cache size in bytes. Default: 1 MiB.
    pub max_regex_dfa_size_bytes: usize,
    /// Maximum recursive schema evaluation depth. Default: 64.
    pub max_schema_depth: usize,
    /// Maximum total schema validation steps per message validation call. Default: 50,000.
    pub max_validation_steps: usize,
    /// Optional canonical root directory constraining local file `$ref` resolution.
    pub allowed_ref_root: Option<PathBuf>,
}

impl Default for SecurityLimits {
    fn default() -> Self {
        Self {
            max_document_bytes: 4 * 1024 * 1024,
            max_document_nodes: 100_000,
            max_yaml_alias_expansions: 128,
            max_ref_depth: 32,
            max_ref_files: 64,
            max_body_bytes: 4 * 1024 * 1024,
            max_json_depth: 64,
            max_multipart_parts: 128,
            max_multipart_headers_per_part: 64,
            max_query_params: 256,
            max_regex_size_bytes: 1024 * 1024,
            max_regex_dfa_size_bytes: 1024 * 1024,
            max_schema_depth: 64,
            max_validation_steps: 50_000,
            allowed_ref_root: None,
        }
    }
}

impl SecurityLimits {
    /// Creates a new [`SecurityLimits`] with default bounds.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets the maximum OpenAPI document size in bytes.
    #[must_use]
    pub fn with_max_document_bytes(mut self, bytes: usize) -> Self {
        self.max_document_bytes = bytes;
        self
    }

    /// Sets the maximum HTTP body size in bytes.
    #[must_use]
    pub fn with_max_body_bytes(mut self, bytes: usize) -> Self {
        self.max_body_bytes = bytes;
        self
    }

    /// Sets the maximum `$ref` resolution depth.
    #[must_use]
    pub fn with_max_ref_depth(mut self, depth: usize) -> Self {
        self.max_ref_depth = depth;
        self
    }

    /// Sets the maximum number of multipart parts.
    #[must_use]
    pub fn with_max_multipart_parts(mut self, parts: usize) -> Self {
        self.max_multipart_parts = parts;
        self
    }

    /// Sets the maximum total schema validation steps per validation call.
    #[must_use]
    pub fn with_max_validation_steps(mut self, steps: usize) -> Self {
        self.max_validation_steps = steps;
        self
    }

    /// Sets the allowed root directory for local file `$ref` resolution.
    #[must_use]
    pub fn with_allowed_ref_root(mut self, root: impl AsRef<Path>) -> Self {
        self.allowed_ref_root = Some(root.as_ref().to_path_buf());
        self
    }
}

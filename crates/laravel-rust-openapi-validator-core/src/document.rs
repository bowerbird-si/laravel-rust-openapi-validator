//! Bounded YAML/JSON loading and safe local `$ref` resolution for OpenAPI 3.0 and 3.1 documents.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::Read;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

use laravel_rust_json_schema_core::{JsonPointer, parse_json_bounded};
use regex::{Regex, RegexBuilder};
use serde_json::{Map, Number, Value};
use yaml_rust2::Event;
use yaml_rust2::parser::{EventReceiver, Parser};
use yaml_rust2::scanner::TScalarStyle;

use crate::address::{PathTemplate, compile_path_template};
use crate::error::ValidationError;
use crate::limits::SecurityLimits;

const MAX_PRECOMPILED_PATTERNS: usize = 512;
const MAX_PRECOMPILED_PATTERN_SOURCE_BYTES: usize = 64 * 1024;

/// A loaded, parsed, and `$ref`-indexed OpenAPI 3.0 or 3.1 document.
///
/// External files referenced by relative `$ref` are loaded only from within the configured
/// canonical root directory; remote URIs (`http://`, `https://`, `file://`, etc.) are always rejected.
#[derive(Clone, Debug)]
pub struct OpenApiSpec {
    docs: Arc<Vec<Value>>,
    compiled_patterns: Arc<HashMap<String, Result<Regex, String>>>,
    compiled_paths: Arc<HashMap<String, PathTemplate>>,
    limits: SecurityLimits,
}

/// Identifies a JSON node inside the loaded [`OpenApiSpec`] document store.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) struct DocNodeRef<'a> {
    pub(crate) doc_id: usize,
    pub(crate) value: &'a Value,
}

impl OpenApiSpec {
    /// Parses an OpenAPI document from a YAML string with default [`SecurityLimits`].
    pub fn from_yaml_str(yaml: &str) -> Result<Self, ValidationError> {
        Self::from_yaml_str_with_limits(yaml, SecurityLimits::default())
    }

    /// Parses an OpenAPI document from a YAML string enforcing `limits`.
    pub fn from_yaml_str_with_limits(yaml: &str, limits: SecurityLimits) -> Result<Self, ValidationError> {
        let root = parse_yaml_bounded(yaml, &limits)?;
        Self::from_root_value(root, None, limits)
    }

    /// Parses an OpenAPI document from a JSON string with default [`SecurityLimits`].
    pub fn from_json_str(json: &str) -> Result<Self, ValidationError> {
        Self::from_json_str_with_limits(json, SecurityLimits::default())
    }

    /// Parses an OpenAPI document from a JSON string enforcing `limits`.
    pub fn from_json_str_with_limits(json: &str, limits: SecurityLimits) -> Result<Self, ValidationError> {
        let root = parse_json_value_bounded(json, &limits)?;
        Self::from_root_value(root, None, limits)
    }

    /// Loads an OpenAPI document from a local YAML file, allowing relative `$ref` files inside its
    /// directory (or `limits.allowed_ref_root` if configured).
    pub fn from_yaml_file(path: impl AsRef<Path>, limits: SecurityLimits) -> Result<Self, ValidationError> {
        Self::from_file(path.as_ref(), FileFormat::Yaml, limits)
    }

    /// Loads an OpenAPI document from a local JSON file, allowing relative `$ref` files inside its
    /// directory (or `limits.allowed_ref_root` if configured).
    pub fn from_json_file(path: impl AsRef<Path>, limits: SecurityLimits) -> Result<Self, ValidationError> {
        Self::from_file(path.as_ref(), FileFormat::Json, limits)
    }

    /// Wraps a pre-parsed [`serde_json::Value`] OpenAPI document with `limits`.
    pub fn from_value(value: Value, limits: SecurityLimits) -> Result<Self, ValidationError> {
        count_json_nodes(&value, limits.max_document_nodes, limits.max_json_depth)?;
        Self::from_root_value(value, None, limits)
    }

    /// Returns the root OpenAPI JSON value.
    #[must_use]
    pub fn root(&self) -> &Value {
        &self.docs[0]
    }

    /// Returns the configured [`SecurityLimits`].
    #[must_use]
    pub fn limits(&self) -> &SecurityLimits {
        &self.limits
    }

    /// Returns the OpenAPI version string (for example, `"3.0.2"` or `"3.1.0"`), if present.
    #[must_use]
    pub fn openapi_version(&self) -> Option<&str> {
        self.root().get("openapi").and_then(Value::as_str)
    }

    /// Returns the list of declared path templates in the root document.
    #[must_use]
    pub fn path_templates(&self) -> Vec<&str> {
        self.root()
            .get("paths")
            .and_then(Value::as_object)
            .map(|m| m.keys().map(String::as_str).collect())
            .unwrap_or_default()
    }

    fn from_file(path: &Path, format: FileFormat, limits: SecurityLimits) -> Result<Self, ValidationError> {
        let canonical = fs::canonicalize(path).map_err(|_| ValidationError::Io {
            message: format!("failed to open OpenAPI file '{}'", redacted_filename(path)),
        })?;
        let allowed_root = match &limits.allowed_ref_root {
            Some(r) => fs::canonicalize(r).map_err(|_| ValidationError::Io {
                message: "failed to canonicalize allowed reference root directory".to_owned(),
            })?,
            None => canonical
                .parent()
                .ok_or_else(|| ValidationError::Io {
                    message: format!(
                        "OpenAPI file '{}' has no parent directory",
                        redacted_filename(path)
                    ),
                })?
                .to_path_buf(),
        };
        if !canonical.starts_with(&allowed_root) {
            return Err(ValidationError::InvalidSchema {
                message: format!(
                    "OpenAPI file '{}' is outside the allowed reference directory",
                    redacted_filename(path)
                ),
            });
        }

        let content = read_bounded_file_confined(&canonical, &allowed_root, limits.max_document_bytes)?;
        let root = match format {
            FileFormat::Yaml => parse_yaml_bounded(&content, &limits)?,
            FileFormat::Json => parse_json_value_bounded(&content, &limits)?,
        };
        Self::from_root_value(root, Some((canonical, allowed_root)), limits)
    }

    fn from_root_value(
        root: Value,
        file_ctx: Option<(PathBuf, PathBuf)>,
        limits: SecurityLimits,
    ) -> Result<Self, ValidationError> {
        if !root.is_object() {
            return Err(ValidationError::InvalidSchema {
                message: "OpenAPI document root must be a JSON or YAML object".to_owned(),
            });
        }

        let mut loader = RefStoreLoader {
            docs: vec![root],
            path_to_id: HashMap::new(),
            id_to_path: HashMap::new(),
            allowed_root: file_ctx.as_ref().map(|(_, r)| r.clone()),
            limits: limits.clone(),
        };
        if let Some((entry_path, _)) = file_ctx {
            loader.path_to_id.insert(entry_path.clone(), 0);
            loader.id_to_path.insert(0, entry_path);
        }

        // Preload and rewrite all relative file `$ref`s into internal `#doc:<id>#<ptr>` references
        // while rejecting any remote `$ref` or out-of-root file escape.
        loader.preload_all_refs()?;

        let compiled_patterns = precompile_spec_patterns(&loader.docs, &limits)?;
        let compiled_paths = precompile_spec_paths(&loader.docs)?;

        let spec = Self {
            docs: Arc::new(loader.docs),
            compiled_patterns: Arc::new(compiled_patterns),
            compiled_paths: Arc::new(compiled_paths),
            limits,
        };

        spec.validate_security_declarations()?;

        Ok(spec)
    }

    pub(crate) fn precompiled_pattern(&self, pattern: &str) -> Option<&Result<Regex, String>> {
        self.compiled_patterns.get(pattern)
    }

    pub(crate) fn compiled_path_template(&self, spec_path: &str) -> Option<&PathTemplate> {
        self.compiled_paths.get(spec_path)
    }

    fn validate_security_declarations(&self) -> Result<(), ValidationError> {
        let root = self.root_node();
        if let Some(root_sec) = root.value.get("security") {
            let resolved = self.resolve_node(DocNodeRef {
                doc_id: root.doc_id,
                value: root_sec,
            })?;
            if !resolved.value.is_array() {
                return Err(ValidationError::InvalidSchema {
                    message: "Root 'security' declaration must be an array of requirement objects".to_owned(),
                });
            }
        }
        if let Some(raw_paths) = root.value.get("paths") {
            let paths = self.resolve_node(DocNodeRef {
                doc_id: root.doc_id,
                value: raw_paths,
            })?;
            if let Some(paths_obj) = paths.value.as_object() {
                const METHODS: &[&str] = &[
                    "get", "put", "post", "delete", "options", "head", "patch", "trace",
                ];
                for raw_item in paths_obj.values() {
                    let item = self.resolve_node(DocNodeRef {
                        doc_id: paths.doc_id,
                        value: raw_item,
                    })?;
                    let Some(item_obj) = item.value.as_object() else {
                        continue;
                    };
                    for &m in METHODS {
                        let Some(raw_op) = item_obj.get(m) else {
                            continue;
                        };
                        let op = self.resolve_node(DocNodeRef {
                            doc_id: item.doc_id,
                            value: raw_op,
                        })?;
                        if let Some(op_sec) = op.value.get("security") {
                            let resolved = self.resolve_node(DocNodeRef {
                                doc_id: op.doc_id,
                                value: op_sec,
                            })?;
                            if !resolved.value.is_array() {
                                return Err(ValidationError::InvalidSchema {
                                    message: "Operation 'security' declaration must be an array of requirement objects"
                                        .to_owned(),
                                });
                            }
                        }
                    }
                }
            }
        }
        Ok(())
    }

    pub(crate) fn root_node(&self) -> DocNodeRef<'_> {
        DocNodeRef {
            doc_id: 0,
            value: &self.docs[0],
        }
    }

    /// Resolves a node through any chain of `$ref` pointers with cycle and depth protection.
    pub(crate) fn resolve_node<'a>(
        &'a self,
        mut node: DocNodeRef<'a>,
    ) -> Result<DocNodeRef<'a>, ValidationError> {
        let mut visited: HashSet<(usize, String)> = HashSet::new();
        let mut depth = 0usize;

        while let Some(ref_str) = node
            .value
            .as_object()
            .and_then(|m| m.get("$ref"))
            .and_then(Value::as_str)
        {
            depth += 1;
            if depth > self.limits.max_ref_depth {
                return Err(ValidationError::LimitExceeded {
                    limit: "max_ref_depth",
                    detail: format!(
                        "$ref resolution depth exceeded limit of {}",
                        self.limits.max_ref_depth
                    ),
                });
            }

            let (target_doc_id, pointer_str) = parse_internal_ref(node.doc_id, ref_str)?;
            if !visited.insert((target_doc_id, pointer_str.to_owned())) {
                return Err(ValidationError::InvalidSchema {
                    message: "Circular $ref detected".to_owned(),
                });
            }

            let target_root = self
                .docs
                .get(target_doc_id)
                .ok_or_else(|| ValidationError::InvalidSchema {
                    message: "Unresolved $ref target".to_owned(),
                })?;

            let target_val = resolve_json_pointer(target_root, pointer_str).ok_or_else(|| {
                ValidationError::InvalidSchema {
                    message: "Unresolved $ref pointer".to_owned(),
                }
            })?;

            node = DocNodeRef {
                doc_id: target_doc_id,
                value: target_val,
            };
        }

        Ok(node)
    }

    /// Resolves a single `$ref` hop (used by schema validator so cyclic schemas can step safely
    /// under `max_schema_depth`).
    pub(crate) fn resolve_ref_once<'a>(
        &'a self,
        doc_id: usize,
        ref_str: &str,
    ) -> Result<DocNodeRef<'a>, ValidationError> {
        let (target_doc_id, pointer_str) = parse_internal_ref(doc_id, ref_str)?;
        let target_root = self
            .docs
            .get(target_doc_id)
            .ok_or_else(|| ValidationError::InvalidSchema {
                message: "Unresolved $ref target".to_owned(),
            })?;
        let target_val =
            resolve_json_pointer(target_root, pointer_str).ok_or_else(|| ValidationError::InvalidSchema {
                message: "Unresolved $ref pointer".to_owned(),
            })?;
        Ok(DocNodeRef {
            doc_id: target_doc_id,
            value: target_val,
        })
    }
}

#[derive(Clone, Copy)]
enum FileFormat {
    Yaml,
    Json,
}

const INTERNAL_DOC_PREFIX: &str = "__doc__:";

fn parse_internal_ref(current_doc: usize, ref_str: &str) -> Result<(usize, &str), ValidationError> {
    if let Some(rest) = ref_str.strip_prefix(INTERNAL_DOC_PREFIX) {
        let (id_str, ptr) = rest.split_once('#').unwrap_or((rest, ""));
        let doc_id = id_str
            .parse::<usize>()
            .map_err(|_| ValidationError::InvalidSchema {
                message: format!("Invalid internal reference '{ref_str}'"),
            })?;
        return Ok((doc_id, ptr));
    }
    if let Some(ptr) = ref_str.strip_prefix('#') {
        return Ok((current_doc, ptr));
    }
    Err(ValidationError::InvalidSchema {
        message: format!("Unsupported or external $ref '{ref_str}'"),
    })
}

fn resolve_json_pointer<'a>(root: &'a Value, pointer: &str) -> Option<&'a Value> {
    if pointer.is_empty() || pointer == "/" {
        return Some(root);
    }
    let normalized = if pointer.starts_with('/') {
        format!("#{pointer}")
    } else {
        format!("#/{pointer}")
    };
    // Use laravel-rust-json-schema-core's JsonPointer for RFC 6901 & fragment percent-decoding.
    let jp = JsonPointer::parse(&normalized).ok()?;
    let mut current = root;
    for token in jp.property_paths() {
        match current {
            Value::Object(map) => {
                current = map.get(token.as_str())?;
            }
            Value::Array(arr) => {
                let idx = token.parse::<usize>().ok()?;
                current = arr.get(idx)?;
            }
            _ => return None,
        }
    }
    Some(current)
}

struct RefStoreLoader {
    docs: Vec<Value>,
    path_to_id: HashMap<PathBuf, usize>,
    id_to_path: HashMap<usize, PathBuf>,
    allowed_root: Option<PathBuf>,
    limits: SecurityLimits,
}

impl RefStoreLoader {
    fn preload_all_refs(&mut self) -> Result<(), ValidationError> {
        let mut cursor = 0usize;
        while cursor < self.docs.len() {
            let mut value = std::mem::replace(&mut self.docs[cursor], Value::Null);
            let res = self.rewrite_refs_in_value(cursor, &mut value, 0);
            self.docs[cursor] = value;
            res?;
            cursor += 1;
        }
        Ok(())
    }

    fn rewrite_refs_in_value(
        &mut self,
        doc_id: usize,
        value: &mut Value,
        depth: usize,
    ) -> Result<(), ValidationError> {
        if depth > self.limits.max_json_depth {
            return Err(ValidationError::LimitExceeded {
                limit: "max_json_depth",
                detail: format!(
                    "OpenAPI document nesting exceeded limit of {}",
                    self.limits.max_json_depth
                ),
            });
        }

        match value {
            Value::Object(map) => {
                if let Some(Value::String(ref_str)) = map.get("$ref") {
                    let ref_owned = ref_str.clone();
                    if let Some(rewritten) = self.resolve_and_load_ref(doc_id, &ref_owned)? {
                        map.insert("$ref".to_owned(), Value::String(rewritten));
                    }
                }
                for (_, v) in map.iter_mut() {
                    self.rewrite_refs_in_value(doc_id, v, depth + 1)?;
                }
            }
            Value::Array(arr) => {
                for item in arr.iter_mut() {
                    self.rewrite_refs_in_value(doc_id, item, depth + 1)?;
                }
            }
            _ => {}
        }
        Ok(())
    }

    fn resolve_and_load_ref(
        &mut self,
        doc_id: usize,
        ref_str: &str,
    ) -> Result<Option<String>, ValidationError> {
        if ref_str.starts_with(INTERNAL_DOC_PREFIX) {
            return Ok(None);
        }
        if ref_str.starts_with('#') {
            return Ok(Some(format!("{INTERNAL_DOC_PREFIX}{doc_id}{ref_str}")));
        }

        // Reject any remote scheme (http:, https:, file:, ftp:, data:, etc.) or scheme-relative //.
        if has_uri_scheme(ref_str) || ref_str.starts_with("//") {
            return Err(ValidationError::InvalidSchema {
                message: "Remote or scheme-qualified $ref is forbidden; only local and bounded relative file references are allowed".to_owned(),
            });
        }

        let (file_part, fragment) = match ref_str.split_once('#') {
            Some((f, frag)) => (f, frag),
            None => (ref_str, ""),
        };

        let Some(allowed_root) = &self.allowed_root else {
            return Err(ValidationError::InvalidSchema {
                message: "External file $ref is not allowed when loading an OpenAPI document from a string"
                    .to_owned(),
            });
        };

        let base_dir = self
            .id_to_path
            .get(&doc_id)
            .and_then(|p| p.parent())
            .ok_or_else(|| ValidationError::InvalidSchema {
                message: "Cannot resolve relative $ref without a base file".to_owned(),
            })?;

        let rel_path = Path::new(file_part);
        if rel_path.is_absolute()
            || rel_path
                .components()
                .any(|c| matches!(c, Component::Prefix(_) | Component::RootDir))
        {
            return Err(ValidationError::InvalidSchema {
                message: "Absolute file $ref is forbidden".to_owned(),
            });
        }

        let label = redacted_filename(rel_path);
        let candidate = base_dir.join(rel_path);
        let canonical = fs::canonicalize(&candidate).map_err(|_| ValidationError::Io {
            message: format!("failed to resolve $ref file '{label}'"),
        })?;
        if !canonical.starts_with(allowed_root) {
            return Err(ValidationError::InvalidSchema {
                message: format!("File $ref '{label}' escapes the allowed reference root directory"),
            });
        }

        let target_doc_id = if let Some(&existing) = self.path_to_id.get(&canonical) {
            existing
        } else {
            if self.docs.len() >= self.limits.max_ref_files {
                return Err(ValidationError::LimitExceeded {
                    limit: "max_ref_files",
                    detail: format!(
                        "external $ref file count exceeded limit of {}",
                        self.limits.max_ref_files
                    ),
                });
            }
            let content =
                read_bounded_file_confined(&canonical, allowed_root, self.limits.max_document_bytes)?;
            let is_json = canonical
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|ext| ext.eq_ignore_ascii_case("json"));
            let parsed = if is_json {
                parse_json_value_bounded(&content, &self.limits)?
            } else {
                parse_yaml_bounded(&content, &self.limits)?
            };
            let new_id = self.docs.len();
            self.docs.push(parsed);
            self.path_to_id.insert(canonical.clone(), new_id);
            self.id_to_path.insert(new_id, canonical);
            new_id
        };

        Ok(Some(format!("{INTERNAL_DOC_PREFIX}{target_doc_id}#{fragment}")))
    }
}

fn has_uri_scheme(s: &str) -> bool {
    let Some((scheme, _)) = s.split_once(':') else {
        return false;
    };
    !scheme.is_empty()
        && scheme.bytes().enumerate().all(|(i, b)| {
            if i == 0 {
                b.is_ascii_alphabetic()
            } else {
                b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.')
            }
        })
}

fn redacted_filename(path: &Path) -> String {
    path.file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("<spec>")
        .to_owned()
}

fn precompile_spec_paths(docs: &[Value]) -> Result<HashMap<String, PathTemplate>, ValidationError> {
    let mut compiled = HashMap::new();
    let Some(paths_obj) = docs[0].get("paths").and_then(Value::as_object) else {
        return Ok(compiled);
    };
    for spec_path in paths_obj.keys() {
        let tmpl = compile_path_template(spec_path).map_err(|e| ValidationError::InvalidSchema {
            message: format!("Invalid OpenAPI path template: {e}"),
        })?;
        compiled.insert(spec_path.clone(), tmpl);
    }
    Ok(compiled)
}

fn precompile_spec_patterns(
    docs: &[Value],
    limits: &SecurityLimits,
) -> Result<HashMap<String, Result<Regex, String>>, ValidationError> {
    fn collect(v: &Value, depth: usize, max_depth: usize, out: &mut HashSet<String>) {
        if depth > max_depth {
            return;
        }
        match v {
            Value::Object(map) => {
                if let Some(pat) = map.get("pattern").and_then(Value::as_str) {
                    out.insert(pat.to_owned());
                }
                for (k, val) in map {
                    // Skip non-schema example payloads so example objects with a `"pattern"`
                    // field do not consume the spec's regex compilation budget.
                    if k == "example" || k == "examples" {
                        continue;
                    }
                    collect(val, depth + 1, max_depth, out);
                }
            }
            Value::Array(arr) => {
                for item in arr {
                    collect(item, depth + 1, max_depth, out);
                }
            }
            _ => {}
        }
    }

    let mut patterns = HashSet::new();
    for doc in docs {
        collect(doc, 0, limits.max_json_depth, &mut patterns);
    }

    if patterns.len() > MAX_PRECOMPILED_PATTERNS {
        return Err(ValidationError::LimitExceeded {
            limit: "max_regex_size_bytes",
            detail: format!(
                "OpenAPI document defines {} distinct regex patterns, exceeding limit of {}",
                patterns.len(),
                MAX_PRECOMPILED_PATTERNS
            ),
        });
    }

    let total_source_bytes: usize = patterns.iter().map(String::len).sum();
    if total_source_bytes > MAX_PRECOMPILED_PATTERN_SOURCE_BYTES {
        return Err(ValidationError::LimitExceeded {
            limit: "max_regex_size_bytes",
            detail: format!(
                "OpenAPI document regex pattern source size {} exceeds limit of {}",
                total_source_bytes, MAX_PRECOMPILED_PATTERN_SOURCE_BYTES
            ),
        });
    }

    let mut compiled = HashMap::with_capacity(patterns.len());
    for pat in patterns {
        let res = RegexBuilder::new(&pat)
            .size_limit(limits.max_regex_size_bytes)
            .dfa_size_limit(limits.max_regex_dfa_size_bytes)
            .build()
            .map_err(|e| e.to_string());
        compiled.insert(pat, res);
    }
    Ok(compiled)
}

fn read_bounded_file_confined(
    path: &Path,
    allowed_root: &Path,
    max_bytes: usize,
) -> Result<String, ValidationError> {
    let label = redacted_filename(path);

    // Pre-check metadata without following symlinks so FIFOs/devices fail immediately.
    let pre_meta = fs::symlink_metadata(path).map_err(|_| ValidationError::Io {
        message: format!("failed to stat OpenAPI file '{label}'"),
    })?;
    if !pre_meta.file_type().is_file() {
        return Err(ValidationError::InvalidSchema {
            message: format!("OpenAPI path '{label}' is not a regular file"),
        });
    }

    // On Unix, open with O_NONBLOCK | O_NOFOLLOW so a concurrently swapped FIFO can never block
    // open() and a swapped leaf symlink is rejected atomically by the kernel.
    let mut open_opts = OpenOptions::new();
    open_opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        open_opts.custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW);
    }
    let mut file: File = open_opts.open(path).map_err(|_| ValidationError::Io {
        message: format!("failed to open OpenAPI file '{label}'"),
    })?;

    let meta = file.metadata().map_err(|_| ValidationError::Io {
        message: format!("failed to stat OpenAPI file '{label}'"),
    })?;
    if !meta.is_file() {
        return Err(ValidationError::InvalidSchema {
            message: format!("OpenAPI path '{label}' is not a regular file"),
        });
    }

    // Re-verify confinement against the opened file descriptor to prevent symlink/swap TOCTOU.
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsRawFd;
        let fd_link = format!("/proc/self/fd/{}", file.as_raw_fd());
        if let Ok(resolved_fd_path) = fs::read_link(&fd_link)
            && !resolved_fd_path.starts_with(allowed_root)
        {
            return Err(ValidationError::InvalidSchema {
                message: format!("File $ref '{label}' escapes the allowed reference root directory"),
            });
        }
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let re_canon = fs::canonicalize(path).map_err(|_| ValidationError::Io {
            message: format!("failed to verify OpenAPI file '{label}'"),
        })?;
        let re_meta = fs::metadata(&re_canon).map_err(|_| ValidationError::Io {
            message: format!("failed to verify OpenAPI file '{label}'"),
        })?;
        if !re_canon.starts_with(allowed_root) || meta.dev() != re_meta.dev() || meta.ino() != re_meta.ino() {
            return Err(ValidationError::InvalidSchema {
                message: format!("File $ref '{label}' escapes the allowed reference root directory"),
            });
        }
    }
    #[cfg(not(unix))]
    {
        let re_canon = fs::canonicalize(path).map_err(|_| ValidationError::Io {
            message: format!("failed to verify OpenAPI file '{label}'"),
        })?;
        if !re_canon.starts_with(allowed_root) {
            return Err(ValidationError::InvalidSchema {
                message: format!("File $ref '{label}' escapes the allowed reference root directory"),
            });
        }
    }

    if meta.len() > max_bytes as u64 {
        return Err(ValidationError::LimitExceeded {
            limit: "max_document_bytes",
            detail: format!(
                "file '{label}' size {} bytes exceeds limit of {max_bytes} bytes",
                meta.len()
            ),
        });
    }

    let cap = (max_bytes as u64).saturating_add(1);
    let mut bytes = Vec::with_capacity((meta.len() as usize).min(max_bytes));
    file.by_ref()
        .take(cap)
        .read_to_end(&mut bytes)
        .map_err(|_| ValidationError::Io {
            message: format!("failed to read OpenAPI file '{label}'"),
        })?;
    if bytes.len() > max_bytes {
        return Err(ValidationError::LimitExceeded {
            limit: "max_document_bytes",
            detail: format!("file '{label}' size exceeded limit of {max_bytes} bytes"),
        });
    }
    String::from_utf8(bytes).map_err(|e| ValidationError::InvalidSchema {
        message: format!("OpenAPI file '{label}' is not valid UTF-8: {e}"),
    })
}

pub(crate) fn parse_json_value_bounded(
    json: &str,
    limits: &SecurityLimits,
) -> Result<Value, ValidationError> {
    if json.len() > limits.max_document_bytes {
        return Err(ValidationError::LimitExceeded {
            limit: "max_document_bytes",
            detail: format!(
                "JSON document size {} exceeds limit of {}",
                json.len(),
                limits.max_document_bytes
            ),
        });
    }
    let val =
        parse_json_bounded(json, limits.max_json_depth).map_err(|e| ValidationError::InvalidSchema {
            message: format!("Invalid JSON OpenAPI document: {e}"),
        })?;
    count_json_nodes(&val, limits.max_document_nodes, limits.max_json_depth)?;
    Ok(val)
}

pub(crate) fn count_json_nodes(
    value: &Value,
    max_nodes: usize,
    max_depth: usize,
) -> Result<usize, ValidationError> {
    fn walk(
        v: &Value,
        depth: usize,
        max_depth: usize,
        nodes: &mut usize,
        max_nodes: usize,
    ) -> Result<(), ValidationError> {
        if depth > max_depth {
            return Err(ValidationError::LimitExceeded {
                limit: "max_json_depth",
                detail: format!("nesting depth exceeded limit of {max_depth}"),
            });
        }
        *nodes += 1;
        if *nodes > max_nodes {
            return Err(ValidationError::LimitExceeded {
                limit: "max_document_nodes",
                detail: format!("node count exceeded limit of {max_nodes}"),
            });
        }
        match v {
            Value::Array(arr) => {
                for item in arr {
                    walk(item, depth + 1, max_depth, nodes, max_nodes)?;
                }
            }
            Value::Object(map) => {
                for (_, val) in map {
                    walk(val, depth + 1, max_depth, nodes, max_nodes)?;
                }
            }
            _ => {}
        }
        Ok(())
    }

    let mut nodes = 0usize;
    walk(value, 0, max_depth, &mut nodes, max_nodes)?;
    Ok(nodes)
}

/// Parses YAML directly into [`serde_json::Value`] with explicit bounds on document size,
/// nesting depth, total nodes, and YAML alias expansion (preventing YAML anchor/alias bombs).
pub(crate) fn parse_yaml_bounded(yaml: &str, limits: &SecurityLimits) -> Result<Value, ValidationError> {
    if yaml.len() > limits.max_document_bytes {
        return Err(ValidationError::LimitExceeded {
            limit: "max_document_bytes",
            detail: format!(
                "YAML document size {} exceeds limit of {}",
                yaml.len(),
                limits.max_document_bytes
            ),
        });
    }

    let mut builder = BoundedYamlBuilder::new(limits);
    let mut parser = Parser::new_from_str(yaml);
    parser
        .load(&mut builder, false)
        .map_err(|e| ValidationError::InvalidSchema {
            message: format!("Invalid YAML OpenAPI document: {e}"),
        })?;

    if let Some(err) = builder.error {
        return Err(err);
    }

    builder.doc.ok_or_else(|| ValidationError::InvalidSchema {
        message: "Empty YAML OpenAPI document".to_owned(),
    })
}

enum YamlContainer {
    Seq {
        items: Vec<Value>,
        anchor: usize,
    },
    Map {
        entries: Map<String, Value>,
        pending_key: Option<String>,
        anchor: usize,
    },
}

struct BoundedYamlBuilder {
    stack: Vec<YamlContainer>,
    anchors: BTreeMap<usize, (Value, usize, usize)>,
    doc: Option<Value>,
    nodes: usize,
    expanded_bytes: usize,
    alias_expansions: usize,
    max_nodes: usize,
    max_bytes: usize,
    max_depth: usize,
    max_alias_expansions: usize,
    error: Option<ValidationError>,
}

impl BoundedYamlBuilder {
    fn new(limits: &SecurityLimits) -> Self {
        Self {
            stack: Vec::new(),
            anchors: BTreeMap::new(),
            doc: None,
            nodes: 0,
            expanded_bytes: 0,
            alias_expansions: 0,
            max_nodes: limits.max_document_nodes,
            max_bytes: limits.max_document_bytes,
            max_depth: limits.max_json_depth,
            max_alias_expansions: limits.max_yaml_alias_expansions,
            error: None,
        }
    }

    fn bump_node(&mut self, count: usize) -> bool {
        self.nodes = self.nodes.saturating_add(count);
        if self.nodes > self.max_nodes {
            self.error = Some(ValidationError::LimitExceeded {
                limit: "max_document_nodes",
                detail: format!("YAML node count exceeded limit of {}", self.max_nodes),
            });
            return false;
        }
        true
    }

    fn bump_bytes(&mut self, count: usize) -> bool {
        self.expanded_bytes = self.expanded_bytes.saturating_add(count);
        if self.expanded_bytes > self.max_bytes {
            self.error = Some(ValidationError::LimitExceeded {
                limit: "max_document_bytes",
                detail: format!("YAML expanded byte budget exceeded limit of {}", self.max_bytes),
            });
            return false;
        }
        true
    }

    fn insert_value(&mut self, val: Value, anchor: usize) {
        if anchor > 0 {
            match measure_json_value(&val, self.max_nodes, self.max_depth) {
                Ok((node_count, byte_count)) => {
                    if !self.bump_bytes(byte_count) {
                        return;
                    }
                    self.anchors.insert(anchor, (val.clone(), node_count, byte_count));
                }
                Err(e) => {
                    self.error = Some(e);
                    return;
                }
            }
        }
        match self.stack.last_mut() {
            None => {
                if self.doc.is_none() {
                    self.doc = Some(val);
                }
            }
            Some(YamlContainer::Seq { items, .. }) => {
                items.push(val);
            }
            Some(YamlContainer::Map {
                entries, pending_key, ..
            }) => {
                if let Some(key) = pending_key.take() {
                    if key == "<<" {
                        // YAML merge key support (used in some OpenAPI specs).
                        match val {
                            Value::Object(merge_map) => {
                                for (mk, mv) in merge_map {
                                    entries.entry(mk).or_insert(mv);
                                }
                            }
                            Value::Array(merge_list) => {
                                for item in merge_list {
                                    if let Value::Object(merge_map) = item {
                                        for (mk, mv) in merge_map {
                                            entries.entry(mk).or_insert(mv);
                                        }
                                    }
                                }
                            }
                            other => {
                                entries.insert(key, other);
                            }
                        }
                    } else {
                        entries.insert(key, val);
                    }
                } else {
                    let estimated_key_bytes = match &val {
                        Value::String(s) => s.len(),
                        Value::Null | Value::Bool(_) => 5,
                        Value::Number(_) => 24,
                        Value::Array(_) | Value::Object(_) => 0,
                    };
                    if !self.bump_bytes(estimated_key_bytes) {
                        return;
                    }
                    match yaml_key_to_string(val) {
                        Ok(k) => {
                            if let Some(YamlContainer::Map { pending_key, .. }) = self.stack.last_mut() {
                                *pending_key = Some(k);
                            }
                        }
                        Err(err) => {
                            self.error = Some(err);
                        }
                    }
                }
            }
        }
    }
}

impl EventReceiver for BoundedYamlBuilder {
    fn on_event(&mut self, ev: Event) {
        if self.error.is_some() {
            return;
        }
        match ev {
            Event::StreamStart
            | Event::StreamEnd
            | Event::DocumentStart
            | Event::DocumentEnd
            | Event::Nothing => {}
            Event::SequenceStart(aid, _tag) => {
                if self.stack.len() >= self.max_depth {
                    self.error = Some(ValidationError::LimitExceeded {
                        limit: "max_json_depth",
                        detail: format!("YAML nesting depth exceeded limit of {}", self.max_depth),
                    });
                    return;
                }
                if !self.bump_node(1) {
                    return;
                }
                self.stack.push(YamlContainer::Seq {
                    items: Vec::new(),
                    anchor: aid,
                });
            }
            Event::SequenceEnd => {
                if let Some(YamlContainer::Seq { items, anchor }) = self.stack.pop() {
                    self.insert_value(Value::Array(items), anchor);
                }
            }
            Event::MappingStart(aid, _tag) => {
                if self.stack.len() >= self.max_depth {
                    self.error = Some(ValidationError::LimitExceeded {
                        limit: "max_json_depth",
                        detail: format!("YAML nesting depth exceeded limit of {}", self.max_depth),
                    });
                    return;
                }
                if !self.bump_node(1) {
                    return;
                }
                self.stack.push(YamlContainer::Map {
                    entries: Map::new(),
                    pending_key: None,
                    anchor: aid,
                });
            }
            Event::MappingEnd => {
                if let Some(YamlContainer::Map { entries, anchor, .. }) = self.stack.pop() {
                    self.insert_value(Value::Object(entries), anchor);
                }
            }
            Event::Scalar(v, style, aid, tag) => {
                if !self.bump_node(1) || !self.bump_bytes(v.len().max(1)) {
                    return;
                }
                let val = parse_yaml_scalar(&v, style, tag.as_ref().map(|t| t.suffix.as_str()));
                self.insert_value(val, aid);
            }
            Event::Alias(aid) => {
                self.alias_expansions += 1;
                if self.alias_expansions > self.max_alias_expansions {
                    self.error = Some(ValidationError::LimitExceeded {
                        limit: "max_yaml_alias_expansions",
                        detail: format!(
                            "YAML alias expansions exceeded limit of {}",
                            self.max_alias_expansions
                        ),
                    });
                    return;
                }
                let Some((anchor_val, anchor_nodes, anchor_bytes)) = self.anchors.get(&aid) else {
                    self.error = Some(ValidationError::InvalidSchema {
                        message: "YAML alias references an unknown or cyclic anchor".to_owned(),
                    });
                    return;
                };
                let added_nodes = *anchor_nodes;
                let added_bytes = *anchor_bytes;
                if self.nodes.saturating_add(added_nodes) > self.max_nodes {
                    self.error = Some(ValidationError::LimitExceeded {
                        limit: "max_document_nodes",
                        detail: format!("YAML node count exceeded limit of {}", self.max_nodes),
                    });
                    return;
                }
                if self.expanded_bytes.saturating_add(added_bytes) > self.max_bytes {
                    self.error = Some(ValidationError::LimitExceeded {
                        limit: "max_document_bytes",
                        detail: format!("YAML expanded byte budget exceeded limit of {}", self.max_bytes),
                    });
                    return;
                }
                let remaining_depth = self.max_depth.saturating_sub(self.stack.len());
                if let Err(e) = count_json_nodes(anchor_val, added_nodes, remaining_depth) {
                    self.error = Some(e);
                    return;
                }
                let cloned = anchor_val.clone();
                if !self.bump_node(added_nodes) || !self.bump_bytes(added_bytes) {
                    return;
                }
                self.insert_value(cloned, 0);
            }
        }
    }
}

fn measure_json_value(
    value: &Value,
    max_nodes: usize,
    max_depth: usize,
) -> Result<(usize, usize), ValidationError> {
    fn walk(
        v: &Value,
        depth: usize,
        max_depth: usize,
        nodes: &mut usize,
        bytes: &mut usize,
        max_nodes: usize,
    ) -> Result<(), ValidationError> {
        if depth > max_depth {
            return Err(ValidationError::LimitExceeded {
                limit: "max_json_depth",
                detail: format!("nesting depth exceeded limit of {max_depth}"),
            });
        }
        *nodes = nodes.saturating_add(1);
        if *nodes > max_nodes {
            return Err(ValidationError::LimitExceeded {
                limit: "max_document_nodes",
                detail: format!("node count exceeded limit of {max_nodes}"),
            });
        }
        match v {
            Value::Null | Value::Bool(_) => *bytes = bytes.saturating_add(4),
            Value::Number(_) => *bytes = bytes.saturating_add(8),
            Value::String(s) => *bytes = bytes.saturating_add(s.len().max(1)),
            Value::Array(arr) => {
                *bytes = bytes.saturating_add(8);
                for item in arr {
                    walk(item, depth + 1, max_depth, nodes, bytes, max_nodes)?;
                }
            }
            Value::Object(map) => {
                *bytes = bytes.saturating_add(8);
                for (k, val) in map {
                    *bytes = bytes.saturating_add(k.len().max(1));
                    walk(val, depth + 1, max_depth, nodes, bytes, max_nodes)?;
                }
            }
        }
        Ok(())
    }

    let mut nodes = 0usize;
    let mut bytes = 0usize;
    walk(value, 0, max_depth, &mut nodes, &mut bytes, max_nodes)?;
    Ok((nodes, bytes))
}

fn yaml_key_to_string(v: Value) -> Result<String, ValidationError> {
    match v {
        Value::String(s) => Ok(s),
        Value::Null => Ok("null".to_owned()),
        Value::Bool(b) => Ok(b.to_string()),
        Value::Number(n) => Ok(n.to_string()),
        Value::Array(_) | Value::Object(_) => Err(ValidationError::InvalidSchema {
            message: "YAML mapping keys must be scalar values".to_owned(),
        }),
    }
}

fn parse_yaml_scalar(raw: &str, style: TScalarStyle, tag_suffix: Option<&str>) -> Value {
    if style != TScalarStyle::Plain {
        return Value::String(raw.to_owned());
    }
    if let Some(tag) = tag_suffix {
        match tag {
            "str" => return Value::String(raw.to_owned()),
            "null" => return Value::Null,
            "bool" => {
                if raw.eq_ignore_ascii_case("true") {
                    return Value::Bool(true);
                }
                if raw.eq_ignore_ascii_case("false") {
                    return Value::Bool(false);
                }
            }
            "int" => {
                if let Ok(i) = raw.parse::<i64>() {
                    return Value::Number(Number::from(i));
                }
            }
            "float" => {
                if let Ok(f) = raw.parse::<f64>()
                    && let Some(n) = Number::from_f64(f)
                {
                    return Value::Number(n);
                }
            }
            _ => {}
        }
    }

    if raw.is_empty() || raw == "~" || raw == "null" || raw == "Null" || raw == "NULL" {
        return Value::Null;
    }
    if raw == "true" || raw == "True" || raw == "TRUE" {
        return Value::Bool(true);
    }
    if raw == "false" || raw == "False" || raw == "FALSE" {
        return Value::Bool(false);
    }
    if let Some(hex) = raw.strip_prefix("0x")
        && let Ok(i) = i64::from_str_radix(hex, 16)
    {
        return Value::Number(Number::from(i));
    }
    if let Some(oct) = raw.strip_prefix("0o")
        && let Ok(i) = i64::from_str_radix(oct, 8)
    {
        return Value::Number(Number::from(i));
    }
    if let Ok(i) = raw.parse::<i64>() {
        return Value::Number(Number::from(i));
    }
    if let Ok(u) = raw.parse::<u64>() {
        return Value::Number(Number::from(u));
    }
    if (raw.contains('.') || raw.contains('e') || raw.contains('E'))
        && !raw.eq_ignore_ascii_case("nan")
        && !raw.eq_ignore_ascii_case("inf")
        && !raw.eq_ignore_ascii_case("+inf")
        && !raw.eq_ignore_ascii_case("-inf")
        && let Ok(f) = raw.parse::<f64>()
        && let Some(n) = Number::from_f64(f)
    {
        return Value::Number(n);
    }
    Value::String(raw.to_owned())
}

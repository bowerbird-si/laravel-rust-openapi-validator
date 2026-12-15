//! Bounded YAML/JSON loading and safe local `$ref` resolution for OpenAPI 3.0 and 3.1 documents.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

use laravel_rust_json_schema_core::{JsonPointer, parse_json_bounded};
use serde_json::{Map, Number, Value};
use yaml_rust2::Event;
use yaml_rust2::parser::{EventReceiver, Parser};
use yaml_rust2::scanner::TScalarStyle;

use crate::error::ValidationError;
use crate::limits::SecurityLimits;

/// A loaded, parsed, and `$ref`-indexed OpenAPI 3.0 or 3.1 document.
///
/// External files referenced by relative `$ref` are loaded only from within the configured
/// canonical root directory; remote URIs (`http://`, `https://`, `file://`, etc.) are always rejected.
#[derive(Clone, Debug)]
pub struct OpenApiSpec {
    docs: Arc<Vec<Value>>,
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

        let content = read_bounded_file(&canonical, limits.max_document_bytes)?;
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

        Ok(Self {
            docs: Arc::new(loader.docs),
            limits,
        })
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
                    message: format!("Circular $ref detected at '{ref_str}'"),
                });
            }

            let target_root = self
                .docs
                .get(target_doc_id)
                .ok_or_else(|| ValidationError::InvalidSchema {
                    message: format!("Unresolved $ref target '{ref_str}'"),
                })?;

            let target_val = resolve_json_pointer(target_root, pointer_str).ok_or_else(|| {
                ValidationError::InvalidSchema {
                    message: format!("Unresolved $ref pointer '{ref_str}'"),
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
                message: format!("Unresolved $ref target '{ref_str}'"),
            })?;
        let target_val =
            resolve_json_pointer(target_root, pointer_str).ok_or_else(|| ValidationError::InvalidSchema {
                message: format!("Unresolved $ref pointer '{ref_str}'"),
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
                message: format!(
                    "Remote or scheme-qualified $ref '{ref_str}' is forbidden; only local and bounded relative file references are allowed"
                ),
            });
        }

        let (file_part, fragment) = match ref_str.split_once('#') {
            Some((f, frag)) => (f, frag),
            None => (ref_str, ""),
        };

        let Some(allowed_root) = &self.allowed_root else {
            return Err(ValidationError::InvalidSchema {
                message: format!(
                    "External file $ref '{ref_str}' is not allowed when loading an OpenAPI document from a string"
                ),
            });
        };

        let base_dir = self
            .id_to_path
            .get(&doc_id)
            .and_then(|p| p.parent())
            .ok_or_else(|| ValidationError::InvalidSchema {
                message: format!("Cannot resolve relative $ref '{ref_str}' without a base file"),
            })?;

        let rel_path = Path::new(file_part);
        if rel_path.is_absolute()
            || rel_path
                .components()
                .any(|c| matches!(c, Component::Prefix(_) | Component::RootDir))
        {
            return Err(ValidationError::InvalidSchema {
                message: format!("Absolute file $ref '{ref_str}' is forbidden"),
            });
        }

        let candidate = base_dir.join(rel_path);
        let canonical = fs::canonicalize(&candidate).map_err(|_| ValidationError::Io {
            message: format!("failed to resolve $ref file '{ref_str}'"),
        })?;
        if !canonical.starts_with(allowed_root) {
            return Err(ValidationError::InvalidSchema {
                message: format!("File $ref '{ref_str}' escapes the allowed reference root directory"),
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
            let content = read_bounded_file(&canonical, self.limits.max_document_bytes)?;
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

fn read_bounded_file(path: &Path, max_bytes: usize) -> Result<String, ValidationError> {
    let label = redacted_filename(path);
    let meta = fs::metadata(path).map_err(|_| ValidationError::Io {
        message: format!("failed to stat OpenAPI file '{label}'"),
    })?;
    if meta.len() as usize > max_bytes {
        return Err(ValidationError::LimitExceeded {
            limit: "max_document_bytes",
            detail: format!(
                "file '{label}' size {} bytes exceeds limit of {max_bytes} bytes",
                meta.len()
            ),
        });
    }
    let bytes = fs::read(path).map_err(|_| ValidationError::Io {
        message: format!("failed to read OpenAPI file '{label}'"),
    })?;
    if bytes.len() > max_bytes {
        return Err(ValidationError::LimitExceeded {
            limit: "max_document_bytes",
            detail: format!("file size exceeded limit of {max_bytes} bytes"),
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
    anchors: BTreeMap<usize, (Value, usize)>,
    doc: Option<Value>,
    nodes: usize,
    alias_expansions: usize,
    max_nodes: usize,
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
            alias_expansions: 0,
            max_nodes: limits.max_document_nodes,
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

    fn insert_value(&mut self, val: Value, anchor: usize) {
        if anchor > 0 {
            if let Ok(node_count) = count_json_nodes(&val, self.max_nodes, self.max_depth) {
                self.anchors.insert(anchor, (val.clone(), node_count));
            } else {
                self.error = Some(ValidationError::LimitExceeded {
                    limit: "max_document_nodes",
                    detail: format!("YAML anchor exceeds node/depth limit of {}", self.max_nodes),
                });
                return;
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
                    *pending_key = Some(yaml_key_to_string(&val));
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
                if !self.bump_node(1) {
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
                let Some((anchor_val, anchor_nodes)) = self.anchors.get(&aid) else {
                    self.error = Some(ValidationError::InvalidSchema {
                        message: "YAML alias references an unknown or cyclic anchor".to_owned(),
                    });
                    return;
                };
                let added = *anchor_nodes;
                if self.nodes.saturating_add(added) > self.max_nodes {
                    self.error = Some(ValidationError::LimitExceeded {
                        limit: "max_document_nodes",
                        detail: format!("YAML node count exceeded limit of {}", self.max_nodes),
                    });
                    return;
                }
                let remaining_depth = self.max_depth.saturating_sub(self.stack.len());
                if let Err(e) = count_json_nodes(anchor_val, added, remaining_depth) {
                    self.error = Some(e);
                    return;
                }
                let cloned = anchor_val.clone();
                if !self.bump_node(added) {
                    return;
                }
                self.insert_value(cloned, 0);
            }
        }
    }
}

fn yaml_key_to_string(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Null => "null".to_owned(),
        Value::Bool(b) => b.to_string(),
        Value::Number(n) => n.to_string(),
        other => other.to_string(),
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

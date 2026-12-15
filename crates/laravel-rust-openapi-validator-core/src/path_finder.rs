//! Path matching, server base-path resolution, and OpenAPI spec lookup.
//!
//! PHP equivalents: `League\OpenAPIValidation\PSR7\PathFinder` and `SpecFinder`.

use std::collections::BTreeMap;

use laravel_rust_uri_core::uri_string;
use serde_json::Value;

use crate::address::{
    CallbackAddress, OperationAddress, ValidationAddress, compile_path_template,
    count_exact_match_parts_between, count_placeholders_in,
};
use crate::document::{DocNodeRef, OpenApiSpec};
use crate::error::ValidationError;

const HTTP_METHODS: &[&str] = &[
    "get", "put", "post", "delete", "options", "head", "patch", "trace",
];

/// Finds OpenAPI operations matching a concrete request URI and HTTP method,
/// taking root/path/operation `servers` base paths and static-path precedence into account.
///
/// PHP: `League\OpenAPIValidation\PSR7\PathFinder`.
#[derive(Clone, Debug)]
pub struct PathFinder<'a> {
    spec: &'a OpenApiSpec,
    path: String,
    method: String,
}

impl<'a> PathFinder<'a> {
    /// Creates a new `PathFinder` for the given OpenAPI document, request URI, and HTTP method.
    #[must_use]
    pub fn new(spec: &'a OpenApiSpec, uri: &str, method: &str) -> Self {
        Self {
            spec,
            path: extract_uri_path(uri),
            method: method.to_ascii_lowercase(),
        }
    }

    /// Returns the extracted URI path component.
    #[must_use]
    pub fn path(&self) -> &str {
        &self.path
    }

    /// Returns the normalized lowercase HTTP method.
    #[must_use]
    pub fn method(&self) -> &str {
        &self.method
    }

    /// Finds all matching [`OperationAddress`] candidates ordered by specificity.
    ///
    /// PHP: `PathFinder::search()`.
    pub fn search(&self) -> Result<Vec<OperationAddress>, ValidationError> {
        let candidates = self.search_for_candidates()?;
        let mut matched: Vec<(String, OperationAddress)> = Vec::new();

        for addr in candidates {
            let servers = self.find_servers_for_operation(&addr)?;
            if servers.is_empty() {
                let is_match = match self.spec.compiled_path_template(addr.path()) {
                    Some(tmpl) => tmpl.matches_full(&self.path),
                    None => OperationAddress::is_path_matches_spec(addr.path(), &self.path),
                };
                if is_match {
                    let full = addr.path().to_owned();
                    matched.push((full, addr));
                }
                continue;
            }
            // Evaluate all servers for this operation and keep its strongest matching server so
            // declaration order (e.g. a templated server listed before a concrete server) cannot
            // hide a concrete match.
            let mut best_full: Option<((bool, usize), String)> = None;
            for server_url in servers {
                let full_path = compose_full_operation_path(&server_url, addr.path());
                let is_match = if full_path == addr.path() {
                    match self.spec.compiled_path_template(addr.path()) {
                        Some(tmpl) => tmpl.matches_full(&self.path),
                        None => OperationAddress::is_path_matches_spec(&full_path, &self.path),
                    }
                } else {
                    OperationAddress::is_path_matches_spec(&full_path, &self.path)
                };
                if is_match {
                    let key = route_specificity_key(&full_path, &addr, &self.path);
                    if best_full.as_ref().is_none_or(|(best_key, _)| key > *best_key) {
                        best_full = Some((key, full_path));
                    }
                }
            }
            if let Some((_, full_path)) = best_full {
                matched.push((full_path, addr));
            }
        }

        Ok(prioritize_static_paths(matched, &self.path))
    }

    /// Determines whether any path item in the OpenAPI document matches this URI path
    /// (matching PHP `PathFinder::getPathMatches()`).
    pub fn has_path_matches(&self) -> Result<bool, ValidationError> {
        let Some(paths_node) = self.paths_map()? else {
            return Ok(false);
        };
        if paths_node.value.get(&self.path).is_some() {
            return Ok(true);
        }
        Ok(!self.search()?.is_empty())
    }

    fn paths_map(&self) -> Result<Option<DocNodeRef<'a>>, ValidationError> {
        let root = self.spec.root_node();
        let Some(raw_paths) = root.value.get("paths") else {
            return Ok(None);
        };
        let resolved = self.spec.resolve_node(DocNodeRef {
            doc_id: root.doc_id,
            value: raw_paths,
        })?;
        Ok(Some(resolved))
    }

    fn search_for_candidates(&self) -> Result<Vec<OperationAddress>, ValidationError> {
        let mut matched_ops = Vec::new();
        let Some(paths_node) = self.paths_map()? else {
            return Ok(matched_ops);
        };
        let Some(paths_obj) = paths_node.value.as_object() else {
            return Ok(matched_ops);
        };

        for (spec_path, raw_path_item) in paths_obj {
            let matches = match self.spec.compiled_path_template(spec_path) {
                Some(tmpl) => tmpl.matches_suffix(&self.path),
                None => compile_path_template(spec_path)
                    .map_err(|e| ValidationError::InvalidSchema {
                        message: format!("Invalid OpenAPI path template: {e}"),
                    })?
                    .matches_suffix(&self.path),
            };
            if !matches {
                continue;
            }
            let path_item = self.spec.resolve_node(DocNodeRef {
                doc_id: paths_node.doc_id,
                value: raw_path_item,
            })?;
            let Some(item_obj) = path_item.value.as_object() else {
                continue;
            };
            for &op_method in HTTP_METHODS {
                if op_method == self.method && item_obj.contains_key(op_method) {
                    matched_ops.push(OperationAddress::new(spec_path.clone(), op_method));
                }
            }
        }

        Ok(matched_ops)
    }

    fn find_servers_for_operation(&self, addr: &OperationAddress) -> Result<Vec<String>, ValidationError> {
        let Some(paths_node) = self.paths_map()? else {
            return Ok(Vec::new());
        };
        let Some(raw_path_item) = paths_node.value.get(addr.path()) else {
            return Ok(Vec::new());
        };
        let path_item = self.spec.resolve_node(DocNodeRef {
            doc_id: paths_node.doc_id,
            value: raw_path_item,
        })?;

        if let Some(raw_op) = path_item.value.get(addr.method()) {
            let op_node = self.spec.resolve_node(DocNodeRef {
                doc_id: path_item.doc_id,
                value: raw_op,
            })?;
            let op_servers = extract_server_urls(op_node.value);
            if !op_servers.is_empty() {
                return Ok(op_servers);
            }
        }

        self.find_servers_for_path_item(path_item)
    }

    fn find_servers_for_path_item(&self, path_item: DocNodeRef<'a>) -> Result<Vec<String>, ValidationError> {
        let path_servers = extract_server_urls(path_item.value);
        if !path_servers.is_empty() {
            return Ok(path_servers);
        }
        Ok(extract_server_urls(self.spec.root()))
    }
}

fn extract_server_urls(obj: &Value) -> Vec<String> {
    let Some(servers) = obj.get("servers").and_then(Value::as_array) else {
        return Vec::new();
    };
    servers
        .iter()
        .filter_map(|s| s.get("url").and_then(Value::as_str))
        .map(ToOwned::to_owned)
        .collect()
}

pub(crate) fn extract_uri_path(uri: &str) -> String {
    if let Ok(parts) = uri_string::parse(uri) {
        return parts.path;
    }
    // Fallback matching PHP parse_url($uri, PHP_URL_PATH) when non-RFC chars appear in path.
    let without_frag = uri.split('#').next().unwrap_or(uri);
    let without_query = without_frag.split('?').next().unwrap_or(without_frag);
    if let Some((_, after_scheme)) = without_query.split_once("://") {
        if let Some(slash_idx) = after_scheme.find('/') {
            return after_scheme[slash_idx..].to_owned();
        }
        return String::new();
    }
    without_query.to_owned()
}

pub(crate) fn extract_uri_query(uri: &str) -> String {
    if let Ok(parts) = uri_string::parse(uri) {
        return parts.query.unwrap_or_default();
    }
    let without_frag = uri.split('#').next().unwrap_or(uri);
    without_frag
        .split_once('?')
        .map(|(_, q)| q.to_owned())
        .unwrap_or_default()
}

fn compose_full_operation_path(server_url: &str, op_path: &str) -> String {
    let server_path = extract_uri_path(server_url);
    let prefix = server_path.trim_end_matches('/');
    let suffix = op_path.trim_start_matches('/');
    format!("{prefix}/{suffix}")
}

fn route_specificity_key(full_path: &str, addr: &OperationAddress, request_path: &str) -> (bool, usize) {
    let is_static = count_placeholders_in(full_path) == 0 && !addr.has_placeholders();
    let exact = count_exact_match_parts_between(full_path, request_path);
    (is_static, exact)
}

fn prioritize_static_paths(
    paths: Vec<(String, OperationAddress)>,
    request_path: &str,
) -> Vec<OperationAddress> {
    if paths.len() <= 1 {
        return paths.into_iter().map(|(_, addr)| addr).collect();
    }

    // Concrete routes (zero placeholders in both operation and server template) strictly beat
    // parameterized templates so a failing concrete route can never fall through to a wildcard.
    let any_static = paths
        .iter()
        .any(|(full, addr)| count_placeholders_in(full) == 0 && !addr.has_placeholders());
    if any_static {
        return paths
            .into_iter()
            .filter(|(full, addr)| count_placeholders_in(full) == 0 && !addr.has_placeholders())
            .map(|(_, addr)| addr)
            .collect();
    }

    // Score remaining parameterized routes by highest exact-segment match count against the
    // full server-prefixed path (preserving equal-exact-part candidates as upstream PHP does).
    let scored: Vec<(usize, OperationAddress)> = paths
        .into_iter()
        .map(|(full, addr)| (count_exact_match_parts_between(&full, request_path), addr))
        .collect();

    let Some(best_exact) = scored.iter().map(|(exact, _)| *exact).max() else {
        return Vec::new();
    };

    scored
        .into_iter()
        .filter_map(|(exact, addr)| (exact == best_exact).then_some(addr))
        .collect()
}

/// Resolves OpenAPI path items, operations, parameters, headers, bodies, responses, security
/// requirements, and callbacks from an [`OpenApiSpec`].
///
/// PHP: `League\OpenAPIValidation\PSR7\SpecFinder`.
pub(crate) struct SpecFinder<'a> {
    spec: &'a OpenApiSpec,
}

impl<'a> SpecFinder<'a> {
    pub(crate) fn new(spec: &'a OpenApiSpec) -> Self {
        Self { spec }
    }

    /// Extracts operation path parameters using an anchored (`^.../?$`) match against the
    /// strongest matching server-prefixed full path so server base-path segments cannot shadow
    /// operation parameter captures.
    pub(crate) fn extract_params_for_operation(
        &self,
        op: &OperationAddress,
        raw_path: &str,
    ) -> Result<BTreeMap<String, String>, ValidationError> {
        let path_only = raw_path.split('?').next().unwrap_or(raw_path);
        let finder = PathFinder::new(self.spec, path_only, op.method());
        let servers = finder.find_servers_for_operation(op)?;

        if !servers.is_empty() {
            let mut best: Option<((bool, usize), String, String)> = None;
            for server_url in servers {
                let full_path = compose_full_operation_path(&server_url, op.path());
                if OperationAddress::is_path_matches_spec(&full_path, path_only) {
                    let key = route_specificity_key(&full_path, op, path_only);
                    if best.as_ref().is_none_or(|(k, _, _)| key > *k) {
                        let server_prefix = extract_uri_path(&server_url);
                        best = Some((key, server_prefix, full_path));
                    }
                }
            }
            if let Some((_, server_prefix, full_path)) = best {
                let server_param_count = count_placeholders_in(server_prefix.trim_end_matches('/'));
                let full_tmpl =
                    compile_path_template(&full_path).map_err(|_| ValidationError::InvalidSchema {
                        message: format!("Braces in path '{}' are not balanced.", op.path()),
                    })?;
                if let Some(params) =
                    full_tmpl.extract_params_anchored_skipping(path_only, server_param_count)
                {
                    return Ok(params);
                }
            }
        }

        if let Some(tmpl) = self.spec.compiled_path_template(op.path())
            && let Some(params) = tmpl.extract_params_anchored(path_only)
        {
            return Ok(params);
        }

        // Fallback for routed validation where a caller passes a server-prefixed path directly.
        op.parse_params(path_only)
    }

    pub(crate) fn find_path_spec(&self, addr: &OperationAddress) -> Result<DocNodeRef<'a>, ValidationError> {
        let root = self.spec.root_node();
        let Some(raw_paths) = root.value.get("paths") else {
            return Err(ValidationError::NoPath {
                path: addr.path().to_owned(),
            });
        };
        let paths_node = self.spec.resolve_node(DocNodeRef {
            doc_id: root.doc_id,
            value: raw_paths,
        })?;
        if let Some(raw_item) = paths_node.value.get(addr.path()) {
            return self.spec.resolve_node(DocNodeRef {
                doc_id: paths_node.doc_id,
                value: raw_item,
            });
        }
        let finder = PathFinder::new(self.spec, addr.path(), addr.method());
        let matches = finder.search()?;
        let Some(first) = matches.first() else {
            return Err(ValidationError::NoPath {
                path: addr.path().to_owned(),
            });
        };
        let raw_item = paths_node
            .value
            .get(first.path())
            .ok_or_else(|| ValidationError::NoPath {
                path: addr.path().to_owned(),
            })?;
        self.spec.resolve_node(DocNodeRef {
            doc_id: paths_node.doc_id,
            value: raw_item,
        })
    }

    pub(crate) fn find_operation_spec(
        &self,
        addr: &ValidationAddress,
    ) -> Result<DocNodeRef<'a>, ValidationError> {
        let op_addr = addr.operation();
        let path_node = self.find_path_spec(op_addr)?;
        let Some(raw_op) = path_node.value.get(op_addr.method()) else {
            return Err(ValidationError::NoOperation {
                path: op_addr.path().to_owned(),
                method: op_addr.method().to_owned(),
            });
        };
        let op_node = self.spec.resolve_node(DocNodeRef {
            doc_id: path_node.doc_id,
            value: raw_op,
        })?;

        if let Some(cb) = addr.callback() {
            return self.find_callback_in_operation(cb, op_node);
        }

        Ok(op_node)
    }

    fn find_callback_in_operation(
        &self,
        cb: &CallbackAddress,
        op_node: DocNodeRef<'a>,
    ) -> Result<DocNodeRef<'a>, ValidationError> {
        let missing = || ValidationError::NoCallback {
            path: cb.path().to_owned(),
            method: cb.method().to_owned(),
            callback_name: cb.callback_name().to_owned(),
            callback_method: cb.callback_method().to_owned(),
        };

        let Some(raw_callbacks) = op_node.value.get("callbacks") else {
            return Err(missing());
        };
        let callbacks = self.spec.resolve_node(DocNodeRef {
            doc_id: op_node.doc_id,
            value: raw_callbacks,
        })?;
        let Some(raw_cb) = callbacks.value.get(cb.callback_name()) else {
            return Err(missing());
        };
        let cb_node = self.spec.resolve_node(DocNodeRef {
            doc_id: callbacks.doc_id,
            value: raw_cb,
        })?;
        let Some(cb_map) = cb_node.value.as_object() else {
            return Err(missing());
        };
        // Callback object maps expression -> PathItem; cebe/openapi's getRequest() returns the first entry.
        let Some((_, raw_cb_path_item)) = cb_map.iter().next() else {
            return Err(missing());
        };
        let cb_path_item = self.spec.resolve_node(DocNodeRef {
            doc_id: cb_node.doc_id,
            value: raw_cb_path_item,
        })?;
        let Some(raw_cb_op) = cb_path_item.value.get(cb.callback_method()) else {
            return Err(missing());
        };
        self.spec.resolve_node(DocNodeRef {
            doc_id: cb_path_item.doc_id,
            value: raw_cb_op,
        })
    }

    pub(crate) fn find_response_spec(
        &self,
        addr: &ValidationAddress,
    ) -> Result<DocNodeRef<'a>, ValidationError> {
        let Some(status) = addr.response_code() else {
            return Err(ValidationError::InvalidSchema {
                message: "Response lookup requires a response address".to_owned(),
            });
        };
        let op_node = self.find_operation_spec(addr)?;
        let Some(raw_responses) = op_node.value.get("responses") else {
            return Err(ValidationError::NoResponseCode {
                path: addr.operation().path().to_owned(),
                method: addr.operation().method().to_owned(),
                response_code: status,
            });
        };
        let responses = self.spec.resolve_node(DocNodeRef {
            doc_id: op_node.doc_id,
            value: raw_responses,
        })?;

        let exact_key = status.to_string();
        let range_key = format!("{}XX", status / 100);

        let candidate = responses
            .value
            .get(&exact_key)
            .or_else(|| responses.value.get(&range_key))
            .or_else(|| responses.value.get("default"));

        let Some(raw_resp) = candidate else {
            return Err(ValidationError::NoResponseCode {
                path: addr.operation().path().to_owned(),
                method: addr.operation().method().to_owned(),
                response_code: status,
            });
        };

        self.spec.resolve_node(DocNodeRef {
            doc_id: responses.doc_id,
            value: raw_resp,
        })
    }

    pub(crate) fn find_parameters_by_in(
        &self,
        addr: &ValidationAddress,
        location: &str,
    ) -> Result<BTreeMap<String, DocNodeRef<'a>>, ValidationError> {
        let mut params = BTreeMap::new();
        let op_node = self.find_operation_spec(addr)?;

        // 1. Operation-level parameters take precedence.
        self.collect_parameters(op_node, location, &mut params, true)?;

        // 2. Path-level parameters are fallbacks (non-callback requests).
        if addr.callback().is_none() {
            let path_node = self.find_path_spec(addr.operation())?;
            self.collect_parameters(path_node, location, &mut params, false)?;
        }

        Ok(params)
    }

    fn collect_parameters(
        &self,
        container: DocNodeRef<'a>,
        location: &str,
        out: &mut BTreeMap<String, DocNodeRef<'a>>,
        overwrite: bool,
    ) -> Result<(), ValidationError> {
        let Some(raw_params) = container.value.get("parameters").and_then(Value::as_array) else {
            return Ok(());
        };
        for raw_param in raw_params {
            let param_node = self.spec.resolve_node(DocNodeRef {
                doc_id: container.doc_id,
                value: raw_param,
            })?;
            let param_in = param_node.value.get("in").and_then(Value::as_str);
            if param_in != Some(location) {
                continue;
            }
            let Some(name) = param_node.value.get("name").and_then(Value::as_str) else {
                continue;
            };
            if overwrite || !out.contains_key(name) {
                out.insert(name.to_owned(), param_node);
            }
        }
        Ok(())
    }

    pub(crate) fn find_header_specs(
        &self,
        addr: &ValidationAddress,
    ) -> Result<BTreeMap<String, DocNodeRef<'a>>, ValidationError> {
        if addr.is_response() {
            let resp_node = self.find_response_spec(addr)?;
            let mut headers = BTreeMap::new();
            if let Some(raw_headers) = resp_node.value.get("headers").and_then(Value::as_object) {
                for (name, raw_hdr) in raw_headers {
                    let hdr = self.spec.resolve_node(DocNodeRef {
                        doc_id: resp_node.doc_id,
                        value: raw_hdr,
                    })?;
                    headers.insert(name.clone(), hdr);
                }
            }
            return Ok(headers);
        }

        self.find_parameters_by_in(addr, "header")
    }

    pub(crate) fn find_body_content_specs(
        &self,
        addr: &ValidationAddress,
    ) -> Result<BTreeMap<String, DocNodeRef<'a>>, ValidationError> {
        let mut media_types = BTreeMap::new();
        let container = if addr.is_response() {
            self.find_response_spec(addr)?
        } else {
            let op_node = self.find_operation_spec(addr)?;
            let Some(raw_rb) = op_node.value.get("requestBody") else {
                return Ok(media_types);
            };
            self.spec.resolve_node(DocNodeRef {
                doc_id: op_node.doc_id,
                value: raw_rb,
            })?
        };

        let Some(raw_content) = container.value.get("content").and_then(Value::as_object) else {
            return Ok(media_types);
        };
        for (media_type, raw_mt) in raw_content {
            let mt_node = self.spec.resolve_node(DocNodeRef {
                doc_id: container.doc_id,
                value: raw_mt,
            })?;
            media_types.insert(media_type.clone(), mt_node);
        }
        Ok(media_types)
    }

    pub(crate) fn find_security_requirements(
        &self,
        addr: &ValidationAddress,
    ) -> Result<Vec<DocNodeRef<'a>>, ValidationError> {
        let op_node = self.find_operation_spec(addr)?;
        if let Some(op_sec) = op_node.value.get("security") {
            let resolved = self.spec.resolve_node(DocNodeRef {
                doc_id: op_node.doc_id,
                value: op_sec,
            })?;
            let Some(arr) = resolved.value.as_array() else {
                return Err(ValidationError::InvalidSchema {
                    message: "Operation 'security' declaration must be an array of requirement objects"
                        .to_owned(),
                });
            };
            return Ok(arr
                .iter()
                .map(|v| DocNodeRef {
                    doc_id: resolved.doc_id,
                    value: v,
                })
                .collect());
        }
        let root = self.spec.root_node();
        if let Some(root_sec) = root.value.get("security") {
            let resolved = self.spec.resolve_node(DocNodeRef {
                doc_id: root.doc_id,
                value: root_sec,
            })?;
            let Some(arr) = resolved.value.as_array() else {
                return Err(ValidationError::InvalidSchema {
                    message: "Root 'security' declaration must be an array of requirement objects".to_owned(),
                });
            };
            return Ok(arr
                .iter()
                .map(|v| DocNodeRef {
                    doc_id: resolved.doc_id,
                    value: v,
                })
                .collect());
        }
        Ok(Vec::new())
    }

    pub(crate) fn find_security_scheme(&self, name: &str) -> Result<Option<DocNodeRef<'a>>, ValidationError> {
        let root = self.spec.root_node();
        let Some(raw_components) = root.value.get("components") else {
            return Ok(None);
        };
        let components = self.spec.resolve_node(DocNodeRef {
            doc_id: root.doc_id,
            value: raw_components,
        })?;
        let Some(raw_schemes) = components.value.get("securitySchemes") else {
            return Ok(None);
        };
        let schemes = self.spec.resolve_node(DocNodeRef {
            doc_id: components.doc_id,
            value: raw_schemes,
        })?;
        let Some(raw_scheme) = schemes.value.get(name) else {
            return Ok(None);
        };
        let resolved = self.spec.resolve_node(DocNodeRef {
            doc_id: schemes.doc_id,
            value: raw_scheme,
        })?;
        Ok(Some(resolved))
    }
}

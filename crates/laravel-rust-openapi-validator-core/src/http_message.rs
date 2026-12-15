//! Framework-free HTTP request, server request, and response types.

use std::collections::BTreeMap;

use serde_json::{Map, Value};

use crate::error::ValidationError;
use crate::limits::SecurityLimits;

/// Metadata and optional content for an uploaded file in a parsed multipart server request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UploadedFileInfo {
    /// Original client filename, if provided.
    pub filename: Option<String>,
    /// Reported media type, if provided.
    pub media_type: Option<String>,
    /// File size in bytes.
    pub size: usize,
}

impl UploadedFileInfo {
    /// Creates a new uploaded file descriptor.
    #[must_use]
    pub fn new(size: usize) -> Self {
        Self {
            filename: None,
            media_type: None,
            size,
        }
    }

    /// Sets the client filename.
    #[must_use]
    pub fn with_filename(mut self, filename: impl Into<String>) -> Self {
        self.filename = Some(filename.into());
        self
    }

    /// Sets the client media type.
    #[must_use]
    pub fn with_media_type(mut self, media_type: impl Into<String>) -> Self {
        self.media_type = Some(media_type.into());
        self
    }
}

/// Tree of uploaded files matching PSR-7 `ServerRequestInterface::getUploadedFiles()`.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum UploadedFileNode {
    /// A single uploaded file.
    File(UploadedFileInfo),
    /// A nested map of uploaded files (for example, `files[avatar]`).
    Map(BTreeMap<String, UploadedFileNode>),
    /// A list of uploaded files (for example, `files[]`).
    List(Vec<UploadedFileNode>),
}

/// A framework-free HTTP request (analogous to PSR-7 `RequestInterface`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HttpRequest {
    method: String,
    uri: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl HttpRequest {
    /// Creates a new HTTP request with the given method and URI.
    #[must_use]
    pub fn new(method: impl Into<String>, uri: impl Into<String>) -> Self {
        Self {
            method: method.into(),
            uri: uri.into(),
            headers: Vec::new(),
            body: Vec::new(),
        }
    }

    /// Appends a header `(name, value)` pair.
    #[must_use]
    pub fn header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.headers.push((name.into(), value.into()));
        self
    }

    /// Sets the request body bytes.
    #[must_use]
    pub fn body(mut self, body: impl Into<Vec<u8>>) -> Self {
        self.body = body.into();
        self
    }

    /// Returns the HTTP method.
    #[must_use]
    pub fn method(&self) -> &str {
        &self.method
    }

    /// Returns the request URI.
    #[must_use]
    pub fn uri(&self) -> &str {
        &self.uri
    }

    /// Returns all header `(name, value)` pairs.
    #[must_use]
    pub fn headers(&self) -> &[(String, String)] {
        &self.headers
    }

    /// Returns `true` if a header with `name` (case-insensitive) is present.
    #[must_use]
    pub fn has_header(&self, name: &str) -> bool {
        self.headers.iter().any(|(k, _)| k.eq_ignore_ascii_case(name))
    }

    /// Returns all values for header `name` (case-insensitive).
    #[must_use]
    pub fn header_values(&self, name: &str) -> Vec<&str> {
        self.headers
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
            .collect()
    }

    /// Returns the raw body bytes.
    #[must_use]
    pub fn body_bytes(&self) -> &[u8] {
        &self.body
    }
}

/// A framework-free HTTP server request (analogous to PSR-7 `ServerRequestInterface`).
#[derive(Clone, Debug, PartialEq)]
pub struct HttpServerRequest {
    request: HttpRequest,
    query_params: Option<Map<String, Value>>,
    cookie_params: BTreeMap<String, String>,
    parsed_body: Option<Map<String, Value>>,
    uploaded_files: BTreeMap<String, UploadedFileNode>,
}

impl HttpServerRequest {
    /// Creates a new server request with the given method and URI.
    #[must_use]
    pub fn new(method: impl Into<String>, uri: impl Into<String>) -> Self {
        Self {
            request: HttpRequest::new(method, uri),
            query_params: None,
            cookie_params: BTreeMap::new(),
            parsed_body: None,
            uploaded_files: BTreeMap::new(),
        }
    }

    /// Wraps an existing [`HttpRequest`].
    #[must_use]
    pub fn from_request(request: HttpRequest) -> Self {
        Self {
            request,
            query_params: None,
            cookie_params: BTreeMap::new(),
            parsed_body: None,
            uploaded_files: BTreeMap::new(),
        }
    }

    /// Appends a header `(name, value)` pair.
    #[must_use]
    pub fn header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.request = self.request.header(name, value);
        self
    }

    /// Sets the raw body bytes.
    #[must_use]
    pub fn body(mut self, body: impl Into<Vec<u8>>) -> Self {
        self.request = self.request.body(body);
        self
    }

    /// Sets explicit parsed query parameters (matching `ServerRequestInterface::getQueryParams()`).
    #[must_use]
    pub fn query_params(mut self, params: Map<String, Value>) -> Self {
        self.query_params = Some(params);
        self
    }

    /// Adds a single parsed cookie parameter.
    #[must_use]
    pub fn cookie(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.cookie_params.insert(name.into(), value.into());
        self
    }

    /// Sets all parsed cookie parameters.
    #[must_use]
    pub fn cookie_params(mut self, cookies: BTreeMap<String, String>) -> Self {
        self.cookie_params = cookies;
        self
    }

    /// Sets parsed body fields (for example, pre-parsed multipart POST fields).
    #[must_use]
    pub fn parsed_body(mut self, parsed: Map<String, Value>) -> Self {
        self.parsed_body = Some(parsed);
        self
    }

    /// Adds an uploaded file entry.
    #[must_use]
    pub fn uploaded_file(mut self, name: impl Into<String>, node: UploadedFileNode) -> Self {
        self.uploaded_files.insert(name.into(), node);
        self
    }

    /// Sets the uploaded files map.
    #[must_use]
    pub fn uploaded_files(mut self, files: BTreeMap<String, UploadedFileNode>) -> Self {
        self.uploaded_files = files;
        self
    }

    /// Returns the underlying [`HttpRequest`].
    #[must_use]
    pub fn as_request(&self) -> &HttpRequest {
        &self.request
    }

    /// Returns the HTTP method.
    #[must_use]
    pub fn method(&self) -> &str {
        self.request.method()
    }

    /// Returns the request URI.
    #[must_use]
    pub fn uri(&self) -> &str {
        self.request.uri()
    }

    /// Returns `true` if a header with `name` (case-insensitive) is present.
    #[must_use]
    pub fn has_header(&self, name: &str) -> bool {
        self.request.has_header(name)
    }

    /// Returns all values for header `name` (case-insensitive).
    #[must_use]
    pub fn header_values(&self, name: &str) -> Vec<&str> {
        self.request.header_values(name)
    }

    /// Returns the raw body bytes.
    #[must_use]
    pub fn body_bytes(&self) -> &[u8] {
        self.request.body_bytes()
    }

    /// Returns explicit parsed query parameters, if supplied.
    #[must_use]
    pub fn explicit_query_params(&self) -> Option<&Map<String, Value>> {
        self.query_params.as_ref()
    }

    /// Returns parsed cookie parameters.
    #[must_use]
    pub fn cookies(&self) -> &BTreeMap<String, String> {
        &self.cookie_params
    }

    /// Returns parsed body fields, if supplied.
    #[must_use]
    pub fn explicit_parsed_body(&self) -> Option<&Map<String, Value>> {
        self.parsed_body.as_ref()
    }

    /// Returns uploaded files map.
    #[must_use]
    pub fn files(&self) -> &BTreeMap<String, UploadedFileNode> {
        &self.uploaded_files
    }
}

/// A framework-free HTTP response (analogous to PSR-7 `ResponseInterface`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HttpResponse {
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl HttpResponse {
    /// Creates a new HTTP response with the given status code.
    #[must_use]
    pub fn new(status: u16) -> Self {
        Self {
            status,
            headers: Vec::new(),
            body: Vec::new(),
        }
    }

    /// Appends a header `(name, value)` pair.
    #[must_use]
    pub fn header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.headers.push((name.into(), value.into()));
        self
    }

    /// Sets the response body bytes.
    #[must_use]
    pub fn body(mut self, body: impl Into<Vec<u8>>) -> Self {
        self.body = body.into();
        self
    }

    /// Returns the HTTP status code.
    #[must_use]
    pub fn status(&self) -> u16 {
        self.status
    }

    /// Returns all header `(name, value)` pairs.
    #[must_use]
    pub fn headers(&self) -> &[(String, String)] {
        &self.headers
    }

    /// Returns `true` if a header with `name` (case-insensitive) is present.
    #[must_use]
    pub fn has_header(&self, name: &str) -> bool {
        self.headers.iter().any(|(k, _)| k.eq_ignore_ascii_case(name))
    }

    /// Returns all values for header `name` (case-insensitive).
    #[must_use]
    pub fn header_values(&self, name: &str) -> Vec<&str> {
        self.headers
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
            .collect()
    }

    /// Returns the raw body bytes.
    #[must_use]
    pub fn body_bytes(&self) -> &[u8] {
        &self.body
    }
}

/// Parses an `application/x-www-form-urlencoded` or URI query string into a JSON object,
/// supporting PHP `parse_str` bracket notation (for example, `filter[minPrice]=50`, `ids[]=1&ids[]=2`)
/// while enforcing [`SecurityLimits::max_query_params`] and nesting depth limits.
pub fn parse_query_string(
    query: &str,
    limits: &SecurityLimits,
) -> Result<Map<String, Value>, ValidationError> {
    let mut root = Map::new();
    if query.is_empty() {
        return Ok(root);
    }

    let mut count = 0usize;
    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        count += 1;
        if count > limits.max_query_params {
            return Err(ValidationError::LimitExceeded {
                limit: "max_query_params",
                detail: format!(
                    "query parameter count exceeded limit of {}",
                    limits.max_query_params
                ),
            });
        }

        let (raw_key, raw_val) = match pair.split_once('=') {
            Some((k, v)) => (k, v),
            None => (pair, ""),
        };
        let key = percent_decode_form(raw_key);
        let val = percent_decode_form(raw_val);
        if key.is_empty() {
            continue;
        }

        let segments = parse_bracket_key(&key, limits.max_json_depth)?;
        insert_nested(&mut root, &segments, Value::String(val));
    }

    Ok(root)
}

/// Parses raw `Cookie` header values as PHP's `RequestCookieValidator` does.
#[must_use]
pub fn parse_cookie_header(header_values: &[&str]) -> BTreeMap<String, String> {
    let mut cookies = BTreeMap::new();
    if header_values.is_empty() {
        return cookies;
    }
    let joined = header_values.join("; ");
    for item in joined.split("; ") {
        if item.is_empty() {
            continue;
        }
        let (name, value) = match item.split_once('=') {
            Some((k, v)) => (k, v),
            None => (item, ""),
        };
        cookies.insert(name.to_owned(), value.to_owned());
    }
    cookies
}

fn percent_decode_form(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < bytes.len() => {
                if let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                    out.push((hi << 4) | lo);
                    i += 3;
                } else {
                    out.push(b'%');
                    i += 1;
                }
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

#[derive(Debug)]
enum KeySegment {
    Key(String),
    Append,
}

fn parse_bracket_key(key: &str, max_depth: usize) -> Result<Vec<KeySegment>, ValidationError> {
    let Some(first_open) = key.find('[') else {
        return Ok(vec![KeySegment::Key(key.to_owned())]);
    };

    let mut segments = vec![KeySegment::Key(key[..first_open].to_owned())];
    let mut rest = &key[first_open..];

    while !rest.is_empty() {
        if segments.len() >= max_depth {
            return Err(ValidationError::LimitExceeded {
                limit: "max_json_depth",
                detail: format!("query parameter nesting exceeded limit of {max_depth}"),
            });
        }
        if let Some(after_open) = rest.strip_prefix('[')
            && let Some(close_idx) = after_open.find(']')
        {
            let inner = &after_open[..close_idx];
            if inner.is_empty() {
                segments.push(KeySegment::Append);
            } else {
                segments.push(KeySegment::Key(inner.to_owned()));
            }
            rest = &after_open[close_idx + 1..];
            continue;
        }
        // Unmatched bracket: stop splitting and preserve literal remainder on root if no brackets closed.
        break;
    }

    Ok(segments)
}

fn insert_nested(root: &mut Map<String, Value>, segments: &[KeySegment], leaf: Value) {
    let Some((first, rest)) = segments.split_first() else {
        return;
    };
    let KeySegment::Key(first_key) = first else {
        return;
    };
    if rest.is_empty() {
        root.insert(first_key.clone(), leaf);
        return;
    }

    let entry = root.entry(first_key.clone()).or_insert_with(|| match &rest[0] {
        KeySegment::Append => Value::Array(Vec::new()),
        KeySegment::Key(_) => Value::Object(Map::new()),
    });
    insert_into_value(entry, rest, leaf);
}

fn insert_into_value(target: &mut Value, segments: &[KeySegment], leaf: Value) {
    let Some((first, rest)) = segments.split_first() else {
        *target = leaf;
        return;
    };

    match first {
        KeySegment::Append => {
            if !target.is_array() {
                *target = Value::Array(Vec::new());
            }
            if let Value::Array(arr) = target {
                if rest.is_empty() {
                    arr.push(leaf);
                } else {
                    let mut child = match &rest[0] {
                        KeySegment::Append => Value::Array(Vec::new()),
                        KeySegment::Key(_) => Value::Object(Map::new()),
                    };
                    insert_into_value(&mut child, rest, leaf);
                    arr.push(child);
                }
            }
        }
        KeySegment::Key(k) => {
            if !target.is_object() {
                *target = Value::Object(Map::new());
            }
            if let Value::Object(map) = target {
                if rest.is_empty() {
                    map.insert(k.clone(), leaf);
                } else {
                    let entry = map.entry(k.clone()).or_insert_with(|| match &rest[0] {
                        KeySegment::Append => Value::Array(Vec::new()),
                        KeySegment::Key(_) => Value::Object(Map::new()),
                    });
                    insert_into_value(entry, rest, leaf);
                }
            }
        }
    }
}

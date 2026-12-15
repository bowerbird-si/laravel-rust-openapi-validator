//! OpenAPI operation, response, and callback addresses.
//!
//! PHP equivalents: `League\OpenAPIValidation\PSR7\OperationAddress`,
//! `ResponseAddress`, `CallbackAddress`, and `CallbackResponseAddress`.

use std::collections::BTreeMap;
use std::fmt;

use crate::error::{SchemaError, ValidationError};

/// Identifies an OpenAPI operation by its path template and lowercase HTTP method.
///
/// PHP: `League\OpenAPIValidation\PSR7\OperationAddress`.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct OperationAddress {
    path: String,
    method: String,
}

impl OperationAddress {
    /// Creates a new operation address. The HTTP method is normalized to lowercase.
    #[must_use]
    pub fn new(path: impl Into<String>, method: impl AsRef<str>) -> Self {
        Self {
            path: path.into(),
            method: method.as_ref().to_ascii_lowercase(),
        }
    }

    /// Returns the OpenAPI path template (for example, `"/users/{id}"`).
    #[must_use]
    pub fn path(&self) -> &str {
        &self.path
    }

    /// Returns the lowercase HTTP method (for example, `"get"`).
    #[must_use]
    pub fn method(&self) -> &str {
        &self.method
    }

    /// Checks whether a concrete request path matches a path specification template.
    ///
    /// Matches PHP `OperationAddress::isPathMatchesSpec(string $specPath, string $path)`.
    /// A trailing slash in `path` is tolerated (`/?$`).
    #[must_use]
    pub fn is_path_matches_spec(spec_path: &str, path: &str) -> bool {
        let Ok(template) = compile_path_template(spec_path) else {
            return false;
        };
        template.matches_full(path)
    }

    /// Returns `true` if the path template contains at least one `{param}` placeholder.
    ///
    /// PHP: `OperationAddress::hasPlaceholders()`.
    #[must_use]
    pub fn has_placeholders(&self) -> bool {
        self.count_placeholders() > 0
    }

    /// Counts `{param}` placeholders in the path template.
    ///
    /// PHP: `OperationAddress::countPlaceholders()`.
    #[must_use]
    pub fn count_placeholders(&self) -> usize {
        let bytes = self.path.as_bytes();
        let mut count = 0usize;
        let mut i = 0usize;
        while i < bytes.len() {
            if bytes[i] == b'{' {
                if let Some(rel_end) = bytes[i + 1..].iter().position(|&b| b == b'}') {
                    if rel_end > 0 {
                        count += 1;
                    }
                    i = i + 1 + rel_end + 1;
                    continue;
                }
                break;
            }
            i += 1;
        }
        count
    }

    /// Counts how many slash-delimited segments match `comparison_path` verbatim.
    ///
    /// PHP: `OperationAddress::countExactMatchParts(string $comparisonPath)`.
    #[must_use]
    pub fn count_exact_match_parts(&self, comparison_path: &str) -> usize {
        let cmp_parts: Vec<&str> = comparison_path.trim_matches('/').split('/').collect();
        let spec_parts: Vec<&str> = self.path.trim_matches('/').split('/').collect();
        cmp_parts
            .iter()
            .zip(spec_parts.iter())
            .filter(|(a, b)| a == b)
            .count()
    }

    /// Extracts path parameter values from a concrete request URL path according to this template.
    ///
    /// PHP: `OperationAddress::parseParams(string $url)`.
    pub fn parse_params(&self, url: &str) -> Result<BTreeMap<String, String>, ValidationError> {
        // Strip query string as PHP's strtok($url, '?') does.
        let path = url.split('?').next().unwrap_or(url);
        let template = compile_path_template(&self.path).map_err(|_| ValidationError::InvalidSchema {
            message: format!("Braces in path '{}' are not balanced.", self.path),
        })?;
        template
            .extract_params(path)
            .ok_or_else(|| ValidationError::PathPatternMismatch {
                address: Box::new(self.clone()),
                path: path.to_owned(),
            })
    }
}

impl fmt::Display for OperationAddress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Request [{} {}]", self.method, self.path)
    }
}

/// Identifies a specific response status code of an OpenAPI operation.
///
/// PHP: `League\OpenAPIValidation\PSR7\ResponseAddress`.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ResponseAddress {
    operation: OperationAddress,
    response_code: u16,
}

impl ResponseAddress {
    /// Creates a new response address.
    #[must_use]
    pub fn new(path: impl Into<String>, method: impl AsRef<str>, response_code: u16) -> Self {
        Self {
            operation: OperationAddress::new(path, method),
            response_code,
        }
    }

    /// Creates a response address from an [`OperationAddress`] and HTTP status code.
    #[must_use]
    pub fn from_operation(operation: OperationAddress, response_code: u16) -> Self {
        Self {
            operation,
            response_code,
        }
    }

    /// Returns the underlying operation address.
    #[must_use]
    pub fn operation(&self) -> &OperationAddress {
        &self.operation
    }

    /// Returns the OpenAPI path template.
    #[must_use]
    pub fn path(&self) -> &str {
        self.operation.path()
    }

    /// Returns the lowercase HTTP method.
    #[must_use]
    pub fn method(&self) -> &str {
        self.operation.method()
    }

    /// Returns the HTTP response status code.
    #[must_use]
    pub fn response_code(&self) -> u16 {
        self.response_code
    }
}

impl fmt::Display for ResponseAddress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "Response [{} {} {}]",
            self.operation.method(),
            self.operation.path(),
            self.response_code
        )
    }
}

/// Identifies an OpenAPI callback operation.
///
/// PHP: `League\OpenAPIValidation\PSR7\CallbackAddress`.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct CallbackAddress {
    operation: OperationAddress,
    callback_name: String,
    callback_method: String,
}

impl CallbackAddress {
    /// Creates a new callback address.
    #[must_use]
    pub fn new(
        path: impl Into<String>,
        method: impl AsRef<str>,
        callback_name: impl Into<String>,
        callback_method: impl AsRef<str>,
    ) -> Self {
        Self {
            operation: OperationAddress::new(path, method),
            callback_name: callback_name.into(),
            callback_method: callback_method.as_ref().to_ascii_lowercase(),
        }
    }

    /// Returns the parent operation address.
    #[must_use]
    pub fn operation(&self) -> &OperationAddress {
        &self.operation
    }

    /// Returns the parent operation path template.
    #[must_use]
    pub fn path(&self) -> &str {
        self.operation.path()
    }

    /// Returns the parent operation lowercase HTTP method.
    #[must_use]
    pub fn method(&self) -> &str {
        self.operation.method()
    }

    /// Returns the callback name in the OpenAPI `callbacks` map.
    #[must_use]
    pub fn callback_name(&self) -> &str {
        &self.callback_name
    }

    /// Returns the callback lowercase HTTP method.
    #[must_use]
    pub fn callback_method(&self) -> &str {
        &self.callback_method
    }
}

impl fmt::Display for CallbackAddress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "Callback [{} {} {} {}]",
            self.operation.method(),
            self.operation.path(),
            self.callback_name,
            self.callback_method
        )
    }
}

/// Identifies a response to an OpenAPI callback operation.
///
/// PHP: `League\OpenAPIValidation\PSR7\CallbackResponseAddress`.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct CallbackResponseAddress {
    callback: CallbackAddress,
    response_code: u16,
}

impl CallbackResponseAddress {
    /// Creates a new callback response address.
    #[must_use]
    pub fn new(
        path: impl Into<String>,
        method: impl AsRef<str>,
        callback_name: impl Into<String>,
        callback_method: impl AsRef<str>,
        response_code: u16,
    ) -> Self {
        Self {
            callback: CallbackAddress::new(path, method, callback_name, callback_method),
            response_code,
        }
    }

    /// Creates a callback response address from a [`CallbackAddress`] and status code.
    #[must_use]
    pub fn from_callback(callback: CallbackAddress, response_code: u16) -> Self {
        Self {
            callback,
            response_code,
        }
    }

    /// Returns the underlying callback address.
    #[must_use]
    pub fn callback(&self) -> &CallbackAddress {
        &self.callback
    }

    /// Returns the HTTP response status code.
    #[must_use]
    pub fn response_code(&self) -> u16 {
        self.response_code
    }
}

impl fmt::Display for CallbackResponseAddress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "Callback [{} {} {} {} {}]",
            self.callback.method(),
            self.callback.path(),
            self.callback.callback_name(),
            self.callback.callback_method(),
            self.response_code
        )
    }
}

/// Unified address enum carried on validation errors.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ValidationAddress {
    /// A request operation address.
    Operation(OperationAddress),
    /// A response address.
    Response(ResponseAddress),
    /// A callback request address.
    Callback(CallbackAddress),
    /// A callback response address.
    CallbackResponse(CallbackResponseAddress),
}

impl ValidationAddress {
    /// Returns the underlying operation address.
    #[must_use]
    pub fn operation(&self) -> &OperationAddress {
        match self {
            Self::Operation(op) => op,
            Self::Response(res) => res.operation(),
            Self::Callback(cb) => cb.operation(),
            Self::CallbackResponse(cbr) => cbr.callback().operation(),
        }
    }

    /// Returns `true` if this address represents a response (regular or callback).
    #[must_use]
    pub fn is_response(&self) -> bool {
        matches!(self, Self::Response(_) | Self::CallbackResponse(_))
    }

    /// Returns the response status code if this is a response address.
    #[must_use]
    pub fn response_code(&self) -> Option<u16> {
        match self {
            Self::Response(res) => Some(res.response_code()),
            Self::CallbackResponse(cbr) => Some(cbr.response_code()),
            _ => None,
        }
    }

    /// Returns the callback address if this is a callback request or callback response address.
    #[must_use]
    pub fn callback(&self) -> Option<&CallbackAddress> {
        match self {
            Self::Callback(cb) => Some(cb),
            Self::CallbackResponse(cbr) => Some(cbr.callback()),
            _ => None,
        }
    }
}

impl fmt::Display for ValidationAddress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Operation(a) => fmt::Display::fmt(a, f),
            Self::Response(a) => fmt::Display::fmt(a, f),
            Self::Callback(a) => fmt::Display::fmt(a, f),
            Self::CallbackResponse(a) => fmt::Display::fmt(a, f),
        }
    }
}

impl From<OperationAddress> for ValidationAddress {
    fn from(value: OperationAddress) -> Self {
        Self::Operation(value)
    }
}

impl From<ResponseAddress> for ValidationAddress {
    fn from(value: ResponseAddress) -> Self {
        Self::Response(value)
    }
}

impl From<CallbackAddress> for ValidationAddress {
    fn from(value: CallbackAddress) -> Self {
        Self::Callback(value)
    }
}

impl From<CallbackResponseAddress> for ValidationAddress {
    fn from(value: CallbackResponseAddress) -> Self {
        Self::CallbackResponse(value)
    }
}

/// Linear-time compiled path template (avoids ReDoS and regex meta-character injection).
#[derive(Clone, Debug)]
pub(crate) struct PathTemplate {
    tokens: Vec<PathToken>,
}

#[derive(Clone, Debug)]
enum PathToken {
    Literal(String),
    Param(String),
}

pub(crate) fn compile_path_template(spec_path: &str) -> Result<PathTemplate, SchemaError> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut in_param = false;

    for ch in spec_path.chars() {
        match ch {
            '{' => {
                if in_param {
                    return Err(SchemaError::InvalidSchema {
                        message: format!("Braces in path '{spec_path}' are not balanced."),
                    });
                }
                if !current.is_empty() {
                    tokens.push(PathToken::Literal(std::mem::take(&mut current)));
                }
                in_param = true;
            }
            '}' => {
                if !in_param {
                    return Err(SchemaError::InvalidSchema {
                        message: format!("Braces in path '{spec_path}' are not balanced."),
                    });
                }
                tokens.push(PathToken::Param(std::mem::take(&mut current)));
                in_param = false;
            }
            _ => current.push(ch),
        }
    }

    if in_param {
        return Err(SchemaError::InvalidSchema {
            message: format!("Braces in path '{spec_path}' are not balanced."),
        });
    }

    if !current.is_empty() {
        tokens.push(PathToken::Literal(current));
    }

    Ok(PathTemplate { tokens })
}

impl PathTemplate {
    /// Checks whether `path` ends with this template (allowing an optional trailing `/`),
    /// matching PHP `PathFinder::searchForCandidates`.
    pub(crate) fn matches_suffix(&self, path: &str) -> bool {
        let candidates = if let Some(stripped) = path.strip_suffix('/') {
            [path, stripped]
        } else {
            [path, path]
        };

        for candidate in candidates {
            for (idx, _) in candidate.char_indices() {
                if self.match_exact(&candidate[idx..]).is_some() {
                    return true;
                }
            }
            if candidate.is_empty() && self.match_exact("").is_some() {
                return true;
            }
        }
        false
    }

    /// Checks whether `path` matches from start to end (with optional trailing `/`),
    /// matching PHP `OperationAddress::isPathMatchesSpec`.
    pub(crate) fn matches_full(&self, path: &str) -> bool {
        if self.match_exact(path).is_some() {
            return true;
        }
        if let Some(stripped) = path.strip_suffix('/') {
            return self.match_exact(stripped).is_some();
        }
        false
    }

    /// Extracts parameters by finding the first substring match of this template inside `path`,
    /// matching PHP `OperationAddress::parseParams` (which uses unanchored `#pattern#` so server
    /// base-path prefixes before the spec path still extract parameters cleanly).
    pub(crate) fn extract_params(&self, path: &str) -> Option<BTreeMap<String, String>> {
        // Try matching starting at each boundary, preferring full match / earliest match.
        for (idx, _) in path.char_indices() {
            if let Some(params) = self.match_prefix_at(&path[idx..]) {
                return Some(params);
            }
        }
        if path.is_empty() {
            return self.match_prefix_at("");
        }
        None
    }

    fn match_exact(&self, input: &str) -> Option<BTreeMap<String, String>> {
        let (rest, params) = self.match_tokens(&self.tokens, input)?;
        if rest.is_empty() { Some(params) } else { None }
    }

    fn match_prefix_at(&self, input: &str) -> Option<BTreeMap<String, String>> {
        let (_rest, params) = self.match_tokens(&self.tokens, input)?;
        Some(params)
    }

    fn match_tokens<'a>(
        &self,
        tokens: &[PathToken],
        input: &'a str,
    ) -> Option<(&'a str, BTreeMap<String, String>)> {
        let mut params = BTreeMap::new();
        let rest = match_tokens_rec(tokens, input, &mut params)?;
        Some((rest, params))
    }
}

fn match_tokens_rec<'a>(
    tokens: &[PathToken],
    input: &'a str,
    params: &mut BTreeMap<String, String>,
) -> Option<&'a str> {
    let Some((first, rest_tokens)) = tokens.split_first() else {
        return Some(input);
    };
    match first {
        PathToken::Literal(lit) => {
            let after = input.strip_prefix(lit.as_str())?;
            match_tokens_rec(rest_tokens, after, params)
        }
        PathToken::Param(name) => {
            // Parameter matches `[^/]+` (greedy, linear within a single path segment).
            let seg_end = input.find('/').unwrap_or(input.len());
            if seg_end == 0 {
                return None;
            }
            // Collect char boundaries from longest to shortest (greedy like `[^/]+`).
            let segment = &input[..seg_end];
            let mut boundaries: Vec<usize> = segment.char_indices().skip(1).map(|(i, _)| i).collect();
            boundaries.push(seg_end);
            for end in boundaries.into_iter().rev() {
                let candidate_val = &input[..end];
                let mut trial = params.clone();
                trial.insert(name.clone(), candidate_val.to_owned());
                if let Some(remaining) = match_tokens_rec(rest_tokens, &input[end..], &mut trial) {
                    *params = trial;
                    return Some(remaining);
                }
            }
            None
        }
    }
}

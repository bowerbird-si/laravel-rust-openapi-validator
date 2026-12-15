//! Runs all 137 PHP-generated conformance fixtures against `laravel-rust-openapi-validator-core`.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use laravel_rust_openapi_validator_core::{
    CallbackAddress, FormatRegistry, HttpRequest, HttpResponse, HttpServerRequest, MemorySpecCache,
    OpenApiSpec, OperationAddress, PathFinder, SchemaError, SchemaValidator, SpecCache, UploadedFileInfo,
    UploadedFileNode, ValidationAddress, ValidationError, ValidationStrategy, ValidatorBuilder,
};
use serde_json::{Map, Value};
use tempfile::TempDir;

fn fixture_dir() -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../conformance/fixtures")
}

fn load_fixture_group(filename: &str) -> Value {
    let path = fixture_dir().join(filename);
    let raw = fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("failed to read fixture {}: {e}", path.display()));
    serde_json::from_str(&raw).unwrap_or_else(|e| panic!("failed to parse fixture {}: {e}", path.display()))
}

fn build_validator_builder(spec: &Value) -> (ValidatorBuilder, Option<TempDir>) {
    let mut builder = ValidatorBuilder::new();
    let mut temp_dir = None;

    if let Some(yaml) = spec.get("yaml").and_then(Value::as_str) {
        builder = builder.from_yaml(yaml);
    } else if let Some(json) = spec.get("json") {
        let json_str = match json {
            Value::String(s) => s.clone(),
            other => serde_json::to_string(other).unwrap(),
        };
        builder = builder.from_json(json_str);
    } else if let (Some(files), Some(entry)) = (
        spec.get("files").and_then(Value::as_object),
        spec.get("entry").and_then(Value::as_str),
    ) {
        let dir = TempDir::new().unwrap();
        for (rel, content) in files {
            let full = dir.path().join(rel);
            if let Some(parent) = full.parent() {
                fs::create_dir_all(parent).unwrap();
            }
            let text = match content {
                Value::String(s) => s.clone(),
                other => serde_json::to_string_pretty(other).unwrap(),
            };
            fs::write(&full, text).unwrap();
        }
        let entry_path = dir.path().join(entry);
        let fmt = spec.get("format").and_then(Value::as_str).unwrap_or("yaml");
        if fmt == "json" {
            builder = builder.from_json_file(&entry_path);
        } else {
            builder = builder.from_yaml_file(&entry_path);
        }
        temp_dir = Some(dir);
    } else {
        panic!("unsupported spec config: {spec}");
    }

    (builder, temp_dir)
}

fn apply_headers_req(mut req: HttpRequest, headers: Option<&Map<String, Value>>) -> HttpRequest {
    if let Some(hdrs) = headers {
        for (k, v) in hdrs {
            match v {
                Value::String(s) => req = req.header(k.clone(), s.clone()),
                Value::Array(arr) => {
                    for item in arr {
                        if let Some(s) = item.as_str() {
                            req = req.header(k.clone(), s.to_owned());
                        }
                    }
                }
                _ => {}
            }
        }
    }
    req
}

fn build_request(data: &Value) -> HttpRequest {
    let method = data.get("method").and_then(Value::as_str).unwrap_or("GET");
    let uri = data.get("uri").and_then(Value::as_str).unwrap_or("/");
    let mut req = HttpRequest::new(method, uri);
    req = apply_headers_req(req, data.get("headers").and_then(Value::as_object));
    if let Some(body) = data.get("body").and_then(Value::as_str) {
        req = req.body(body.as_bytes().to_vec());
    }
    req
}

fn build_uploaded_files(tree: &Map<String, Value>) -> BTreeMap<String, UploadedFileNode> {
    let mut out = BTreeMap::new();
    for (k, v) in tree {
        if let Some(obj) = v.as_object() {
            if let Some(content) = obj.get("content").and_then(Value::as_str) {
                let mut info = UploadedFileInfo::new(content.len());
                if let Some(f) = obj.get("filename").and_then(Value::as_str) {
                    info = info.with_filename(f);
                }
                if let Some(m) = obj.get("media_type").and_then(Value::as_str) {
                    info = info.with_media_type(m);
                }
                out.insert(k.clone(), UploadedFileNode::File(info));
            } else {
                out.insert(k.clone(), UploadedFileNode::Map(build_uploaded_files(obj)));
            }
        }
    }
    out
}

fn build_server_request(data: &Value) -> HttpServerRequest {
    let mut req = HttpServerRequest::from_request(build_request(data));
    if let Some(qp) = data.get("query_params").and_then(Value::as_object) {
        req = req.query_params(qp.clone());
    }
    if let Some(cp) = data.get("cookie_params").and_then(Value::as_object) {
        let mut cookies = BTreeMap::new();
        for (k, v) in cp {
            if let Some(s) = v.as_str() {
                cookies.insert(k.clone(), s.to_owned());
            }
        }
        req = req.cookie_params(cookies);
    }
    if let Some(pb) = data.get("parsed_body").and_then(Value::as_object) {
        req = req.parsed_body(pb.clone());
    }
    if let Some(files) = data.get("uploaded_files").and_then(Value::as_object) {
        req = req.uploaded_files(build_uploaded_files(files));
    }
    req
}

fn build_response(data: &Value) -> HttpResponse {
    let status = data.get("status").and_then(Value::as_u64).unwrap_or(200) as u16;
    let mut res = HttpResponse::new(status);
    if let Some(hdrs) = data.get("headers").and_then(Value::as_object) {
        for (k, v) in hdrs {
            if let Some(s) = v.as_str() {
                res = res.header(k.clone(), s.to_owned());
            }
        }
    }
    if let Some(body) = data.get("body").and_then(Value::as_str) {
        res = res.body(body.as_bytes().to_vec());
    }
    res
}

struct CountingCache {
    inner: MemorySpecCache,
    hits: AtomicUsize,
    misses: AtomicUsize,
    puts: AtomicUsize,
}

impl CountingCache {
    fn new() -> Self {
        Self {
            inner: MemorySpecCache::new(),
            hits: AtomicUsize::new(0),
            misses: AtomicUsize::new(0),
            puts: AtomicUsize::new(0),
        }
    }
}

impl SpecCache for CountingCache {
    fn get(&self, key: &str) -> Option<OpenApiSpec> {
        match self.inner.get(key) {
            Some(spec) => {
                self.hits.fetch_add(1, Ordering::SeqCst);
                Some(spec)
            }
            None => {
                self.misses.fetch_add(1, Ordering::SeqCst);
                None
            }
        }
    }

    fn put(&self, key: &str, spec: OpenApiSpec, ttl: Option<Duration>) {
        self.puts.fetch_add(1, Ordering::SeqCst);
        self.inner.put(key, spec, ttl);
    }
}

fn assert_address_matches(case_id: &str, err: &ValidationError, expected_addr: &Value) {
    if let Some(exp_path) = expected_addr.get("path").and_then(Value::as_str) {
        match err {
            ValidationError::NoPath { path } => assert_eq!(path, exp_path, "[{case_id}] NoPath path"),
            ValidationError::NoOperation { path, method } => {
                assert_eq!(path, exp_path, "[{case_id}] NoOperation path");
                if let Some(exp_method) = expected_addr.get("method").and_then(Value::as_str) {
                    assert_eq!(method, exp_method, "[{case_id}] NoOperation method");
                }
            }
            ValidationError::NoResponseCode {
                path,
                method,
                response_code,
            } => {
                assert_eq!(path, exp_path, "[{case_id}] NoResponseCode path");
                if let Some(exp_method) = expected_addr.get("method").and_then(Value::as_str) {
                    assert_eq!(method, exp_method, "[{case_id}] NoResponseCode method");
                }
                if let Some(exp_code) = expected_addr.get("response_code").and_then(Value::as_u64) {
                    assert_eq!(
                        *response_code as u64, exp_code,
                        "[{case_id}] NoResponseCode status"
                    );
                }
            }
            ValidationError::NoCallback { path, method, .. } => {
                assert_eq!(path, exp_path, "[{case_id}] NoCallback path");
                if let Some(exp_method) = expected_addr.get("method").and_then(Value::as_str) {
                    assert_eq!(method, exp_method, "[{case_id}] NoCallback method");
                }
            }
            _ => {
                let addr = err.address().unwrap_or_else(|| {
                    panic!("[{case_id}] expected address '{exp_path}', got error without address: {err:?}")
                });
                let op = addr.operation();
                assert_eq!(op.path(), exp_path, "[{case_id}] address path");
                if let Some(exp_method) = expected_addr.get("method").and_then(Value::as_str) {
                    assert_eq!(op.method(), exp_method, "[{case_id}] address method");
                }
                if let Some(exp_code) = expected_addr.get("response_code").and_then(Value::as_u64) {
                    match addr {
                        ValidationAddress::Response(r) => {
                            assert_eq!(r.response_code() as u64, exp_code, "[{case_id}] response code");
                        }
                        ValidationAddress::CallbackResponse(cr) => {
                            assert_eq!(
                                cr.response_code() as u64,
                                exp_code,
                                "[{case_id}] cb response code"
                            );
                        }
                        other => panic!("[{case_id}] expected response address, got {other:?}"),
                    }
                }
            }
        }
    }
}

fn assert_error_matches(case_id: &str, err: &ValidationError, expected_err: &Value) {
    let exp_class = expected_err.get("class").and_then(Value::as_str).unwrap();
    assert_eq!(
        err.php_class_name(),
        exp_class,
        "[{case_id}] error class mismatch: got {:?} ({err}), expected {exp_class}",
        err.php_class_name()
    );

    if let Some(exp_addr) = expected_err.get("address") {
        assert_address_matches(case_id, err, exp_addr);
    }

    if let Some(exp_matched) = expected_err.get("matched_addrs").and_then(Value::as_array) {
        let ValidationError::MultipleOperationsMismatch { matched } = err else {
            panic!("[{case_id}] expected MultipleOperationsMismatch, got {err:?}");
        };
        let actual_pairs: Vec<(String, String)> = matched
            .iter()
            .map(|a| (a.path().to_owned(), a.method().to_owned()))
            .collect();
        let expected_pairs: Vec<(String, String)> = exp_matched
            .iter()
            .map(|m| {
                (
                    m["path"].as_str().unwrap().to_owned(),
                    m["method"].as_str().unwrap().to_owned(),
                )
            })
            .collect();
        assert_eq!(
            actual_pairs, expected_pairs,
            "[{case_id}] MultipleOperationsMismatch candidates"
        );
    }

    // Check wrapped middleware inner error class if present.
    if let Some(inner_cause) = expected_err.get("cause")
        && let Some(inner_class) = inner_cause.get("class").and_then(Value::as_str)
    {
        match err {
            ValidationError::InvalidServerRequestMessage { source }
            | ValidationError::InvalidRequestMessage { source }
            | ValidationError::InvalidResponseMessage { source } => {
                assert_eq!(
                    source.php_class_name(),
                    inner_class,
                    "[{case_id}] wrapped middleware inner class mismatch"
                );
            }
            _ => {}
        }
    }

    // Walk to deepest cause recorded by PHP and assert schema error class, keyword, format,
    // composition counts, and breadcrumb.
    let mut cur = expected_err;
    while let Some(cause) = cur.get("cause") {
        cur = cause;
    }

    let deepest_class = cur.get("class").and_then(Value::as_str).unwrap_or("");
    let is_schema_class = matches!(
        deepest_class,
        "KeywordMismatch"
            | "TypeMismatch"
            | "FormatMismatch"
            | "ContentTypeMismatch"
            | "NotEnoughValidSchemas"
            | "TooManyValidSchemas"
    );

    if is_schema_class {
        let actual_se = err
            .schema_error()
            .unwrap_or_else(|| panic!("[{case_id}] expected schema error '{deepest_class}', got {err:?}"));
        assert_eq!(
            actual_se.php_class_name(),
            deepest_class,
            "[{case_id}] schema error class mismatch"
        );
        if let Some(exp_kw) = cur.get("keyword").and_then(Value::as_str) {
            assert_eq!(
                actual_se.keyword(),
                Some(exp_kw),
                "[{case_id}] schema keyword mismatch"
            );
        }
        if let Some(exp_fmt) = cur.get("format").and_then(Value::as_str) {
            match actual_se {
                SchemaError::FormatMismatch { format, .. } => {
                    assert_eq!(format, exp_fmt, "[{case_id}] format mismatch");
                }
                other => panic!("[{case_id}] expected FormatMismatch('{exp_fmt}'), got {other:?}"),
            }
        }
        if let Some(exp_inner) = cur.get("inner_count").and_then(Value::as_u64) {
            match actual_se {
                SchemaError::NotEnoughValidSchemas { inner, .. } => {
                    assert_eq!(inner.len() as u64, exp_inner, "[{case_id}] inner_count mismatch");
                }
                other => panic!("[{case_id}] expected NotEnoughValidSchemas, got {other:?}"),
            }
        }
        if let Some(exp_valid) = cur.get("valid_count").and_then(Value::as_u64) {
            match actual_se {
                SchemaError::TooManyValidSchemas { matched_count, .. } => {
                    assert_eq!(
                        *matched_count as u64, exp_valid,
                        "[{case_id}] valid_count mismatch"
                    );
                }
                other => panic!("[{case_id}] expected TooManyValidSchemas, got {other:?}"),
            }
        }
        if let Some(exp_bc) = cur.get("breadcrumb").and_then(Value::as_array) {
            let expected_segments: Vec<String> = exp_bc
                .iter()
                .map(|v| match v {
                    Value::String(s) => s.clone(),
                    other => other.to_string(),
                })
                .collect();
            let actual_segments: Vec<String> = actual_se
                .breadcrumb()
                .map(|b| b.segments().iter().map(ToString::to_string).collect())
                .unwrap_or_default();
            assert_eq!(
                actual_segments, expected_segments,
                "[{case_id}] breadcrumb mismatch"
            );
        }
    }
}

fn run_group(filename: &str) {
    let group = load_fixture_group(filename);
    let cases = group.get("cases").and_then(Value::as_array).unwrap();
    assert!(!cases.is_empty(), "fixture group {filename} has no cases");

    for case in cases {
        let id = case.get("id").and_then(Value::as_str).unwrap();
        let kind = case.get("kind").and_then(Value::as_str).unwrap();
        let input = case.get("input").unwrap();
        let expected = case.get("expected").unwrap();
        let exp_valid = expected.get("valid").and_then(Value::as_bool).unwrap();

        match kind {
            "server_request" => {
                let (builder, _tmp) = build_validator_builder(input.get("spec").unwrap());
                let res = builder
                    .build_server_request_validator()
                    .and_then(|v| v.validate(&build_server_request(input.get("request").unwrap())));
                if exp_valid {
                    let matched = res.unwrap_or_else(|e| panic!("[{id}] expected valid, got {e:?}"));
                    let exp_op = expected.get("matched_operation").unwrap();
                    assert_eq!(
                        matched.path(),
                        exp_op.get("path").unwrap().as_str().unwrap(),
                        "[{id}] path"
                    );
                    assert_eq!(
                        matched.method(),
                        exp_op.get("method").unwrap().as_str().unwrap(),
                        "[{id}] method"
                    );
                } else {
                    let err = res.expect_err(&format!("[{id}] expected failure"));
                    assert_error_matches(id, &err, expected.get("error").unwrap());
                }
            }
            "request" => {
                let (builder, _tmp) = build_validator_builder(input.get("spec").unwrap());
                let res = builder
                    .build_request_validator()
                    .and_then(|v| v.validate(&build_request(input.get("request").unwrap())));
                if exp_valid {
                    let matched = res.unwrap_or_else(|e| panic!("[{id}] expected valid, got {e:?}"));
                    let exp_op = expected.get("matched_operation").unwrap();
                    assert_eq!(
                        matched.path(),
                        exp_op.get("path").unwrap().as_str().unwrap(),
                        "[{id}] path"
                    );
                    assert_eq!(
                        matched.method(),
                        exp_op.get("method").unwrap().as_str().unwrap(),
                        "[{id}] method"
                    );
                } else {
                    let err = res.expect_err(&format!("[{id}] expected failure"));
                    assert_error_matches(id, &err, expected.get("error").unwrap());
                }
            }
            "routed_server_request" => {
                let (builder, _tmp) = build_validator_builder(input.get("spec").unwrap());
                let addr_in = input.get("address").unwrap();
                let addr = OperationAddress::new(
                    addr_in.get("path").unwrap().as_str().unwrap(),
                    addr_in.get("method").unwrap().as_str().unwrap(),
                );
                let res = builder
                    .build_routed_request_validator()
                    .and_then(|v| v.validate(&addr, &build_server_request(input.get("request").unwrap())));
                if exp_valid {
                    res.unwrap_or_else(|e| panic!("[{id}] expected valid, got {e:?}"));
                } else {
                    let err = res.expect_err(&format!("[{id}] expected failure"));
                    assert_error_matches(id, &err, expected.get("error").unwrap());
                }
            }
            "response" => {
                let (builder, _tmp) = build_validator_builder(input.get("spec").unwrap());
                let addr_in = input.get("address").unwrap();
                let addr = OperationAddress::new(
                    addr_in.get("path").unwrap().as_str().unwrap(),
                    addr_in.get("method").unwrap().as_str().unwrap(),
                );
                let res = builder
                    .build_response_validator()
                    .and_then(|v| v.validate(&addr, &build_response(input.get("response").unwrap())));
                if exp_valid {
                    res.unwrap_or_else(|e| panic!("[{id}] expected valid, got {e:?}"));
                } else {
                    let err = res.expect_err(&format!("[{id}] expected failure"));
                    assert_error_matches(id, &err, expected.get("error").unwrap());
                }
            }
            "callback_request" => {
                let (builder, _tmp) = build_validator_builder(input.get("spec").unwrap());
                let addr_in = input.get("address").unwrap();
                let addr = CallbackAddress::new(
                    addr_in.get("path").unwrap().as_str().unwrap(),
                    addr_in.get("method").unwrap().as_str().unwrap(),
                    addr_in.get("callback_name").unwrap().as_str().unwrap(),
                    addr_in.get("callback_method").unwrap().as_str().unwrap(),
                );
                let res = builder
                    .build_callback_request_validator()
                    .and_then(|v| v.validate(&addr, &build_request(input.get("request").unwrap())));
                if exp_valid {
                    res.unwrap_or_else(|e| panic!("[{id}] expected valid, got {e:?}"));
                } else {
                    let err = res.expect_err(&format!("[{id}] expected failure"));
                    assert_error_matches(id, &err, expected.get("error").unwrap());
                }
            }
            "callback_response" => {
                let (builder, _tmp) = build_validator_builder(input.get("spec").unwrap());
                let addr_in = input.get("address").unwrap();
                let addr = CallbackAddress::new(
                    addr_in.get("path").unwrap().as_str().unwrap(),
                    addr_in.get("method").unwrap().as_str().unwrap(),
                    addr_in.get("callback_name").unwrap().as_str().unwrap(),
                    addr_in.get("callback_method").unwrap().as_str().unwrap(),
                );
                let res = builder
                    .build_callback_response_validator()
                    .and_then(|v| v.validate(&addr, &build_response(input.get("response").unwrap())));
                if exp_valid {
                    res.unwrap_or_else(|e| panic!("[{id}] expected valid, got {e:?}"));
                } else {
                    let err = res.expect_err(&format!("[{id}] expected failure"));
                    assert_error_matches(id, &err, expected.get("error").unwrap());
                }
            }
            "middleware" => {
                let (builder, _tmp) = build_validator_builder(input.get("spec").unwrap());
                let mw = builder.build_middleware().unwrap();
                let req = build_server_request(input.get("request").unwrap());
                let resp = build_response(input.get("response").unwrap());
                let res = mw.process(&req, |_| resp.clone());
                if exp_valid {
                    let out = res.unwrap_or_else(|e| panic!("[{id}] expected valid, got {e:?}"));
                    let exp_status = expected["result"]["status"].as_u64().unwrap() as u16;
                    assert_eq!(out.status(), exp_status, "[{id}] status");
                } else {
                    let err = res.expect_err(&format!("[{id}] expected failure"));
                    assert_error_matches(id, &err, expected.get("error").unwrap());
                }
            }
            "path_finder" => {
                let (builder, _tmp) = build_validator_builder(input.get("spec").unwrap());
                let validator = builder.build_server_request_validator().unwrap();
                let finder = PathFinder::new(
                    validator.spec(),
                    input.get("uri").unwrap().as_str().unwrap(),
                    input.get("method").unwrap().as_str().unwrap(),
                );
                let matches = finder.search().unwrap();
                let exp_matches = expected["result"]["matches"].as_array().unwrap();
                let actual: Vec<(String, String)> = matches
                    .iter()
                    .map(|a| (a.path().to_owned(), a.method().to_owned()))
                    .collect();
                let expected_pairs: Vec<(String, String)> = exp_matches
                    .iter()
                    .map(|m| {
                        (
                            m["path"].as_str().unwrap().to_owned(),
                            m["method"].as_str().unwrap().to_owned(),
                        )
                    })
                    .collect();
                assert_eq!(actual, expected_pairs, "[{id}] path_finder matches");
            }
            "parse_params" => {
                let addr = OperationAddress::new(
                    input["spec_path"].as_str().unwrap(),
                    input.get("method").and_then(Value::as_str).unwrap_or("get"),
                );
                let res = addr.parse_params(input["url"].as_str().unwrap());
                if exp_valid {
                    let actual = res.unwrap_or_else(|e| panic!("[{id}] expected valid, got {e:?}"));
                    let exp_obj = expected["result"]["params"].as_object().unwrap();
                    let exp_map: BTreeMap<String, String> = exp_obj
                        .iter()
                        .map(|(k, v)| (k.clone(), v.as_str().unwrap().to_owned()))
                        .collect();
                    assert_eq!(actual, exp_map, "[{id}] parsed params");
                } else {
                    let err = res.expect_err(&format!("[{id}] expected failure"));
                    assert_error_matches(id, &err, expected.get("error").unwrap());
                }
            }
            "cache" => {
                let (mut builder, _tmp) = build_validator_builder(input.get("spec").unwrap());
                let cache = Arc::new(CountingCache::new());
                let ttl = input.get("ttl").and_then(Value::as_u64).map(Duration::from_secs);
                builder = builder.with_cache(cache.clone(), ttl);
                if let Some(key) = input.get("cache_key").and_then(Value::as_str) {
                    builder = builder.override_cache_key(key);
                }
                let v1 = builder.build_server_request_validator().unwrap();
                let v2 = builder.build_server_request_validator().unwrap();
                let matched = v2
                    .validate(&build_server_request(input.get("request").unwrap()))
                    .unwrap();
                assert_eq!(
                    cache.inner.len(),
                    expected["result"]["cached_items"].as_u64().unwrap() as usize
                );
                assert_eq!(
                    cache.misses.load(Ordering::SeqCst),
                    1,
                    "[{id}] expected 1 cache miss"
                );
                assert_eq!(
                    cache.puts.load(Ordering::SeqCst),
                    1,
                    "[{id}] expected 1 cache put"
                );
                assert_eq!(
                    cache.hits.load(Ordering::SeqCst),
                    1,
                    "[{id}] expected 1 cache hit on second build"
                );
                assert_eq!(v1.spec().path_templates(), v2.spec().path_templates());
                assert_eq!(
                    matched.path(),
                    expected["matched_operation"]["path"].as_str().unwrap()
                );
            }
            "schema" => {
                let strategy = match input.get("strategy").and_then(Value::as_str) {
                    Some("request") => ValidationStrategy::Request,
                    _ => ValidationStrategy::Response,
                };
                let mut formats = FormatRegistry::with_defaults();
                if let Some(customs) = input.get("custom_formats").and_then(Value::as_array) {
                    for cf in customs {
                        let ty = cf["type"].as_str().unwrap().to_owned();
                        let fmt = cf["format"].as_str().unwrap().to_owned();
                        let prefix = cf["prefix"].as_str().unwrap().to_owned();
                        formats.register_format(ty, fmt, move |v| {
                            v.as_str().is_some_and(|s| s.starts_with(&prefix))
                        });
                    }
                }
                let validator = SchemaValidator::new(strategy).with_formats(formats);
                let res = validator
                    .validate(input.get("data").unwrap(), input.get("schema").unwrap())
                    .map_err(ValidationError::from);
                if exp_valid {
                    res.unwrap_or_else(|e| panic!("[{id}] expected valid, got {e:?}"));
                } else {
                    let err = res.expect_err(&format!("[{id}] expected failure"));
                    assert_error_matches(id, &err, expected.get("error").unwrap());
                }
            }
            other => panic!("unknown fixture kind: {other}"),
        }
    }
}

#[test]
fn schema_loading_and_paths_match_php_fixtures() {
    run_group("schema-loading-and-paths.json");
}

#[test]
fn parameters_match_php_fixtures() {
    run_group("parameters.json");
}

#[test]
fn security_matches_php_fixtures() {
    run_group("security.json");
}

#[test]
fn bodies_and_responses_match_php_fixtures() {
    run_group("bodies-and-responses.json");
}

#[test]
fn schema_keywords_match_php_fixtures() {
    run_group("schema-keywords.json");
}

#[test]
fn schema_formats_match_php_fixtures() {
    run_group("schema-formats.json");
}

#[test]
fn discriminator_keyword_is_noop_matching_upstream() {
    let schema = serde_json::json!({
        "type": "object",
        "properties": {
            "kind": { "type": "string" }
        },
        "discriminator": {
            "propertyName": "kind",
            "mapping": {
                "cat": "#/components/schemas/Cat"
            }
        }
    });
    let validator = SchemaValidator::new(ValidationStrategy::Response);
    validator
        .validate(&serde_json::json!({ "kind": "unknown" }), &schema)
        .unwrap();
}

#[test]
fn validator_builder_from_spec_factory_and_request_no_path_parity() {
    let calls = Arc::new(AtomicUsize::new(0));
    let calls_clone = Arc::clone(&calls);
    let cache = Arc::new(CountingCache::new());

    let yaml = r#"
openapi: 3.0.2
info:
  title: Factory API
  version: 1.0.0
paths:
  /books/{id}:
    get:
      parameters:
        - name: id
          in: path
          required: true
          schema:
            type: integer
      responses:
        '200':
          description: OK
"#;

    let builder = ValidatorBuilder::new()
        .from_spec_factory(move || {
            calls_clone.fetch_add(1, Ordering::SeqCst);
            OpenApiSpec::from_yaml_str(yaml)
        })
        .with_cache(cache.clone(), Some(Duration::from_secs(60)))
        .override_cache_key("factory-v1");

    let v1 = builder.build_request_validator().unwrap();
    let v2 = builder.build_request_validator().unwrap();
    assert_eq!(
        calls.load(Ordering::SeqCst),
        1,
        "factory must run once and then hit cache"
    );
    assert_eq!(cache.hits.load(Ordering::SeqCst), 1);

    // Valid GET /books/42 matches.
    let op = v1.validate(&HttpRequest::new("GET", "/books/42")).unwrap();
    assert_eq!(op.path(), "/books/{id}");

    // Wrong method on concrete templated URL matches upstream PHP RequestValidator -> NoPath.
    let err = v2.validate(&HttpRequest::new("POST", "/books/42")).unwrap_err();
    assert_eq!(err.php_class_name(), "NoPath");
}

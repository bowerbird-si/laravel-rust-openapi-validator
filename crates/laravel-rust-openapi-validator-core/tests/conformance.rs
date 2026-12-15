//! Runs all 137 PHP-generated conformance fixtures against `laravel-rust-openapi-validator-core`.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use laravel_rust_openapi_validator_core::{
    CallbackAddress, FormatRegistry, HttpRequest, HttpResponse, HttpServerRequest, MemorySpecCache,
    OperationAddress, PathFinder, SchemaValidator, UploadedFileInfo, UploadedFileNode, ValidationError,
    ValidationStrategy, ValidatorBuilder,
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

fn assert_error_matches(case_id: &str, err: &ValidationError, expected_err: &Value) {
    let exp_class = expected_err.get("class").and_then(Value::as_str).unwrap();
    assert_eq!(
        err.php_class_name(),
        exp_class,
        "[{case_id}] error class mismatch: got {:?} ({err}), expected {exp_class}",
        err.php_class_name()
    );

    // Check deepest schema error cause if PHP recorded one.
    let mut cur = expected_err;
    while let Some(cause) = cur.get("cause") {
        cur = cause;
    }
    if let Some(exp_kw) = cur.get("keyword").and_then(Value::as_str) {
        let actual_se = err.schema_error().unwrap_or_else(|| {
            panic!("[{case_id}] expected schema error with keyword '{exp_kw}', got {err:?}")
        });
        assert_eq!(
            actual_se.keyword(),
            Some(exp_kw),
            "[{case_id}] schema keyword mismatch"
        );
        if let Some(exp_schema_class) = cur.get("class").and_then(Value::as_str) {
            assert_eq!(
                actual_se.php_class_name(),
                exp_schema_class,
                "[{case_id}] schema error class mismatch"
            );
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
    } else if cur.get("class").and_then(Value::as_str) == Some("ContentTypeMismatch") {
        let actual_se = err.schema_error().unwrap();
        assert_eq!(actual_se.php_class_name(), "ContentTypeMismatch");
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
                let cache = Arc::new(MemorySpecCache::new());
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
                    cache.len(),
                    expected["result"]["cached_items"].as_u64().unwrap() as usize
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

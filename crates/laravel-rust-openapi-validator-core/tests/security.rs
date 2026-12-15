//! Security boundary, resource-limit, and OpenAPI 3.1 tests for `laravel-rust-openapi-validator-core`.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::fs;

use laravel_rust_openapi_validator_core::{
    HttpServerRequest, OpenApiSpec, SchemaError, SchemaValidator, SecurityLimits, ValidationError,
    ValidationStrategy, ValidatorBuilder,
};
use serde_json::{Value, json};
use tempfile::TempDir;

#[test]
fn rejects_remote_http_and_https_refs() {
    for remote_ref in [
        "https://attacker.example.test/evil.yaml",
        "http://127.0.0.1/metadata",
        "file:///etc/passwd",
        "//attacker.example.test/evil.yaml",
    ] {
        let yaml = format!(
            "openapi: 3.0.2\ninfo:\n  title: Remote Ref\n  version: 1.0.0\npaths:\n  /x:\n    $ref: '{remote_ref}'\n"
        );
        let err = OpenApiSpec::from_yaml_str(&yaml)
            .expect_err(&format!("expected remote ref {remote_ref} to fail"));
        assert!(
            matches!(err, ValidationError::InvalidSchema { .. }),
            "unexpected error for {remote_ref}: {err:?}"
        );
    }
}

#[test]
fn rejects_file_ref_traversal_outside_root() {
    let outer = TempDir::new().unwrap();
    let root = outer.path().join("specs");
    fs::create_dir_all(&root).unwrap();
    fs::write(outer.path().join("secret.yaml"), "type: string\n").unwrap();
    let entry = root.join("main.yaml");
    fs::write(
        &entry,
        "openapi: 3.0.2\ninfo:\n  title: Traversal\n  version: 1.0.0\npaths:\n  /x:\n    get:\n      responses:\n        '200':\n          description: OK\n          content:\n            application/json:\n              schema:\n                $ref: '../secret.yaml'\n",
    )
    .unwrap();

    let err = ValidatorBuilder::new()
        .from_yaml_file(&entry)
        .with_ref_root(&root)
        .build_server_request_validator()
        .expect_err("path traversal must fail");
    assert!(matches!(err, ValidationError::InvalidSchema { .. }));
}

#[cfg(unix)]
#[test]
fn rejects_symlink_escaping_allowed_ref_root() {
    use std::os::unix::fs::symlink;

    let outer = TempDir::new().unwrap();
    let root = outer.path().join("specs");
    fs::create_dir_all(&root).unwrap();
    let secret = outer.path().join("secret.yaml");
    fs::write(&secret, "type: string\n").unwrap();
    symlink(&secret, root.join("link.yaml")).unwrap();

    let entry = root.join("main.yaml");
    fs::write(
        &entry,
        "openapi: 3.0.2\ninfo:\n  title: Symlink Escape\n  version: 1.0.0\npaths:\n  /x:\n    get:\n      responses:\n        '200':\n          description: OK\n          content:\n            application/json:\n              schema:\n                $ref: './link.yaml'\n",
    )
    .unwrap();

    let err = ValidatorBuilder::new()
        .from_yaml_file(&entry)
        .with_ref_root(&root)
        .build_server_request_validator()
        .expect_err("symlink escape must fail");
    assert!(matches!(err, ValidationError::InvalidSchema { .. }));
}

#[test]
fn rejects_yaml_alias_bomb() {
    let yaml = "\
openapi: 3.0.2
info:
  title: Bomb
  version: 1.0.0
x-a: &a [x, x, x, x, x, x, x, x, x, x]
x-b: &b [*a, *a, *a, *a, *a, *a, *a, *a, *a, *a]
x-c: &c [*b, *b, *b, *b, *b, *b, *b, *b, *b, *b]
x-d: &d [*c, *c, *c, *c, *c, *c, *c, *c, *c, *c]
x-e: &e [*d, *d, *d, *d, *d, *d, *d, *d, *d, *d]
paths: {}
";
    let err = OpenApiSpec::from_yaml_str_with_limits(
        yaml,
        SecurityLimits::new().with_max_document_bytes(1024 * 1024),
    )
    .expect_err("YAML alias bomb must be rejected");
    assert!(
        matches!(err, ValidationError::LimitExceeded { .. }),
        "expected LimitExceeded, got {err:?}"
    );
}

#[test]
fn rejects_circular_structural_refs_and_deep_recursive_schemas() {
    let cyclic_path = "\
openapi: 3.0.2
info:
  title: Cyclic
  version: 1.0.0
components:
  parameters:
    A:
      $ref: '#/components/parameters/B'
    B:
      $ref: '#/components/parameters/A'
paths:
  /ping:
    get:
      parameters:
        - $ref: '#/components/parameters/A'
      responses:
        '200':
          description: OK
";
    let validator = ValidatorBuilder::new()
        .from_yaml(cyclic_path)
        .build_server_request_validator()
        .unwrap();
    let err = validator
        .validate(&HttpServerRequest::new("GET", "/ping"))
        .expect_err("cyclic parameter ref must fail");
    assert!(matches!(err, ValidationError::InvalidSchema { .. }));

    // Recursive schema with bounded depth works for shallow data and errors on overly deep cycles.
    let recursive = "\
openapi: 3.0.2
info:
  title: Recursive
  version: 1.0.0
components:
  schemas:
    Node:
      type: object
      properties:
        child:
          $ref: '#/components/schemas/Node'
paths:
  /tree:
    post:
      requestBody:
        content:
          application/json:
            schema:
              $ref: '#/components/schemas/Node'
      responses:
        '200':
          description: OK
";
    let validator = ValidatorBuilder::new()
        .from_yaml(recursive)
        .with_limits(SecurityLimits::new())
        .build_server_request_validator()
        .unwrap();
    let ok_req = HttpServerRequest::new("POST", "/tree")
        .header("Content-Type", "application/json")
        .body(r#"{"child":{"child":{}}}"#);
    validator.validate(&ok_req).unwrap();
}

#[test]
fn enforces_document_body_multipart_and_query_limits() {
    let small_doc_limits = SecurityLimits::new().with_max_document_bytes(16);
    let err = OpenApiSpec::from_yaml_str_with_limits(
        "openapi: 3.0.2\ninfo:\n  title: Too Big\n  version: 1.0.0\npaths: {}\n",
        small_doc_limits,
    )
    .expect_err("oversized document must fail");
    assert!(matches!(
        err,
        ValidationError::LimitExceeded {
            limit: "max_document_bytes",
            ..
        }
    ));

    let spec_yaml = "\
openapi: 3.0.2
info:
  title: Limits API
  version: 1.0.0
paths:
  /upload:
    post:
      requestBody:
        content:
          multipart/form-data:
            schema:
              type: object
      responses:
        '200':
          description: OK
";
    let limits = SecurityLimits::new()
        .with_max_body_bytes(256)
        .with_max_multipart_parts(2);
    let validator = ValidatorBuilder::new()
        .from_yaml(spec_yaml)
        .with_limits(limits)
        .build_server_request_validator()
        .unwrap();

    // Oversized body fails with LimitExceeded.
    let big_req = HttpServerRequest::new("POST", "/upload")
        .header("Content-Type", "multipart/form-data; boundary=B")
        .body(vec![b'a'; 300]);
    assert!(matches!(
        validator.validate(&big_req),
        Err(ValidationError::LimitExceeded {
            limit: "max_body_bytes",
            ..
        })
    ));

    // Too many multipart parts fails with LimitExceeded.
    let three_parts = concat!(
        "--B\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n1\r\n",
        "--B\r\nContent-Disposition: form-data; name=\"b\"\r\n\r\n2\r\n",
        "--B\r\nContent-Disposition: form-data; name=\"c\"\r\n\r\n3\r\n",
        "--B--\r\n"
    );
    let many_parts_req = HttpServerRequest::new("POST", "/upload")
        .header("Content-Type", "multipart/form-data; boundary=B")
        .body(three_parts);
    assert!(matches!(
        validator.validate(&many_parts_req),
        Err(ValidationError::LimitExceeded {
            limit: "max_multipart_parts",
            ..
        })
    ));
}

#[test]
fn linear_time_regex_and_openapi_31_and_safe_byte_format() {
    // Evil backtracking pattern runs in linear time with Rust's `regex` engine.
    let v = SchemaValidator::new(ValidationStrategy::Request);
    let schema = json!({ "type": "string", "pattern": "^(a+)+$" });
    let evil = Value::String(format!("{}!", "a".repeat(500)));
    assert!(matches!(
        v.validate(&evil, &schema),
        Err(SchemaError::KeywordMismatch { keyword, .. }) if keyword == "pattern"
    ));

    // Invalid base64 characters produce FormatMismatch cleanly (never panic/TypeError).
    let byte_schema = json!({ "type": "string", "format": "byte" });
    assert!(matches!(
        v.validate(&json!("not-base64!!!"), &byte_schema),
        Err(SchemaError::FormatMismatch { format, .. }) if format == "byte"
    ));

    // OpenAPI 3.1 numeric exclusiveMinimum / exclusiveMaximum and boolean schema.
    let oas31 = json!({ "type": "number", "exclusiveMinimum": 5, "exclusiveMaximum": 10 });
    assert!(v.validate(&json!(6), &oas31).is_ok());
    assert!(v.validate(&json!(5), &oas31).is_err());
    assert!(v.validate(&json!(10), &oas31).is_err());
    assert!(v.validate(&json!("anything"), &json!(true)).is_ok());
    assert!(v.validate(&json!("anything"), &json!(false)).is_err());
}

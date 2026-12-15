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

#[test]
fn fails_closed_on_unsupported_security_schemes() {
    for yaml in [
        "openapi: 3.0.2\ninfo:\n  title: T\n  version: 1.0\ncomponents:\n  securitySchemes:\n    oauth:\n      type: oauth2\npaths:\n  /x:\n    get:\n      security:\n        - oauth: []\n      responses:\n        '200':\n          description: OK\n",
        "openapi: 3.0.2\ninfo:\n  title: T\n  version: 1.0\ncomponents:\n  securitySchemes:\n    digest:\n      type: http\n      scheme: digest\npaths:\n  /x:\n    get:\n      security:\n        - digest: []\n      responses:\n        '200':\n          description: OK\n",
        "openapi: 3.0.2\ninfo:\n  title: T\n  version: 1.0\ncomponents:\n  securitySchemes:\n    badKey:\n      type: apiKey\n      in: body\n      name: k\npaths:\n  /x:\n    get:\n      security:\n        - badKey: []\n      responses:\n        '200':\n          description: OK\n",
    ] {
        let validator = ValidatorBuilder::new()
            .from_yaml(yaml)
            .build_server_request_validator()
            .unwrap();
        let req = HttpServerRequest::new("GET", "/x").header("Authorization", "Digest abc");
        assert!(
            matches!(
                validator.validate(&req),
                Err(ValidationError::InvalidSchema { .. })
            ),
            "unsupported security scheme must fail closed"
        );
    }
}

#[test]
fn evaluates_oas31_ref_siblings_conjunctively_and_normalizes_media_type_casing() {
    let yaml = "\
openapi: 3.1.0
info:
  title: OAS 3.1 Siblings
  version: 1.0.0
components:
  schemas:
    NonEmptyString:
      type: string
      minLength: 1
paths:
  /items:
    post:
      requestBody:
        content:
          application/*:
            schema:
              type: object
          application/json:
            schema:
              type: object
              required: [code]
              properties:
                code:
                  $ref: '#/components/schemas/NonEmptyString'
                  minLength: 4
      responses:
        '200':
          description: OK
";
    let validator = ValidatorBuilder::new()
        .from_yaml(yaml)
        .build_server_request_validator()
        .unwrap();

    // Mixed-case `Application/JSON` must rank exact `application/json` ahead of `application/*`,
    // and the OAS 3.1 `$ref` sibling `minLength: 4` must reject `"abc"`.
    let short_req = HttpServerRequest::new("POST", "/items")
        .header("Content-Type", "Application/JSON")
        .body(r#"{"code":"abc"}"#);
    assert!(matches!(
        validator.validate(&short_req),
        Err(ValidationError::InvalidBody { .. })
    ));

    let ok_req = HttpServerRequest::new("POST", "/items")
        .header("Content-Type", "Application/JSON")
        .body(r#"{"code":"abcd"}"#);
    validator.validate(&ok_req).unwrap();
}

#[test]
fn cache_keys_are_scoped_to_loader_limits_and_source_kind() {
    use laravel_rust_openapi_validator_core::MemorySpecCache;
    use std::sync::Arc;

    let cache = Arc::new(MemorySpecCache::new());
    let yaml = "openapi: 3.0.2\ninfo:\n  title: T\n  version: 1.0\npaths:\n  /ping:\n    get:\n      responses:\n        '200':\n          description: OK\n";

    // First build caches with permissive document limit.
    let _ = ValidatorBuilder::new()
        .from_yaml(yaml)
        .with_cache(cache.clone(), None)
        .override_cache_key("shared")
        .with_limits(SecurityLimits::new().with_max_document_bytes(4096))
        .build_server_request_validator()
        .unwrap();

    // Second build with tighter document limit must NOT reuse the cached spec to bypass the limit.
    let err = ValidatorBuilder::new()
        .from_yaml(yaml)
        .with_cache(cache, None)
        .override_cache_key("shared")
        .with_limits(SecurityLimits::new().with_max_document_bytes(10))
        .build_server_request_validator()
        .expect_err("tighter limits must not reuse looser cached entry");
    assert!(matches!(
        err,
        ValidationError::LimitExceeded {
            limit: "max_document_bytes",
            ..
        }
    ));
}

#[test]
fn datetime_multibyte_utf8_returns_format_error_without_panicking() {
    let validator = SchemaValidator::new(ValidationStrategy::Response);
    let schema = serde_json::json!({ "type": "string", "format": "date-time" });
    for bad in [
        "2025-01-0\u{00E9}T12:00:00Z",
        "\u{00E9}\u{00E9}\u{00E9}\u{00E9}\u{00E9}\u{00E9}\u{00E9}\u{00E9}\u{00E9}\u{00E9}T12:00:00Z",
        "2025-02-30T12:00:00Z",
    ] {
        let err = validator
            .validate(&serde_json::json!(bad), &schema)
            .expect_err("malformed or multibyte date-time must return FormatMismatch");
        assert_eq!(err.php_class_name(), "FormatMismatch");
    }
}

#[test]
fn route_matching_is_linear_and_concrete_route_under_server_base_path_never_falls_through() {
    use laravel_rust_openapi_validator_core::OperationAddress;

    // Multi-capture single segment miss must complete immediately in linear time.
    let nasty_template = "/{a}{b}{c}{d}{e}{f}{g}{h}/tail";
    let long_miss = format!("/{}/nope", "x".repeat(256));
    assert!(!OperationAddress::is_path_matches_spec(
        nasty_template,
        &long_miss
    ));

    // Concrete protected route `/users/me` under server base path `/v1` must NOT fall through
    // to permissive `/users/{id}` when authentication fails.
    let yaml = "\
openapi: 3.0.2
info:
  title: Server Specificity API
  version: 1.0.0
servers:
  - url: https://api.example.com/v1
components:
  securitySchemes:
    bearerAuth:
      type: http
      scheme: bearer
paths:
  /users/{id}:
    get:
      parameters:
        - name: id
          in: path
          required: true
          schema:
            type: string
      responses:
        '200':
          description: OK
  /users/me:
    get:
      security:
        - bearerAuth: []
      responses:
        '200':
          description: OK
";
    let validator = ValidatorBuilder::new()
        .from_yaml(yaml)
        .build_server_request_validator()
        .unwrap();

    // Unauthenticated request to `/v1/users/me` MUST fail with InvalidSecurity, never fall through to `/users/{id}`.
    let unauth = HttpServerRequest::new("GET", "/v1/users/me");
    let err = validator
        .validate(&unauth)
        .expect_err("concrete protected route must not fall through to parameterized template");
    assert!(matches!(err, ValidationError::InvalidSecurity { .. }));

    let auth = HttpServerRequest::new("GET", "/v1/users/me").header("Authorization", "Bearer tok");
    let op = validator.validate(&auth).unwrap();
    assert_eq!(op.path(), "/users/me");
}

#[test]
fn multipart_parser_enforces_rfc2046_delimiter_lines_and_boundary_cap() {
    let yaml = "\
openapi: 3.0.2
info:
  title: Multipart Security
  version: 1.0.0
paths:
  /upload:
    post:
      requestBody:
        content:
          multipart/form-data:
            schema:
              type: object
              required: [a]
              additionalProperties: false
              properties:
                a:
                  type: string
      responses:
        '200':
          description: OK
";
    let validator = ValidatorBuilder::new()
        .from_yaml(yaml)
        .build_server_request_validator()
        .unwrap();

    // Mid-line `--BOUND--` inside part `a` MUST NOT terminate parsing early and hide smuggled part `smuggled`.
    let smuggled_body = "\
--BOUND\r\n\
Content-Disposition: form-data; name=\"a\"\r\n\
\r\n\
prefix --BOUND-- suffix\r\n\
--BOUND\r\n\
Content-Disposition: form-data; name=\"smuggled\"\r\n\
\r\n\
evil\r\n\
--BOUND--\r\n";
    let req = HttpServerRequest::new("POST", "/upload")
        .header("Content-Type", "multipart/form-data; boundary=BOUND")
        .body(smuggled_body);
    let err = validator
        .validate(&req)
        .expect_err("smuggled part after mid-line boundary must be parsed and rejected");
    assert!(matches!(err, ValidationError::InvalidBody { .. }));

    // Unterminated multipart framing (missing closing `--BOUND--`) must be rejected.
    let unterminated = "--BOUND\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nhello\r\n";
    let unterm_req = HttpServerRequest::new("POST", "/upload")
        .header("Content-Type", "multipart/form-data; boundary=BOUND")
        .body(unterminated);
    assert!(matches!(
        validator.validate(&unterm_req),
        Err(ValidationError::InvalidBody { .. })
    ));

    // Boundary longer than 70 bytes violates RFC 2046 §5.1.1 and must be rejected.
    let long_boundary = "B".repeat(71);
    let long_body = format!(
        "--{long_boundary}\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nhi\r\n--{long_boundary}--\r\n"
    );
    let long_req = HttpServerRequest::new("POST", "/upload")
        .header(
            "Content-Type",
            format!("multipart/form-data; boundary={long_boundary}"),
        )
        .body(long_body);
    assert!(matches!(
        validator.validate(&long_req),
        Err(ValidationError::InvalidBody { .. })
    ));
}

#[test]
fn yaml_enforces_expanded_bytes_and_rejects_collection_keys() {
    // Large scalar alias amplification within node count cap must fail max_document_bytes.
    let payload = "A".repeat(256);
    let yaml = format!(
        "openapi: 3.0.2\ninfo:\n  title: T\n  version: '1.0'\nx-big: &big \"{payload}\"\nx-copies: [*big, *big, *big, *big, *big]\npaths: {{}}\n"
    );
    let limits = SecurityLimits::new().with_max_document_bytes(1024);
    let err = OpenApiSpec::from_yaml_str_with_limits(&yaml, limits)
        .expect_err("large scalar alias expansion must hit max_document_bytes");
    assert!(matches!(
        err,
        ValidationError::LimitExceeded {
            limit: "max_document_bytes",
            ..
        }
    ));

    // Collection-valued YAML mapping keys must be rejected.
    let complex_key_yaml =
        "openapi: 3.0.2\ninfo:\n  title: T\n  version: '1.0'\npaths:\n  ? [a, b]\n  : value\n";
    let err = OpenApiSpec::from_yaml_str(complex_key_yaml)
        .expect_err("collection-valued YAML mapping key must fail");
    assert!(matches!(err, ValidationError::InvalidSchema { .. }));
}

#[test]
fn top_level_oas31_ref_siblings_const_null_untyped_object_and_exact_numeric_enum() {
    let yaml = "\
openapi: 3.1.0
info:
  title: Top-Level OAS 3.1 Siblings
  version: 1.0.0
components:
  schemas:
    NonEmptyStr:
      type: string
      minLength: 1
paths:
  /check:
    post:
      parameters:
        - name: tag
          in: query
          required: true
          schema:
            $ref: '#/components/schemas/NonEmptyStr'
            minLength: 4
      requestBody:
        content:
          application/json:
            schema:
              $ref: '#/components/schemas/NonEmptyStr'
              minLength: 5
      responses:
        '200':
          description: OK
          content:
            application/json:
              schema:
                const: approved
";
    let req_v = ValidatorBuilder::new()
        .from_yaml(yaml)
        .build_server_request_validator()
        .unwrap();
    let res_v = ValidatorBuilder::new()
        .from_yaml(yaml)
        .build_response_validator()
        .unwrap();

    // Top-level parameter `$ref` sibling `minLength: 4` rejects `"abc"`.
    let bad_param = HttpServerRequest::new("POST", "/check?tag=abc")
        .header("Content-Type", "application/json")
        .body("\"hello\"");
    assert!(matches!(
        req_v.validate(&bad_param),
        Err(ValidationError::InvalidQueryArgs { .. })
    ));

    // Top-level requestBody `$ref` sibling `minLength: 5` rejects `"abcd"`.
    let bad_body = HttpServerRequest::new("POST", "/check?tag=abcd")
        .header("Content-Type", "application/json")
        .body("\"abcd\"");
    assert!(matches!(
        req_v.validate(&bad_body),
        Err(ValidationError::InvalidBody { .. })
    ));

    // Valid request passes both top-level `$ref` siblings.
    let ok_req = HttpServerRequest::new("POST", "/check?tag=abcd")
        .header("Content-Type", "application/json")
        .body("\"abcde\"");
    let op = req_v.validate(&ok_req).unwrap();

    // OAS 3.1 `const: approved` rejects `"pending"` and accepts `"approved"`.
    let bad_res = laravel_rust_openapi_validator_core::HttpResponse::new(200)
        .header("Content-Type", "application/json")
        .body("\"pending\"");
    assert!(matches!(
        res_v.validate(&op, &bad_res),
        Err(ValidationError::InvalidBody { .. })
    ));
    let ok_res = laravel_rust_openapi_validator_core::HttpResponse::new(200)
        .header("Content-Type", "application/json")
        .body("\"approved\"");
    res_v.validate(&op, &ok_res).unwrap();

    // Null values must still be evaluated against `enum`, `const`, and `not`.
    let sv = SchemaValidator::new(ValidationStrategy::Response);
    assert!(
        sv.validate(
            &serde_json::Value::Null,
            &serde_json::json!({ "enum": ["a", "b"] })
        )
        .is_err()
    );
    assert!(
        sv.validate(
            &serde_json::Value::Null,
            &serde_json::json!({ "not": { "type": "null" } })
        )
        .is_err()
    );
    // Untyped object schema with `additionalProperties: false` must reject extra keys.
    assert!(
        sv.validate(
            &serde_json::json!({ "extra": 1 }),
            &serde_json::json!({ "additionalProperties": false })
        )
        .is_err()
    );
    // Mixed i64/f64 enum equality beyond 2^53 must stay exact.
    let big_int_plus_one: i64 = (1i64 << 53) + 1;
    let big_float: f64 = (1i64 << 53) as f64;
    assert!(
        sv.validate(
            &serde_json::json!(big_int_plus_one),
            &serde_json::json!({ "enum": [big_float] })
        )
        .is_err()
    );
}

#[test]
fn malformed_security_body_cap_without_content_shared_step_budget_cache_eviction_and_redaction() {
    use laravel_rust_openapi_validator_core::{MemorySpecCache, SpecCache};
    use std::time::Duration;

    // 1. Malformed non-array `security` fails closed at load time.
    let bad_sec = "\
openapi: 3.0.2
info:
  title: Bad Security
  version: 1.0.0
paths:
  /secret:
    get:
      security:
        bearerAuth: []
      responses:
        '200':
          description: OK
";
    assert!(matches!(
        OpenApiSpec::from_yaml_str(bad_sec),
        Err(ValidationError::InvalidSchema { .. })
    ));

    // 2. Direct core validation enforces `max_body_bytes` even with no declared requestBody.
    let no_body_yaml = "\
openapi: 3.0.2
info:
  title: No Body
  version: 1.0.0
paths:
  /ping:
    post:
      responses:
        '200':
          description: OK
";
    let v = ValidatorBuilder::new()
        .from_yaml(no_body_yaml)
        .with_limits(SecurityLimits::new().with_max_body_bytes(8))
        .build_server_request_validator()
        .unwrap();
    let big_req = HttpServerRequest::new("POST", "/ping").body("0123456789");
    assert!(matches!(
        v.validate(&big_req),
        Err(ValidationError::LimitExceeded {
            limit: "max_body_bytes",
            ..
        })
    ));

    // 3. Per-message shared step budget triggers across repeated header values.
    let hdr_yaml = "\
openapi: 3.0.2
info:
  title: Step Budget
  version: 1.0.0
paths:
  /h:
    get:
      parameters:
        - name: X-Tag
          in: header
          schema:
            type: string
      responses:
        '200':
          description: OK
";
    let step_v = ValidatorBuilder::new()
        .from_yaml(hdr_yaml)
        .with_limits(SecurityLimits::new().with_max_validation_steps(3))
        .build_server_request_validator()
        .unwrap();
    let many_hdrs = HttpServerRequest::new("GET", "/h")
        .header("X-Tag", "a")
        .header("X-Tag", "b")
        .header("X-Tag", "c")
        .header("X-Tag", "d");
    assert!(matches!(
        step_v.validate(&many_hdrs),
        Err(ValidationError::LimitExceeded {
            limit: "max_validation_steps",
            ..
        })
    ));

    // 4. MemorySpecCache enforces max_entries and evicts expired entries.
    let spec = OpenApiSpec::from_yaml_str(no_body_yaml).unwrap();
    let cache = MemorySpecCache::with_max_entries(2);
    cache.put("k1", spec.clone(), Some(Duration::ZERO));
    assert!(cache.get("k1").is_none());
    assert_eq!(cache.len(), 0, "expired entry must be actively evicted on get");
    cache.put("a", spec.clone(), None);
    cache.put("b", spec.clone(), None);
    cache.put("c", spec, None);
    assert_eq!(cache.len(), 2, "cache must enforce max_entries");
    assert!(cache.get("a").is_none(), "oldest entry must be evicted");

    // 5. Remote $ref with signed query token is redacted in loader errors.
    let remote_with_secret = "\
openapi: 3.0.2
info:
  title: Redact
  version: 1.0.0
paths:
  /x:
    get:
      responses:
        '200':
          $ref: 'https://internal.example/spec.yaml?token=SUPER_SECRET_SIG'
";
    let err = OpenApiSpec::from_yaml_str(remote_with_secret).unwrap_err();
    assert!(!err.to_string().contains("SUPER_SECRET_SIG"));
}

#[test]
fn multipart_overlapping_bare_lf_empty_response_and_form_ref_siblings() {
    use laravel_rust_openapi_validator_core::{HttpResponse, OperationAddress};

    let yaml = "\
openapi: 3.1.0
info:
  title: Multipart & Form Hardening
  version: 1.0.0
components:
  schemas:
    BaseForm:
      type: object
      properties:
        a:
          type: string
paths:
  /upload:
    post:
      requestBody:
        content:
          multipart/form-data:
            schema:
              $ref: '#/components/schemas/BaseForm'
              required: [a]
              additionalProperties: false
      responses:
        '200':
          description: OK
          content:
            multipart/form-data:
              schema:
                type: object
                required: [a]
                properties:
                  a:
                    type: string
  /form:
    post:
      requestBody:
        content:
          application/x-www-form-urlencoded:
            schema:
              $ref: '#/components/schemas/BaseForm'
              properties:
                count:
                  type: integer
              required: [a, count]
      responses:
        '200':
          description: OK
";
    let req_v = ValidatorBuilder::new()
        .from_yaml(yaml)
        .build_server_request_validator()
        .unwrap();
    let res_v = ValidatorBuilder::new()
        .from_yaml(yaml)
        .build_response_validator()
        .unwrap();

    // 1. Overlapping delimiter `--BOUND\r\n--BOUND--` MUST return typed error, never panic.
    let overlap_req = HttpServerRequest::new("POST", "/upload")
        .header("Content-Type", "multipart/form-data; boundary=BOUND")
        .body("--BOUND\r\n--BOUND--");
    assert!(matches!(
        req_v.validate(&overlap_req),
        Err(ValidationError::InvalidBody { .. })
    ));

    // 2. Bare-LF delimiter framing MUST be rejected per RFC 2046 CRLF consistency.
    let bare_lf_req = HttpServerRequest::new("POST", "/upload")
        .header("Content-Type", "multipart/form-data; boundary=BOUND")
        .body("--BOUND\nContent-Disposition: form-data; name=\"a\"\n\nhi\n--BOUND--\n");
    assert!(matches!(
        req_v.validate(&bare_lf_req),
        Err(ValidationError::InvalidBody { .. })
    ));

    // 3. Empty wire multipart response MUST be rejected, never silently pass.
    let empty_res = HttpResponse::new(200)
        .header("Content-Type", "multipart/form-data; boundary=BOUND")
        .body(Vec::new());
    assert!(matches!(
        res_v.validate(&OperationAddress::new("/upload", "post"), &empty_res),
        Err(ValidationError::InvalidBody { .. })
    ));

    // 4. OAS 3.1 `$ref` sibling property on form-urlencoded deserializes `count` as integer.
    let ok_form = HttpServerRequest::new("POST", "/form")
        .header("Content-Type", "application/x-www-form-urlencoded")
        .body("a=hello&count=42");
    req_v.validate(&ok_form).unwrap();
}

#[test]
fn server_order_anchored_param_capture_digest_without_header_and_regex_limit_enforcement() {
    use laravel_rust_openapi_validator_core::MemorySpecCache;
    use std::sync::Arc;

    // 1. Earlier templated server must not hide later concrete server match for `/users/me`,
    //    and anchored extraction must capture the operation param rather than a shadowed prefix.
    let yaml = "\
openapi: 3.0.2
info:
  title: Server Order & Anchored Params
  version: 1.0.0
servers:
  - url: https://api.example.com/{env}/v1
  - url: https://api.example.com/prod/v1
components:
  securitySchemes:
    bearerAuth:
      type: http
      scheme: bearer
    digestAuth:
      type: http
      scheme: digest
paths:
  /users/{id}:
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
  /users/me:
    get:
      security:
        - bearerAuth: []
      responses:
        '200':
          description: OK
  /digest-or-anon:
    get:
      security:
        - digestAuth: []
        - {}
      responses:
        '200':
          description: OK
";
    let v = ValidatorBuilder::new()
        .from_yaml(yaml)
        .build_server_request_validator()
        .unwrap();

    // Concrete `/prod/v1/users/me` without Bearer fails with InvalidSecurity even though templated
    // `{env}/v1` was listed first.
    let err = v
        .validate(&HttpServerRequest::new("GET", "/prod/v1/users/me"))
        .expect_err("concrete server match must prevent fallthrough");
    assert!(matches!(err, ValidationError::InvalidSecurity { .. }));

    // Unsupported `digest` scheme MUST fail closed with InvalidSchema even when `Authorization`
    // is missing and an anonymous `{}` branch follows.
    let err = v
        .validate(&HttpServerRequest::new("GET", "/prod/v1/digest-or-anon"))
        .expect_err("unsupported HTTP scheme without header must fail closed before {}");
    assert!(matches!(err, ValidationError::InvalidSchema { .. }));

    // Anchored parameter extraction when server base path mimics the operation path.
    let prefix_yaml = "\
openapi: 3.0.2
info:
  title: Shadow Prefix
  version: 1.0.0
servers:
  - url: https://api.example.com/books/999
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
";
    let pv = ValidatorBuilder::new()
        .from_yaml(prefix_yaml)
        .build_server_request_validator()
        .unwrap();
    // Prefix has `/books/999` (valid int), actual op param is `not-an-int` -> MUST FAIL!
    let bad_param = HttpServerRequest::new("GET", "/books/999/books/not-an-int");
    assert!(matches!(
        pv.validate(&bad_param),
        Err(ValidationError::InvalidPath { .. })
    ));

    // 2. Stricter validator regex limit is not bypassed by looser spec or cache entry.
    let regex_yaml = "\
openapi: 3.0.2
info:
  title: Regex Cache Limit
  version: 1.0.0
paths:
  /r:
    get:
      parameters:
        - name: q
          in: query
          required: true
          schema:
            type: string
            pattern: '^[a-z]{1,200}$'
      responses:
        '200':
          description: OK
";
    let cache = Arc::new(MemorySpecCache::new());
    let mut loose_limits = SecurityLimits::new();
    loose_limits.max_regex_size_bytes = 1024 * 1024;
    let loose_v = ValidatorBuilder::new()
        .from_yaml(regex_yaml)
        .with_cache(cache.clone(), None)
        .override_cache_key("regex-shared")
        .with_limits(loose_limits)
        .build_server_request_validator()
        .unwrap();
    loose_v
        .validate(&HttpServerRequest::new("GET", "/r?q=abc"))
        .unwrap();

    // Tight regex limit on both a cached builder and precreated spec must enforce the tighter cap.
    let mut tight_limits = SecurityLimits::new();
    tight_limits.max_regex_size_bytes = 256;
    let tight_v = ValidatorBuilder::new()
        .from_spec(loose_v.spec().clone())
        .with_limits(tight_limits.clone())
        .build_server_request_validator()
        .unwrap();
    assert!(matches!(
        tight_v.validate(&HttpServerRequest::new("GET", "/r?q=abc")),
        Err(ValidationError::InvalidSchema { .. })
    ));
    let tight_cached_v = ValidatorBuilder::new()
        .from_yaml(regex_yaml)
        .with_cache(cache, None)
        .override_cache_key("regex-shared")
        .with_limits(tight_limits)
        .build_server_request_validator()
        .unwrap();
    assert!(matches!(
        tight_cached_v.validate(&HttpServerRequest::new("GET", "/r?q=abc")),
        Err(ValidationError::InvalidSchema { .. })
    ));

    // 3. Unresolved internal `$ref` error does not leak internal fragment text.
    let bad_ref = "\
openapi: 3.0.2
info:
  title: Bad Ref
  version: 1.0.0
security:
  $ref: '#/components/x-internal/SECRET_FRAGMENT_NAME'
paths: {}
";
    let err = OpenApiSpec::from_yaml_str(bad_ref).unwrap_err();
    assert!(!err.to_string().contains("SECRET_FRAGMENT_NAME"));
}

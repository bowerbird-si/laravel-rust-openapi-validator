# Cookbook

End-to-end recipes for validating Laravel routes against an OpenAPI 3.1 builder document, loading split YAML specs, registering custom formats, and validating webhooks.

## 1. Validate a Laravel app against its own `OpenApiDocument`

**Goal:** Generate an OpenAPI 3.1 document with `laravel-rust-openapi-builder`, enforce it on live routes with `ValidateOpenApi`, and assert handler responses in integration tests.

**Setup:** Add both `laravel-rust-openapi-builder` and `laravel-rust-openapi-validator` to `Cargo.toml`.

```rust
use laravel::Application;
use laravel::axum::Json;
use laravel::http::StatusCode;
use laravel::testing::MakesHttpRequests;
use laravel_rust_openapi_builder::{
    HttpMethod, MediaTypeObject, OpenApiDocument, Operation, Parameter, ParameterLocation,
    ResponseObject, SchemaRef,
};
use laravel_rust_openapi_validator::ValidateOpenApi;
use laravel_rust_openapi_validator::testing::TestResponseOpenApiExt;
use serde_json::json;

async fn verify_books_api() {
    let doc = OpenApiDocument::new("Library", "1.0").operation(
        HttpMethod::Get,
        "/api/books/{id}",
        Operation::new()
            .summary("Get a book")
            .tag("Books")
            .parameter(
                Parameter::new(
                    "id",
                    ParameterLocation::Path,
                    SchemaRef::inline(json!({ "type": "integer", "minimum": 1 })),
                )
                .required(true),
            )
            .response(
                "200",
                ResponseObject::new("Book found").content(
                    "application/json",
                    MediaTypeObject::new(SchemaRef::inline(json!({
                        "type": "object",
                        "required": ["id", "title"],
                        "properties": {
                            "id": { "type": "integer" },
                            "title": { "type": "string" }
                        }
                    }))),
                ),
            ),
    );

    let middleware = ValidateOpenApi::from_document(&doc).expect("valid document");

    let app = Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_routing(move |routing, _| {
            let mw = middleware.clone();
            routing.routes(move |router| {
                router
                    .get("/api/books/{id}", || async {
                        (
                            StatusCode::OK,
                            Json(json!({ "id": 7, "title": "OpenAPI Guide" })),
                        )
                    })
                    .middleware(mw);
            });
        })
        .create();

    let res = app.get("/api/books/7").await;
    res.assert_status(StatusCode::OK);
    res.assert_valid_openapi_document(&doc, "GET", "/api/books/7");

    let bad = app.get("/api/books/not-an-int").await;
    bad.assert_status(StatusCode::BAD_REQUEST);
}
```

**How it works and pitfalls:** `ValidateOpenApi::from_document` serializes the `OpenApiDocument` once at startup and reuses the parsed `OpenApiSpec` across requests. When a route parameter violates the schema (`not-an-int` for `type: integer`), the middleware rejects the request with `400 Bad Request` before your handler runs.

## 2. Load a split multi-file YAML specification with a confined `$ref` root

**Goal:** Load an OpenAPI entrypoint YAML file that references sibling path and schema files while blocking directory traversal or symlink escapes.

```rust
use std::path::Path;

use laravel_rust_openapi_validator::{SecurityLimits, ValidationError, ValidatorBuilder};

fn load_split_spec(specs_dir: &Path) -> Result<(), ValidationError> {
    let entry = specs_dir.join("openapi.yaml");
    let limits = SecurityLimits::new()
        .with_max_document_bytes(2 * 1024 * 1024)
        .with_max_ref_depth(16);

    let validator = ValidatorBuilder::new()
        .from_yaml_file(&entry)
        .with_ref_root(specs_dir)
        .with_limits(limits)
        .build_server_request_validator()?;

    assert!(!validator.spec().path_templates().is_empty());
    Ok(())
}
```

**How it works and pitfalls:** Every relative `$ref` (such as `./paths/books.yaml` or `../schemas/book.yaml`) is canonicalized and checked against `specs_dir`. Any `$ref` pointing outside `specs_dir`, using a symlink that leaves `specs_dir`, or using a remote scheme (`https://...`) fails with `ValidationError::InvalidSchema`.

## 3. Register a custom OpenAPI string format

**Goal:** Validate a domain-specific `format` (such as `x-order-id`) without mutating global state.

```rust
use laravel_rust_openapi_validator::{
    FormatRegistry, SchemaValidator, ValidationStrategy,
};
use serde_json::json;

fn check_order_id() {
    let mut formats = FormatRegistry::with_defaults();
    formats.register_format("string", "x-order-id", |value| {
        value
            .as_str()
            .is_some_and(|s| s.starts_with("ord_") && s.len() > 4)
    });

    let validator = SchemaValidator::new(ValidationStrategy::Request).with_formats(formats);
    let schema = json!({ "type": "string", "format": "x-order-id" });

    assert!(validator.validate(&json!("ord_1001"), &schema).is_ok());
    assert!(validator.validate(&json!("bad_1001"), &schema).is_err());
}
```

**How it works and pitfalls:** `FormatRegistry` is owned per validator rather than stored in a process-wide static, so concurrent tests or multiple APIs in one process can register different custom formats safely.

## 4. Validate outgoing webhook callbacks and their responses

**Goal:** Verify both an outgoing webhook request and the subscriber's acknowledgement response against an operation's OpenAPI `callbacks` section.

```rust
use laravel_rust_openapi_validator::{
    CallbackAddress, HttpRequest, HttpResponse, ValidationError, ValidatorBuilder,
};

fn verify_webhook(spec_yaml: &str) -> Result<(), ValidationError> {
    let builder = ValidatorBuilder::new().from_yaml(spec_yaml);
    let cb_req_validator = builder.build_callback_request_validator()?;
    let cb_res_validator = builder.build_callback_response_validator()?;

    let addr = CallbackAddress::new("/subscribe", "post", "onEvent", "post");
    let hook_request = HttpRequest::new("POST", "https://client.example.test/hook")
        .header("Content-Type", "application/json")
        .body(r#"{"event":"order.created"}"#);
    cb_req_validator.validate(&addr, &hook_request)?;

    let hook_response = HttpResponse::new(200)
        .header("Content-Type", "application/json")
        .body(r#"{"received":true}"#);
    cb_res_validator.validate(&addr, &hook_response)?;
    Ok(())
}
```

**How it works and pitfalls:** If the callback name or HTTP method is missing from the operation's `callbacks` object, both validators return `ValidationError::NoCallback`.

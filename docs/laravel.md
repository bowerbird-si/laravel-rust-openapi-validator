# Laravel integration

Configure `ValidateOpenApi` middleware, load settings from environment variables with `OpenApiValidatorServiceProvider`, validate against `laravel-rust-openapi-builder`, and assert responses in tests.

## Request and response validation middleware

`ValidateOpenApi` implements `laravel::http::Middleware`. It buffers incoming request bodies up to `SecurityLimits::max_body_bytes`, validates the request against your OpenAPI document, restores the body for downstream handlers, attaches the matched `OperationAddress` via `matched_operation(&request)`, and validates the outgoing response.

```rust
use laravel::axum::Json;
use laravel::http::{Request, StatusCode};
use laravel::routing::Router;
use laravel_rust_openapi_validator::{ValidateOpenApi, ValidationError, matched_operation};
use serde_json::json;

fn mount(router: &mut Router, spec_yaml: &str) -> Result<(), ValidationError> {
    let middleware = ValidateOpenApi::from_yaml(spec_yaml)?
        .validate_requests(true)
        .validate_responses(true)
        .include_error_details(false);

    router
        .post("/books", |req: Request| async move {
            let op = matched_operation(&req).map(|a| a.path().to_owned());
            (StatusCode::CREATED, Json(json!({ "matched": op })))
        })
        .middleware(middleware);
    Ok(())
}
```

### Default HTTP status mapping

| Failure | HTTP status |
| --- | --- |
| `NoPath`, `NoOperation` | `404 Not Found` |
| `InvalidSecurity` | `401 Unauthorized` |
| `LimitExceeded { limit: "max_body_bytes", .. }` | `413 Payload Too Large` |
| `InvalidHeaders` with `UnexpectedContentType` | `415 Unsupported Media Type` |
| Other request validation failures | `400 Bad Request` |
| Outgoing response validation failures | `500 Internal Server Error` |

By default, `include_error_details` is `false`, so JSON error responses return only `{"message": "..."}` without exposing internal schema pointers.

## Validating against `laravel-rust-openapi-builder`

If your application builds its OpenAPI 3.1 document with [`laravel-rust-openapi-builder`](https://oss.bowerbird.si/openapi-builder/), pass the `OpenApiDocument` directly to `ValidateOpenApi::from_document(&doc)` or `spec_from_builder(&doc)`:

```rust
use laravel_rust_openapi_builder::{HttpMethod, OpenApiDocument};
use laravel_rust_openapi_validator::{ValidateOpenApi, ValidationError};

fn build_middleware() -> Result<ValidateOpenApi, ValidationError> {
    let doc = OpenApiDocument::new("Library", "1.0")
        .route(HttpMethod::Get, "/api/books", "Books", "List books");
    ValidateOpenApi::from_document(&doc)
}
```

## Configuration and service provider

Register `OpenApiValidatorServiceProvider` to load `OpenApiValidatorConfig` from `OPENAPI_VALIDATOR_*` environment variables and register `ValidateOpenApi` as a container singleton whenever `spec_path` is set:

| Environment variable | Field | Default |
| --- | --- | --- |
| `OPENAPI_VALIDATOR_SPEC_PATH` | `spec_path` | `None` |
| `OPENAPI_VALIDATOR_REF_ROOT` | `ref_root` | `None` (entry file parent directory) |
| `OPENAPI_VALIDATOR_VALIDATE_REQUESTS` | `validate_requests` | `true` |
| `OPENAPI_VALIDATOR_VALIDATE_RESPONSES` | `validate_responses` | `true` |
| `OPENAPI_VALIDATOR_INCLUDE_ERROR_DETAILS` | `include_error_details` | `false` |
| `OPENAPI_VALIDATOR_MAX_DOCUMENT_BYTES` | `max_document_bytes` | `4194304` (4 MiB) |
| `OPENAPI_VALIDATOR_MAX_BODY_BYTES` | `max_body_bytes` | `4194304` (4 MiB) |
| `OPENAPI_VALIDATOR_MAX_MULTIPART_PARTS` | `max_multipart_parts` | `128` |
| `OPENAPI_VALIDATOR_MAX_REF_DEPTH` | `max_ref_depth` | `32` |

`OpenApiValidatorServiceProvider::boot` validates that all configured numeric limits are non-zero and eagerly loads the configured OpenAPI file so broken specs fail fast at startup.

## Asserting responses in tests

Use `OpenApiResponseAssert` or the `TestResponseOpenApiExt` extension trait in integration tests to verify that your handlers match your OpenAPI document:

```rust
use laravel::testing::TestResponse;
use laravel_rust_openapi_builder::OpenApiDocument;
use laravel_rust_openapi_validator::testing::{OpenApiResponseAssert, TestResponseOpenApiExt};

fn check_response(doc: &OpenApiDocument, response: &TestResponse) {
    response.assert_valid_openapi_document(doc, "GET", "/api/books/7");

    let asserter = OpenApiResponseAssert::from_document(doc).expect("valid document");
    asserter.assert_test_response("GET", "/api/books/7", response);
}
```

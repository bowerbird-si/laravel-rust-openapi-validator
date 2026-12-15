# Getting started

Install `laravel-rust-openapi-validator` and validate your first HTTP request and response against an OpenAPI 3.0 or 3.1 document.

## Prerequisites

- Rust 1.99 or newer (edition 2024).
- `laravel-rust` 0.3 when using the Laravel adapter crate (`laravel-rust-openapi-validator`). For framework-free projects, depend on `laravel-rust-openapi-validator-core` directly.

## Installation

Add the adapter crate to `Cargo.toml`:

```toml
[dependencies]
laravel-rust-openapi-validator = { git = "https://github.com/bowerbird-si/laravel-rust-openapi-validator" }
```

If you do not need Laravel middleware or test helpers, depend on the framework-free core crate instead:

```toml
[dependencies]
laravel-rust-openapi-validator-core = { git = "https://github.com/bowerbird-si/laravel-rust-openapi-validator" }
```

## Quick start

Load an OpenAPI YAML document with `ValidatorBuilder`, validate a server request to obtain its matched `OperationAddress`, and validate the matching response:

```rust
use laravel_rust_openapi_validator::{
    HttpResponse, HttpServerRequest, OperationAddress, ValidationError, ValidatorBuilder,
};

fn main() -> Result<(), ValidationError> {
    let spec = r#"
openapi: 3.0.2
info:
  title: Books API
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
            minimum: 1
      responses:
        '200':
          description: Book found
          content:
            application/json:
              schema:
                type: object
                required:
                  - id
                  - title
                properties:
                  id:
                    type: integer
                  title:
                    type: string
"#;

    let builder = ValidatorBuilder::new().from_yaml(spec);
    let request_validator = builder.build_server_request_validator()?;
    let response_validator = builder.build_response_validator()?;

    let request = HttpServerRequest::new("GET", "/books/42");
    let matched: OperationAddress = request_validator.validate(&request)?;

    let response = HttpResponse::new(200)
        .header("Content-Type", "application/json")
        .body(r#"{"id":42,"title":"Example Book"}"#);
    response_validator.validate(&matched, &response)?;

    println!("Validated {} {}", matched.method().to_uppercase(), matched.path());
    Ok(())
}
```

This program matches [`crates/laravel-rust-openapi-validator/examples/quickstart.rs`](../crates/laravel-rust-openapi-validator/examples/quickstart.rs) and runs in CI.

## Laravel middleware setup

Attach `ValidateOpenApi` to routes or route groups in Laravel for Rust:

```rust
use laravel::routing::Router;
use laravel_rust_openapi_builder::{HttpMethod, OpenApiDocument};
use laravel_rust_openapi_validator::{ValidateOpenApi, ValidationError};

fn register_routes(router: &mut Router) -> Result<(), ValidationError> {
    let doc = OpenApiDocument::new("Library", "1.0")
        .route(HttpMethod::Get, "/books", "Books", "List books");
    let middleware = ValidateOpenApi::from_document(&doc)?;

    router.get("/books", || async { "ok" }).middleware(middleware);
    Ok(())
}
```

## Next steps

- Read the [Validation guide](validation.md) for parameter styles, multipart bodies, callbacks, and custom formats.
- Read [Laravel integration](laravel.md) for `OpenApiValidatorServiceProvider`, environment variables, and `TestResponse` assertions.
- Review [Security](security.md) before enabling validation in production.

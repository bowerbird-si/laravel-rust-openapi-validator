//! Compile-checks and exercises the recipes from `docs/cookbook.md`, `docs/laravel.md`, and
//! `docs/home.toml`.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::fs;

use laravel::Application;
use laravel::axum::Json;
use laravel::http::{Request, StatusCode};
use laravel::routing::Router;
use laravel::testing::MakesHttpRequests;
use laravel_rust_openapi_builder::{
    HttpMethod, MediaTypeObject, OpenApiDocument, Operation, Parameter, ParameterLocation, ResponseObject,
    SchemaRef,
};
use laravel_rust_openapi_validator::testing::TestResponseOpenApiExt;
use laravel_rust_openapi_validator::{
    CallbackAddress, FormatRegistry, HttpRequest, HttpResponse, SchemaValidator, SecurityLimits,
    ValidateOpenApi, ValidationError, ValidationStrategy, ValidatorBuilder, matched_operation,
};
use serde_json::json;
use tempfile::TempDir;

#[tokio::test]
async fn cookbook_recipe_1_openapi_document_middleware_and_test_assertions() {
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

    let middleware = ValidateOpenApi::from_document(&doc).unwrap();
    let app = Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_routing(move |routing, _| {
            let mw = middleware.clone();
            routing.routes(move |router| {
                router
                    .get("/api/books/{id}", |req: Request| async move {
                        assert_eq!(matched_operation(&req).map(|o| o.path()), Some("/api/books/{id}"));
                        (StatusCode::OK, Json(json!({ "id": 7, "title": "OpenAPI Guide" })))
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

#[test]
fn cookbook_recipe_2_split_yaml_with_ref_root() -> Result<(), ValidationError> {
    let dir = TempDir::new().unwrap();
    fs::create_dir_all(dir.path().join("paths")).unwrap();
    fs::write(
        dir.path().join("openapi.yaml"),
        "openapi: 3.0.2\ninfo:\n  title: Split\n  version: 1.0.0\npaths:\n  /books:\n    $ref: './paths/books.yaml'\n",
    )
    .unwrap();
    fs::write(
        dir.path().join("paths/books.yaml"),
        "get:\n  responses:\n    '200':\n      description: OK\n",
    )
    .unwrap();

    let limits = SecurityLimits::new()
        .with_max_document_bytes(2 * 1024 * 1024)
        .with_max_ref_depth(16);
    let validator = ValidatorBuilder::new()
        .from_yaml_file(dir.path().join("openapi.yaml"))
        .with_ref_root(dir.path())
        .with_limits(limits)
        .build_server_request_validator()?;

    assert!(validator.spec().path_templates().contains(&"/books"));
    Ok(())
}

#[test]
fn cookbook_recipe_3_custom_format_registry() {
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

#[test]
fn cookbook_recipe_4_webhook_callback_validation() -> Result<(), ValidationError> {
    let spec_yaml = r#"
openapi: 3.0.2
info:
  title: Webhooks
  version: 1.0.0
paths:
  /subscribe:
    post:
      callbacks:
        onEvent:
          '{$request.body#/callbackUrl}':
            post:
              requestBody:
                content:
                  application/json:
                    schema:
                      type: object
                      required:
                        - event
                      properties:
                        event:
                          type: string
              responses:
                '200':
                  description: Ack
                  content:
                    application/json:
                      schema:
                        type: object
                        required:
                          - received
                        properties:
                          received:
                            type: boolean
      responses:
        '201':
          description: Created
"#;

    let builder = ValidatorBuilder::new().from_yaml(spec_yaml);
    let cb_req = builder.build_callback_request_validator()?;
    let cb_res = builder.build_callback_response_validator()?;

    let addr = CallbackAddress::new("/subscribe", "post", "onEvent", "post");
    let hook_request = HttpRequest::new("POST", "https://client.example.test/hook")
        .header("Content-Type", "application/json")
        .body(r#"{"event":"order.created"}"#);
    cb_req.validate(&addr, &hook_request)?;

    let hook_response = HttpResponse::new(200)
        .header("Content-Type", "application/json")
        .body(r#"{"received":true}"#);
    cb_res.validate(&addr, &hook_response)?;
    Ok(())
}

#[test]
fn home_toml_route_registration_compiles() -> Result<(), ValidationError> {
    fn register_routes(router: &mut Router) -> Result<(), ValidationError> {
        let doc =
            OpenApiDocument::new("Library", "1.0").route(HttpMethod::Get, "/books", "Books", "List books");
        let middleware = ValidateOpenApi::from_document(&doc)?;
        router.get("/books", || async { "ok" }).middleware(middleware);
        Ok(())
    }

    let _app = Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_routing(|routing, _| {
            routing.routes(|router| {
                register_routes(router).unwrap();
            });
        })
        .create();
    Ok(())
}

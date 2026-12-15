//! End-to-end Laravel for Rust integration tests for `ValidateOpenApi`,
//! `OpenApiResponseAssert`, `TestResponseOpenApiExt`, `OpenApiValidatorServiceProvider`,
//! and `laravel-rust-openapi-builder` document validation.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::fs;

use laravel::Application;
use laravel::axum::Json;
use laravel::http::{Request, StatusCode};
use laravel::testing::MakesHttpRequests;
use laravel_rust_openapi_builder::{
    HttpMethod, MediaTypeObject, OpenApiDocument, Parameter, ParameterLocation, ResponseObject, SchemaRef,
};
use laravel_rust_openapi_validator::testing::{OpenApiResponseAssert, TestResponseOpenApiExt};
use laravel_rust_openapi_validator::{
    OpenApiSpec, OpenApiValidatorConfig, OpenApiValidatorServiceProvider, SecurityLimits, ValidateOpenApi,
    matched_operation,
};
use serde_json::json;
use tempfile::TempDir;

const BOOKS_YAML: &str = r#"
openapi: 3.0.2
info:
  title: Books API
  version: 1.0.0
components:
  securitySchemes:
    bearerAuth:
      type: http
      scheme: bearer
paths:
  /books:
    post:
      security:
        - bearerAuth: []
      requestBody:
        required: true
        content:
          application/json:
            schema:
              type: object
              required:
                - title
              properties:
                title:
                  type: string
                  minLength: 1
      responses:
        '201':
          description: Created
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
  /broken-response:
    get:
      responses:
        '200':
          description: OK
          content:
            application/json:
              schema:
                type: object
                required:
                  - ok
                properties:
                  ok:
                    type: boolean
"#;

#[tokio::test]
async fn middleware_validates_requests_and_responses_end_to_end() {
    let middleware = ValidateOpenApi::from_yaml(BOOKS_YAML)
        .unwrap()
        .include_error_details(true);

    let app = Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_routing(move |routing, _| {
            let mw_books = middleware.clone();
            let mw_broken = middleware.clone();
            routing.routes(move |router| {
                router
                    .post("/books", |req: Request| async move {
                        let op = matched_operation(&req).expect("matched operation extension");
                        assert_eq!(op.path(), "/books");
                        assert_eq!(op.method(), "post");
                        (
                            StatusCode::CREATED,
                            Json(json!({ "id": 1, "title": "Example Book" })),
                        )
                    })
                    .middleware(mw_books);

                router
                    .get("/broken-response", || async {
                        (StatusCode::OK, Json(json!({ "wrong": "field" })))
                    })
                    .middleware(mw_broken);
            });
        })
        .create();

    // 1. Valid request and valid response pass.
    let ok = app
        .post("/books")
        .header("authorization", "Bearer test-token-123")
        .header("content-type", "application/json")
        .body(r#"{"title":"Example Book"}"#)
        .await;
    ok.assert_status(StatusCode::CREATED);
    ok.assert_valid_openapi(&OpenApiSpec::from_yaml_str(BOOKS_YAML).unwrap(), "POST", "/books");

    // 2. Missing bearer token returns 401.
    let unauth = app
        .post("/books")
        .header("content-type", "application/json")
        .body(r#"{"title":"Example Book"}"#)
        .await;
    unauth.assert_status(StatusCode::UNAUTHORIZED);

    // 3. Invalid request body returns 400 with pointer details when enabled.
    let bad = app
        .post("/books")
        .header("authorization", "Bearer test-token-123")
        .header("content-type", "application/json")
        .body(r#"{"title":""}"#)
        .await;
    bad.assert_status(StatusCode::BAD_REQUEST);
    let bad_json = bad.json();
    assert_eq!(bad_json["pointer"], "/title");

    // 4. Handler returning a response violating the OpenAPI schema yields 500.
    let broken = app.get("/broken-response").await;
    broken.assert_status(StatusCode::INTERNAL_SERVER_ERROR);
}

#[tokio::test]
async fn middleware_enforces_body_size_cap_with_413() {
    let middleware = ValidateOpenApi::from_yaml(BOOKS_YAML)
        .unwrap()
        .with_limits(SecurityLimits::new().with_max_body_bytes(32));

    let app = Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_routing(move |routing, _| {
            let mw = middleware.clone();
            routing.routes(move |router| {
                router
                    .post("/books", || async {
                        (StatusCode::CREATED, Json(json!({ "id": 1, "title": "ok" })))
                    })
                    .middleware(mw);
            });
        })
        .create();

    let huge = format!(r#"{{"title":"{}"}}"#, "x".repeat(128));
    let res = app
        .post("/books")
        .header("authorization", "Bearer test-token-123")
        .header("content-type", "application/json")
        .body(huge)
        .await;
    res.assert_status(StatusCode::PAYLOAD_TOO_LARGE);
}

#[tokio::test]
async fn validates_against_laravel_rust_openapi_builder_document() {
    let doc = OpenApiDocument::new("Library", "1.0").operation(
        HttpMethod::Get,
        "/api/books/{id}",
        laravel_rust_openapi_builder::Operation::new()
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
    let asserter = OpenApiResponseAssert::from_document(&doc).unwrap();

    let app = Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_routing(move |routing, _| {
            let mw = middleware.clone();
            routing.routes(move |router| {
                router
                    .get("/api/books/{id}", || async {
                        (
                            StatusCode::OK,
                            Json(json!({ "id": 7, "title": "OpenAPI 3.1 Guide" })),
                        )
                    })
                    .middleware(mw);
            });
        })
        .create();

    let ok = app.get("/api/books/7").await;
    ok.assert_status(StatusCode::OK);
    asserter.assert_test_response("GET", "/api/books/7", &ok);
    ok.assert_valid_openapi_document(&doc, "GET", "/api/books/7");

    let bad_param = app.get("/api/books/not-an-int").await;
    bad_param.assert_status(StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn service_provider_loads_spec_from_config_and_rejects_invalid_limits() {
    let dir = TempDir::new().unwrap();
    let spec_file = dir.path().join("openapi.yaml");
    fs::write(&spec_file, BOOKS_YAML).unwrap();

    let spec_path = spec_file.clone();
    let app = Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_providers(|providers| {
            providers.add(OpenApiValidatorServiceProvider::new());
        })
        .with_config(move |config, _| {
            let section = config.section_mut::<OpenApiValidatorConfig>();
            section.spec_path = Some(spec_path.clone());
            section.validate_requests = true;
            section.validate_responses = true;
        })
        .create();

    app.boot().await.unwrap();
    let mw = app.resolve::<ValidateOpenApi>().await;
    assert!(mw.spec().path_templates().contains(&"/books"));

    // Invalid zero limit fails boot cleanly.
    let bad_app = Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_providers(|providers| {
            providers.add(OpenApiValidatorServiceProvider::new());
        })
        .with_config(|config, _| {
            config.section_mut::<OpenApiValidatorConfig>().max_body_bytes = 0;
        })
        .create();
    assert!(bad_app.boot().await.is_err());
}

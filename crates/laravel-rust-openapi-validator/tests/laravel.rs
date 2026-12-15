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

#[tokio::test]
async fn response_only_middleware_fails_closed_and_rejects_non_ascii_headers_and_ambiguous_routes() {
    use laravel::http::IntoResponse;
    use laravel::http::header::{HeaderName, HeaderValue};
    use laravel_rust_openapi_validator::HttpResponse;

    // 1. Response-only middleware fails closed on unmatched routes by default.
    let strict_mw = ValidateOpenApi::from_yaml(BOOKS_YAML)
        .unwrap()
        .validate_requests(false)
        .validate_responses(true);
    let allow_mw = strict_mw.clone().allow_unmatched_routes(true);

    let app = Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_routing(move |routing, _| {
            let strict = strict_mw.clone();
            let allow = allow_mw.clone();
            routing.routes(move |router| {
                router
                    .get("/unmatched-strict", || async { "ok" })
                    .middleware(strict);
                router
                    .get("/unmatched-allow", || async { "ok" })
                    .middleware(allow);
            });
        })
        .create();

    app.get("/unmatched-strict")
        .await
        .assert_status(StatusCode::INTERNAL_SERVER_ERROR);
    app.get("/unmatched-allow").await.assert_status(StatusCode::OK);

    // 2. Non-ASCII response headers fail validation rather than being silently dropped.
    let bad_hdr_mw = ValidateOpenApi::from_yaml(BOOKS_YAML)
        .unwrap()
        .validate_requests(false)
        .validate_responses(true);
    let app2 = Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_routing(move |routing, _| {
            let mw = bad_hdr_mw.clone();
            routing.routes(move |router| {
                router
                    .get("/books", || async {
                        let mut resp = (StatusCode::OK, Json(json!([]))).into_response();
                        resp.headers_mut().insert(
                            HeaderName::from_static("x-bad"),
                            HeaderValue::from_bytes(&[0xff, 0xfe]).unwrap(),
                        );
                        resp
                    })
                    .middleware(mw);
            });
        })
        .create();

    app2.get("/books")
        .await
        .assert_status(StatusCode::INTERNAL_SERVER_ERROR);

    // 3. Ambiguous equal-specificity templates fail closed in OpenApiResponseAssert,
    //    and `validate_http_response` validates raw bytes without UTF-8 lossy rewriting.
    let ambig_yaml = r#"
openapi: 3.0.2
info:
  title: Ambiguous
  version: 1.0.0
paths:
  /items/{id}:
    get:
      responses:
        '200':
          description: OK
  /items/{slug}:
    get:
      responses:
        '200':
          description: OK
"#;
    let ambig = OpenApiResponseAssert::from_yaml(ambig_yaml).unwrap();
    let res = HttpResponse::new(200);
    assert!(matches!(
        ambig.validate_http_response("GET", "/items/abc", &res),
        Err(laravel_rust_openapi_validator::ValidationError::MultipleOperationsMismatch { .. })
    ));

    let books = OpenApiResponseAssert::from_yaml(BOOKS_YAML).unwrap();
    let invalid_utf8_json = HttpResponse::new(200)
        .header("Content-Type", "application/json")
        .body(vec![b'[', 0xff, b']']);
    assert!(
        books
            .validate_http_response("GET", "/books", &invalid_utf8_json)
            .is_err()
    );
}

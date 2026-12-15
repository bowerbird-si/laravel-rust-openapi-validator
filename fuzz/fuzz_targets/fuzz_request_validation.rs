#![no_main]

use std::sync::OnceLock;

use laravel_rust_openapi_validator_core::{
    HttpServerRequest, SecurityLimits, ServerRequestValidator, ValidatorBuilder,
};
use libfuzzer_sys::fuzz_target;

const SPEC: &str = r#"
openapi: 3.0.2
info:
  title: Fuzz API
  version: 1.0.0
components:
  securitySchemes:
    bearerAuth:
      type: http
      scheme: bearer
paths:
  /items/{id}:
    post:
      security:
        - bearerAuth: []
      parameters:
        - name: id
          in: path
          required: true
          schema:
            type: integer
        - name: q
          in: query
          schema:
            type: string
            pattern: '^[a-z0-9_-]{1,32}$'
        - name: X-Trace
          in: header
          schema:
            type: string
            format: uuid
      requestBody:
        content:
          application/json:
            schema:
              type: object
              properties:
                name:
                  type: string
                createdAt:
                  type: string
                  format: date-time
                tags:
                  type: array
                  items:
                    type: string
      responses:
        '200':
          description: OK
"#;

fn validator() -> &'static ServerRequestValidator {
    static V: OnceLock<ServerRequestValidator> = OnceLock::new();
    V.get_or_init(|| {
        ValidatorBuilder::new()
            .from_yaml(SPEC)
            .with_limits(SecurityLimits::new().with_max_body_bytes(64 * 1024))
            .build_server_request_validator()
            .expect("static fuzz spec is valid")
    })
}

fuzz_target!(|data: &[u8]| {
    if data.is_empty() {
        return;
    }
    let split = usize::from(data[0]) % data.len();
    let uri_part = String::from_utf8_lossy(&data[..split]);
    let body_part = &data[split..];
    let req = HttpServerRequest::new("POST", format!("/items/{uri_part}"))
        .header("Authorization", "Bearer fuzz-token")
        .header("Content-Type", "application/json")
        .body(body_part.to_vec());
    let _ = validator().validate(&req);
});

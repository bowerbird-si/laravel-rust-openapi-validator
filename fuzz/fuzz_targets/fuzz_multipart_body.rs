#![no_main]

use std::sync::OnceLock;

use laravel_rust_openapi_validator_core::{
    HttpServerRequest, SecurityLimits, ServerRequestValidator, ValidatorBuilder,
};
use libfuzzer_sys::fuzz_target;

const SPEC: &str = r#"
openapi: 3.0.2
info:
  title: Fuzz Multipart API
  version: 1.0.0
paths:
  /upload:
    post:
      requestBody:
        content:
          multipart/form-data:
            schema:
              type: object
              properties:
                meta:
                  type: object
                file:
                  type: string
                  format: binary
            encoding:
              file:
                contentType: text/plain, application/octet-stream
      responses:
        '200':
          description: OK
"#;

fn validator() -> &'static ServerRequestValidator {
    static V: OnceLock<ServerRequestValidator> = OnceLock::new();
    V.get_or_init(|| {
        ValidatorBuilder::new()
            .from_yaml(SPEC)
            .with_limits(
                SecurityLimits::new()
                    .with_max_body_bytes(64 * 1024)
                    .with_max_multipart_parts(32),
            )
            .build_server_request_validator()
            .expect("static fuzz spec is valid")
    })
}

fuzz_target!(|data: &[u8]| {
    let req = HttpServerRequest::new("POST", "/upload")
        .header("Content-Type", "multipart/form-data; boundary=FUZZBOUND")
        .body(data.to_vec());
    let _ = validator().validate(&req);
});

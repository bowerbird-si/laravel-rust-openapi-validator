//! Quick start: the README shows this program, and CI builds and runs it.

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

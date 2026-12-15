# Troubleshooting

Diagnose and resolve common OpenAPI document loading, path matching, parameter, and HTTP middleware validation errors.

## `ValidationError::NoOperation` or `NoPath` on a route that exists

**Symptom:** Requests return `404 Not Found` from `ValidateOpenApi` or fail with `ValidationError::NoOperation { path, method }`.

**Cause:** The request path includes a base prefix not declared in `servers`, or the path template is missing the HTTP method.

**Fix:** Declare the base path in the document's root, path, or operation `servers` list (for example `url: https://api.example.com/v1`), or strip the prefix before constructing the request. Remember that `ServerRequestValidator` returns `NoOperation` for both unknown paths and unmatched methods, whereas `RequestValidator` distinguishes `NoPath` from `NoOperation`.

## `ValidationError::InvalidSchema` on `$ref` loading

**Symptom:** Loading an OpenAPI document fails with `Remote or scheme-qualified $ref ... is forbidden`, `External file $ref ... is not allowed`, or `File $ref ... escapes the allowed reference root directory`.

**Cause:** String loaders (`from_yaml` / `from_json`) only resolve local `#/...` pointers, file loaders confine relative `$ref` paths to `allowed_ref_root`, and remote HTTP/HTTPS/file URIs are never fetched.

**Fix:** Load split specs with `from_yaml_file` or `from_json_file`, keep all referenced files under one directory, and pass that directory to `with_ref_root` (or `OPENAPI_VALIDATOR_REF_ROOT`).

## `413 Payload Too Large` or `ValidationError::LimitExceeded`

**Symptom:** Requests fail with `413 Payload Too Large` or `LimitExceeded { limit, detail }`.

**Cause:** The OpenAPI document, HTTP body, multipart part count, query parameter count, YAML alias expansion count, or schema step count exceeded `SecurityLimits`.

**Fix:** Raise the specific bound explicitly on `SecurityLimits` (or via `OPENAPI_VALIDATOR_MAX_*` environment variables) only as high as your endpoint requires.

## `ValidationError::InvalidHeaders` for `Content-Type`

**Symptom:** A request or response fails with `HeaderErrorKind::MissingRequired` or `HeaderErrorKind::UnexpectedContentType`.

**Cause:** The operation's `requestBody.content` or `responses.<status>.content` map is non-empty, so the message must include a `Content-Type` header matching `type/subtype`, `type/*`, or `*/*`.

**Fix:** Ensure clients and handlers send the declared `Content-Type` header (parameters such as `; charset=utf-8` are stripped automatically).

## `500 Internal Server Error` from `ValidateOpenApi`

**Symptom:** A handler succeeds, but `ValidateOpenApi` returns `500 Internal Server Error` with `{"message":"Response failed OpenAPI validation"}`.

**Cause:** The handler's status code is not defined (exact, `NXX`, or `default`), a required response header is missing, or the response body fails the response schema.

**Fix:** Check the warning logged via `tracing::warn!`, or run an integration test with `response.assert_valid_openapi_document(&doc, method, path)` to see the exact `verbose_message()` and JSON Pointer.

## `SchemaError::FormatMismatch` on custom or strict formats

**Symptom:** A string fails `format: byte`, `date`, `date-time`, `email`, `hostname`, `uri`, `uuid`, `ipv4`, or `ipv6`.

**Cause:** The value does not match the built-in format validator (for example, `byte` requires standard padded base64, and `date-time` requires an RFC 3339 timezone offset or `Z`).

**Fix:** Normalize the input or register a custom format override on `FormatRegistry` via `register_format`.

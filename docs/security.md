# Security

Understand the trust boundaries, enforced resource limits, and application responsibilities when validating untrusted HTTP traffic against OpenAPI documents.

## What this package enforces

- **No remote `$ref` fetching:** Remote URIs (`http://`, `https://`, `file://`, `ftp://`, `data:`, and scheme-relative `//`) are always rejected. The core crate contains no network client.
- **Confined local file `$ref` loading:** File loaders canonicalize both the entrypoint and the allowed reference root (`SecurityLimits::allowed_ref_root`, defaulting to the entrypoint's parent directory) and reject any relative `$ref` or symlink that resolves outside that root.
- **Bounded YAML and JSON parsing:** Document size (`max_document_bytes`, default 4 MiB, enforced both on read and across expanded YAML scalar/key/anchor bytes), total nodes (`max_document_nodes`, default 100,000), nesting depth (`max_json_depth`, default 64), and YAML alias expansions (`max_yaml_alias_expansions`, default 128) are capped before cloning anchors, preventing YAML alias bombs. Collection-valued YAML mapping keys are rejected.
- **Bounded HTTP body, multipart, and query parsing:** `ValidateOpenApi` streams request and response bodies up to `max_body_bytes` (default 4 MiB), returning `413 Payload Too Large` on request body overflow and `500 Internal Server Error` on matched response body overflow. Direct core validation also enforces `max_body_bytes` before content lookup. Multipart parsing requires RFC 2046 line-delimited boundaries (`<= 70` bytes) and closing delimiters, with bounded part count (`max_multipart_parts`, default 128), part header count (`max_multipart_headers_per_part`, default 64), and query parameter count (`max_query_params`, default 256).
- **Linear-time regular expressions and shared step budgets:** Schema `pattern` constraints are precompiled once per loaded spec on Rust's linear-time `regex` engine with compiled size limits (`max_regex_size_bytes` and `max_regex_dfa_size_bytes`, default 1 MiB each). Route templates also match in linear time. Schema evaluation enforces `max_schema_depth` (default 64) and a per-message shared `max_validation_steps` budget (default 50,000).
- **Minimal error responses and redacted logs by default:** `ValidateOpenApi` defaults `include_error_details` to `false` so internal schema pointers and dynamic response keys are not returned to untrusted clients or written to warning logs unless explicitly enabled. Response-only mode fails closed on unmatched routes (unless `.allow_unmatched_routes(true)` is configured) and always fails closed on ambiguous equal-specificity routes.

## What your application must still do

- **Authenticate and authorize requests:** OpenAPI `security` validation checks only credential presence and header prefix (`Basic `, `Bearer `, or API key presence in header/query/cookie). Always run real authentication, signature verification, and authorization middleware in your application.
- **Apply rate limits and reverse-proxy body limits:** Keep `max_body_bytes` tight on public endpoints and enforce outer network/proxy timeouts and rate limits.
- **Keep `include_error_details = false` in production:** Enable detailed JSON error responses only in local development or isolated test environments.
- **Review OpenAPI documents from external sources:** Treat untrusted OpenAPI specifications as untrusted input and run them with tight `SecurityLimits` and without filesystem `$ref` access (`from_yaml` / `from_json`).

## Threat model and vulnerability reporting

See the [threat model](../design/threat-model.md) for full details and [SECURITY.md](../SECURITY.md) for supported versions and how to report a vulnerability privately.

# Security

Understand the trust boundaries, enforced resource limits, and application responsibilities when validating untrusted HTTP traffic against OpenAPI documents.

## What this package enforces

- **No remote `$ref` fetching:** Remote URIs (`http://`, `https://`, `file://`, `ftp://`, `data:`, and scheme-relative `//`) are always rejected. The core crate contains no network client.
- **Confined local file `$ref` loading:** File loaders canonicalize both the entrypoint and the allowed reference root (`SecurityLimits::allowed_ref_root`, defaulting to the entrypoint's parent directory) and reject any relative `$ref` or symlink that resolves outside that root.
- **Bounded YAML and JSON parsing:** Document size (`max_document_bytes`, default 4 MiB), total nodes (`max_document_nodes`, default 100,000), nesting depth (`max_json_depth`, default 64), and YAML alias expansions (`max_yaml_alias_expansions`, default 128) are capped before cloning anchors, preventing YAML alias bombs.
- **Bounded HTTP body, multipart, and query parsing:** `ValidateOpenApi` streams request and response bodies up to `max_body_bytes` (default 4 MiB) and returns `413 Payload Too Large` on overflow. Multipart part count (`max_multipart_parts`, default 128), part header count (`max_multipart_headers_per_part`, default 64), and query parameter count (`max_query_params`, default 256) are bounded.
- **Linear-time regular expressions and step budgets:** Schema `pattern` constraints run on Rust's linear-time `regex` engine with compiled size limits (`max_regex_size_bytes` and `max_regex_dfa_size_bytes`, default 1 MiB each). Schema evaluation enforces `max_schema_depth` (default 64) and `max_validation_steps` (default 50,000).
- **Minimal error responses by default:** `ValidateOpenApi` defaults `include_error_details` to `false` so internal schema pointers are not returned to untrusted clients unless explicitly enabled.

## What your application must still do

- **Authenticate and authorize requests:** OpenAPI `security` validation checks only credential presence and header prefix (`Basic `, `Bearer `, or API key presence in header/query/cookie). Always run real authentication, signature verification, and authorization middleware in your application.
- **Apply rate limits and reverse-proxy body limits:** Keep `max_body_bytes` tight on public endpoints and enforce outer network/proxy timeouts and rate limits.
- **Keep `include_error_details = false` in production:** Enable detailed JSON error responses only in local development or isolated test environments.
- **Review OpenAPI documents from external sources:** Treat untrusted OpenAPI specifications as untrusted input and run them with tight `SecurityLimits` and without filesystem `$ref` access (`from_yaml` / `from_json`).

## Threat model and vulnerability reporting

See the [threat model](../design/threat-model.md) for full details and [SECURITY.md](../SECURITY.md) for supported versions and how to report a vulnerability privately.

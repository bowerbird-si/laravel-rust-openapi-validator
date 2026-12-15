# Threat model: `laravel-rust-openapi-validator`

This package validates untrusted HTTP requests and application HTTP responses against OpenAPI 3.0 and 3.1 documents supplied via configuration or `laravel-rust-openapi-builder`.

## Trust boundaries

1. **Untrusted HTTP clients -> `ValidateOpenApi` middleware / core validators.**
   Attackers control the HTTP method, URI path, query string, headers, `Cookie` header, `Content-Type` header, JSON payloads, `application/x-www-form-urlencoded` fields, and `multipart/*` boundaries, part headers, and part bodies.
2. **Configuration / filesystem OpenAPI documents -> `OpenApiSpec` loader.**
   OpenAPI YAML/JSON documents and referenced companion files may contain adversarial `$ref` URIs, symlinks, path traversal sequences, circular `$ref` chains, YAML anchor/alias bombs, deeply nested structures, or complex `pattern` regular expressions.
3. **Validation error responses -> HTTP clients.**
   Verbose validation errors can reveal internal OpenAPI schema structure, parameter names, or expected formats if returned verbatim to untrusted clients.

## Mitigations implemented

### Remote and filesystem `$ref` isolation
- Remote `$ref` schemes (`http:`, `https:`, `file:`, `ftp:`, `data:`, scheme-relative `//`) are always rejected during document loading. No network client exists in the core crate.
- Loading from strings (`from_yaml`, `from_json`) rejects all external file `$ref`s.
- Loading from local files (`from_yaml_file`, `from_json_file`) canonicalizes both the entry path and the allowed reference root (`SecurityLimits::allowed_ref_root`, defaulting to the entry file's parent directory). Every relative file `$ref` is canonicalized and verified with `Path::starts_with(&allowed_root)`, blocking `..` traversal and symlink escapes.
- External file count is bounded by `SecurityLimits::max_ref_files` (default 64) and `$ref` chains are bounded by `SecurityLimits::max_ref_depth` (default 32) with cycle detection.

### YAML and JSON resource bounds
- Document byte size is checked before reading and parsing (`SecurityLimits::max_document_bytes`, default 4 MiB).
- YAML documents are parsed via a streaming `EventReceiver` over `yaml-rust2::parser::Parser` that enforces `max_document_nodes` (default 100,000), `max_json_depth` (default 64), and `max_yaml_alias_expansions` (default 128). Anchor node counts are checked prior to cloning, blocking billion-laughs alias expansion bombs in O(1) time.
- JSON documents and JSON HTTP bodies are parsed with `laravel-rust-json-schema-core::parse_json_bounded`, enforcing nesting depth and byte bounds.

### HTTP body, multipart, and query parameter bounds
- `ValidateOpenApi` streams request and response bodies frame-by-frame with a hard byte cap (`SecurityLimits::max_body_bytes`, default 4 MiB) and returns `413 Payload Too Large` before allocating unbounded memory.
- Multipart parsing enforces `max_body_bytes`, `max_multipart_parts` (default 128), and `max_multipart_headers_per_part` (default 64).
- Query string and `application/x-www-form-urlencoded` parsing enforces `max_query_params` (default 256) and `max_json_depth` (default 64) on bracket-nested keys.

### Algorithmic complexity and ReDoS prevention
- Schema `pattern` assertions execute on Rust's linear-time `regex` engine (`RegexBuilder`) with explicit `max_regex_size_bytes` and `max_regex_dfa_size_bytes` limits (default 1 MiB each). Backtracking exponential blowup is impossible.
- Path template matching uses a token matcher rather than compiling user-supplied path templates into arbitrary PCRE expressions.
- Schema validation tracks recursive depth (`max_schema_depth`, default 64) and total evaluation steps (`max_validation_steps`, default 50,000) to bound cyclic schemas and `$ref` DAG amplification.

### Error disclosure and authentication boundaries
- `ValidateOpenApi` defaults `include_error_details` to `false`, returning generic JSON error messages (`{"message": "Request failed OpenAPI validation"}`) unless explicitly enabled for development or debugging.
- OpenAPI `security` validation verifies scheme shape and presence (`Authorization: Basic ...`, `Authorization: Bearer ...`, or API key presence in header/query/cookie). It does **not** verify cryptographic signatures, token expiry, scopes, or credentials; applications must enforce real authentication and authorization middleware.

## Fuzzing

Four `cargo-fuzz` targets under `fuzz/` exercise all untrusted parsers:
- `fuzz_yaml_document`: YAML and JSON OpenAPI document parsing.
- `fuzz_request_validation`: path matching, query/header parsing, and JSON request validation.
- `fuzz_multipart_body`: multipart boundary, header, and encoding validation.
- `fuzz_query_string`: bracket-notation query string and `Cookie` header parsing.

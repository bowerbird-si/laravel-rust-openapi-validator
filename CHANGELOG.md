# Changelog

All notable changes to this package. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow the package standards'
versioning rules: while the version is `0.x`, a minor release may break, a patch never does.

## [Unreleased]

## [0.4.0] - 2026-12-27

Requires `laravel-rust` 0.7 (was 0.5) and `laravel-rust-openapi-builder` 0.4 (was 0.3). `laravel-rust-openapi-validator-core` uses `laravel-rust-json-schema-core` and `laravel-rust-uri-core` 0.4 (was 0.1).

### Changed

- **Breaking:** requires `laravel-rust` 0.7 (was 0.5) and `laravel-rust-openapi-builder` 0.4 (was 0.3).
- **Breaking:** `laravel-rust-openapi-validator-core` uses `laravel-rust-json-schema-core` and `laravel-rust-uri-core` 0.4 (was 0.1). The source of neither crate changed in between.

### Migration from 0.3
Update your dependencies in `Cargo.toml`.
Before:

```toml
[dependencies]
laravel-rust = "0.5"
laravel-rust-openapi-validator = "0.3"
```

After:

```toml
[dependencies]
laravel-rust = "0.7"
laravel-rust-openapi-validator = "0.4"
```

If you use only `laravel-rust-openapi-validator-core`, update it to `"0.4"`. The core crate remains independent of Laravel.

## [0.3.0] - 2026-12-23

Requires `laravel-rust` 0.5 (was 0.4) and `laravel-rust-openapi-builder` 0.3 (was 0.2).

### Changed

- **Breaking:** requires `laravel-rust` 0.5 (was 0.4) and `laravel-rust-openapi-builder` 0.3 (was 0.2).

### Added

- A Discord community badge, a "Questions and help" contact in the issue chooser and `SUPPORT.md`.

### Fixed

- The install commands and requirement lines in the README and the guides name the current versions.

### Migration from 0.2

Update your dependencies in `Cargo.toml`.

Before:

```toml
[dependencies]
laravel-rust = "0.4"
laravel-rust-openapi-validator = "0.2"
```

After:

```toml
[dependencies]
laravel-rust = "0.5"
laravel-rust-openapi-validator = "0.3"
```

If you use only `laravel-rust-openapi-validator-core`, update it to `"0.3"`. The core crate remains independent of Laravel.

## [0.2.0] - 2026-12-17

Requires `laravel-rust` 0.4 (was 0.3).

### Changed

- **Breaking:** requires `laravel-rust` 0.4 (was 0.3).

### Migration from 0.1

Update your dependencies in `Cargo.toml`.

Before:

```toml
[dependencies]
laravel-rust = "0.3"
laravel-rust-openapi-validator = "0.1"
```

After:

```toml
[dependencies]
laravel-rust = "0.4"
laravel-rust-openapi-validator = "0.2"
```

If you use only `laravel-rust-openapi-validator-core`, update it to `"0.2"`. The core crate remains independent of Laravel.

## [0.1.0] - 2026-12-15

### Added

- Framework-free `laravel-rust-openapi-validator-core` crate porting `league/openapi-psr7-validator` 0.24:
  - Bounded YAML and JSON loading (`OpenApiSpec`, `ValidatorBuilder`, `from_spec_factory`, `MemorySpecCache` with TTL and capacity eviction) with local `#/...` and directory-confined file `$ref` resolution.
  - Linear-time `PathFinder` and `OperationAddress` matching with OpenAPI server base-path precedence and concrete-over-parameterized route specificity.
  - Full parameter deserialization and validation (`path`, `query`, `header`, `cookie`, serialization styles, `explode`, and JSON `content`).
  - Request and response body validation (`application/*json`, raw unipart, `application/x-www-form-urlencoded`, and RFC 2046 `multipart/*` with `encoding` content types and headers) and response status code matching (exact, `NXX`, `default`).
  - OpenAPI 3.0 and core 3.1 schema validation (`type` arrays, boolean schemas, numeric `exclusiveMinimum`/`exclusiveMaximum`, conjunctive `$ref` siblings, `const`, `enum`, combinators, `readOnly`/`writeOnly`, and built-in/custom `FormatRegistry`) building on `laravel-rust-json-schema-core` and `laravel-rust-uri-core`.
  - Structured `ValidationError` and `SchemaError` types with `ValidationAddress`, `BreadCrumb`, RFC 6901 JSON Pointers, and `verbose_message()`.
  - Security limits (`SecurityLimits`) blocking remote `$ref`s, path/symlink escapes, YAML alias/expanded-byte bombs, ReDoS patterns, unbounded body/multipart/query payloads, and per-message validation step exhaustion.
  - 137 PHP 8.5 conformance fixtures and 4 `cargo-fuzz` targets.
- Laravel for Rust 0.3 adapter crate (`laravel-rust-openapi-validator`):
  - `ValidateOpenApi` async middleware with bounded body streaming (`413` on request overflow, `500` on response overflow), `matched_operation`, fail-closed response-only mode (with opt-in `allow_unmatched_routes`), and redacted warning logs by default.
  - `OpenApiValidatorConfig`, `OpenApiValidatorServiceProvider`, `spec_from_builder` integration with `laravel-rust-openapi-builder`, and `OpenApiResponseAssert` / `TestResponseOpenApiExt` test helpers (including byte-exact `validate_http_response`).

### Changed

- Security-first behaviour for v0.1.0: native Laravel async middleware and framework-free `ValidationMiddleware` (no Slim adapter), fail-closed handling of unsupported security schemes (`digest`, `oauth2`, `openIdConnect`), strict RFC 3339 calendar-date validation, linear-time regexes without lookaround/backreferences, and local-only `$ref` resolution.

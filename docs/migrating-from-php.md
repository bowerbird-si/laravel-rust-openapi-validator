# Migrating from PHP

Map classes, builders, middleware, and exceptions from `league/openapi-psr7-validator` 0.24 in PHP to `laravel-rust-openapi-validator` in Rust.

## Side-by-side comparison

PHP (`league/openapi-psr7-validator`):

```php
$builder = (new \League\OpenAPIValidation\PSR7\ValidatorBuilder())
    ->fromYamlFile('/path/to/openapi.yaml');

$requestValidator = $builder->getServerRequestValidator();
$responseValidator = $builder->getResponseValidator();

$operation = $requestValidator->validate($serverRequest);
$responseValidator->validate($operation, $response);
```

Rust (`laravel-rust-openapi-validator`):

```rust
use laravel_rust_openapi_validator::{
    HttpResponse, HttpServerRequest, ValidationError, ValidatorBuilder,
};

fn validate(
    req: &HttpServerRequest,
    res: &HttpResponse,
) -> Result<(), ValidationError> {
    let builder = ValidatorBuilder::new().from_yaml_file("/path/to/openapi.yaml");
    let request_validator = builder.build_server_request_validator()?;
    let response_validator = builder.build_response_validator()?;

    let operation = request_validator.validate(req)?;
    response_validator.validate(&operation, res)?;
    Ok(())
}
```

## API mapping

| PHP (`league/openapi-psr7-validator` 0.24) | Rust (`laravel-rust-openapi-validator`) |
| --- | --- |
| `ValidatorBuilder::fromYaml` / `fromYamlFile` | `ValidatorBuilder::from_yaml` / `from_yaml_file` |
| `ValidatorBuilder::fromJson` / `fromJsonFile` | `ValidatorBuilder::from_json` / `from_json_file` |
| `ValidatorBuilder::fromSchema` | `ValidatorBuilder::from_spec` (or `spec_from_builder` for `OpenApiDocument`) |
| `ValidatorBuilder::setSchemaFactory` | `ValidatorBuilder::from_spec_factory` |
| `ValidatorBuilder::setCache` / `overrideCacheKey` | `ValidatorBuilder::with_cache` / `override_cache_key` |
| `getServerRequestValidator()` | `build_server_request_validator()` -> `ServerRequestValidator` |
| `getRequestValidator()` | `build_request_validator()` -> `RequestValidator` |
| `getRoutedRequestValidator()` | `build_routed_request_validator()` -> `RoutedServerRequestValidator` |
| `getResponseValidator()` | `build_response_validator()` -> `ResponseValidator` |
| `getCallbackRequestValidator()` | `build_callback_request_validator()` -> `CallbackRequestValidator` |
| `getCallbackResponseValidator()` | `build_callback_response_validator()` -> `CallbackResponseValidator` |
| `PSR15\ValidationMiddlewareBuilder::getValidationMiddleware()` | `ValidatorBuilder::build_middleware()` (core) or `ValidateOpenApi` (Laravel) |
| `FormatsContainer::registerFormat` / `flush` / `addDefaults` | `FormatRegistry::register_format` / `flush` / `add_defaults` (per-validator) |
| `OperationAddress`, `ResponseAddress`, `CallbackAddress` | `OperationAddress`, `ResponseAddress`, `CallbackAddress`, `CallbackResponseAddress` |
| `AddressValidationFailed::getVerboseMessage()` | `ValidationError::verbose_message()` |
| `SchemaMismatch::dataBreadCrumb()->buildChain()` | `ValidationError::breadcrumb()` / `ValidationError::json_pointer()` |

## Documented differences from PHP

- **No Slim double-pass adapter (`middleware.slim_adapter`):** PHP's `PSR15\SlimAdapter` wraps a PSR-15 middleware into Slim's double-pass callable signature. Laravel for Rust uses native async middleware (`ValidateOpenApi` implementing `laravel::http::Middleware`) and framework-free `ValidationMiddleware`.
- **Fail-closed unsupported security schemes (`security.unsupported_schemes`):** This package validates HTTP `basic` and `bearer` schemes and `apiKey` in `header`, `query`, or `cookie`. Unsupported HTTP schemes (such as `digest`), unsupported `apiKey.in` values, and unsupported scheme types (`oauth2`, `openIdConnect`) fail closed with `ValidationError::InvalidSchema`.

## Migration notes

- **No global format state:** Register custom formats on a `FormatRegistry` and attach it with `ValidatorBuilder::with_formats` or `ValidateOpenApi::with_formats` rather than mutating a global static container.
- **No remote `$ref` fetching:** Remote `$ref` URLs are rejected during document loading. Bundle referenced schemas locally inside the directory passed to `with_ref_root`.
- **Error details default to off in HTTP responses and logs:** `ValidateOpenApi` defaults `include_error_details` to `false`. Enable `.include_error_details(true)` in local tests or staging if you want `pointer` and verbose diagnostics returned in JSON error responses.
- **Strict RFC 3339 calendar dates:** `date` and `date-time` formats reject impossible calendar dates (such as `2025-02-30`) rather than normalizing them as PHP's `DateTime` does.
- **Strict null assertions and exact JSON Schema numeric equality:** Nullable or untyped schemas still evaluate `enum`, `const`, `not`, and composition keywords on `null` (so `enum` must explicitly list `null` to accept it). Numeric `enum` and `const` equality compares exact mathematical values across integers and floats (matching JSON Schema without lossy `f64` rounding beyond `2^53`).
- **Linear-time regexes:** Schema `pattern` assertions run on Rust's linear-time `regex` crate. Backreferences and lookarounds are rejected as `SchemaError::InvalidSchema`.

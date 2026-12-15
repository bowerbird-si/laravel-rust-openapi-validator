# Validation guide

Learn how `laravel-rust-openapi-validator` loads OpenAPI documents, matches paths and servers, validates parameters, security schemes, and bodies, and reports schema errors.

## Loading OpenAPI documents and `$ref` resolution

`ValidatorBuilder` loads OpenAPI 3.0 and 3.1 documents from six sources:

- `from_yaml(yaml)` and `from_json(json)` for in-memory strings (local `#/...` pointers only).
- `from_yaml_file(path)` and `from_json_file(path)` for local files with relative file `$ref` resolution confined to a canonical root directory (`with_ref_root(dir)`, defaulting to the entry file's parent directory).
- `from_spec(spec)` for a pre-parsed `OpenApiSpec` (or `spec_from_builder(&doc)` in the adapter crate).
- `from_spec_factory(closure)` for lazily constructing an `OpenApiSpec` on demand (equivalent to PHP's `setSchemaFactory`).

Remote `$ref` URIs (`http://`, `https://`, `file://`, and scheme-relative `//`) are rejected. Parsed documents can be cached across validator builds with `with_cache(Arc::new(MemorySpecCache::new()), ttl)` and `override_cache_key("my-spec")`.

## Path matching and servers

`PathFinder` resolves the matching operation for an HTTP request:

- Server base paths follow OpenAPI precedence: operation `servers` override path `servers`, which override root `servers`. Hostnames and schemes are ignored when matching paths.
- A trailing `/` on the request path is tolerated.
- Static paths take priority over parameterized paths. When multiple candidates have the same segment count, the candidates with the most exact literal segment matches win.
- If multiple candidates remain, `ServerRequestValidator` and `RequestValidator` try each in order and return the first operation that validates cleanly, or return `ValidationError::MultipleOperationsMismatch` if none match.
- `RequestValidator` distinguishes `ValidationError::NoPath` (unknown path) from `ValidationError::NoOperation` (known path, unmatched method).

Use `RoutedServerRequestValidator` when your router already knows the `OperationAddress` and you want to skip path discovery.

## Parameters and serialization styles

Operation-level parameters override path-level parameters with the same name and location. Scalar query, path, header, and cookie values are coerced to `boolean` (`true`, `false`, `1`, `0`), `integer`, or `number` when the parameter schema declares that type.

Supported styles:

- **Path (`in: path`)**: `simple` (default), `label` (`explode: true` and `false`), and `matrix` (`explode: true` and `false`).
- **Query (`in: query`)**: `form` (`explode: true` and `false`), `spaceDelimited`, `pipeDelimited`, and `deepObject` with nested properties.
- **Headers (`in: header`)**: matched case-insensitively on both requests and responses.
- **Cookies (`in: cookie`)**: read from parsed cookie maps on `HttpServerRequest` and from the `Cookie` header on `HttpRequest`.
- **JSON parameter content (`content: { application/json: ... }`)**: decoded as bounded JSON; malformed JSON produces `SchemaError::ContentTypeMismatch`.

## Security schemes

`SecurityValidator` evaluates operation `security` (falling back to root `security`; an explicit empty `security: []` on an operation disables global security):

- Array items combine with logical **OR**.
- Keys inside one object combine with logical **AND**.
- Supported schemes: `type: http` (`scheme: basic` requiring `Authorization: Basic ...`, `scheme: bearer` requiring `Authorization: Bearer ...`) and `type: apiKey` in `header`, `query`, or `cookie`.
- Unsupported HTTP schemes (such as `digest`), malformed `security` declarations, and unsupported scheme types (`oauth2`, `openIdConnect`) fail closed with `ValidationError::InvalidSchema`.

## Request and response bodies

When a request body or response defines a non-empty `content` map, a `Content-Type` header is required. Media type parameters such as `; charset=utf-8` are stripped, and matching follows RFC 7231 precedence: exact `type/subtype`, then `type/*`, then `*/*`.

- **JSON (`application/*json`)**: parsed with `laravel-rust-json-schema-core::parse_json_bounded`; invalid JSON returns `ValidationError::InvalidBody` with `BodyErrorKind::InvalidJson`.
- **Raw unipart bodies (`text/plain`, `application/octet-stream`, etc.)**: validated as strings against the media type schema.
- **`application/x-www-form-urlencoded`**: parsed into an object, coerced per property schema, and validated against an `object` schema.
- **`multipart/*`**: parses raw multipart payloads with bounded part and header counts, decodes `application/*json` parts, validates `encoding.contentType` (explicit values, wildcards, RFC 7231 parameters, and OpenAPI default content types by property type/format), and validates `encoding.headers`. On `HttpServerRequest` with an empty raw body, pre-parsed `parsed_body` and `uploaded_files` are validated together.

## Responses and callbacks

`ResponseValidator` looks up response definitions in OpenAPI order: exact status code (for example `201`), range (`2XX`), then `default`, returning `ValidationError::NoResponseCode` if none match.

`CallbackRequestValidator` and `CallbackResponseValidator` validate webhook requests and responses addressed by `CallbackAddress::new(path, method, callback_name, callback_method)`.

## Schema keywords, formats, and error pointers

`SchemaValidator` delegates leaf JSON Schema keywords (`minimum`, `maximum`, `exclusiveMinimum`, `exclusiveMaximum`, `multipleOf`, `minLength`, `maxLength`, `minItems`, `maxItems`, `uniqueItems`, `minProperties`, `maxProperties`) to `laravel-rust-json-schema-core`, runs precompiled `pattern` regexes on Rust's linear-time `regex` engine, validates `format: uri` via `laravel-rust-uri-core`, and implements OpenAPI 3.0 and core 3.1 assertions (`nullable`, `type` strings and 3.1 type arrays, boolean schemas, numeric `exclusiveMinimum`/`exclusiveMaximum`, conjunctive `$ref` sibling keywords, `const`, `readOnly`/`writeOnly` required-property scoping, `required`, `enum`, `items`, `properties`, `additionalProperties`, `allOf`, `anyOf`, `oneOf`, and `not`). Advanced JSON Schema 2020-12 vocabularies beyond this OpenAPI core set (such as `unevaluatedProperties` or `dependentRequired`) are not evaluated.

Built-in formats (`FormatRegistry::with_defaults()`): `byte`, `date`, `date-time`, `email`, `hostname`, `uri`, `uuid`, `ipv4`, `ipv6`, `float`, and `double`. Register custom formats per validator with `FormatRegistry::register_format`.

Every validation error carries structured context:

- `err.address()` returns the failing `ValidationAddress` (operation, response, or callback).
- `err.schema_error()` returns the innermost `SchemaError` (`KeywordMismatch`, `TypeMismatch`, `FormatMismatch`, `ContentTypeMismatch`, `NotEnoughValidSchemas`, or `TooManyValidSchemas`).
- `err.breadcrumb()` and `err.json_pointer()` return the nested data location (for example, `rows->1->score` and `/rows/1/score`).
- `err.verbose_message()` formats the error with its inner schema reason and breadcrumb chain.

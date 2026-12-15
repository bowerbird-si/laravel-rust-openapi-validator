#![no_main]

use laravel_rust_openapi_validator_core::{OpenApiSpec, SecurityLimits};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(text) = std::str::from_utf8(data) {
        let limits = SecurityLimits::new()
            .with_max_document_bytes(64 * 1024)
            .with_max_ref_depth(16);
        let _ = OpenApiSpec::from_yaml_str_with_limits(text, limits.clone());
        let _ = OpenApiSpec::from_json_str_with_limits(text, limits);
    }
});

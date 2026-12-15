#![no_main]

use laravel_rust_openapi_validator_core::{
    SecurityLimits, parse_cookie_header, parse_query_string,
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(text) = std::str::from_utf8(data) {
        let limits = SecurityLimits::new();
        let _ = parse_query_string(text, &limits);
        let _ = parse_cookie_header(&[text]);
    }
});

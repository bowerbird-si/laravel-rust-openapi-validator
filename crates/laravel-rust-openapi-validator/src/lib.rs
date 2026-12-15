//! Rust port of league/openapi-psr7-validator: TODO: one sentence on what laravel-rust-openapi-validator does.
//!
//! Upstream: <https://github.com/thephpleague/openapi-psr7-validator>
//!
//! ```
//! assert_eq!(laravel_rust_openapi_validator::version(), env!("CARGO_PKG_VERSION"));
//! ```
#![forbid(unsafe_code)]
#![deny(missing_docs)]

/// The version of this crate.
///
/// ```
/// assert!(!laravel_rust_openapi_validator::version().is_empty());
/// ```
pub fn version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

#[cfg(test)]
mod tests {
    #[test]
    fn version_is_set() {
        assert_eq!(super::version(), env!("CARGO_PKG_VERSION"));
    }
}

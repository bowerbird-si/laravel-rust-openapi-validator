//! Laravel for Rust service provider for OpenAPI validation.

use laravel::config::{Config, Env};
use laravel::container::{Container, Registrar};
use laravel::foundation::ServiceProvider;

use crate::config::OpenApiValidatorConfig;
use crate::middleware::ValidateOpenApi;

/// Registers the `openapi_validator` configuration section (`OPENAPI_VALIDATOR_*`) and, when
/// `spec_path` is configured, registers [`ValidateOpenApi`] in the application container.
///
/// ```
/// use laravel::Application;
/// use laravel_rust_openapi_validator::OpenApiValidatorServiceProvider;
///
/// let _builder = Application::configure().with_providers(|providers| {
///     providers.add(OpenApiValidatorServiceProvider::new());
/// });
/// ```
#[derive(Clone, Copy, Debug, Default)]
#[non_exhaustive]
pub struct OpenApiValidatorServiceProvider;

impl OpenApiValidatorServiceProvider {
    /// Creates the service provider.
    #[must_use]
    pub const fn new() -> Self {
        Self
    }
}

impl ServiceProvider for OpenApiValidatorServiceProvider {
    fn config(&self, config: &mut Config, env: &Env) {
        config.discover(env!("CARGO_CRATE_NAME"), env);
    }

    fn register(&self, app: &mut Registrar) {
        app.singleton(|app: Container| async move {
            let config = app.config().section::<OpenApiValidatorConfig>().clone();
            ValidateOpenApi::from_config(&config).map_err(|error| laravel::abort_with(500, error.to_string()))
        });
    }

    async fn boot(&self, app: &Container) -> laravel::Result<()> {
        let config = app.config().section::<OpenApiValidatorConfig>();
        config
            .validate()
            .map_err(|error| laravel::abort_with(500, error.to_string()))?;
        if config.spec_path.is_some() {
            app.resolve::<ValidateOpenApi>().await?;
        }
        Ok(())
    }
}

#![doc = include_str!("../README.md")]

pub mod authorize;
pub mod config;
pub mod endpoints;
pub mod guard;
pub mod provider;
pub mod scopes;
pub mod service;
pub mod storage;

pub use config::OAuthConfig;
pub use guard::{Grant, OAuthTokens, RequireToken, subject};
pub use provider::OAuthServiceProvider;
pub use scopes::ScopeGrant;
pub use service::OAuth;
pub use storage::LaravelStorage;

laravel::db::migrations!(fn package_migrations = "database/migrations");

/// The crate's migrations: the `oauth_clients`, `oauth_codes`, `oauth_families` and `oauth_tokens` tables.
/// `OAuthServiceProvider` registers them, so `laravel migrate` runs them with the application's own.
#[must_use]
pub fn migrations() -> laravel::db::Migrations {
    package_migrations()
}

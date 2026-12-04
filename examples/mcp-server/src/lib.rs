//! An MCP server on Laravel Rust that MCP clients connect to with OAuth: see the README.

pub mod http;
pub mod models;
#[path = "../database/seeders/mod.rs"]
pub mod seeders;

use laravel::auth::Authenticate;
use laravel::foundation::ApplicationBuilder;
use laravel::{Application, model};
use oauth_provider_laravel::{OAuthServiceProvider, OAuthTokens, RequireToken};

use crate::http::{login, mcp};
use crate::models::User;

/// The users the session guard and the OAuth tokens both sign in.
pub type Users = model::Users<User>;

laravel::db::migrations!(fn migrations = "database/migrations");

/// The application, as `main` runs it.
pub fn configure() -> ApplicationBuilder {
    Application::configure()
        .with_migrations(migrations())
        .with_providers(|providers| {
            // The authorization server: discovery, registration, the consent page, tokens and the OAuth tables.
            providers.add(OAuthServiceProvider::<Users>::new());
        })
        .with_auth(|auth, _| {
            auth.session::<Users>();
        })
        .with_routing(|routing, _| {
            routing
                .web(|route| {
                    route.get("/", login::home);
                    route.get("/login", login::show);
                    route.post("/login", login::login);
                    route.post("/logout", login::logout);
                })
                .routes(|route| {
                    // The MCP server. `RequireToken` answers a request without a live token with the 401 challenge
                    // MCP clients discover the authorization server from; `OAuthTokens` signs in the token's user.
                    route.middleware(RequireToken::new()).middleware(Authenticate::via::<OAuthTokens<Users>>()).group(
                        |route| {
                            route.post("/mcp", mcp::handle);
                        },
                    );
                })
                .health("/up");
        })
}

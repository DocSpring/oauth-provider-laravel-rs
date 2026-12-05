//! `OAuthServiceProvider`: installs the authorization server into an application.

use std::marker::PhantomData;
use std::sync::Arc;

use laravel::auth::{Authenticate, UserProvider};
use laravel::config::{Config as LaravelConfig, Env};
use laravel::console::{Console, command};
use laravel::container::{Container, Inject, Registrar};
use laravel::foundation::ServiceProvider;
use serde::Serialize;

use crate::config::OAuthConfig;
use crate::guard::OAuthTokens;
use crate::scopes::{ScopeGrant, ScopePolicy};
use crate::service::{Configure, OAuth, provider_config};
use crate::{authorize, endpoints};

/// Installs the authorization server: its configuration, the `OAuth` service, the endpoints and consent page, the
/// `OAuthTokens<P>` request guard, the tables and the `oauth:prune` command (scheduled daily).
///
/// `P` is the user provider your session guard uses, such as `model::Users<User>`:
///
/// ```ignore
/// Application::configure()
///     .with_providers(|providers| {
///         providers.add(OAuthServiceProvider::<model::Users<User>>::new());
///     })
/// ```
pub struct OAuthServiceProvider<P: UserProvider> {
    configure: Option<Configure>,
    scopes: ScopePolicy<P::User>,
    provider: PhantomData<fn() -> P>,
}

impl<P: UserProvider> std::fmt::Debug for OAuthServiceProvider<P> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OAuthServiceProvider").finish_non_exhaustive()
    }
}

impl<P: UserProvider> Default for OAuthServiceProvider<P> {
    fn default() -> Self {
        Self { configure: None, scopes: ScopePolicy::default(), provider: PhantomData }
    }
}

impl<P: UserProvider> OAuthServiceProvider<P> {
    /// The provider, configured from the environment (`OAuthConfig`).
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Edits the `oauth_provider::Config` built from the environment, for settings the environment can't express:
    ///
    /// ```ignore
    /// OAuthServiceProvider::<model::Users<User>>::new().configure(|config| {
    ///     config.with_resource_scopes("https://example.com/mcp", &["mcp"]).with_lifetimes(Lifetimes {
    ///         access: chrono::Duration::minutes(15),
    ///         ..Lifetimes::default()
    ///     })
    /// })
    /// ```
    #[must_use]
    pub fn configure(
        mut self,
        configure: impl Fn(oauth_provider::Config) -> oauth_provider::Config + Send + Sync + 'static,
    ) -> Self {
        self.configure = Some(Arc::new(configure));
        self
    }

    /// Decides what the signed-in person may grant on the consent page, in place of the scopes the app asked for:
    /// narrow them, change them, or refuse with a message the page shows ([`crate::scopes`]). The consent page shows
    /// what the hook grants, and an approval that asks for anything else is refused.
    ///
    /// ```ignore
    /// OAuthServiceProvider::<model::Users<User>>::new()
    ///     .restrict_scopes(&["admin"])
    ///     .grant_scopes(|user, req| {
    ///         if req.resource.ends_with("/mcp/admin") {
    ///             if user.staff {
    ///                 Ok(ScopeGrant::default().and_restricted(&["admin"]))
    ///             } else {
    ///                 Err("Only staff can connect here.".into())
    ///             }
    ///         } else {
    ///             Ok(ScopeGrant::new(&["mcp"]))
    ///         }
    ///     })
    /// ```
    #[must_use]
    pub fn grant_scopes(
        mut self,
        hook: impl Fn(&P::User, &oauth_provider::AuthorizationRequest) -> Result<ScopeGrant, String> + Send + Sync + 'static,
    ) -> Self {
        self.scopes.hook = Some(Arc::new(hook));
        self
    }

    /// Scopes only the [`grant_scopes`](Self::grant_scopes) hook can grant, by naming them
    /// ([`ScopeGrant::and_restricted`]): without a hook, the consent page never grants them, whatever the app asks for.
    /// Each must be one of the server's scopes, or the application doesn't boot.
    #[must_use]
    pub fn restrict_scopes<S: AsRef<str>>(mut self, scopes: &[S]) -> Self {
        self.scopes.restricted.extend(scopes.iter().map(|s| s.as_ref().to_string()));
        self
    }

    fn final_config(&self, config: &LaravelConfig) -> oauth_provider::Config {
        let section = config.section::<OAuthConfig>();
        let app = &config.app;
        let oauth = provider_config(section, &app.url, &app.name);
        match &self.configure {
            Some(configure) => configure(oauth),
            None => oauth,
        }
    }
}

fn path_of(url: &str) -> String {
    url::Url::parse(url).map_or_else(|_| url.to_string(), |u| u.path().to_string())
}

impl<P> ServiceProvider for OAuthServiceProvider<P>
where
    P: UserProvider,
    P::User: Serialize,
{
    fn config(&self, config: &mut LaravelConfig, env: &Env) {
        config.discover(env!("CARGO_CRATE_NAME"), env);
    }

    fn register(&self, app: &mut Registrar) {
        let oauth = self.final_config(app.config());
        let configure = self.configure.clone();
        app.singleton(move |app: Container| {
            let configure = configure.clone();
            async move { OAuth::from_config(app.config(), configure.as_ref()) }
        });
        app.singleton(|container: Container| async move { Ok(OAuthTokens::<P>::new(container)) });
        let scopes = self.scopes.clone();
        app.singleton(move |_: Container| {
            let scopes = scopes.clone();
            async move { Ok(scopes) }
        });

        let paths = endpoints::paths(&oauth);
        app.routing().routes(move |route| {
            for path in &paths {
                route.any(path, endpoints::forward);
            }
        });
        let authorize_path = path_of(&oauth.authorization_endpoint);
        app.routing().web(move |route| {
            route.middleware(Authenticate).group(|route| {
                route.get(&authorize_path, authorize::show::<P>);
                route.post(&authorize_path, authorize::decide::<P>);
            });
        });

        app.views().namespace("oauth", laravel::embed!("resources/views"));
        app.migrations().add(crate::migrations());
        app.discover(env!("CARGO_CRATE_NAME"));
        app.schedule().command("oauth:prune").daily();
    }

    async fn boot(&self, app: &Container) -> laravel::Result<()> {
        // Build the provider now, so a bad configuration stops the application from starting.
        let oauth = app.resolve::<OAuth>().await?;
        // A restricted scope the server doesn't have (a typo, another case) would restrict nothing.
        if let Some(missing) = self.scopes.restricted.iter().find(|s| !oauth.config().scopes.contains(s)) {
            return Err(laravel::Error::msg(format!(
                "restrict_scopes names \"{missing}\", which isn't one of the OAuth server's scopes ({})",
                oauth.config().scopes.join(", ")
            )));
        }
        Ok(())
    }
}

/// Delete expired tokens, spent codes and clients that never connected.
#[command("oauth:prune")]
pub async fn prune(
    /// Keep anything that expired within this many days.
    #[arg(long, default_value_t = 7)]
    days: i64,
    oauth: Inject<OAuth>,
    console: &mut Console,
) -> laravel::Result<()> {
    let swept = oauth.prune(days).await?;
    console.info(format!("Pruned {} tokens, {} codes and {} clients.", swept.tokens, swept.codes, swept.clients));
    Ok(())
}

//! The `OAuth` service: the configured `oauth_provider::Provider`, shared by the endpoints, the guard and your code.

use std::sync::Arc;

use chrono::Utc;
use laravel::config::Config as LaravelConfig;
use oauth_provider::storage::{Connection, Revoked};
use oauth_provider::{Config, Prefixes, Provider, Storage};

use crate::config::OAuthConfig;
use crate::storage::LaravelStorage;

/// Edits the `oauth_provider::Config` built from the environment.
pub(crate) type Configure = Arc<dyn Fn(Config) -> Config + Send + Sync>;

/// The authorization server. Inject it (`Inject<OAuth>`) to list or end a person's connections from a settings
/// page, or to use the `oauth_provider::Provider` directly.
#[derive(Clone)]
pub struct OAuth {
    provider: Arc<Provider<LaravelStorage>>,
    storage: LaravelStorage,
    /// oauth-provider-axum's JSON endpoints, which `endpoints::forward` hands requests to.
    pub(crate) endpoints: axum::Router,
}

impl std::fmt::Debug for OAuth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OAuth").field("issuer", &self.provider.config().issuer).finish_non_exhaustive()
    }
}

/// The `oauth_provider::Config` for this section, before `configure` edits it.
pub(crate) fn provider_config(section: &OAuthConfig, app_url: &str, app_name: &str) -> Config {
    let issuer = section.issuer.clone().unwrap_or_else(|| app_url.to_string());
    let issuer = issuer.trim_end_matches('/').to_string();
    let authorization_endpoint = match section.authorization_endpoint.as_deref().map(str::trim) {
        Some(url) if !url.is_empty() => url.to_string(),
        _ => format!("{issuer}/oauth/authorize"),
    };
    let mut config = oauth_provider_mcp::mcp_config(&issuer, &authorization_endpoint);
    let resources: Vec<&str> = section.resources.iter().map(|r| r.trim()).filter(|r| !r.is_empty()).collect();
    if !resources.is_empty() {
        config.resources = resources.iter().map(ToString::to_string).collect();
    }
    let scopes: Vec<&str> = section.scopes.iter().map(|s| s.trim()).filter(|s| !s.is_empty()).collect();
    if !scopes.is_empty() {
        config = config.with_scopes(&scopes);
    }
    config = config.with_service_name(section.service_name.as_deref().unwrap_or(app_name));
    if let Some(prefix) = section.token_prefix.as_deref().filter(|p| !p.is_empty()) {
        config = config.with_prefixes(Prefixes {
            access: format!("{prefix}at_"),
            refresh: format!("{prefix}rt_"),
            client_secret: format!("{prefix}cs_"),
        });
    }
    if !section.dynamic_registration {
        config = config.without_dynamic_registration();
    }
    if !section.metadata_documents {
        config = config.without_metadata_documents();
    }
    config.allow_http = section.allow_http;
    config
}

impl OAuth {
    pub(crate) fn from_config(config: &LaravelConfig, configure: Option<&Configure>) -> laravel::Result<Self> {
        let section = config.section::<OAuthConfig>();
        let app = &config.app;
        let mut oauth = provider_config(section, &app.url, &app.name);
        if let Some(configure) = configure {
            oauth = configure(oauth);
        }
        let storage = match &section.connection {
            Some(name) => LaravelStorage::on(name.clone()),
            None => LaravelStorage::new(),
        };
        let documents = oauth_provider_mcp::HttpDocuments::new()
            .map_err(|e| laravel::Error::msg(format!("the client metadata document fetcher: {e}")))?;
        let provider = Provider::new(oauth, storage.clone())
            .map_err(|e| laravel::Error::msg(format!("the OAuth configuration is invalid: {}", e.0)))?
            .with_documents(documents);
        let provider = Arc::new(provider);
        let endpoints = oauth_provider_axum::endpoints(provider.clone());
        Ok(Self { provider, storage, endpoints })
    }

    /// The `oauth_provider::Provider`.
    #[must_use]
    pub fn provider(&self) -> &Arc<Provider<LaravelStorage>> {
        &self.provider
    }

    /// The configuration in use.
    #[must_use]
    pub fn config(&self) -> &Config {
        self.provider.config()
    }

    /// The apps connected to this person's account (`subject` is [`crate::subject`] of the user), newest first.
    ///
    /// # Errors
    /// A database error.
    pub async fn connections(&self, subject: &str) -> laravel::Result<Vec<Connection>> {
        self.storage.connections(subject, Utc::now()).await.map_err(storage_error)
    }

    /// Disconnects one app from this person's account: revokes its tokens and unused codes. Returns how many tokens
    /// were revoked.
    ///
    /// # Errors
    /// A database error.
    pub async fn disconnect(&self, subject: &str, client_id: &str) -> laravel::Result<u64> {
        self.storage.disconnect(subject, client_id, Utc::now()).await.map_err(storage_error)
    }

    /// Disconnects every app from this person's account, such as when they change their password or close their
    /// account.
    ///
    /// # Errors
    /// A database error.
    pub async fn disconnect_all(&self, subject: &str) -> laravel::Result<u64> {
        self.storage.disconnect_all(subject, Utc::now()).await.map_err(storage_error)
    }

    /// Ends every connection this person has to one resource, whatever the app: their access and refresh tokens for
    /// it stop working, and a code they approved for it but no app has exchanged yet can't be. Their connections to
    /// other resources stay. For taking away access to one endpoint, such as a staff-only one when someone stops being
    /// staff. Returns what it revoked; calling it again returns zeroes.
    ///
    /// ```no_run
    /// # async fn example(oauth: &oauth_provider_laravel::OAuth) -> laravel::Result<()> {
    /// let revoked = oauth.disconnect_resource("user-pid", "https://mcp.example.com/mcp/admin").await?;
    /// println!("{} connections revoked", revoked.families);
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// # Errors
    /// A database error.
    pub async fn disconnect_resource(&self, subject: &str, resource: &str) -> laravel::Result<Revoked> {
        self.provider.disconnect_resource(subject, resource).await.map_err(storage_error)
    }

    /// Deletes what's no use any more: tokens whose refresh token expired, codes and families nothing refers to,
    /// and clients that registered but never connected, all older than `days` days. `oauth:prune` runs it.
    ///
    /// # Errors
    /// A database error.
    pub async fn prune(&self, days: i64) -> laravel::Result<oauth_provider::storage::Swept> {
        let before = Utc::now() - chrono::Duration::days(days);
        self.storage.sweep(before).await.map_err(storage_error)
    }
}

pub(crate) fn storage_error(e: oauth_provider::StorageError) -> laravel::Error {
    laravel::Error::msg(format!("OAuth storage: {e}"))
}

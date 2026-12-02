//! The `oauth` configuration section, read from the environment.

use laravel::config::Section;

/// The authorization server's settings. Every one has a default, so a new application needs none of them: the
/// issuer is `APP_URL`, and the one protected resource is the MCP server at `<APP_URL>/mcp`.
///
/// Anything the environment can't express (token lifetimes, more known clients, an introspection secret) goes in
/// [`OAuthServiceProvider::configure`](crate::OAuthServiceProvider::configure), which edits the
/// `oauth_provider::Config` built from this section.
#[derive(Debug, Clone, Section)]
pub struct OAuthConfig {
    /// The authorization server's URL, which tokens name as their issuer. `APP_URL` when unset.
    #[env("OAUTH_ISSUER")]
    pub issuer: Option<String>,

    /// Where people approve a client: the consent page, which needs the browser's session. `<issuer>/oauth/authorize`
    /// when unset. Set it when the issuer is on another host than the web app's sessions, such as an issuer on
    /// `mcp.example.com` with its consent page on `app.example.com/oauth/authorize`. The page is served on this URL's
    /// path.
    #[env("OAUTH_AUTHORIZATION_ENDPOINT")]
    pub authorization_endpoint: Option<String>,

    /// The protected resources' URLs, comma-separated, such as `https://example.com/mcp`. A token is bound to the one
    /// it was issued for (RFC 8707). `<issuer>/mcp` when unset.
    #[env("OAUTH_RESOURCES", separator = ",")]
    pub resources: Vec<String>,

    /// The scopes clients may ask for, comma-separated; the first is the default. `mcp` when unset.
    #[env("OAUTH_SCOPES", separator = ",")]
    pub scopes: Vec<String>,

    /// The name the consent page gives your service. `APP_NAME` when unset.
    #[env("OAUTH_SERVICE_NAME")]
    pub service_name: Option<String>,

    /// A prefix for tokens and client secrets, so secret scanners can recognise them: `acme_` gives access tokens
    /// that start `acme_at_`, refresh tokens `acme_rt_` and client secrets `acme_cs_`. oauth-provider's `oat_`,
    /// `ort_` and `ocs_` when unset.
    #[env("OAUTH_TOKEN_PREFIX")]
    pub token_prefix: Option<String>,

    /// Whether clients may register themselves (RFC 7591). MCP clients that don't publish a client ID metadata
    /// document need it.
    #[env("OAUTH_DYNAMIC_REGISTRATION", default = true)]
    pub dynamic_registration: bool,

    /// Whether clients may identify themselves with a client ID metadata document, the MCP spec's preferred way.
    #[env("OAUTH_METADATA_DOCUMENTS", default = true)]
    pub metadata_documents: bool,

    /// The database connection that holds the OAuth tables. The default connection when unset.
    #[env("OAUTH_DB_CONNECTION")]
    pub connection: Option<String>,

    /// Allow `http://` issuer and resource URLs, for a development server reached by a LAN name. `localhost` and
    /// `127.0.0.1` are always allowed.
    #[env("OAUTH_ALLOW_HTTP", default = false)]
    pub allow_http: bool,
}

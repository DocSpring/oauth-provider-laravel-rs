//! Protecting routes with access tokens: the `RequireToken` middleware, the `OAuthTokens` request guard and the
//! `Grant` extractor.
//!
//! `RequireToken` checks the bearer token for the route's resource. A request without a live token gets a `401`
//! whose `WWW-Authenticate` challenge names the resource's metadata (RFC 9728, section 5.1), which is how MCP clients
//! find the authorization server; a request whose token lacks a scope gets a `403` with `insufficient_scope`. A
//! request with a live token goes on with its [`Grant`] in the request.
//!
//! `OAuthTokens` is a request guard that turns the grant into your user, so `Auth<User>`, `Authenticated<User>` and
//! `request.user()` work as on any other route. Put both on the route, `RequireToken` first:
//!
//! ```ignore
//! use laravel::auth::Authenticate;
//! use laravel::model;
//! use oauth_provider_laravel::{OAuthTokens, RequireToken};
//!
//! route
//!     .middleware(RequireToken::new())
//!     .middleware(Authenticate::via::<OAuthTokens<model::Users<User>>>())
//!     .group(|route| {
//!         route.post("/mcp", mcp::handle);
//!     });
//! ```

use std::marker::PhantomData;

use laravel::auth::{Authenticatable, RequestGuard, UserProvider};
use laravel::container::Container;
use laravel::http::{Middleware, Next, Request, Response, header};
use oauth_provider::{Refusal, Verified};
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::Value;

use crate::service::OAuth;

/// The subject a user's tokens act as: their ID, as text. A string ID is used as it is, and any other ID (a number,
/// a UUID) as its JSON.
///
/// # Panics
/// When the ID doesn't serialize, which an `Authenticatable` ID always does.
#[must_use]
pub fn subject<U: Authenticatable>(user: &U) -> String {
    subject_of(&user.auth_id())
}

pub(crate) fn subject_of<I: Serialize>(id: &I) -> String {
    match serde_json::to_value(id).expect("a user's ID serializes") {
        Value::String(s) => s,
        other => other.to_string(),
    }
}

/// The user ID a subject names, or `None` if it isn't one of this application's IDs.
pub(crate) fn id_of<I: DeserializeOwned>(subject: &str) -> Option<I> {
    serde_json::from_str(subject).ok().or_else(|| serde_json::from_value(Value::String(subject.to_string())).ok())
}

/// The grant a request's access token carries: whose it is, which app holds it, its scopes and its resource.
/// `RequireToken` puts it in the request; take it as a handler argument.
#[derive(Debug, Clone)]
pub struct Grant(pub Verified);

impl Grant {
    /// The subject: [`subject`] of the user who approved the connection.
    #[must_use]
    pub fn subject(&self) -> &str {
        &self.0.subject
    }

    /// The app's client ID.
    #[must_use]
    pub fn client_id(&self) -> &str {
        &self.0.client_id
    }

    /// The scopes granted.
    #[must_use]
    pub fn scopes(&self) -> &[String] {
        &self.0.scopes
    }

    /// Whether the token has this scope.
    #[must_use]
    pub fn can(&self, scope: &str) -> bool {
        self.0.scopes.iter().any(|s| s == scope)
    }

    /// Refuses the request unless the token has every one of these scopes: a `403` whose challenge names them, so an
    /// MCP client can ask the person for more (step-up authorization).
    ///
    /// # Errors
    /// The `403`.
    pub fn require(&self, scopes: &[&str]) -> laravel::Result<()> {
        self.0.require(scopes).map_err(|refusal| {
            let challenge = oauth_provider::provider::challenge(&self.0.resource, &[], &refusal);
            refused(&refusal, &challenge)
        })
    }
}

impl<S: Send + Sync> axum::extract::FromRequestParts<S> for Grant {
    type Rejection = laravel::Error;

    async fn from_request_parts(parts: &mut axum::http::request::Parts, _: &S) -> Result<Self, Self::Rejection> {
        parts
            .extensions
            .get::<Self>()
            .cloned()
            .ok_or_else(|| laravel::Error::msg("`Grant` is only available on routes behind `RequireToken`"))
    }
}

/// The error for a refused token: a `401` (no live token), a `403` (missing scopes) or a `503` (the token couldn't
/// be checked), with the `WWW-Authenticate` challenge on the 401 and 403.
fn refused(refusal: &Refusal, challenge: &str) -> laravel::Error {
    match refusal {
        Refusal::Unavailable(_) => laravel::abort(503).with_header(header::RETRY_AFTER, "5"),
        Refusal::InsufficientScope { .. } => {
            laravel::abort(403).with_header(header::WWW_AUTHENTICATE, challenge.to_string())
        }
        _ => laravel::abort(401).with_header(header::WWW_AUTHENTICATE, challenge.to_string()),
    }
}

/// Middleware that lets through only requests with a live access token for one resource, and puts their [`Grant`]
/// in the request. CORS preflights (`OPTIONS`) pass.
#[derive(Debug, Clone, Default)]
pub struct RequireToken {
    resource: Option<String>,
    scopes: Vec<String>,
}

impl RequireToken {
    /// For the first resource in the configuration: the MCP server at `<issuer>/mcp`, unless `OAUTH_RESOURCES`
    /// says otherwise.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// For this resource, which must be one of the configured resources.
    #[must_use]
    pub fn for_resource(resource: impl Into<String>) -> Self {
        Self { resource: Some(resource.into()), scopes: vec![] }
    }

    /// Also require these scopes, refusing a token without them with a `403` challenge.
    #[must_use]
    pub fn scopes(mut self, scopes: &[&str]) -> Self {
        self.scopes = scopes.iter().map(ToString::to_string).collect();
        self
    }
}

impl Middleware for RequireToken {
    async fn handle(&self, mut request: Request, next: Next) -> laravel::Result<Response> {
        if request.method() == laravel::http::Method::OPTIONS {
            return Ok(next.run(request).await);
        }
        let oauth = laravel::container::resolve::<OAuth>().await?;
        let provider = oauth.provider();
        let resource = match &self.resource {
            Some(r) => r.clone(),
            None => provider.config().resources.first().cloned().unwrap_or_default(),
        };
        let token = oauth_provider::bearer(request.header(header::AUTHORIZATION));
        let refusal = match token {
            None => Refusal::Missing,
            Some(token) => match provider.verify(token, &resource).await {
                Err(e) => Refusal::Unavailable(e.to_string()),
                Ok(Err(refusal)) => refusal,
                Ok(Ok(verified)) => {
                    let scopes: Vec<&str> = self.scopes.iter().map(String::as_str).collect();
                    match verified.require(&scopes) {
                        Err(refusal) => refusal,
                        Ok(()) => {
                            request.extensions_mut().insert(Grant(verified));
                            return Ok(next.run(request).await);
                        }
                    }
                }
            },
        };
        Err(refused(&refusal, &provider.challenge(&resource, &refusal)))
    }
}

/// A request guard that authenticates the user whose access token the request carries, for
/// `Authenticate::via::<OAuthTokens<P>>()`, where `P` is the user provider your session guard uses, such as
/// `model::Users<User>`. It needs `RequireToken` before it on the route, and finds no user without it.
/// `OAuthServiceProvider<P>` registers it.
pub struct OAuthTokens<P> {
    container: Container,
    provider: PhantomData<fn() -> P>,
}

impl<P> OAuthTokens<P> {
    pub(crate) fn new(container: Container) -> Self {
        Self { container, provider: PhantomData }
    }
}

impl<P> std::fmt::Debug for OAuthTokens<P> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("OAuthTokens")
    }
}

impl<P: UserProvider> RequestGuard for OAuthTokens<P> {
    type User = P::User;

    async fn user(&self, request: &Request) -> laravel::Result<Option<P::User>> {
        let Some(grant) = request.extension::<Grant>() else { return Ok(None) };
        let Some(id) = id_of::<<P::User as Authenticatable>::Id>(grant.subject()) else { return Ok(None) };
        // `__resolve` is how the session guard finds its provider too: `model::Users` builds itself, and any other
        // provider comes from the container.
        let users = P::__resolve(self.container.clone()).await?;
        users.find(&id).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn subjects_round_trip_for_numeric_and_string_ids() {
        assert_eq!(subject_of(&42_i64), "42");
        assert_eq!(id_of::<i64>("42"), Some(42));
        assert_eq!(subject_of(&"user-7"), "user-7");
        assert_eq!(id_of::<String>("user-7"), Some("user-7".to_string()));
        assert_eq!(id_of::<String>("42"), Some("42".to_string()));
        assert_eq!(id_of::<i64>("user-7"), None);
    }
}

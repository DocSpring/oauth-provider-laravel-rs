//! The JSON endpoints a client calls itself: both metadata documents, dynamic registration, token, revocation and
//! introspection. They're oauth-provider-axum's, mounted on Laravel routes outside the `web` and `api` groups (no
//! session, no CSRF check, no prefix), at the paths the configuration names.

use laravel::container::Inject;
use laravel::http::{Request, Response};
use oauth_provider::Config;
use tower::ServiceExt;

use crate::service::OAuth;

fn path_of(url: &str) -> String {
    url::Url::parse(url).map_or_else(|_| url.to_string(), |u| u.path().to_string())
}

/// Every path the JSON endpoints answer on, as oauth-provider-axum's router routes them.
pub(crate) fn paths(c: &Config) -> Vec<String> {
    let mut paths = vec!["/.well-known/oauth-authorization-server".to_string()];
    // RFC 8414, section 3: an issuer with a path has its metadata at the well-known path followed by that path.
    let issuer_path = path_of(&c.issuer);
    let issuer_path = issuer_path.trim_end_matches('/');
    if !issuer_path.is_empty() {
        paths.push(format!("/.well-known/oauth-authorization-server{issuer_path}"));
    }
    paths.push("/.well-known/oauth-protected-resource".to_string());
    for resource in &c.resources {
        paths.push(path_of(&oauth_provider::resource::metadata_url(resource)));
    }
    paths.push(path_of(&c.token_endpoint));
    paths.push(path_of(&c.revocation_endpoint));
    paths.extend(c.registration_endpoint.as_deref().map(path_of));
    paths.extend(c.introspection_endpoint.as_deref().map(path_of));
    paths.sort();
    paths.dedup();
    paths
}

/// Hands the request to oauth-provider-axum's router.
pub async fn forward(oauth: Inject<OAuth>, request: Request) -> Response {
    let router = oauth.endpoints.clone();
    match router.oneshot(request.into_http()).await {
        Ok(response) => Response::from_http(response),
        Err(never) => match never {},
    }
}

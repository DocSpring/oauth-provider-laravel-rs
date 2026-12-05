//! The authorization endpoint, which a person opens in their browser: `GET /oauth/authorize` shows the consent page,
//! `POST /oauth/authorize` takes their decision.
//!
//! Both routes are in the `web` group behind `Authenticate`, so they use the application's own sign-in: a guest goes
//! to the login page (`#[laravel::auth::page(login)]`) and comes back to the consent page once signed in, as with any
//! other protected page. The `web` group's CSRF check protects the form.
//!
//! The consent page is the view `oauth::authorize`. Override it by copying the crate's
//! `resources/views/authorize.html` to `resources/views/vendor/oauth/authorize.html` in your application.

use laravel::auth::{Auth, Authenticatable, UserProvider};
use laravel::container::Inject;
use laravel::http::{Request, Response, StatusCode, header};
use laravel::view::data;
use oauth_provider::{AuthorizationRequest, parse_params};
use serde::Serialize;

use crate::guard::subject;
use crate::scopes::{ScopeGrant, ScopePolicy, same_scopes};
use crate::service::OAuth;

/// The consent page's headers: never cached, never framed, and a Referer only to this site, so the form posts with
/// a real `Origin`.
fn page(response: impl laravel::http::IntoResponse, status: StatusCode) -> Response {
    let mut response = Response::new(response).with_status(status);
    let headers = response.headers_mut();
    headers.insert(header::CACHE_CONTROL, header::HeaderValue::from_static("private, no-store"));
    headers.insert(header::X_FRAME_OPTIONS, header::HeaderValue::from_static("DENY"));
    headers.insert(header::REFERRER_POLICY, header::HeaderValue::from_static("same-origin"));
    response
}

/// The redirect back to the app. The code is in its URL, so the app's page mustn't see this one as a Referer.
fn back_to_app(to: &str) -> laravel::Result<Response> {
    let mut response = Response::new(()).with_status(StatusCode::SEE_OTHER);
    let headers = response.headers_mut();
    headers.insert(
        header::LOCATION,
        header::HeaderValue::from_str(to).map_err(|_| laravel::Error::msg("the redirect URL isn't a valid header"))?,
    );
    headers.insert(header::CACHE_CONTROL, header::HeaderValue::from_static("private, no-store"));
    headers.insert(header::REFERRER_POLICY, header::HeaderValue::from_static("no-referrer"));
    Ok(response)
}

fn error_page(status: u16, message: &str) -> Response {
    let status = StatusCode::from_u16(status).unwrap_or(StatusCode::BAD_REQUEST);
    page(laravel::view("oauth::error", data! { message, status => status.as_u16() }), status)
}

#[derive(Serialize)]
struct Field {
    name: String,
    value: String,
}

/// What the consent view gets: the scopes are what's granted, and the form carries them in place of the request's.
fn consent<U: Authenticatable + Serialize>(
    oauth: &OAuth,
    req: &AuthorizationRequest,
    grant: &ScopeGrant,
    user: &U,
) -> Response {
    let config = oauth.config();
    let screen = oauth.provider().consent(req);
    let about = screen.about(&config.service_name);
    let warning = screen.warning();
    let notice = grant.warning.clone();
    let hidden: Vec<Field> = req
        .params
        .iter()
        .filter(|(name, _)| name != "scope")
        .map(|(name, value)| Field { name: name.clone(), value: value.clone() })
        .chain((!grant.scopes.is_empty()).then(|| Field { name: "scope".into(), value: grant.scopes.join(" ") }))
        .collect();
    let client = &req.client;
    page(
        laravel::view(
            "oauth::authorize",
            data! {
                service_name => config.service_name.clone(),
                client_name => client.name.clone(),
                client_id => client.client_id.clone(),
                client_uri => client.client_uri.clone(),
                about,
                warning,
                notice,
                scopes => grant.scopes.clone(),
                hidden,
                user,
            },
        ),
        StatusCode::OK,
    )
}

/// `GET /oauth/authorize`: checks the request and shows the consent page to the signed-in person, with what they may
/// grant ([`crate::scopes`]).
pub async fn show<P>(
    oauth: Inject<OAuth>,
    policy: Inject<ScopePolicy<P::User>>,
    auth: Auth<P::User>,
    request: Request,
) -> laravel::Result<Response>
where
    P: UserProvider,
    P::User: Serialize,
{
    let params = match parse_params(request.uri().query().unwrap_or_default()) {
        Ok(p) => p,
        Err(why) => return Ok(error_page(400, &why)),
    };
    let req = match oauth.provider().authorization(&params).await {
        Ok(req) => req,
        Err(e) => return Ok(error_page(e.status, &e.message)),
    };
    let Some(user) = auth.user().await? else { laravel::abort!(401) };
    match policy.grant(&user, &req, &oauth.config().scopes) {
        Ok(grant) => Ok(consent(&oauth, &req, &grant, &user)),
        Err(why) => Ok(error_page(403, &why)),
    }
}

/// `POST /oauth/authorize`: approves or denies, then sends the person back to the app. An approval grants what the
/// consent page showed: one that asks for other scopes than the person may grant is refused.
pub async fn decide<P>(
    oauth: Inject<OAuth>,
    policy: Inject<ScopePolicy<P::User>>,
    auth: Auth<P::User>,
    mut request: Request,
) -> laravel::Result<Response>
where
    P: UserProvider,
{
    request.load_input().await?;
    let body = request.content().cloned().unwrap_or_default();
    let form =
        match std::str::from_utf8(&body).map_err(|_| "The form couldn't be read.".to_string()).and_then(parse_params) {
            Ok(form) => form,
            Err(why) => return Ok(error_page(400, &why)),
        };
    let req = match oauth.provider().authorization(&form).await {
        Ok(req) => req,
        Err(e) => return Ok(error_page(e.status, &e.message)),
    };
    let Some(user) = auth.user().await? else { laravel::abort!(401) };
    match form.get("decision").map(String::as_str) {
        Some("approve") => {
            let grant = match policy.grant(&user, &req, &oauth.config().scopes) {
                Ok(grant) => grant,
                Err(why) => return Ok(error_page(403, &why)),
            };
            if !same_scopes(&grant.scopes, &req.scopes) {
                return Ok(error_page(
                    403,
                    &format!(
                        "The app asked for \"{}\", and this account can grant \"{}\" here. Start connecting it again.",
                        req.scopes.join(" "),
                        grant.scopes.join(" ")
                    ),
                ));
            }
            let to = oauth
                .provider()
                .approve(&req, &subject(&user), &grant.scopes)
                .await
                .map_err(crate::service::storage_error)?;
            back_to_app(&to)
        }
        Some("deny") => back_to_app(&oauth.provider().deny(&req)),
        _ => Ok(error_page(400, "Choose whether to allow the connection.")),
    }
}

//! The whole MCP authorization flow through a Laravel test application: discovery, dynamic registration, consent,
//! the code exchange, a protected route, refresh-token rotation, denial and step-up scope refusal.

use std::collections::HashMap;
use std::sync::Arc;

use base64::Engine;
use laravel::Application;
use laravel::auth::{Authenticatable, Authenticate, Authenticated, UserProvider};
use laravel::hash::PasswordHash;
use laravel::testing::prelude::*;
use oauth_provider_laravel::{Grant, OAuthServiceProvider, OAuthTokens, RequireToken, ScopeGrant};
use serde::Serialize;
use sha2::{Digest, Sha256};

#[derive(Debug, Clone, Serialize)]
struct User {
    id: i64,
    email: String,
}

impl Authenticatable for User {
    type Id = i64;

    fn auth_id(&self) -> i64 {
        self.id
    }

    fn auth_password(&self) -> Option<&PasswordHash> {
        None
    }

    fn remember_token(&self) -> Option<&str> {
        None
    }
}

/// Two users, in memory.
struct Users;

fn ada() -> User {
    User { id: 7, email: "ada@example.com".into() }
}

impl UserProvider for Users {
    type User = User;

    async fn find(&self, id: &i64) -> laravel::Result<Option<User>> {
        Ok((*id == 7).then(ada))
    }

    async fn find_for_login(&self, login: &str) -> laravel::Result<Option<User>> {
        Ok((login == "ada@example.com").then(ada))
    }

    async fn update_password(&self, _: &User, _: &PasswordHash) -> laravel::Result<()> {
        Ok(())
    }

    async fn update_remember_token(&self, _: &User, _: &str) -> laravel::Result<()> {
        Ok(())
    }
}

/// `POST /mcp`: who the token acts for, and for which app.
async fn me(Authenticated(user): Authenticated<User>, grant: Grant) -> String {
    format!("{} via {}", user.email, grant.client_id())
}

async fn app(dir: &tempfile::TempDir) -> Application {
    app_with(dir, &[]).await
}

async fn app_with(dir: &tempfile::TempDir, env: &[(&str, &str)]) -> Application {
    app_providing(dir, env, OAuthServiceProvider::<Users>::new()).await
}

async fn app_providing(
    dir: &tempfile::TempDir,
    env: &[(&str, &str)],
    oauth: OAuthServiceProvider<Users>,
) -> Application {
    let app = booted(dir, env, oauth).await.expect("the application boots");
    app.command("migrate --force").await.assert_successful();
    app
}

async fn booted(
    dir: &tempfile::TempDir,
    env: &[(&str, &str)],
    oauth: OAuthServiceProvider<Users>,
) -> laravel::Result<Application> {
    let url = format!("sqlite://{}?mode=rwc", dir.path().join("app.db").display());
    let app = Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_envs([
            ("APP_URL", "http://localhost"),
            ("APP_NAME", "Example"),
            ("DB_CONNECTION", "sqlite"),
            ("DATABASE_URL", url.as_str()),
            ("OAUTH_TOKEN_PREFIX", "exa_"),
        ])
        .with_envs(env.iter().copied())
        .with_providers(move |providers| {
            providers.add(oauth);
        })
        .with_services(|app| {
            app.instance(Users);
        })
        .with_auth(|auth, _| {
            auth.session::<Users>();
        })
        .with_routing(|routing, _| {
            routing.routes(|route| {
                route.middleware(RequireToken::new()).middleware(Authenticate::via::<OAuthTokens<Users>>()).group(
                    |route| {
                        route.post("/mcp", me);
                    },
                );
                route.middleware(RequireToken::new().scopes(&["admin"])).group(|route| {
                    route.post("/mcp/admin", async || "admin");
                });
            });
        })
        .create();
    app.boot().await?;
    Ok(app)
}

const REDIRECT: &str = "http://127.0.0.1:33418/callback";
const VERIFIER: &str = "a-pkce-code-verifier-that-is-long-enough-to-be-valid-0123456789";

fn challenge() -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(Sha256::digest(VERIFIER.as_bytes()))
}

async fn register(app: &Application) -> String {
    let response = app
        .post("/oauth/register")
        .json(serde_json::json!({
            "client_name": "Test Client",
            "redirect_uris": [REDIRECT],
            "token_endpoint_auth_method": "none",
        }))
        .await;
    response.assert_status(201);
    response.json()["client_id"].as_str().expect("a client_id").to_string()
}

fn authorize_params(client_id: &str, scope: &str) -> Vec<(&'static str, String)> {
    vec![
        ("response_type", "code".into()),
        ("client_id", client_id.into()),
        ("redirect_uri", REDIRECT.into()),
        ("code_challenge", challenge()),
        ("code_challenge_method", "S256".into()),
        ("state", "xyz".into()),
        ("resource", "http://localhost/mcp".into()),
        ("scope", scope.into()),
    ]
}

fn query(params: &[(&str, String)]) -> String {
    url::form_urlencoded::Serializer::new(String::new()).extend_pairs(params.iter().map(|(k, v)| (*k, v))).finish()
}

/// Approves (or denies) the connection and returns the redirect back to the app, parsed.
async fn decide(app: &Application, client_id: &str, scope: &str, decision: &str) -> HashMap<String, String> {
    let mut form = authorize_params(client_id, scope);
    form.push(("decision", decision.into()));
    let response = app.post("/oauth/authorize").acting_as(&ada()).form(form).await;
    response.assert_status(303).assert_header("referrer-policy", "no-referrer");
    let location = response.header("location").expect("a redirect").to_string();
    assert!(location.starts_with(REDIRECT), "redirects to the app: {location}");
    url::Url::parse(&location).unwrap().query_pairs().into_owned().collect()
}

async fn exchange(app: &Application, client_id: &str, code: &str) -> serde_json::Value {
    let response = app
        .post("/oauth/token")
        .form([
            ("grant_type", "authorization_code"),
            ("code", code),
            ("redirect_uri", REDIRECT),
            ("client_id", client_id),
            ("code_verifier", VERIFIER),
            ("resource", "http://localhost/mcp"),
        ])
        .await;
    response.assert_ok();
    response.json()
}

#[tokio::test(flavor = "multi_thread")]
async fn discovery_documents_point_clients_at_the_server() {
    let dir = tempfile::tempdir().unwrap();
    let app = app(&dir).await;

    let metadata = app.get("/.well-known/oauth-authorization-server").await;
    metadata.assert_ok().assert_header("access-control-allow-origin", "*");
    let metadata = metadata.json();
    assert_eq!(metadata["issuer"], "http://localhost");
    assert_eq!(metadata["authorization_endpoint"], "http://localhost/oauth/authorize");
    assert_eq!(metadata["token_endpoint"], "http://localhost/oauth/token");
    assert_eq!(metadata["code_challenge_methods_supported"], serde_json::json!(["S256"]));

    for path in ["/.well-known/oauth-protected-resource/mcp", "/.well-known/oauth-protected-resource"] {
        let resource = app.get(path).await;
        resource.assert_ok();
        assert_eq!(resource.json()["resource"], "http://localhost/mcp", "{path}");
        assert_eq!(resource.json()["authorization_servers"], serde_json::json!(["http://localhost"]), "{path}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn the_consent_page_can_live_on_another_host_than_the_issuer() {
    let dir = tempfile::tempdir().unwrap();
    let app = app_with(
        &dir,
        &[
            ("OAUTH_ISSUER", "https://mcp.example.com"),
            ("OAUTH_AUTHORIZATION_ENDPOINT", "https://app.example.com/oauth/authorize"),
        ],
    )
    .await;

    let metadata = app.get("/.well-known/oauth-authorization-server").await.json();
    assert_eq!(metadata["issuer"], "https://mcp.example.com");
    assert_eq!(metadata["authorization_endpoint"], "https://app.example.com/oauth/authorize");
    assert_eq!(metadata["token_endpoint"], "https://mcp.example.com/oauth/token");
    let resource = app.get("/.well-known/oauth-protected-resource/mcp").await.json();
    assert_eq!(resource["resource"], "https://mcp.example.com/mcp");

    // The consent page is served on the endpoint's path, behind sign-in.
    let client_id = register(&app).await;
    let response = app.get(format!("/oauth/authorize?{}", query(&authorize_params(&client_id, "mcp")))).await;
    assert!(response.status().is_redirection() || response.status() == 401, "a guest doesn't see the consent page");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_request_without_a_token_gets_the_challenge_that_starts_discovery() {
    let dir = tempfile::tempdir().unwrap();
    let app = app(&dir).await;

    let response = app.post("/mcp").json(serde_json::json!({})).await;
    response.assert_status(401).assert_header_contains(
        "www-authenticate",
        r#"resource_metadata="http://localhost/.well-known/oauth-protected-resource/mcp""#,
    );

    app.post("/mcp")
        .token("exa_at_not-a-real-token")
        .await
        .assert_status(401)
        .assert_header_contains("www-authenticate", "invalid_token");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_guest_is_sent_to_sign_in_before_the_consent_page() {
    let dir = tempfile::tempdir().unwrap();
    let app = app(&dir).await;
    let client_id = register(&app).await;

    let url = format!("/oauth/authorize?{}", query(&authorize_params(&client_id, "mcp")));
    let response = app.get(&url).await;
    assert!(response.status().is_redirection() || response.status() == 401, "a guest doesn't see the consent page");
    response.assert_dont_see("Test Client");
}

#[tokio::test(flavor = "multi_thread")]
async fn the_whole_flow_connects_an_app_that_then_acts_as_the_user() {
    let dir = tempfile::tempdir().unwrap();
    let app = app(&dir).await;
    let client_id = register(&app).await;

    // The consent page, for the signed-in person.
    let url = format!("/oauth/authorize?{}", query(&authorize_params(&client_id, "mcp")));
    app.get(&url)
        .acting_as(&ada())
        .await
        .assert_ok()
        .assert_header("x-frame-options", "DENY")
        .assert_header("cache-control", "private, no-store")
        .assert_see("Connect Test Client to Example?")
        .assert_see("ada@example.com");

    // Approving sends the person back to the app with a code, the state and the issuer (RFC 9207).
    let back = decide(&app, &client_id, "mcp", "approve").await;
    assert_eq!(back["state"], "xyz");
    assert_eq!(back["iss"], "http://localhost");
    let tokens = exchange(&app, &client_id, &back["code"]).await;
    let access = tokens["access_token"].as_str().unwrap().to_string();
    let refresh = tokens["refresh_token"].as_str().unwrap().to_string();
    assert!(access.starts_with("exa_at_"), "the configured prefix: {access}");
    assert!(refresh.starts_with("exa_rt_"), "the configured prefix: {refresh}");

    // The token acts as the person who approved, for the app they approved.
    app.post("/mcp").token(&access).await.assert_ok().assert_see(&format!("ada@example.com via {client_id}"));

    // Refreshing rotates both tokens; the old access token stops working.
    let rotated = app
        .post("/oauth/token")
        .form([("grant_type", "refresh_token"), ("refresh_token", refresh.as_str()), ("client_id", client_id.as_str())])
        .await;
    rotated.assert_ok();
    let new_access = rotated.json()["access_token"].as_str().unwrap().to_string();
    app.post("/mcp").token(&new_access).await.assert_ok();
    app.post("/mcp").token(&access).await.assert_status(401);

    // The code works once. Replaying it means it leaked, so the whole connection is revoked (RFC 9700, section
    // 4.14): the tokens issued from it stop working too.
    app.post("/oauth/token")
        .form([
            ("grant_type", "authorization_code"),
            ("code", back["code"].as_str()),
            ("redirect_uri", REDIRECT),
            ("client_id", client_id.as_str()),
            ("code_verifier", VERIFIER),
        ])
        .await
        .assert_status(400);
    app.post("/mcp").token(&new_access).await.assert_status(401);
}

#[tokio::test(flavor = "multi_thread")]
async fn denying_sends_the_person_back_with_access_denied() {
    let dir = tempfile::tempdir().unwrap();
    let app = app(&dir).await;
    let client_id = register(&app).await;

    let back = decide(&app, &client_id, "mcp", "deny").await;
    assert_eq!(back["error"], "access_denied");
    assert_eq!(back["state"], "xyz");
    assert!(!back.contains_key("code"));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_token_without_a_required_scope_gets_a_step_up_challenge() {
    let dir = tempfile::tempdir().unwrap();
    let app = app(&dir).await;
    let client_id = register(&app).await;

    let back = decide(&app, &client_id, "mcp", "approve").await;
    let tokens = exchange(&app, &client_id, &back["code"]).await;
    let access = tokens["access_token"].as_str().unwrap();

    app.post("/mcp/admin")
        .token(access)
        .await
        .assert_status(403)
        .assert_header_contains("www-authenticate", "insufficient_scope");
}

#[tokio::test(flavor = "multi_thread")]
async fn connections_can_be_listed_and_ended() {
    let dir = tempfile::tempdir().unwrap();
    let app = app(&dir).await;
    let client_id = register(&app).await;
    let back = decide(&app, &client_id, "mcp", "approve").await;
    let tokens = exchange(&app, &client_id, &back["code"]).await;
    let access = tokens["access_token"].as_str().unwrap().to_string();

    let oauth: Arc<oauth_provider_laravel::OAuth> = app.resolve::<oauth_provider_laravel::OAuth>().await.into();
    let subject = oauth_provider_laravel::subject(&ada());
    let connections = app.scope(async || oauth.connections(&subject).await).await.unwrap();
    assert_eq!(connections.len(), 1);
    assert_eq!(connections[0].name, "Test Client");

    let revoked = app.scope(async || oauth.disconnect(&subject, &client_id).await).await.unwrap();
    assert_eq!(revoked, 1);
    app.post("/mcp").token(&access).await.assert_status(401);
}

/// Every scope the tests below ask for.
const SCOPES: &[(&str, &str)] = &[("OAUTH_SCOPES", "mcp,admin,profile,broken,echo")];

/// The consent page for this scope, as the signed-in person sees it.
async fn consent_page(app: &Application, client_id: &str, scope: &str) -> laravel::testing::TestResponse {
    app.get(format!("/oauth/authorize?{}", query(&authorize_params(client_id, scope)))).acting_as(&ada()).await
}

/// Approves this scope, and returns the response as it is.
async fn approve(app: &Application, client_id: &str, scope: &str) -> laravel::testing::TestResponse {
    let mut form = authorize_params(client_id, scope);
    form.push(("decision", "approve".into()));
    app.post("/oauth/authorize").acting_as(&ada()).form(form).await
}

#[tokio::test(flavor = "multi_thread")]
async fn a_restricted_scope_is_never_granted_without_a_hook() {
    let dir = tempfile::tempdir().unwrap();
    let app = app_providing(&dir, SCOPES, OAuthServiceProvider::<Users>::new().restrict_scopes(&["admin"])).await;
    let client_id = register(&app).await;

    // Asked for alone, nothing can be granted.
    consent_page(&app, &client_id, "admin").await.assert_status(403).assert_see("can't grant what the app asked for");
    approve(&app, &client_id, "admin").await.assert_status(403);

    // Asked for with another scope, the page grants the other one, and its form carries only that.
    let page = consent_page(&app, &client_id, "mcp admin").await;
    page.assert_ok().assert_see("<code>mcp</code>").assert_dont_see("<code>admin</code>");
    page.assert_see(r#"name="scope" value="mcp""#);
    // An approval that still asks for both, as an edited form would, is refused.
    approve(&app, &client_id, "mcp admin").await.assert_status(403).assert_see("this account can grant");
    let back = decide(&app, &client_id, "mcp", "approve").await;
    assert!(back.contains_key("code"), "{back:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn the_hook_decides_what_the_person_may_grant() {
    let dir = tempfile::tempdir().unwrap();
    let oauth = OAuthServiceProvider::<Users>::new().restrict_scopes(&["admin"]).grant_scopes(|user, req| {
        let asked = |scope: &str| req.scopes.iter().any(|s| s == scope);
        if asked("echo") {
            // A careless hook that hands back whatever was asked for.
            Ok(ScopeGrant::new(&req.scopes))
        } else if asked("admin") {
            if user.email == "ada@example.com" {
                Ok(ScopeGrant::default()
                    .and_restricted(&["admin"])
                    .with_warning("Admin access: this app could act on every account."))
            } else {
                Err("Only staff can grant admin.".into())
            }
        } else if asked("broken") {
            Err("The hook failed.".into())
        } else {
            Ok(ScopeGrant::new(&["mcp"]))
        }
    });
    let app = app_providing(&dir, SCOPES, oauth).await;
    let client_id = register(&app).await;

    // The hook grants a restricted scope, with its warning on the page.
    consent_page(&app, &client_id, "admin")
        .await
        .assert_ok()
        .assert_see("<code>admin</code>")
        .assert_see("Admin access: this app could act on every account.");
    let back = decide(&app, &client_id, "admin", "approve").await;
    assert!(back.contains_key("code"), "{back:?}");

    // It narrows what was asked for: the page and the approval grant `mcp` alone.
    consent_page(&app, &client_id, "mcp profile").await.assert_ok().assert_dont_see("<code>profile</code>");
    approve(&app, &client_id, "mcp profile").await.assert_status(403);
    decide(&app, &client_id, "mcp", "approve").await;

    // A restricted scope the hook didn't name on purpose is dropped, even when the hook hands it back.
    consent_page(&app, &client_id, "echo admin").await.assert_ok().assert_dont_see("<code>admin</code>");
    approve(&app, &client_id, "echo admin").await.assert_status(403);

    // A refusal, or a hook that fails, grants nothing: the page shows why.
    consent_page(&app, &client_id, "broken").await.assert_status(403).assert_see("The hook failed.");
    approve(&app, &client_id, "broken").await.assert_status(403);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_restricted_scope_the_server_doesnt_have_stops_it_booting() {
    let dir = tempfile::tempdir().unwrap();
    // A typo, or another case, would restrict nothing.
    let Err(err) = booted(&dir, SCOPES, OAuthServiceProvider::<Users>::new().restrict_scopes(&["Admin"])).await else {
        panic!("it booted with a restricted scope it doesn't have");
    };
    assert!(err.to_string().contains("restrict_scopes names \"Admin\""), "{err}");
}

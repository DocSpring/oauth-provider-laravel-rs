//! What an MCP client such as Claude does, against the example application: it calls the MCP server, gets the
//! challenge, discovers the authorization server, registers, sends the person to sign in and approve, swaps the code
//! for a token, and then uses the MCP server as that person.

use app::models::User;
use base64::Engine;
use laravel::Application;
use laravel::model::create;
use laravel::testing::prelude::*;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

const REDIRECT: &str = "http://127.0.0.1:33418/callback";
const VERIFIER: &str = "a-pkce-code-verifier-that-is-long-enough-to-be-valid-0123456789";

async fn app(dir: &tempfile::TempDir) -> (Application, User) {
    let url = format!("sqlite://{}?mode=rwc", dir.path().join("app.db").display());
    let app = app::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_envs([
            ("APP_URL", "http://localhost"),
            ("APP_NAME", "Example MCP"),
            ("APP_ENV", "testing"),
            ("BCRYPT_ROUNDS", "4"),
            ("CACHE_STORE", "memory"),
            ("SESSION_DRIVER", "memory"),
            ("QUEUE_CONNECTION", "sync"),
            ("DB_CONNECTION", "sqlite"),
            ("DATABASE_URL", url.as_str()),
            ("OAUTH_TOKEN_PREFIX", "example_"),
        ])
        .create();
    app.boot().await.expect("the application boots");
    app.command("migrate --force").await.assert_successful();
    let ada = app
        .scope(async || create!(User { name: "Ada Lovelace", email: "ada@example.com", password: "password" }).await)
        .await
        .expect("the demo user");
    (app, ada)
}

fn rpc(id: u64, method: &str, params: Value) -> Value {
    json!({ "jsonrpc": "2.0", "id": id, "method": method, "params": params })
}

#[tokio::test(flavor = "multi_thread")]
async fn an_mcp_client_connects_with_oauth_and_calls_a_tool_as_the_person() {
    let dir = tempfile::tempdir().unwrap();
    let (app, ada) = app(&dir).await;

    // 1. The client calls the MCP server and gets the challenge that names the resource's metadata.
    app.post("/mcp")
        .json(rpc(1, "initialize", json!({ "protocolVersion": "2025-06-18" })))
        .await
        .assert_status(401)
        .assert_header_contains("www-authenticate", "/.well-known/oauth-protected-resource/mcp");

    // 2. Discovery: the resource names the authorization server, whose metadata names its endpoints.
    let resource = app.get("/.well-known/oauth-protected-resource/mcp").await;
    resource.assert_ok();
    assert_eq!(resource.json()["authorization_servers"], json!(["http://localhost"]));
    let metadata = app.get("/.well-known/oauth-authorization-server").await;
    metadata.assert_ok();
    assert_eq!(metadata.json()["registration_endpoint"], "http://localhost/oauth/register");

    // 3. Registration.
    let registered = app
        .post("/oauth/register")
        .json(json!({ "client_name": "Claude", "redirect_uris": [REDIRECT], "token_endpoint_auth_method": "none" }))
        .await;
    registered.assert_status(201);
    let client_id = registered.json()["client_id"].as_str().unwrap().to_string();

    // 4. The person opens the authorization URL, signs in, and comes back to the consent page.
    let challenge = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(Sha256::digest(VERIFIER.as_bytes()));
    let params = [
        ("response_type", "code"),
        ("client_id", client_id.as_str()),
        ("redirect_uri", REDIRECT),
        ("code_challenge", challenge.as_str()),
        ("code_challenge_method", "S256"),
        ("state", "xyz"),
        ("resource", "http://localhost/mcp"),
        ("scope", "mcp"),
    ];
    let query = url::form_urlencoded::Serializer::new(String::new()).extend_pairs(params).finish();
    let authorize = format!("/oauth/authorize?{query}");

    let guest = app.get(&authorize).await;
    guest.assert_redirect();
    assert!(guest.header("location").unwrap().ends_with("/login"), "a guest signs in first");
    app.get("/login").await.assert_ok().assert_see("Sign in");

    let signed_in = app
        .post("/login")
        .with_cookies_from(&guest)
        .form([("email", "ada@example.com"), ("password", "password")])
        .await;
    signed_in.assert_redirect().assert_authenticated_as(&ada);
    let back = signed_in.header("location").unwrap().to_string();
    assert!(back.contains("/oauth/authorize?"), "back to the consent page: {back}");

    app.get(&authorize)
        .with_cookies_from(&signed_in)
        .await
        .assert_ok()
        .assert_see("Connect Claude to Example MCP?")
        .assert_see("ada@example.com");

    // 5. Approving sends the person back to the client with a code.
    let mut form: Vec<(&str, &str)> = params.to_vec();
    form.push(("decision", "approve"));
    let approved = app.post("/oauth/authorize").with_cookies_from(&signed_in).form(form).await;
    approved.assert_status(303);
    let location = url::Url::parse(approved.header("location").unwrap()).unwrap();
    let code = location.query_pairs().find(|(k, _)| k == "code").expect("a code").1.to_string();

    // 6. The client swaps the code for tokens.
    let tokens = app
        .post("/oauth/token")
        .form([
            ("grant_type", "authorization_code"),
            ("code", code.as_str()),
            ("redirect_uri", REDIRECT),
            ("client_id", client_id.as_str()),
            ("code_verifier", VERIFIER),
            ("resource", "http://localhost/mcp"),
        ])
        .await;
    tokens.assert_ok();
    let access = tokens.json()["access_token"].as_str().unwrap().to_string();
    assert!(access.starts_with("example_at_"), "{access}");

    // 7. MCP, as Ada.
    let initialized = app
        .post("/mcp")
        .token(&access)
        .json(rpc(1, "initialize", json!({ "protocolVersion": "2025-06-18", "capabilities": {} })))
        .await;
    initialized.assert_ok();
    assert_eq!(initialized.json()["result"]["protocolVersion"], "2025-06-18");

    app.post("/mcp")
        .token(&access)
        .json(json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }))
        .await
        .assert_status(202);

    let tools = app.post("/mcp").token(&access).json(rpc(2, "tools/list", json!({}))).await;
    tools.assert_ok();
    assert_eq!(tools.json()["result"]["tools"][0]["name"], "whoami");

    let called = app.post("/mcp").token(&access).json(rpc(3, "tools/call", json!({ "name": "whoami" }))).await;
    called.assert_ok();
    assert_eq!(
        called.json()["result"]["content"][0]["text"],
        format!("Signed in as Ada Lovelace <ada@example.com>, connected through {client_id} with the scopes: mcp.")
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_wrong_password_keeps_the_person_on_the_sign_in_page() {
    let dir = tempfile::tempdir().unwrap();
    let (app, _) = app(&dir).await;

    app.post("/login")
        .form([("email", "ada@example.com"), ("password", "wrong")])
        .await
        .assert_redirect()
        .assert_guest();
}

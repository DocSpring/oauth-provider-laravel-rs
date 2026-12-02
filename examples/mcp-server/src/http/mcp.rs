//! A small MCP server over Streamable HTTP, answering each JSON-RPC request with JSON. It has one tool, `whoami`,
//! which says who the access token acts for. A real application would use an MCP library here; what matters for
//! OAuth is that the route sits behind `RequireToken` and the `OAuthTokens` guard.

use laravel::auth::Authenticated;
use laravel::http::{Request, Response, StatusCode};
use laravel::prelude::*;
use oauth_provider_laravel::Grant;
use serde_json::{Value, json};

use crate::models::User;

const PROTOCOL_VERSION: &str = "2025-06-18";

/// `POST /mcp`.
pub async fn handle(
    Authenticated(user): Authenticated<User>,
    grant: Grant,
    mut request: Request,
) -> laravel::Result<Response> {
    request.load_input().await?;
    let body = request.content().cloned().unwrap_or_default();
    let Ok(message) = serde_json::from_slice::<Value>(&body) else {
        return Ok(reply(Value::Null, Err((-32700, "Parse error".to_string()))));
    };
    // A notification (no `id`) gets no answer.
    let Some(id) = message.get("id").cloned() else {
        return Ok(Response::new(()).with_status(StatusCode::ACCEPTED));
    };
    let params = message.get("params").cloned().unwrap_or(Value::Null);
    let result = match message.get("method").and_then(Value::as_str).unwrap_or_default() {
        "initialize" => Ok(json!({
            "protocolVersion": params["protocolVersion"].as_str().unwrap_or(PROTOCOL_VERSION),
            "capabilities": { "tools": {} },
            "serverInfo": { "name": "oauth-provider-laravel-example", "version": env!("CARGO_PKG_VERSION") },
        })),
        "ping" => Ok(json!({})),
        "tools/list" => Ok(json!({
            "tools": [{
                "name": "whoami",
                "description": "Who this connection acts for, through which app, with which scopes.",
                "inputSchema": { "type": "object", "properties": {} },
            }],
        })),
        "tools/call" if params["name"] == "whoami" => Ok(json!({
            "content": [{ "type": "text", "text": whoami(&user, &grant) }],
            "isError": false,
        })),
        "tools/call" => Err((-32602, "Unknown tool".to_string())),
        method => Err((-32601, format!("Method not found: {method}"))),
    };
    Ok(reply(id, result))
}

fn whoami(user: &User, grant: &Grant) -> String {
    format!(
        "Signed in as {} <{}>, connected through {} with the scopes: {}.",
        user.name,
        user.email,
        grant.client_id(),
        grant.scopes().join(", "),
    )
}

fn reply(id: Value, result: Result<Value, (i64, String)>) -> Response {
    let body = match result {
        Ok(result) => json!({ "jsonrpc": "2.0", "id": id, "result": result }),
        Err((code, message)) => json!({ "jsonrpc": "2.0", "id": id, "error": { "code": code, "message": message } }),
    };
    Response::new(Json(body))
}

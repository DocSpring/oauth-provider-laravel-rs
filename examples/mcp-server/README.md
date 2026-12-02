# Example: an MCP server with OAuth

A small Laravel Rust application whose MCP server Claude, ChatGPT, Cursor, VS Code and other MCP clients connect to
with OAuth, through [oauth-provider-laravel](../../README.md). It has a users table, a sign-in page, and an MCP server
at `/mcp` with one tool, `whoami`, which says who the connection acts for.

The parts that matter are in [`src/lib.rs`](src/lib.rs): the service provider, the session guard, and the `/mcp`
route behind `RequireToken` and the `OAuthTokens` guard.

## Running it

```shell
cd examples/mcp-server
cp .env.example .env
cargo run -- key:generate
cargo run -- migrate
cargo run -- db:seed      # ada@example.com, password "password"
cargo run                 # http://localhost:8000
```

Then connect a client. In Claude Code:

```shell
claude mcp add --transport http example http://localhost:8000/mcp
```

Run `/mcp` in Claude Code to sign in: your browser opens the sign-in page, then the consent page. Approve, and ask
Claude to call `whoami`.

## The test

[`tests/mcp.rs`](tests/mcp.rs) does what an MCP client does, step by step: it calls the MCP server and gets the
challenge, discovers the authorization server, registers, signs in and approves as a person would, swaps the code for
a token, and calls `whoami`.

```shell
cargo test -p oauth-provider-laravel-example
```

The MCP handler in [`src/http/mcp.rs`](src/http/mcp.rs) answers JSON-RPC by hand, to keep the example small. A real
application would use an MCP library.

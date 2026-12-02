# Changelog

All notable changes are listed here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and the crate follows [semantic versioning](https://semver.org/).

## [Unreleased]

## [0.1.1] - 2026-12-03

### Added

- `OAUTH_AUTHORIZATION_ENDPOINT`: the consent page's URL, for an issuer on another host than the web app's sessions
  (`<issuer>/oauth/authorize` when unset).

## [0.1.0] - 2026-12-02

The first release, for Laravel Rust 0.1 and oauth-provider 0.1.

### Added

- `OAuthServiceProvider`: the configuration section (`OAuthConfig`), the `OAuth` service, the endpoints, the consent
  page, the `OAuthTokens` request guard, the migrations and the `oauth:prune` command, scheduled daily.
- `LaravelStorage`: oauth-provider's `Storage` on Laravel's database layer, for PostgreSQL, MySQL, MariaDB and
  SQLite, passing oauth-provider's conformance suite on all three.
- `RequireToken`: middleware that sends the `401` and `403` challenges MCP clients discover the server and ask for
  scopes from, and puts the token's `Grant` in the request.
- `OAuth::connections`, `disconnect` and `disconnect_all`, for a connected-apps settings page.

[Unreleased]: https://github.com/DocSpring/oauth-provider-laravel-rs/compare/v0.1.0...HEAD
[0.1.1]: https://github.com/DocSpring/oauth-provider-laravel-rs/releases/tag/v0.1.1
[0.1.0]: https://github.com/DocSpring/oauth-provider-laravel-rs/releases/tag/v0.1.0

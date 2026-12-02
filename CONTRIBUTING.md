# Contributing

Thanks for helping. Issues and pull requests are welcome.

## Before you start

For anything larger than a small fix, open an issue first so we can agree on the approach. Security problems go
through [SECURITY.md](SECURITY.md), never a public issue. A change to the OAuth rules themselves belongs in
[oauth-provider](https://github.com/DocSpring/oauth-provider-rs).

## Working on it

```sh
cargo fmt --all
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace --all-features
```

SQLite tests always run. The storage conformance suite also runs on PostgreSQL and MySQL when these are set, each to
an empty database the tests may write to:

```sh
export OAUTH_LARAVEL_TEST_POSTGRES_URL=postgres://postgres:postgres@localhost:5432/oauth_laravel_test
export OAUTH_LARAVEL_TEST_MYSQL_URL=mysql://root:root@localhost:3306/oauth_laravel_test
```

CI sets both.

## What we look for

- A test for every change in behaviour: `tests/flow.rs` for anything a request can see, the conformance suite for
  storage.
- Docs on every public item, saying what it does and when it errors.
- A change to the tables comes as a new migration; never edit one that has been released.
- An entry in `CHANGELOG.md` under Unreleased.

By contributing, you agree that your contributions are licensed under the Apache-2.0 licence.

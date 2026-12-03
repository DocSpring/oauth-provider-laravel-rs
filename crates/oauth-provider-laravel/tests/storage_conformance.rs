//! oauth-provider's storage conformance suite, run against `LaravelStorage` on SQLite (always), PostgreSQL (when
//! `OAUTH_LARAVEL_TEST_POSTGRES_URL` is set) and MySQL (when `OAUTH_LARAVEL_TEST_MYSQL_URL` is set). CI sets both.
//!
//! The suite races requests with `tokio::spawn`, which runs outside the application, so `InApp` runs each storage
//! call inside the application's context, as a request handler would.

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use laravel::Application;
use laravel::db;
use laravel::testing::prelude::*;
use oauth_provider::clients::Client;
use oauth_provider::storage::{
    Access, Code, Connection, Exchange, NewCode, NewTokens, Result, Revoked, Rotation, Storage, Swept, Tokens,
};
use oauth_provider_laravel::LaravelStorage;

struct InApp {
    app: Application,
    storage: LaravelStorage,
}

#[async_trait]
impl Storage for InApp {
    async fn client(&self, client_id: &str) -> Result<Option<Client>> {
        self.app.scope(async || self.storage.client(client_id).await).await
    }
    async fn insert_client(&self, client: &Client) -> Result<()> {
        self.app.scope(async || self.storage.insert_client(client).await).await
    }
    async fn upsert_client(&self, client: &Client) -> Result<Client> {
        self.app.scope(async || self.storage.upsert_client(client).await).await
    }
    async fn client_connected(&self, client_id: &str, at: DateTime<Utc>) -> Result<()> {
        self.app.scope(async || self.storage.client_connected(client_id, at).await).await
    }
    async fn insert_code(&self, code: &NewCode) -> Result<()> {
        self.app.scope(async || self.storage.insert_code(code).await).await
    }
    async fn code(&self, code_hash: &str) -> Result<Option<Code>> {
        self.app.scope(async || self.storage.code(code_hash).await).await
    }
    async fn exchange_code(&self, code_hash: &str, at: DateTime<Utc>, tokens: &NewTokens) -> Result<Exchange> {
        self.app.scope(async || self.storage.exchange_code(code_hash, at, tokens).await).await
    }
    async fn refresh_tokens(&self, refresh_hash: &str) -> Result<Option<Tokens>> {
        self.app.scope(async || self.storage.refresh_tokens(refresh_hash).await).await
    }
    async fn rotate(&self, refresh_hash: &str, at: DateTime<Utc>, successor: &NewTokens) -> Result<Rotation> {
        self.app.scope(async || self.storage.rotate(refresh_hash, at, successor).await).await
    }
    async fn revoke_family(&self, family_id: &str, at: DateTime<Utc>) -> Result<u64> {
        self.app.scope(async || self.storage.revoke_family(family_id, at).await).await
    }
    async fn family_of(&self, token_hash: &str, client_id: &str) -> Result<Option<String>> {
        self.app.scope(async || self.storage.family_of(token_hash, client_id).await).await
    }
    async fn access(&self, access_hash: &str, at: DateTime<Utc>) -> Result<Option<Access>> {
        self.app.scope(async || self.storage.access(access_hash, at).await).await
    }
    async fn connections(&self, subject: &str, at: DateTime<Utc>) -> Result<Vec<Connection>> {
        self.app.scope(async || self.storage.connections(subject, at).await).await
    }
    async fn disconnect(&self, subject: &str, client_id: &str, at: DateTime<Utc>) -> Result<u64> {
        self.app.scope(async || self.storage.disconnect(subject, client_id, at).await).await
    }
    async fn disconnect_all(&self, subject: &str, at: DateTime<Utc>) -> Result<u64> {
        self.app.scope(async || self.storage.disconnect_all(subject, at).await).await
    }
    async fn disconnect_resource(&self, subject: &str, resource: &str, at: DateTime<Utc>) -> Result<Revoked> {
        self.app.scope(async || self.storage.disconnect_resource(subject, resource, at).await).await
    }
    async fn sweep(&self, before: DateTime<Utc>) -> Result<Swept> {
        self.app.scope(async || self.storage.sweep(before).await).await
    }
}

/// An application on this database, with the crate's tables migrated and empty.
async fn app(connection: &str, url: &str) -> Application {
    let app = Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_envs([("DB_CONNECTION", connection), ("DATABASE_URL", url)])
        .with_migrations(oauth_provider_laravel::migrations())
        .create();
    app.boot().await.expect("the application boots");
    app.command("migrate --force").await.assert_successful();
    app.scope(async || {
        db::query!("DELETE FROM oauth_tokens").delete().await?;
        db::query!("DELETE FROM oauth_codes").delete().await?;
        db::query!("DELETE FROM oauth_families").delete().await?;
        db::query!("DELETE FROM oauth_clients").delete().await?;
        Ok::<(), laravel::Error>(())
    })
    .await
    .expect("the tables are migrated and emptied");
    app
}

async fn conforms(connection: &str, url: impl Fn() -> String) {
    oauth_provider_storage_tests::run(|| {
        let url = url();
        async move { InApp { app: app(connection, &url).await, storage: LaravelStorage::new() } }
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sqlite_storage_conforms() {
    let dir = tempfile::tempdir().expect("a temporary folder");
    let n = std::sync::atomic::AtomicUsize::new(0);
    conforms("sqlite", || {
        let path = dir.path().join(format!("case-{}.db", n.fetch_add(1, std::sync::atomic::Ordering::SeqCst)));
        format!("sqlite://{}?mode=rwc", path.display())
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn postgres_storage_conforms() {
    let Ok(url) = std::env::var("OAUTH_LARAVEL_TEST_POSTGRES_URL") else {
        eprintln!("OAUTH_LARAVEL_TEST_POSTGRES_URL isn't set: skipping PostgreSQL");
        return;
    };
    conforms("postgres", || url.clone()).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn mysql_storage_conforms() {
    let Ok(url) = std::env::var("OAUTH_LARAVEL_TEST_MYSQL_URL") else {
        eprintln!("OAUTH_LARAVEL_TEST_MYSQL_URL isn't set: skipping MySQL");
        return;
    };
    conforms("mysql", || url.clone()).await;
}

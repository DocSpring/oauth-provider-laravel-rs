//! `oauth_provider::Storage` on Laravel's database layer, for PostgreSQL, MySQL, MariaDB and SQLite.
//!
//! The tables come from this crate's migration (`OAuthServiceProvider` registers it), so `laravel migrate` creates
//! them with the application's own. Every query runs on the application's default connection, or on the connection
//! the `OAUTH_DB_CONNECTION` setting names, and joins whatever transaction is open there: in a test wrapped in
//! `refresh_database`, OAuth rows roll back with everything else.
//!
//! Times are stored as microseconds since the Unix epoch in `BIGINT` columns, so comparisons are exact on every
//! database. Clients are keyed by the SHA-256 of their client ID (`client_key`), since a client ID can be a 2,000
//! character URL, longer than MySQL can index. Every secret column holds a SHA-256 digest, never the secret.
//!
//! Writes that must not interleave (exchanging a code, rotating a refresh token, revoking a connection) each run in a
//! transaction whose first statement writes the connection's row in `oauth_families`. That takes a row lock on
//! PostgreSQL and MySQL, and the database's write lock on SQLite, so two of them on one connection always run one
//! after the other, and on every database they take their locks in the same order.

use async_trait::async_trait;
use chrono::{DateTime, Duration, Utc};
use laravel::db::{self, AnyConnection as Connection, AnyRow, Driver};
use oauth_provider::clients::{Client, Registration};
use oauth_provider::storage::{
    Access, Code, Connection as OAuthConnection, Exchange, NewCode, NewTokens, Result, Revoked, Rotation, Storage,
    StorageError, Swept, Tokens,
};
use sha2::{Digest, Sha256};

/// `Storage` on a Laravel database connection.
#[derive(Debug, Clone, Default)]
pub struct LaravelStorage {
    connection: Option<String>,
}

impl LaravelStorage {
    /// Storage on the application's default connection.
    #[must_use]
    pub const fn new() -> Self {
        Self { connection: None }
    }

    /// Storage on the named connection.
    #[must_use]
    pub fn on(connection: impl Into<String>) -> Self {
        Self { connection: Some(connection.into()) }
    }

    fn conn(&self) -> Result<Connection> {
        match &self.connection {
            Some(name) => db::connection(name).map_err(fail),
            None => db::default_connection().map_err(fail),
        }
    }
}

fn fail(e: impl std::fmt::Display) -> StorageError {
    StorageError::msg(e.to_string())
}

/// The key a client's rows use: the SHA-256 of its client ID, in hex.
#[must_use]
pub fn client_key(client_id: &str) -> String {
    hex::encode(Sha256::digest(client_id.as_bytes()))
}

fn micros(t: DateTime<Utc>) -> i64 {
    t.timestamp_micros()
}

fn opt_micros(t: Option<DateTime<Utc>>) -> Option<i64> {
    t.map(micros)
}

fn time(v: i64) -> Result<DateTime<Utc>> {
    DateTime::from_timestamp_micros(v).ok_or_else(|| StorageError::msg(format!("bad time {v}")))
}

fn get<T: db::Decode>(row: &AnyRow, col: &str) -> Result<T> {
    row.try_get::<T>(col).map_err(fail)
}

fn get_time(row: &AnyRow, col: &str) -> Result<DateTime<Utc>> {
    time(get::<i64>(row, col)?)
}

fn get_opt_time(row: &AnyRow, col: &str) -> Result<Option<DateTime<Utc>>> {
    get::<Option<i64>>(row, col)?.map(time).transpose()
}

fn client_from(row: &AnyRow) -> Result<Client> {
    let registration: String = get(row, "registration")?;
    let uris: String = get(row, "redirect_uris")?;
    Ok(Client {
        client_id: get(row, "client_id")?,
        registration: Registration::parse(&registration)
            .ok_or_else(|| StorageError::msg(format!("unknown registration {registration}")))?,
        name: get(row, "name")?,
        client_uri: get(row, "client_uri")?,
        redirect_uris: serde_json::from_str(&uris).map_err(StorageError::new)?,
        secret_hash: get(row, "secret_hash")?,
        metadata_fetched_at: get_opt_time(row, "metadata_fetched_at")?,
        created_at: get_time(row, "created_at")?,
        last_connected_at: get_opt_time(row, "last_connected_at")?,
    })
}

/// Locks the family's row, creating it if it doesn't exist. The first statement of every serialised write.
async fn lock_family(c: &Connection, family: &str) -> laravel::Result<()> {
    let _ = match c.driver() {
        Driver::MySql | Driver::MariaDb => {
            db::query!(c, "INSERT INTO oauth_families (family_id) VALUES ({family}) ON DUPLICATE KEY UPDATE family_id = family_id")
                .statement()
                .await
        }
        Driver::Postgres | Driver::Sqlite => {
            db::query!(c, "INSERT INTO oauth_families (family_id) VALUES ({family}) ON CONFLICT (family_id) DO UPDATE SET family_id = excluded.family_id")
                .statement()
                .await
        }
    }?;
    Ok(())
}

async fn family_revoked(c: &Connection, family: &str) -> laravel::Result<bool> {
    let revoked: Option<Option<i64>> =
        db::query!(c, "SELECT revoked_at FROM oauth_families WHERE family_id = {family}")
            .scalar::<Option<i64>>()
            .await?;
    Ok(revoked.flatten().is_some())
}

/// Revokes the family and its live tokens. The family's row must be locked.
async fn revoke_locked(c: &Connection, family: &str, at: i64) -> laravel::Result<u64> {
    db::query!(c, "UPDATE oauth_families SET revoked_at = {at} WHERE family_id = {family} AND revoked_at IS NULL")
        .update()
        .await?;
    db::query!(c, "UPDATE oauth_tokens SET revoked_at = {at} WHERE family_id = {family} AND revoked_at IS NULL")
        .update()
        .await
}

async fn insert_tokens(c: &Connection, family: &str, code_hash: Option<&str>, t: &NewTokens) -> laravel::Result<()> {
    let client_key = client_key(&t.client_id);
    let (created, access_expires, refresh_expires) =
        (micros(t.created_at), micros(t.access_expires_at), micros(t.refresh_expires_at));
    db::query!(
        c,
        "INSERT INTO oauth_tokens (family_id, code_hash, client_key, client_id, subject, access_hash, refresh_hash,
           resource, scope, created_at, access_expires_at, refresh_expires_at)
         VALUES ({family}, {code_hash}, {client_key}, {t.client_id}, {t.subject}, {t.access_hash}, {t.refresh_hash},
           {t.resource}, {t.scope}, {created}, {access_expires}, {refresh_expires})"
    )
    .insert()
    .await?;
    Ok(())
}

#[async_trait]
impl Storage for LaravelStorage {
    async fn client(&self, client_id: &str) -> Result<Option<Client>> {
        let c = self.conn()?;
        let key = client_key(client_id);
        let row =
            db::query!(c, "SELECT * FROM oauth_clients WHERE client_key = {key}").select_one().await.map_err(fail)?;
        row.as_ref().map(client_from).transpose()
    }

    async fn insert_client(&self, client: &Client) -> Result<()> {
        let c = self.conn()?;
        let key = client_key(&client.client_id);
        let registration = client.registration.as_str();
        let uris = serde_json::to_string(&client.redirect_uris).map_err(StorageError::new)?;
        let (fetched, created, connected) =
            (opt_micros(client.metadata_fetched_at), micros(client.created_at), opt_micros(client.last_connected_at));
        db::query!(
            c,
            "INSERT INTO oauth_clients (client_key, client_id, registration, name, client_uri, redirect_uris,
               secret_hash, metadata_fetched_at, created_at, last_connected_at)
             VALUES ({key}, {client.client_id}, {registration}, {client.name}, {client.client_uri}, {uris},
               {client.secret_hash}, {fetched}, {created}, {connected})"
        )
        .insert()
        .await
        .map_err(fail)?;
        Ok(())
    }

    async fn upsert_client(&self, client: &Client) -> Result<Client> {
        let c = self.conn()?;
        let key = client_key(&client.client_id);
        let registration = client.registration.as_str();
        let uris = serde_json::to_string(&client.redirect_uris).map_err(StorageError::new)?;
        let (fetched, created, connected) =
            (opt_micros(client.metadata_fetched_at), micros(client.created_at), opt_micros(client.last_connected_at));
        match c.driver() {
            Driver::MySql | Driver::MariaDb => {
                db::query!(
                    c,
                    "INSERT INTO oauth_clients (client_key, client_id, registration, name, client_uri, redirect_uris,
                   secret_hash, metadata_fetched_at, created_at, last_connected_at)
                 VALUES ({key}, {client.client_id}, {registration}, {client.name}, {client.client_uri}, {uris},
                   {client.secret_hash}, {fetched}, {created}, {connected})
                 ON DUPLICATE KEY UPDATE registration = VALUES(registration), name = VALUES(name),
                   client_uri = VALUES(client_uri), redirect_uris = VALUES(redirect_uris),
                   secret_hash = VALUES(secret_hash), metadata_fetched_at = VALUES(metadata_fetched_at)"
                )
                .statement()
                .await
            }
            Driver::Postgres | Driver::Sqlite => {
                db::query!(
                    c,
                    "INSERT INTO oauth_clients (client_key, client_id, registration, name, client_uri, redirect_uris,
                   secret_hash, metadata_fetched_at, created_at, last_connected_at)
                 VALUES ({key}, {client.client_id}, {registration}, {client.name}, {client.client_uri}, {uris},
                   {client.secret_hash}, {fetched}, {created}, {connected})
                 ON CONFLICT (client_key) DO UPDATE SET registration = excluded.registration, name = excluded.name,
                   client_uri = excluded.client_uri, redirect_uris = excluded.redirect_uris,
                   secret_hash = excluded.secret_hash, metadata_fetched_at = excluded.metadata_fetched_at"
                )
                .statement()
                .await
            }
        }
        .map_err(fail)?;
        self.client(&client.client_id).await?.ok_or_else(|| StorageError::msg("the upserted client is missing"))
    }

    async fn client_connected(&self, client_id: &str, at: DateTime<Utc>) -> Result<()> {
        let c = self.conn()?;
        let (key, at) = (client_key(client_id), micros(at));
        db::query!(c, "UPDATE oauth_clients SET last_connected_at = {at} WHERE client_key = {key}")
            .update()
            .await
            .map_err(fail)?;
        Ok(())
    }

    async fn insert_code(&self, code: &NewCode) -> Result<()> {
        let c = self.conn()?;
        let key = client_key(&code.client_id);
        let (created, expires) = (micros(code.created_at), micros(code.expires_at));
        db::query!(
            c,
            "INSERT INTO oauth_codes (code_hash, family_id, client_key, client_id, subject, redirect_uri,
               code_challenge, resource, scope, created_at, expires_at)
             VALUES ({code.code_hash}, {code.family_id}, {key}, {code.client_id}, {code.subject}, {code.redirect_uri},
               {code.code_challenge}, {code.resource}, {code.scope}, {created}, {expires})"
        )
        .insert()
        .await
        .map_err(fail)?;
        Ok(())
    }

    async fn code(&self, code_hash: &str) -> Result<Option<Code>> {
        let c = self.conn()?;
        let row = db::query!(c, "SELECT * FROM oauth_codes WHERE code_hash = {code_hash}")
            .select_one()
            .await
            .map_err(fail)?;
        let Some(r) = row else { return Ok(None) };
        Ok(Some(Code {
            code_hash: get(&r, "code_hash")?,
            family_id: get(&r, "family_id")?,
            client_id: get(&r, "client_id")?,
            subject: get(&r, "subject")?,
            redirect_uri: get(&r, "redirect_uri")?,
            code_challenge: get(&r, "code_challenge")?,
            resource: get(&r, "resource")?,
            scope: get(&r, "scope")?,
            expires_at: get_time(&r, "expires_at")?,
            used: get::<Option<i64>>(&r, "used_at")?.is_some(),
        }))
    }

    async fn exchange_code(&self, code_hash: &str, at: DateTime<Utc>, tokens: &NewTokens) -> Result<Exchange> {
        let c = self.conn()?;
        // A code's family never changes, so it can be read before the transaction.
        let family = db::query!(c, "SELECT family_id FROM oauth_codes WHERE code_hash = {code_hash}")
            .scalar::<String>()
            .await
            .map_err(fail)?;
        let Some(family) = family else { return Ok(Exchange::Unknown) };
        let at = micros(at);
        c.transaction(async |_| {
            lock_family(&c, &family).await?;
            let used = db::query!(c, "SELECT used_at FROM oauth_codes WHERE code_hash = {code_hash}")
                .scalar::<Option<i64>>()
                .await?
                .flatten()
                .is_some();
            db::query!(c, "UPDATE oauth_codes SET used_at = {at} WHERE code_hash = {code_hash} AND used_at IS NULL")
                .update()
                .await?;
            if used || family_revoked(&c, &family).await? {
                revoke_locked(&c, &family, at).await?;
                return Ok(Exchange::Replayed);
            }
            insert_tokens(&c, &family, Some(code_hash), tokens).await?;
            Ok(Exchange::Issued)
        })
        .await
        .map_err(fail)
    }

    async fn refresh_tokens(&self, refresh_hash: &str) -> Result<Option<Tokens>> {
        let c = self.conn()?;
        let row = db::query!(c, "SELECT * FROM oauth_tokens WHERE refresh_hash = {refresh_hash}")
            .select_one()
            .await
            .map_err(fail)?;
        let Some(r) = row else { return Ok(None) };
        Ok(Some(Tokens {
            family_id: get(&r, "family_id")?,
            client_id: get(&r, "client_id")?,
            subject: get(&r, "subject")?,
            resource: get(&r, "resource")?,
            scope: get(&r, "scope")?,
            refresh_expires_at: get_time(&r, "refresh_expires_at")?,
            refreshed_at: get_opt_time(&r, "refreshed_at")?,
            revoked_at: get_opt_time(&r, "revoked_at")?,
        }))
    }

    async fn rotate(&self, refresh_hash: &str, at: DateTime<Utc>, successor: &NewTokens) -> Result<Rotation> {
        let c = self.conn()?;
        let family = db::query!(c, "SELECT family_id FROM oauth_tokens WHERE refresh_hash = {refresh_hash}")
            .scalar::<String>()
            .await
            .map_err(fail)?;
        let Some(family) = family else { return Ok(Rotation::Unknown) };
        let at_micros = micros(at);
        c.transaction(async |_| {
            lock_family(&c, &family).await?;
            let row = db::query!(
                c,
                "SELECT refreshed_at, revoked_at, refresh_expires_at FROM oauth_tokens WHERE refresh_hash = {refresh_hash}"
            )
            .select_one()
            .await?;
            let Some(r) = row else { return Ok(Rotation::Unknown) };
            if r.try_get::<Option<i64>>("refreshed_at")?.is_some() {
                revoke_locked(&c, &family, at_micros).await?;
                return Ok(Rotation::Reused);
            }
            let revoked = r.try_get::<Option<i64>>("revoked_at")?.is_some();
            let expired = r.try_get::<i64>("refresh_expires_at")? <= at_micros;
            if revoked || expired || family_revoked(&c, &family).await? {
                return Ok(Rotation::Dead);
            }
            db::query!(
                c,
                "UPDATE oauth_tokens SET refreshed_at = {at_micros}, revoked_at = {at_micros} WHERE refresh_hash = {refresh_hash}"
            )
            .update()
            .await?;
            insert_tokens(&c, &family, None, successor).await?;
            Ok(Rotation::Rotated)
        })
        .await
        .map_err(fail)
    }

    async fn revoke_family(&self, family_id: &str, at: DateTime<Utc>) -> Result<u64> {
        let c = self.conn()?;
        let at = micros(at);
        c.transaction(async |_| {
            lock_family(&c, family_id).await?;
            revoke_locked(&c, family_id, at).await
        })
        .await
        .map_err(fail)
    }

    async fn family_of(&self, token_hash: &str, client_id: &str) -> Result<Option<String>> {
        let c = self.conn()?;
        let key = client_key(client_id);
        db::query!(
            c,
            "SELECT family_id FROM oauth_tokens
             WHERE (access_hash = {token_hash} OR refresh_hash = {token_hash}) AND client_key = {key}"
        )
        .scalar::<String>()
        .await
        .map_err(fail)
    }

    async fn access(&self, access_hash: &str, at: DateTime<Utc>) -> Result<Option<Access>> {
        let c = self.conn()?;
        let now = micros(at);
        let row = db::query!(
            c,
            "SELECT id, family_id, client_id, subject, resource, scope, access_expires_at, last_used_at FROM oauth_tokens
             WHERE access_hash = {access_hash} AND revoked_at IS NULL AND access_expires_at > {now}"
        )
        .select_one()
        .await
        .map_err(fail)?;
        let Some(r) = row else { return Ok(None) };
        // A read on every request, and a write at most once a minute per token.
        let stale = micros(at - Duration::minutes(1));
        if get::<Option<i64>>(&r, "last_used_at")?.is_none_or(|used| used < stale) {
            let id: i64 = get(&r, "id")?;
            db::query!(
                c,
                "UPDATE oauth_tokens SET last_used_at = {now}
                 WHERE id = {id} AND (last_used_at IS NULL OR last_used_at < {stale})"
            )
            .update()
            .await
            .map_err(fail)?;
        }
        Ok(Some(Access {
            family_id: get(&r, "family_id")?,
            client_id: get(&r, "client_id")?,
            subject: get(&r, "subject")?,
            resource: get(&r, "resource")?,
            scope: get(&r, "scope")?,
            expires_at: get_time(&r, "access_expires_at")?,
        }))
    }

    async fn connections(&self, subject: &str, at: DateTime<Utc>) -> Result<Vec<OAuthConnection>> {
        let c = self.conn()?;
        let now = micros(at);
        let rows = db::query!(
            c,
            "SELECT t.client_id, COALESCE(MAX(c.name), t.client_id) AS name, MIN(t.created_at) AS connected_at,
               MAX(t.last_used_at) AS last_used_at
             FROM oauth_tokens t LEFT JOIN oauth_clients c ON c.client_key = t.client_key
             WHERE t.subject = {subject} AND t.family_id IN (SELECT family_id FROM oauth_tokens
               WHERE subject = {subject} AND revoked_at IS NULL AND refresh_expires_at > {now})
             GROUP BY t.client_key, t.client_id ORDER BY MAX(t.created_at) DESC, t.client_id LIMIT 100"
        )
        .select()
        .await
        .map_err(fail)?;
        rows.iter()
            .map(|r| {
                Ok(OAuthConnection {
                    client_id: get(r, "client_id")?,
                    name: get(r, "name")?,
                    connected_at: get_time(r, "connected_at")?,
                    last_used_at: get_opt_time(r, "last_used_at")?,
                })
            })
            .collect()
    }

    async fn disconnect(&self, subject: &str, client_id: &str, at: DateTime<Utc>) -> Result<u64> {
        self.disconnect_where(subject, Some(client_id), at).await
    }

    async fn disconnect_all(&self, subject: &str, at: DateTime<Utc>) -> Result<u64> {
        self.disconnect_where(subject, None, at).await
    }

    async fn disconnect_resource(&self, subject: &str, resource: &str, at: DateTime<Utc>) -> Result<Revoked> {
        let c = self.conn()?;
        let at = micros(at);
        // Locked in one order, as `disconnect_where` does.
        let first = Self::resource_families(&c, subject, resource).await.map_err(fail)?;
        c.transaction(async |_| {
            for family in &first {
                lock_family(&c, family).await?;
            }
            let mut revoked = Revoked::default();
            for family in Self::resource_families(&c, subject, resource).await? {
                if !first.contains(&family) {
                    lock_family(&c, &family).await?;
                }
                if !family_revoked(&c, &family).await? {
                    revoked.families += 1;
                }
                revoked.codes += db::query!(
                    c,
                    "UPDATE oauth_codes SET used_at = {at} WHERE family_id = {family} AND used_at IS NULL"
                )
                .update()
                .await?;
                revoked.tokens += revoke_locked(&c, &family, at).await?;
            }
            Ok(revoked)
        })
        .await
        .map_err(fail)
    }

    async fn sweep(&self, before: DateTime<Utc>) -> Result<Swept> {
        let c = self.conn()?;
        let before = micros(before);
        c.transaction(async |_| {
            let tokens = db::query!(c, "DELETE FROM oauth_tokens WHERE refresh_expires_at < {before}").delete().await?;
            let codes = db::query!(
                c,
                "DELETE FROM oauth_codes WHERE expires_at < {before} AND NOT EXISTS
                   (SELECT 1 FROM oauth_tokens t WHERE t.code_hash = oauth_codes.code_hash AND t.revoked_at IS NULL)"
            )
            .delete()
            .await?;
            let clients = db::query!(
                c,
                "DELETE FROM oauth_clients WHERE last_connected_at IS NULL AND created_at < {before}
                   AND NOT EXISTS (SELECT 1 FROM oauth_codes k WHERE k.client_key = oauth_clients.client_key)"
            )
            .delete()
            .await?;
            db::query!(
                c,
                "DELETE FROM oauth_families WHERE NOT EXISTS
                   (SELECT 1 FROM oauth_tokens t WHERE t.family_id = oauth_families.family_id)
                   AND NOT EXISTS (SELECT 1 FROM oauth_codes k WHERE k.family_id = oauth_families.family_id)"
            )
            .delete()
            .await?;
            Ok(Swept { codes, tokens, clients })
        })
        .await
        .map_err(fail)
    }
}

impl LaravelStorage {
    /// The families of `subject`'s codes and tokens for `resource`, sorted.
    async fn resource_families(c: &Connection, subject: &str, resource: &str) -> laravel::Result<Vec<String>> {
        let mut families = db::query!(
            c,
            "SELECT DISTINCT family_id FROM oauth_codes WHERE subject = {subject} AND resource = {resource}"
        )
        .select_as::<String>()
        .await?;
        families.extend(
            db::query!(
                c,
                "SELECT DISTINCT family_id FROM oauth_tokens WHERE subject = {subject} AND resource = {resource}"
            )
            .select_as::<String>()
            .await?,
        );
        families.sort();
        families.dedup();
        Ok(families)
    }

    async fn families_of(c: &Connection, subject: &str, key: Option<&str>) -> laravel::Result<Vec<String>> {
        let mut families = match key {
            Some(key) => {
                let mut f = db::query!(
                    c,
                    "SELECT DISTINCT family_id FROM oauth_codes WHERE subject = {subject} AND client_key = {key}"
                )
                .select_as::<String>()
                .await?;
                f.extend(
                    db::query!(
                        c,
                        "SELECT DISTINCT family_id FROM oauth_tokens WHERE subject = {subject} AND client_key = {key}"
                    )
                    .select_as::<String>()
                    .await?,
                );
                f
            }
            None => {
                let mut f = db::query!(c, "SELECT DISTINCT family_id FROM oauth_codes WHERE subject = {subject}")
                    .select_as::<String>()
                    .await?;
                f.extend(
                    db::query!(c, "SELECT DISTINCT family_id FROM oauth_tokens WHERE subject = {subject}")
                        .select_as::<String>()
                        .await?,
                );
                f
            }
        };
        families.sort();
        families.dedup();
        Ok(families)
    }

    async fn disconnect_where(&self, subject: &str, client_id: Option<&str>, at: DateTime<Utc>) -> Result<u64> {
        let c = self.conn()?;
        let key = client_id.map(client_key);
        let key = key.as_deref();
        let at = micros(at);
        // Lock the families in one order (sorted), so two disconnects can't deadlock. A code issued after the first
        // read is picked up by the second, inside the transaction.
        let first = Self::families_of(&c, subject, key).await.map_err(fail)?;
        c.transaction(async |_| {
            for family in &first {
                lock_family(&c, family).await?;
            }
            let mut n = 0;
            for family in Self::families_of(&c, subject, key).await? {
                if !first.contains(&family) {
                    lock_family(&c, &family).await?;
                }
                db::query!(c, "UPDATE oauth_codes SET used_at = {at} WHERE family_id = {family} AND used_at IS NULL")
                    .update()
                    .await?;
                n += revoke_locked(&c, &family, at).await?;
            }
            Ok(n)
        })
        .await
        .map_err(fail)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn client_keys_are_sha256_hex() {
        let key = client_key("https://claude.ai/oauth/claude-code-client-metadata");
        assert_eq!(key.len(), 64);
        assert_eq!(key, client_key("https://claude.ai/oauth/claude-code-client-metadata"));
        assert_ne!(key, client_key("https://claude.ai/oauth/claude-code-client-metadata/"));
    }
}

use laravel::db::AnyTransaction;

/// Clients: registered dynamically (RFC 7591) or identified by a client ID metadata document.
pub async fn migrate(tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .create("oauth_clients", |table| {
            // The SHA-256 of `client_id` in hex: a metadata document URL can be longer than MySQL indexes.
            table.string("client_key").length(64).primary();
            table.text("client_id");
            table.string("registration").length(32);
            table.text("name");
            table.text("client_uri").nullable();
            table.text("redirect_uris");
            table.string("secret_hash").length(64).nullable();
            table.big_integer("metadata_fetched_at").nullable();
            table.big_integer("created_at");
            table.big_integer("last_connected_at").nullable();
        })
        .await
}

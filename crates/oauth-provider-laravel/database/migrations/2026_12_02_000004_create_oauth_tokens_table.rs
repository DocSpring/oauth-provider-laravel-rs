use laravel::db::AnyTransaction;

/// Access and refresh tokens, by their SHA-256.
pub async fn migrate(tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .create("oauth_tokens", |table| {
            table.id();
            table.string("family_id").length(64);
            table.string("code_hash").length(64).nullable();
            table.string("client_key").length(64);
            table.text("client_id");
            table.string("subject");
            table.string("access_hash").length(64).unique();
            table.string("refresh_hash").length(64).unique();
            table.text("resource");
            table.text("scope");
            table.big_integer("created_at");
            table.big_integer("access_expires_at");
            table.big_integer("refresh_expires_at");
            table.big_integer("refreshed_at").nullable();
            table.big_integer("revoked_at").nullable();
            table.big_integer("last_used_at").nullable();

            table.index(["family_id"]);
            table.index(["code_hash"]);
            table.index(["subject", "client_key"]);
        })
        .await
}

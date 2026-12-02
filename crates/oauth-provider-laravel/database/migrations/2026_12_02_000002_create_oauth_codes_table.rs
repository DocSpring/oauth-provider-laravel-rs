use laravel::db::AnyTransaction;

/// Authorization codes, by the SHA-256 of the code.
pub async fn migrate(tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .create("oauth_codes", |table| {
            table.string("code_hash").length(64).primary();
            table.string("family_id").length(64);
            table.string("client_key").length(64);
            table.text("client_id");
            table.string("subject");
            table.text("redirect_uri");
            table.string("code_challenge").length(128);
            table.text("resource");
            table.text("scope");
            table.big_integer("created_at");
            table.big_integer("expires_at");
            table.big_integer("used_at").nullable();

            table.index(["subject", "client_key"]);
            table.index(["family_id"]);
        })
        .await
}

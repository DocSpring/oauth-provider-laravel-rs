use laravel::db::AnyTransaction;

/// Connections: one per approval, shared by the code and every token rotated from it. Revoking the family revokes
/// them all.
pub async fn migrate(tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .create("oauth_families", |table| {
            table.string("family_id").length(64).primary();
            table.big_integer("revoked_at").nullable();
        })
        .await
}

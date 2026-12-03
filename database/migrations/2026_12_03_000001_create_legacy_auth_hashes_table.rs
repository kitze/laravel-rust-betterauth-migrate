use laravel::db::AnyTransaction;

pub async fn migrate(tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .create("legacy_password_hashes", |table| {
            table.string("user_id").primary();
            table.string("legacy_id").unique();
            table.text("scrypt_hash").nullable();
            table.string("placeholder_hash_sha256").nullable();
            table.timestamp("migrated_at").nullable();
            table.timestamps();
        })
        .await
}

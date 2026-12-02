//! Seeders: `cargo run -- db:seed` creates the demo user.

use laravel::db::seeder;
use laravel::model::create;

use crate::models::User;

/// The demo user, ada@example.com, whose password is `password`.
#[seeder(default)]
pub async fn database() -> laravel::Result<()> {
    create!(User { name: "Ada Lovelace", email: "ada@example.com", password: "password" }).await?;
    Ok(())
}

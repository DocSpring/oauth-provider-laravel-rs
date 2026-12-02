//! Runs the build script: rebuild when a migration is added.

fn main() {
    println!("cargo::rerun-if-changed=database/migrations");
}

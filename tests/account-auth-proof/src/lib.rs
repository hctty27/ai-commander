#![allow(dead_code)] // Dormant proof only; no application feature or public endpoint.
#[path = "../../../src/account_auth.rs"]
mod account_auth;
#[path = "../../../src/account_mail.rs"]
mod account_mail;
#[path = "../../../src/calls.rs"]
mod calls;
#[path = "../../../src/db.rs"]
mod db;
#[path = "../../../src/device_binding.rs"]
mod device_binding;
#[path = "../../../src/oauth_db.rs"]
mod oauth_db;
#[path = "../../../src/support.rs"]
mod support;
#[path = "../../../src/tenant_migration.rs"]
mod tenant_migration;
#[path = "../../../src/tenant_scope.rs"]
mod tenant_scope;
#[path = "../../../src/wire.rs"]
mod wire;
#[cfg(test)]
mod tenant_tests;

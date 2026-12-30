//! Public, transport-neutral Agent/Cloud wire and tool catalog contract.
//! The optional portable TLS client helper has no server/account/runtime dependencies.
pub mod idle_handoff;
pub mod inventory;
pub mod local_tool_catalog;
#[cfg(feature = "official-update")]
pub mod official_update;
pub mod public_net;
pub mod runtime_family;
pub mod shared_file_transfer;
pub mod shared_space;
pub mod shared_tools;
#[cfg(feature = "tls-client")]
pub mod tls_client;
pub mod wire;

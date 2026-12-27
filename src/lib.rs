#[cfg(all(feature = "device-runtime", any(target_os = "linux", windows)))]
#[path = "bin/agent/platform.rs"]
mod agent_platform;
#[cfg(feature = "device-runtime")]
pub mod agent_state;
#[cfg(feature = "runtime")]
pub mod calls;
#[cfg(feature = "runtime")]
mod cimd;
#[cfg(feature = "runtime")]
pub mod db;
#[cfg(feature = "runtime")]
mod device_binding;
#[cfg(feature = "device-runtime")]
mod device_config;
#[cfg(feature = "device-runtime")]
pub mod documents;
#[cfg(feature = "device-runtime")]
mod docx_edit;
#[cfg(feature = "device-runtime")]
mod edit;
#[cfg(feature = "device-runtime")]
mod excel_edit;
#[cfg(feature = "device-runtime")]
mod excel_read;
#[cfg(feature = "device-runtime")]
mod file_view;
#[cfg(all(feature = "device-runtime", any(target_os = "linux", windows)))]
pub mod full_runtime_client;
#[cfg(feature = "device-runtime")]
pub mod history;
#[cfg(all(feature = "device-runtime", target_os = "linux"))]
mod image_write;
#[cfg(feature = "device-runtime")]
pub mod local_policy;
#[cfg(feature = "runtime")]
pub mod named_server;
#[cfg(feature = "runtime")]
mod oauth_db;
#[cfg(feature = "runtime")]
pub mod oauth_issuer;
#[cfg(feature = "runtime")]
pub mod oauth_resource;
#[cfg(feature = "device-runtime")]
mod office_search;
#[cfg(feature = "runtime")]
mod oidc_login;
#[cfg(all(feature = "device-runtime", any(target_os = "linux", windows)))]
#[allow(dead_code)] // Dormant until trusted OS-user kernel readiness is wired.
mod os_user_path;
#[cfg(feature = "device-runtime")]
mod pdf_images;
#[cfg(feature = "device-runtime")]
mod pdf_markdown;
#[cfg(feature = "device-runtime")]
mod pdf_markdown_images;
#[cfg(feature = "device-runtime")]
mod pdf_render_options;
#[cfg(feature = "device-runtime")]
mod pdf_unicode;
#[cfg(feature = "device-runtime")]
pub mod pdf_worker;
#[cfg(feature = "device-runtime")]
pub mod process;
pub mod public_net;
#[cfg(feature = "runtime")]
pub mod relay;
#[cfg(feature = "device-runtime")]
pub mod search;
#[cfg(feature = "runtime")]
pub mod support;
#[cfg(feature = "runtime")]
pub mod tls;
pub mod tls_client;
#[cfg(feature = "device-runtime")]
pub mod tools;
#[cfg(feature = "device-runtime")]
pub mod url_read;
pub mod wire;

#[cfg(all(feature = "device-runtime", any(target_os = "linux", windows)))]
mod local_execution_authority;
#[cfg(all(feature = "device-runtime", any(target_os = "linux", windows)))]
pub mod local_mcp_runtime;
#[cfg(all(feature = "device-runtime", any(target_os = "linux", windows)))]
mod local_mcp_stdio;
pub mod local_tool_catalog;
#[cfg(all(feature = "device-runtime", any(target_os = "linux", windows)))]
mod os_user_identity;

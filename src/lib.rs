#[cfg(all(feature = "device-runtime", any(target_os = "linux", windows)))]
#[path = "bin/agent/platform.rs"]
mod agent_platform;
#[cfg(all(feature = "device-runtime", any(target_os = "linux", windows)))]
mod agent_self_protection;
#[cfg(feature = "device-runtime")]
pub mod agent_state;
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
#[cfg(all(feature = "device-runtime", any(target_os = "linux", windows)))]
mod file_transfer_direct;
#[cfg(all(feature = "device-runtime", any(target_os = "linux", windows)))]
mod file_transfer_kernel;
#[cfg(all(feature = "device-runtime", any(target_os = "linux", windows)))]
mod file_transfer_runtime;
#[cfg(feature = "device-runtime")]
mod file_view;
#[cfg(all(feature = "device-runtime", any(target_os = "linux", windows)))]
pub mod full_runtime_client;
#[cfg(feature = "device-runtime")]
pub mod history;
#[cfg(feature = "device-runtime")]
mod image_write;
#[cfg(feature = "device-runtime")]
pub mod local_policy;
#[cfg(feature = "device-runtime")]
mod office_search;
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
#[cfg(feature = "device-runtime")]
pub mod search;
#[cfg(feature = "device-runtime")]
#[doc(hidden)]
pub mod shared_space_local;
#[cfg(all(feature = "device-runtime", any(target_os = "linux", windows)))]
#[doc(hidden)]
pub mod shared_space_prompt;
#[cfg(feature = "device-runtime")]
pub mod tools;
#[cfg(feature = "device-runtime")]
pub mod url_read;

#[cfg(all(feature = "device-runtime", any(target_os = "linux", windows)))]
mod local_execution_authority;
#[cfg(all(feature = "device-runtime", any(target_os = "linux", windows)))]
pub mod local_mcp_runtime;
#[cfg(all(feature = "device-runtime", any(target_os = "linux", windows)))]
pub mod local_mcp_setup;
#[cfg(all(feature = "device-runtime", any(target_os = "linux", windows)))]
mod local_mcp_stdio;
#[cfg(all(feature = "device-runtime", any(target_os = "linux", windows)))]
mod local_user_config;
#[cfg(all(feature = "device-runtime", any(target_os = "linux", windows)))]
mod os_user_identity;

// Canonical public schemas and transport are shared independently of either runtime.
pub use ai_commander_protocol::{local_tool_catalog, public_net, tls_client, wire};
#[cfg(all(feature = "device-runtime", any(target_os = "linux", windows)))]
pub mod auto_update;
#[cfg(all(feature = "device-runtime", target_os = "linux"))]
pub mod linux_update;

#[cfg(all(feature = "device-runtime", target_os = "linux"))]
pub mod linux_idle_control;
#[cfg(all(feature = "device-runtime", any(target_os = "linux", windows)))]
#[doc(hidden)]
pub mod tray_idle_control;

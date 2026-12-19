//! Declarative webhook plugins (`Plugins/PluginManager.cs`). Manifests are JSON files under
//! `%ProgramData%\OpenNetLimit\plugins`; nothing is loaded into the service process.

pub mod plugin_manager;
pub mod plugin_options;

pub use plugin_manager::PluginManager;
pub use plugin_options::PluginOptions;

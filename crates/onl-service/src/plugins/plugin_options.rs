use crate::paths::default_plugins_dir;
use onl_core::is_enabled;
use std::path::PathBuf;

/// Options for [`super::PluginManager`], read from `OPENNETLIMIT_PLUGINS_ENABLED` and
/// `OPENNETLIMIT_PLUGIN_DIR` by [`PluginOptions::from_env`].
#[derive(Debug, Clone)]
pub struct PluginOptions {
    pub enabled: bool,
    pub plugin_directory: PathBuf,
}

impl Default for PluginOptions {
    fn default() -> Self {
        Self {
            enabled: false,
            plugin_directory: default_plugins_dir(),
        }
    }
}

impl PluginOptions {
    pub fn from_env() -> Self {
        let dir = std::env::var("OPENNETLIMIT_PLUGIN_DIR").ok();
        let plugin_directory = match dir {
            Some(value) if !value.trim().is_empty() => PathBuf::from(value),
            _ => default_plugins_dir(),
        };
        Self {
            enabled: is_enabled(std::env::var("OPENNETLIMIT_PLUGINS_ENABLED").ok().as_deref()),
            plugin_directory,
        }
    }

    pub fn enabled(mut self, enabled: bool) -> Self {
        self.enabled = enabled;
        self
    }

    pub fn plugin_directory(mut self, directory: impl Into<PathBuf>) -> Self {
        self.plugin_directory = directory.into();
        self
    }
}

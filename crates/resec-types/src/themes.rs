//! Bundled theme definitions (pure data, the product theme files verbatim), shared by the TUI's
//! theme loader (resec-tui) and the session HTML exporter (resec-core); a theme's `export` section
//! carries the export page's background overrides. Only the built-ins are data here; custom theme
//! discovery and behavior belong to the consuming crates.

/// The bundled theme names, in builtin resolution order.
pub const BUILTIN_THEME_NAMES: [&str; 7] = [
    "prime",
    "dark",
    "light",
    "tokyo-night",
    "catppuccin",
    "gruvbox",
    "nord",
];

/// The `prime` theme file (ReSec AI's default, dark-first).
pub const PRIME_THEME_JSON: &str = include_str!("../themes/prime.json");
pub const DARK_THEME_JSON: &str = include_str!("../themes/dark.json");
pub const LIGHT_THEME_JSON: &str = include_str!("../themes/light.json");
pub const TOKYO_NIGHT_THEME_JSON: &str = include_str!("../themes/tokyo-night.json");
pub const CATPPUCCIN_THEME_JSON: &str = include_str!("../themes/catppuccin.json");
pub const GRUVBOX_THEME_JSON: &str = include_str!("../themes/gruvbox.json");
pub const NORD_THEME_JSON: &str = include_str!("../themes/nord.json");

/// The bundled theme file for `name`, when `name` is a built-in theme.
#[must_use]
pub fn builtin_theme_json(name: &str) -> Option<&'static str> {
    match name {
        "prime" => Some(PRIME_THEME_JSON),
        "dark" => Some(DARK_THEME_JSON),
        "light" => Some(LIGHT_THEME_JSON),
        "tokyo-night" => Some(TOKYO_NIGHT_THEME_JSON),
        "catppuccin" => Some(CATPPUCCIN_THEME_JSON),
        "gruvbox" => Some(GRUVBOX_THEME_JSON),
        "nord" => Some(NORD_THEME_JSON),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The bundled files parse as JSON objects with a name and colors, each
    /// advertising the theme name it is looked up by.
    #[test]
    fn builtin_theme_files_parse_and_match_their_names() {
        for name in BUILTIN_THEME_NAMES {
            let raw = builtin_theme_json(name).unwrap();
            let value: serde_json::Value = serde_json::from_str(raw).expect("valid JSON");
            assert_eq!(value["name"], *name);
            assert!(value["colors"].is_object(), "{name} has colors");
        }
    }
}

//! Colour theme persisted in localStorage and applied as `data-theme` on <html>.

const KEY: &str = "invoker-theme";

/// Key, label and icon. The first one is the default.
pub const THEMES: &[(&str, &str, &str)] = &[
    ("dark", "Dark", "moon"),
    ("light", "Light", "sun"),
    ("blue", "Blue", "droplet"),
];

/// The icon of a theme.
pub fn icon(key: &str) -> &'static str {
    THEMES
        .iter()
        .find(|t| t.0 == key)
        .map_or(THEMES[0].2, |t| t.2)
}

fn storage() -> Option<web_sys::Storage> {
    web_sys::window()?.local_storage().ok()?
}

/// Read an interface preference kept in this browser.
pub fn load(key: &str) -> Option<String> {
    storage()?.get_item(key).ok()?
}

/// Keep an interface preference in this browser.
pub fn store(key: &str, value: &str) {
    if let Some(s) = storage() {
        let _ = s.set_item(key, value);
    }
}

pub fn current() -> String {
    load(KEY)
        .filter(|t| THEMES.iter().any(|k| k.0 == t))
        .unwrap_or_else(|| THEMES[0].0.into())
}

pub fn apply(theme: &str) {
    if let Some(el) = web_sys::window()
        .and_then(|w| w.document())
        .and_then(|d| d.document_element())
    {
        let _ = el.set_attribute("data-theme", theme);
    }
    store(KEY, theme);
}

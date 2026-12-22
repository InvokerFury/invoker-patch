//! Light/dark theme persisted in localStorage and applied as `data-theme` on <html>.

const KEY: &str = "invoker-theme";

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
        .filter(|t| t == "light" || t == "dark")
        .unwrap_or_else(|| "dark".into())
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

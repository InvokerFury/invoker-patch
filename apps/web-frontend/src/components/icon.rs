//! Inline stroke icons on a 24x24 grid. Decorative: the text next to an
//! icon, or an `aria-label` on its button, carries the meaning.

use leptos::prelude::*;

fn path(name: &str) -> &'static str {
    match name {
        "dashboard" => "M4 4h7v9H4zM13 4h7v5h-7zM13 11h7v9h-7zM4 15h7v5H4z",
        "server" => {
            "M4 4h16a1 1 0 0 1 1 1v5a1 1 0 0 1-1 1H4a1 1 0 0 1-1-1V5a1 1 0 0 1 1-1zM4 13h16a1 1 0 0 1 1 1v5a1 1 0 0 1-1 1H4a1 1 0 0 1-1-1v-5a1 1 0 0 1 1-1zM7 7.5h.01M7 16.5h.01M11 7.5h6M11 16.5h6"
        }
        "repo" => {
            "M4 6c0-1.7 3.6-3 8-3s8 1.3 8 3-3.6 3-8 3-8-1.3-8-3zM4 6v6c0 1.7 3.6 3 8 3s8-1.3 8-3V6M4 12v6c0 1.7 3.6 3 8 3s8-1.3 8-3v-6"
        }
        "package" => "M12 3l8 4.5v9L12 21l-8-4.5v-9zM4 7.5l8 4.5 8-4.5M12 12v9M8 5.3l8 4.5",
        "shield" => "M12 3l8 3v6c0 4.5-3.2 7.8-8 9-4.8-1.2-8-4.5-8-9V6z",
        "shield-check" => "M12 3l8 3v6c0 4.5-3.2 7.8-8 9-4.8-1.2-8-4.5-8-9V6zM8.5 12l2.5 2.5 4.5-5",
        "shield-alert" => "M12 3l8 3v6c0 4.5-3.2 7.8-8 9-4.8-1.2-8-4.5-8-9V6zM12 8v4.5M12 15.8h.01",
        "shield-off" => {
            "M5 5.6L4 6v6c0 4.5 3.2 7.8 8 9 2-.5 3.7-1.4 5-2.6M9 4.1L12 3l8 3v6c0 1.3-.3 2.5-.8 3.6M3 3l18 18"
        }
        "globe" => {
            "M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18zM3 12h18M12 3c2.5 2.6 3.8 5.6 3.8 9s-1.3 6.4-3.8 9c-2.5-2.6-3.8-5.6-3.8-9S9.5 5.6 12 3z"
        }
        "network" => "M9 3h6v5H9zM3 16h6v5H3zM15 16h6v5h-6zM12 8v4M6 16v-4h12v4",
        "wrench" => {
            "M20.5 7.5a5 5 0 0 1-6.6 5.7L7 20a2.1 2.1 0 0 1-3-3l6.8-6.9a5 5 0 0 1 5.7-6.6l-2.8 2.8.6 3.4 3.4.6z"
        }
        "chart" => "M4 4v16h16M8 16v-4M12 16V8M16 16v-6",
        "report" => "M6 3h8l5 5v13H6zM14 3v5h5M9 13h7M9 17h5",
        "bell" => "M6 16.5V11a6 6 0 1 1 12 0v5.5l1.5 2h-15zM10 21h4",
        "plus-server" => "M4 4h16v7H4zM4 15h8M4 15v5h8M18 14v7M14.5 17.5h7M7 7.5h.01",
        "plus" => "M12 5v14M5 12h14",
        "plug" => "M9 3v5M15 3v5M6 8h12v3a6 6 0 0 1-12 0zM12 17v4",
        "users" => {
            "M9 11a3.5 3.5 0 1 0 0-7 3.5 3.5 0 0 0 0 7zM2.5 20c0-3.3 2.9-5.5 6.5-5.5s6.5 2.2 6.5 5.5M16 4.3a3.5 3.5 0 0 1 0 6.4M18 14.9c2.1.8 3.5 2.6 3.5 5.1"
        }
        "user" => "M12 12a4 4 0 1 0 0-8 4 4 0 0 0 0 8zM4.5 20.5c0-3.6 3.4-6 7.5-6s7.5 2.4 7.5 6",
        "key" => "M8 19a4 4 0 1 0 0-8 4 4 0 0 0 0 8zM11 12.2L20 3M16 7l3 3M13.5 9.5l2 2",
        "log" => "M8 6h12M8 12h12M8 18h12M4 6h.01M4 12h.01M4 18h.01",
        "settings" => {
            "M4 7h9M17 7h3M4 17h3M11 17h9M15 9.5a2.5 2.5 0 1 0 0-5 2.5 2.5 0 0 0 0 5zM9 19.5a2.5 2.5 0 1 0 0-5 2.5 2.5 0 0 0 0 5z"
        }
        "search" => "M11 18a7 7 0 1 0 0-14 7 7 0 0 0 0 14zM16 16l5 5",
        "sun" => {
            "M12 16a4 4 0 1 0 0-8 4 4 0 0 0 0 8zM12 2.5V5M12 19v2.5M2.5 12H5M19 12h2.5M5.3 5.3L7 7M17 17l1.7 1.7M18.7 5.3L17 7M7 17l-1.7 1.7"
        }
        "droplet" => "M12 3s6.5 6.6 6.5 11.2a6.5 6.5 0 0 1-13 0C5.5 9.6 12 3 12 3z",
        "moon" => "M20 14.5A8.5 8.5 0 0 1 9.5 4a8.5 8.5 0 1 0 10.5 10.5z",
        "logout" => "M14 4H5v16h9M10 12h11M17.5 8.5L21 12l-3.5 3.5",
        "menu" => "M4 6h16M4 12h16M4 18h16",
        "chevron-left" => "M14.5 6l-6 6 6 6",
        "chevron-right" => "M9.5 6l6 6-6 6",
        "chevron-down" => "M6 9.5l6 6 6-6",
        "arrow-left" => "M20 12H4M10 6l-6 6 6 6",
        "refresh" => {
            "M20 11a8 8 0 0 0-14.3-4L3.5 9.5M3.5 4v5.5H9M4 13a8 8 0 0 0 14.3 4l2.2-2.5M20.5 20v-5.5H15"
        }
        "power" => "M12 3v9M7 6.2a8 8 0 1 0 10 0",
        "check" => "M5 12.5l4.5 4.5L19 7.5",
        "check-circle" => "M12 21a9 9 0 1 0 0-18 9 9 0 0 0 0 18zM8 12.3l2.7 2.7L16 9.5",
        "x-circle" => "M12 21a9 9 0 1 0 0-18 9 9 0 0 0 0 18zM9 9l6 6M15 9l-6 6",
        "x" => "M6 6l12 12M18 6L6 18",
        "alert" => "M12 4l9.5 16h-19zM12 10v4.5M12 17.3h.01",
        "info" => "M12 21a9 9 0 1 0 0-18 9 9 0 0 0 0 18zM12 11v5M12 8h.01",
        "cpu" => "M7 7h10v10H7zM10 3v4M14 3v4M10 17v4M14 17v4M3 10h4M3 14h4M17 10h4M17 14h4",
        "disk" => "M3 13l3-8h12l3 8v6H3zM3 13h18M7 16h.01M11 16h.01",
        "history" => "M3.5 12a8.5 8.5 0 1 0 2.6-6.1L3 9M3 4v5h5M12 7.5V12l3 2",
        "clock" => "M12 21a9 9 0 1 0 0-18 9 9 0 0 0 0 18zM12 7v5l3.5 2",
        "wifi" => {
            "M2.5 9.5a14 14 0 0 1 19 0M6 13a9 9 0 0 1 12 0M9.3 16.4a4 4 0 0 1 5.4 0M12 20h.01"
        }
        "wifi-off" => {
            "M3 3l18 18M2.5 9.5a14 14 0 0 1 4.5-2.8M11 5.9a14 14 0 0 1 10.5 3.6M6 13a9 9 0 0 1 4.5-2.2M9.3 16.4a4 4 0 0 1 5.4 0M12 20h.01"
        }
        "download" => "M12 4v11M7.5 11l4.5 4.5 4.5-4.5M4 20h16",
        "more" => "M5 12h.01M12 12h.01M19 12h.01",
        "activity" => "M3 12h4l3-8 4 16 3-8h4",
        "flame" => {
            "M12 21c-3.9 0-6.5-2.5-6.5-6 0-2.6 1.5-4.3 3-6 .3 1.5 1 2.3 2 2.8C10.3 8 11.5 5 14 3c0 3 4.5 6 4.5 12 0 3.5-2.6 6-6.5 6z"
        }
        "calendar" => "M4 6h16v14H4zM4 10.5h16M8 3.5V8M16 3.5V8",
        "container" => {
            "M12 2.8l8.5 4.6v9.2L12 21.2l-8.5-4.6V7.4zM3.5 7.4l8.5 4.7 8.5-4.7M12 12.1v9.1"
        }
        "play" => "M7 4.5l12 7.5-12 7.5z",
        "list-checks" => {
            "M3.5 6l1.7 1.7L8.5 4.5M3.5 13l1.7 1.7 3.3-3.2M3.5 20l1.7 1.7 3.3-3.2M12 6.5h8.5M12 13.5h8.5M12 20.5h8.5"
        }
        "layers" => "M12 3l9 5-9 5-9-5zM3 12.5l9 5 9-5M3 16.5l9 5 9-5",
        "columns" => "M4 4h16v16H4zM12 4v16",
        "mail" => "M3.5 5.5h17v13h-17zM3.5 7l8.5 6 8.5-6",
        "sparkle" => {
            "M11 4l1.8 5.2L18 11l-5.2 1.8L11 18l-1.8-5.2L4 11l5.2-1.8zM18.5 15.5v5M16 18h5"
        }
        "send" => "M21 3L3 10.5l7 3 3 7zM21 3L10 13.5",
        "bug" => {
            "M8 9a4 4 0 0 1 8 0v6a4 4 0 0 1-8 0zM9.5 5.5L8 3.5M14.5 5.5L16 3.5M8 11H3.5M20.5 11H16M8 15l-3.5 2.5M16 15l3.5 2.5M8 12h8"
        }
        _ => "M12 21a9 9 0 1 0 0-18 9 9 0 0 0 0 18z",
    }
}

#[component]
pub fn Icon(
    #[prop(into)] name: String,
    #[prop(default = "icon")] class: &'static str,
) -> impl IntoView {
    view! {
        <svg class=class viewBox="0 0 24 24" aria-hidden="true" focusable="false">
            <path d=path(&name)/>
        </svg>
    }
}

/// The organization's logo, or the product's mark when there is none.
#[component]
pub fn BrandMark() -> impl IntoView {
    let brand = crate::app::use_brand();
    move || match brand.0.with(|b| b.logo.clone()) {
        Some(logo) => {
            view! { <img class="mark own" alt="" src=format!("data:image/png;base64,{logo}")/> }
                .into_any()
        }
        None => view! { <ProductMark/> }.into_any(),
    }
}

/// Product mark: a shield holding an upward patch arrow.
#[component]
fn ProductMark() -> impl IntoView {
    view! {
        <svg class="mark" viewBox="0 0 32 32" aria-hidden="true" focusable="false">
            <path d="M16 2.5l11.5 4.2v8.8c0 6.7-4.5 11.7-11.5 14-7-2.3-11.5-7.3-11.5-14V6.7z" fill="#2563eb"/>
            <path d="M16 23v-11M10.8 16.2L16 11l5.2 5.2" fill="none" stroke="#fff" stroke-width="2.8" stroke-linecap="round" stroke-linejoin="round"/>
        </svg>
    }
}

/// Name of the organization under the product name.
#[component]
pub fn BrandOrg() -> impl IntoView {
    let brand = crate::app::use_brand();
    move || {
        brand
            .0
            .with(|b| b.organization.clone())
            .map(|o| view! { <span class="org" title=o.clone()>{o.clone()}</span> })
    }
}

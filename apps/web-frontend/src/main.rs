//! Invoker Patch web dashboard. Client-side rendered Leptos application
//! served by `invoker-api` from the same origin.
//!
//! The UI hides actions the user lacks permission for, but every check is
//! enforced again by the API; the UI is never the security boundary.

mod api;
mod app;
mod components;
mod live;
mod pages;
mod theme;
mod time;
mod types;

fn main() {
    console_error_panic_hook::set_once();
    leptos::mount::mount_to_body(app::App);
}

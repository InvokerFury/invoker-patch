//! Shared interface components. Pages compose these instead of defining
//! their own cards, badges, tables states, dialogs and charts.

mod charts;
mod icon;
mod overlay;
mod shell;
mod ui;

pub use charts::{Column, DayColumns, Donut, HBar, HBars, LineChart, Series, Slice};
pub use icon::{BrandMark, BrandOrg, Icon};
pub use overlay::{ConfirmDialog, DetailPanel, Menu, ToastHost, Toasts, use_toasts};
pub use shell::{Issue, Shell, alert_href, use_shell};
pub use ui::*;

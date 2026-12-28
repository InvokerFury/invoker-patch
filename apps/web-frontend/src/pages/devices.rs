//! History of one filesystem, disk or network card of a host.

use leptos::prelude::*;

use crate::api;
use crate::components::{
    DetailPanel, EmptyState, LineChart, Segmented, Series, error_box, loading_block,
};
use crate::pages::aiops::{Periods, RANGES, periods, rate_unit, window};
use crate::types::{DeviceHistory, DevicePoint};

#[derive(Clone, Copy, PartialEq)]
pub enum Kind {
    Filesystem,
    Disk,
    Interface,
}

pub type Shown = RwSignal<Option<(Kind, String)>>;

/// The name of a device, which opens its history.
pub fn name_button(shown: Shown, kind: Kind, name: &str) -> impl IntoView + use<> {
    let (chosen, label) = (name.to_owned(), name.to_owned());
    view! {
        <button type="button" class="link" title=format!("History of {name}")
            on:click=move |_| shown.set(Some((kind, chosen.clone())))><code>{label}</code></button>
    }
}

type Value = fn(&DevicePoint) -> Option<f64>;

fn charts(kind: Kind, h: &DeviceHistory, range: &str) -> impl IntoView + use<> {
    let (secs, _) = window(range);
    let ats: Vec<&str> = h.points.iter().map(|p| p.at.as_str()).collect();
    let Periods {
        x,
        labels,
        short,
        index,
    } = periods(&ats, secs, h.bucket_secs);
    let top = h
        .points
        .iter()
        .map(|p| p.inbound.max(p.outbound))
        .fold(0.0, f64::max);
    let (scale, unit) = rate_unit(top);
    let use_lines: [(&str, Value); 2] = [("Mean", |p| p.used), ("Highest sample", |p| p.used_max)];
    let detail: [(&str, Value); 2] = [("Mean", |p| p.detail), ("Highest sample", |p| p.detail_max)];
    let flow =
        |a, b| -> [(&str, Value); 2] { [(a, |p| Some(p.inbound)), (b, |p| Some(p.outbound))] };
    let all = match kind {
        Kind::Filesystem => vec![
            ("Space used", "%", 1.0, use_lines),
            ("Inodes used", "%", 1.0, detail),
        ],
        Kind::Disk => vec![
            ("Time busy", "%", 1.0, use_lines),
            ("Read and written", unit, scale, flow("Read", "Written")),
            ("Time per request", " ms", 1.0, detail),
        ],
        Kind::Interface => vec![
            ("Traffic", unit, scale, flow("Received", "Sent")),
            ("Use of the speed", "%", 1.0, use_lines),
            ("Errors per second", "", 1.0, detail),
        ],
    };
    all.into_iter()
        .map(|(title, unit, scale, lines)| {
            let series: Vec<Series> = lines
                .into_iter()
                .zip(1..)
                .map(|((name, value), slot)| Series {
                    name: name.into(),
                    slot,
                    values: index
                        .iter()
                        .map(|i| value(&h.points[(*i)?]).map(|v| v / scale))
                        .collect(),
                })
                .collect();
            let known = series.iter().any(|s| s.values.iter().any(Option::is_some));
            let chart = if known {
                view! {
                    <LineChart label=format!("{title} over time") suffix=unit decimals=true x=x.clone()
                        x_labels=labels.clone() axis_labels=short.clone() series=series/>
                }
                .into_any()
            } else {
                let why = match title {
                    "Use of the speed" => "The driver does not say how fast this card is.",
                    "Inodes used" => "This filesystem has no fixed number of inodes.",
                    _ => "No requests in this period.",
                };
                view! { <p class="muted">{why}</p> }.into_any()
            };
            view! {
                <section class="card"><div class="card-head"><h2>{title}</h2></div>{chart}</section>
            }
        })
        .collect_view()
}

#[component]
pub fn DevicePanel(#[prop(into)] agent_id: String, shown: Shown) -> impl IntoView {
    let open = RwSignal::new(false);
    let range = RwSignal::new("24h".to_owned());
    let agent = StoredValue::new(agent_id);
    Effect::new(move || {
        if shown.get().is_some() {
            open.set(true);
        }
    });
    let title = Signal::derive(move || {
        shown
            .get()
            .map_or_else(String::new, |(kind, name)| match kind {
                Kind::Filesystem => format!("Filesystem {name}"),
                Kind::Disk => format!("Disk {name}"),
                Kind::Interface => format!("Network card {name}"),
            })
    });
    view! {
        <DetailPanel open=open title=title>
            {move || shown.get().map(|(kind, name)| {
                let key = match kind {
                    Kind::Filesystem => "filesystem",
                    Kind::Disk => "disk",
                    Kind::Interface => "interface",
                };
                let data = LocalResource::new(move || {
                    let r = range.get();
                    let url = format!("/hosts/{}/devices/history?kind={key}&name={}&range={r}",
                        api::enc(&agent.get_value()), api::enc(&name));
                    async move { api::get::<DeviceHistory>(&url).await.map(|h| (r, h)) }
                });
                view! {
                    <div class="toolbar"><Segmented label="Period" value=range options=RANGES/></div>
                    {move || match data.get() {
                        None => loading_block(),
                        Some(Err(e)) => error_box(&e),
                        Some(Ok((_, h))) if h.points.is_empty() => view! {
                            <EmptyState icon="chart" title="No samples in this period"
                                text="The server keeps the history of single devices from this version on."/>
                        }.into_any(),
                        Some(Ok((r, h))) => charts(kind, &h, &r).into_any(),
                    }}
                }
            })}
        </DetailPanel>
    }
}

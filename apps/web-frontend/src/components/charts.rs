//! SVG charts: donut, horizontal bars and a line chart with a crosshair.
//! Every value a chart shows is also readable as text next to it.

use leptos::prelude::*;

use super::ui::thousands;

/// One part of a whole. `tone` is a `tone-*` class suffix.
#[derive(Clone, PartialEq)]
pub struct Slice {
    pub label: &'static str,
    pub value: i64,
    pub tone: &'static str,
    pub href: Option<String>,
}

fn percent(v: i64, total: i64) -> String {
    if total == 0 {
        return "0%".into();
    }
    let p = v as f64 * 100.0 / total as f64;
    if v > 0 && p < 1.0 {
        "<1%".into()
    } else {
        format!("{p:.0}%")
    }
}

/// Donut with the total in the middle and a legend holding every count.
#[component]
pub fn Donut(slices: Vec<Slice>, center: &'static str) -> impl IntoView {
    const R: f64 = 42.0;
    let total: i64 = slices.iter().map(|s| s.value).sum();
    let circumference = std::f64::consts::TAU * R;
    let shown = slices.iter().filter(|s| s.value > 0).count();
    // A small gap separates neighbouring slices.
    let gap = if shown > 1 { 1.6 } else { 0.0 };
    let hover = RwSignal::new(None::<usize>);
    let mut start = 0.0;
    let arcs = slices
        .iter()
        .enumerate()
        .filter(|(_, s)| s.value > 0)
        .map(|(i, s)| {
            let len = s.value as f64 / total.max(1) as f64 * circumference;
            let arc = view! {
                <circle cx="50" cy="50" r=R class=format!("tone-{}", s.tone)
                    stroke-dasharray=format!("{:.2} {:.2}", (len - gap).max(0.8), circumference)
                    stroke-dashoffset=format!("{:.2}", -start)
                    style:opacity=move || if hover.get().is_some_and(|h| h != i) { "0.35" } else { "1" }
                    on:pointerenter=move |_| hover.set(Some(i)) on:pointerleave=move |_| hover.set(None)/>
            };
            start += len;
            arc
        })
        .collect_view();
    let mid = StoredValue::new(slices.clone());
    view! {
        <div class="donut">
            <div class="donut-plot">
                <svg viewBox="0 0 100 100" aria-hidden="true">
                    <circle class="track" cx="50" cy="50" r=R/>
                    {arcs}
                </svg>
                <div class="donut-mid">
                    {move || {
                        let (n, l) = hover.get()
                            .and_then(|i| mid.with_value(|s| s.get(i).map(|s| (s.value, s.label))))
                            .unwrap_or((total, center));
                        view! { <strong>{thousands(n)}</strong><span>{l}</span> }
                    }}
                </div>
            </div>
            <ul class="legend">
                {slices.into_iter().enumerate().map(|(i, s)| {
                    let row = view! {
                        <span class="key"></span><span>{s.label}</span>
                        <span class="v">{thousands(s.value)}</span><span class="p">{percent(s.value, total)}</span>
                    };
                    let class = format!("tone-{}", s.tone);
                    view! {
                        <li class=class on:pointerenter=move |_| hover.set(Some(i)) on:pointerleave=move |_| hover.set(None)>
                            {match s.href {
                                Some(h) => view! { <a href=h>{row}</a> }.into_any(),
                                None => view! { <span class="row">{row}</span> }.into_any(),
                            }}
                        </li>
                    }
                }).collect_view()}
            </ul>
        </div>
    }
}

#[derive(Clone, PartialEq)]
pub struct HBar {
    pub label: String,
    pub value: i64,
    /// Shown instead of the plain number, e.g. `12 of 40`.
    pub text: Option<String>,
    pub tone: &'static str,
    pub href: Option<String>,
}

/// Horizontal bars on one scale. `max` fixes the scale; default is the
/// largest value.
#[component]
pub fn HBars(bars: Vec<HBar>, #[prop(optional)] max: Option<i64>) -> impl IntoView {
    let max = max
        .unwrap_or_else(|| bars.iter().map(|b| b.value).max().unwrap_or(0))
        .max(1);
    view! {
        <div class="hbars">
            {bars.into_iter().map(|b| {
                let class = if b.tone.is_empty() { "hbar".to_owned() } else { format!("hbar tone-{}", b.tone) };
                let width = format!("{:.2}%", b.value as f64 * 100.0 / max as f64);
                let zero = b.value == 0;
                let inner = view! {
                    <span class="top"><span title=b.label.clone()>{b.label.clone()}</span>
                        <strong>{b.text.unwrap_or_else(|| thousands(b.value))}</strong></span>
                    <span class="rail" style:display="block">
                        {(!zero).then(|| view! { <span class="fill" style:width=width></span> })}
                    </span>
                };
                match b.href {
                    Some(h) => view! { <a class=class href=h>{inner}</a> }.into_any(),
                    None => view! { <div class=class>{inner}</div> }.into_any(),
                }
            }).collect_view()}
        </div>
    }
}

/// One line. `slot` is 1, 2 or 3 and fixes its colour.
#[derive(Clone, PartialEq)]
pub struct Series {
    pub name: String,
    pub slot: u8,
    /// One value per x; a gap where there is no value.
    pub values: Vec<Option<f64>>,
}

/// A round step so that about four grid lines cover `max`.
fn nice_top(max: f64) -> (f64, f64) {
    let raw = (max / 4.0).max(1.0);
    let mag = 10f64.powf(raw.log10().floor());
    let step = [1.0, 2.0, 2.5, 5.0, 10.0]
        .iter()
        .map(|m| m * mag)
        .find(|s| *s >= raw && s.fract() == 0.0)
        .unwrap_or(10.0 * mag);
    ((max / step).ceil().max(1.0) * step, step)
}

fn axis(v: f64, suffix: &str) -> String {
    if v >= 10_000.0 && suffix.is_empty() {
        format!("{}k", v / 1000.0)
    } else {
        format!("{}{suffix}", thousands(v as i64))
    }
}

/// Lines over time on one zero-based axis. `x` holds epoch milliseconds, so
/// missing periods keep their true width.
#[component]
pub fn LineChart(
    #[prop(into)] label: String,
    x: Vec<f64>,
    /// Label per x for the tooltip.
    x_labels: Vec<String>,
    /// Shorter labels for the axis; `x_labels` when left out.
    #[prop(optional)]
    axis_labels: Vec<String>,
    series: Vec<Series>,
    /// Unit of the values. `%` fixes the axis to 0-100.
    #[prop(optional)]
    suffix: &'static str,
    /// Two decimals in the tooltip, for small values without a unit.
    #[prop(optional)]
    decimals: bool,
    /// Extra tooltip lines per x.
    #[prop(optional)]
    notes: Vec<String>,
    /// A table with mean, highest and last point in place of the legend.
    #[prop(optional)]
    summary: bool,
) -> impl IntoView {
    const W: f64 = 1000.0;
    const H: f64 = 300.0;
    let n = x.len();
    let (x0, x1) = (
        x.first().copied().unwrap_or(0.0),
        x.last().copied().unwrap_or(1.0),
    );
    let px = {
        let x = x.clone();
        move |i: usize| {
            if x1 - x0 <= 0.0 {
                W / 2.0
            } else {
                (x.get(i).copied().unwrap_or(x0) - x0) / (x1 - x0) * W
            }
        }
    };
    let max = series
        .iter()
        .flat_map(|s| s.values.iter().flatten())
        .copied()
        .fold(0.0, f64::max);
    let (top, step) = if suffix == "%" {
        (100.0, 25.0)
    } else {
        nice_top(max)
    };
    let py = move |v: f64| H * (1.0 - v / top);
    let ticks: Vec<f64> = (0..=(top / step).round() as i32)
        .map(|i| f64::from(i) * step)
        .collect();
    let paths = series
        .iter()
        .map(|s| {
            let mut d = String::new();
            let mut down = false;
            for (i, v) in s.values.iter().enumerate() {
                match v {
                    Some(v) => {
                        d.push_str(&format!(
                            "{}{:.1},{:.1} ",
                            if down { "L" } else { "M" },
                            px(i),
                            py(*v)
                        ));
                        // A lone point between two gaps still shows, as a dot.
                        if !down {
                            d.push_str("h0 ");
                        }
                        down = true;
                    }
                    None => down = false,
                }
            }
            view! { <path class=format!("series s{}", s.slot) d=d vector-effect="non-scaling-stroke"/> }
        })
        .collect_view();
    // Without a hover, the last point of each line is marked.
    let hover = RwSignal::new(None::<usize>);
    let wrap = NodeRef::<leptos::html::Div>::new();
    let xs = StoredValue::new(x);
    let on_move = move |ev: leptos::ev::PointerEvent| {
        let Some(el) = wrap.get_untracked() else {
            return;
        };
        let rect = el.get_bounding_client_rect();
        if rect.width() <= 0.0 || n == 0 {
            return;
        }
        let at = x0 + (f64::from(ev.client_x()) - rect.left()) / rect.width() * (x1 - x0);
        let nearest = xs.with_value(|x| {
            x.iter()
                .enumerate()
                .min_by(|a, b| (a.1 - at).abs().total_cmp(&(b.1 - at).abs()))
                .map(|(i, _)| i)
        });
        hover.set(nearest);
    };
    let text = move |v: f64| {
        if decimals {
            format!("{v:.2}")
        } else if suffix.is_empty() {
            thousands(v as i64)
        } else {
            format!("{v:.1}{suffix}")
        }
    };
    let figures = summary.then(|| {
        let cell = move |v: Option<f64>| v.map_or_else(|| "–".to_owned(), text);
        view! {
            <table class="figures-table">
                <thead><tr><th scope="col">"Name"</th><th scope="col" class="num">"Mean"</th>
                    <th scope="col" class="num" title="Highest point of the line">"Max"</th><th scope="col" class="num">"Last"</th></tr></thead>
                <tbody>{series.iter().map(|s| {
                    let known: Vec<f64> = s.values.iter().flatten().copied().collect();
                    let mean = (!known.is_empty()).then(|| known.iter().sum::<f64>() / known.len() as f64);
                    view! {
                        <tr><td class="legend"><span class=format!("row s{}", s.slot)><span class="key line"></span>{s.name.clone()}</span></td>
                            <td class="num">{cell(mean)}</td>
                            <td class="num">{cell(known.iter().copied().reduce(f64::max))}</td>
                            <td class="num">{cell(known.last().copied())}</td></tr>
                    }
                }).collect_view()}</tbody>
            </table>
        }
    });
    let multi = series.len() > 1 && !summary;
    let legend = multi.then(|| {
        view! {
            <ul class="legend">
                {series.iter().map(|s| view! {
                    <li class=format!("s{}", s.slot)><span class="key line"></span>{s.name.clone()}</li>
                }).collect_view()}
            </ul>
        }
    });
    let short = if axis_labels.is_empty() {
        &x_labels
    } else {
        &axis_labels
    };
    let (first, last) = (
        short.first().cloned().unwrap_or_default(),
        short.last().cloned().unwrap_or_default(),
    );
    let middle = (n > 6).then(|| (n / 2, short.get(n / 2).cloned().unwrap_or_default()));
    let data = StoredValue::new((series, x_labels, notes));
    let px = StoredValue::new(px);
    let at = move |i: usize| px.with_value(|f| f(i)) / W * 100.0;
    view! {
        {legend}
        <div class="chart" node_ref=wrap role="img" aria-label=label
            on:pointermove=on_move on:pointerdown=on_move on:pointerleave=move |_| hover.set(None)>
            <svg viewBox=format!("0 0 {W} {H}") preserveAspectRatio="none" class="chart-svg">
                {ticks.iter().map(|v| view! {
                    <line class="grid-line" x1="0" x2=W y1=py(*v) y2=py(*v) vector-effect="non-scaling-stroke"/>
                }).collect_view()}
                {move || hover.get().map(|i| { let x = at(i) / 100.0 * W; view! {
                    <line class="crosshair" x1=x x2=x y1="0" y2=H vector-effect="non-scaling-stroke"/>
                }})}
                {paths}
            </svg>
            // Labels in HTML so they do not stretch with the plot.
            {ticks.iter().map(|v| view! {
                <span class="y-label" style:top=format!("{:.2}%", py(*v) / H * 100.0)>{axis(*v, suffix)}</span>
            }).collect_view()}
            {if n == 1 {
                view! { <span class="x-label" style:left="50%">{first}</span> }.into_any()
            } else {
                view! {
                    <span class="x-label first" style:left="0">{first}</span>
                    {middle.map(|(i, l)| view! { <span class="x-label" style:left=format!("{:.2}%", at(i))>{l}</span> })}
                    <span class="x-label last" style:left="100%">{last}</span>
                }.into_any()
            }}
            {move || {
                let i = hover.get().or(n.checked_sub(1))?;
                Some(data.with_value(|(s, _, _)| s.iter().filter_map(|s| {
                    let v = (*s.values.get(i)?)?;
                    Some(view! {
                        <span class=format!("dot s{}", s.slot) style:left=format!("{:.2}%", at(i))
                            style:top=format!("{:.2}%", py(v) / H * 100.0)></span>
                    })
                }).collect_view()))
            }}
            {move || hover.get().map(|i| {
                let left = at(i).clamp(14.0, 86.0);
                data.with_value(|(s, labels, notes)| view! {
                    <div class="tooltip" style:left=format!("{left:.1}%")>
                        <span class="muted">{labels.get(i).cloned().unwrap_or_default()}</span>
                        <ul class="legend">
                            {s.iter().map(|s| {
                                let v = s.values.get(i).copied().flatten().map(text).unwrap_or_else(|| "no data".into());
                                view! { <li class=format!("s{}", s.slot)><span class="key line"></span>{s.name.clone()}<span class="v">{v}</span></li> }
                            }).collect_view()}
                        </ul>
                        {notes.get(i).cloned().filter(|t| !t.is_empty()).map(|t| view! { <span class="muted small">{t}</span> })}
                    </div>
                })
            })}
        </div>
        {figures}
    }
}

/// What one day holds: `severe` is drawn below `other`.
#[derive(Clone, PartialEq)]
pub struct Column {
    pub label: String,
    pub severe: i64,
    pub other: i64,
}

/// Counts per day as stacked columns.
#[component]
pub fn DayColumns(#[prop(into)] label: String, columns: Vec<Column>) -> impl IntoView {
    let max = columns
        .iter()
        .map(|c| c.severe + c.other)
        .max()
        .unwrap_or(0);
    let (top, step) = nice_top(max as f64);
    let ticks: Vec<f64> = (0..=(top / step).round() as i32)
        .map(|i| f64::from(i) * step)
        .collect();
    let n = columns.len();
    let ends = (
        columns.first().map(|c| c.label.clone()).unwrap_or_default(),
        columns.last().map(|c| c.label.clone()).unwrap_or_default(),
    );
    let hover = RwSignal::new(None::<usize>);
    let part = move |v: i64, class: &'static str| {
        (v > 0).then(|| {
            let height = format!("{:.2}%", v as f64 / top * 100.0);
            view! { <span class=class style:height=height></span> }
        })
    };
    let data = StoredValue::new(columns.clone());
    view! {
        <ul class="legend">
            <li class="tone-bad"><span class="key"></span>"High and critical"</li>
            <li class="tone-warn"><span class="key"></span>"Other"</li>
        </ul>
        <div class="chart" role="img" aria-label=label on:pointerleave=move |_| hover.set(None)>
            {ticks.iter().map(|v| {
                let at = format!("{:.2}%", 100.0 - v / top * 100.0);
                view! { <span class="y-line" style:top=at.clone()></span><span class="y-label" style:top=at>{axis(*v, "")}</span> }
            }).collect_view()}
            <div class="columns">
                {columns.into_iter().enumerate().map(|(i, c)| view! {
                    <span class="column" class:on=move || hover.get() == Some(i)
                        on:pointerenter=move |_| hover.set(Some(i)) on:pointerdown=move |_| hover.set(Some(i))>
                        {part(c.other, "tone-warn")}{part(c.severe, "tone-bad")}
                    </span>
                }).collect_view()}
            </div>
            <span class="x-label first" style:left="0">{ends.0}</span>
            <span class="x-label last" style:left="100%">{ends.1}</span>
            {move || hover.get().and_then(|i| data.with_value(|d| d.get(i).cloned()).map(|c| {
                let left = ((i as f64 + 0.5) / n.max(1) as f64 * 100.0).clamp(14.0, 86.0);
                view! {
                    <div class="tooltip" style:left=format!("{left:.1}%")>
                        <span class="muted">{c.label}</span>
                        <ul class="legend">
                            <li class="tone-bad"><span class="key"></span>"High and critical"<span class="v">{thousands(c.severe)}</span></li>
                            <li class="tone-warn"><span class="key"></span>"Other"<span class="v">{thousands(c.other)}</span></li>
                        </ul>
                    </div>
                }
            }))}
        </div>
    }
}

# Interface design system

The web interface is Leptos compiled to WASM (`apps/web-frontend`).

## Rules

- Every number comes from the API. Where a value is unknown the page says so
  ("Not reported", "No trend recorded yet"); it never shows a zero instead.
- Every control does something. Actions the user lacks permission for are not
  shown, and the API checks the permission again.
- Destructive actions go through `ConfirmDialog`.
- Status and severity always have text or an icon next to the colour.
- No inline styles or scripts: the content security policy forbids them.
  `style:prop=` in Leptos is allowed because it uses the DOM.
- A problem comes with its way out: *How to fix* gives the steps and a button for
  what the platform can do. What only reads starts
  at once; what changes a host shows its steps and asks first, then the panel
  follows it to the end.
- Colour is for problems. A normal value is neutral or `--accent`; red and
  orange mean that someone should look.
- One page answers one question first: the dashboard starts with a sentence
  about the state, then the problems, then figures.
- A problem links to its cause. `Issue::href` in `shell.rs` decides where each
  kind of alert leads; add new kinds there. Without a page of its own it opens the
  alert (`/notifications?alert=`).
- A part that is drawn again on a timer must not hold a choice of the user,
  such as the period of a chart: keep that signal outside.
- No UI or chart library. Charts are SVG components in `components/charts.rs`.

## Tokens

`static/style.css` starts with the colour, radius, spacing and motion tokens for
the dark (default), light and blue themes, and the blue one sets some again
for its blue sidebar. Use the tokens, not literal colours. Text
is Inter, served from the same origin (licence in `static/`), with tabular
figures for metrics.

## Components (`src/components/`)

| File | Contents |
|---|---|
| `shell.rs` | Sidebar (one group for each module, only pages that exist; *Overview* and *Monitoring* are always open, the others open one at a time, and the one of the page by itself), top bar with the assistant, breadcrumbs, global search, notification and user menus |
| `ui.rs` | `PageHeader`, `StatCard`, `strip` of `Figure`s (figures in one card), badges, `DataTable`, `SortTh`, `Pager`, `SearchInput`, `FilterDropdown`, `FilterCheck`, `DateRangePicker`, `Segmented`, `TabNavigation`, empty, loading and error states |
| `overlay.rs` | `ConfirmDialog`, `DetailPanel` (side drawer), `Menu`, toasts |
| `charts.rs` | `Donut`, `HBars`, `LineChart`, `DayColumns` (counts per day) |
| `icon.rs` | Icon set and brand mark |

## Pages

| Group | Routes |
|---|---|
| Overview | `/`, `/approvals`, `/notifications` (alerts, channels, rules, limits, dependencies, deliveries) |
| Monitoring | `/aiops` (Resource usage), `/applications`, `/hosts`, `/hosts/{id}?tab=`, `/host-groups`, `/containers`, `/aiops/checks`, `/aiops/external`, `/availability`, `/aiops/network`, `/maintenance` |
| AIOps | `/ai`, `/runbooks` |
| Vulnerabilities & patching | `/vulnerabilities`, `/exceptions`, `/intel`, `/cves/{id}`, `/patching`, `/patching/{id}`, `/patch-schedules`, `/service-restarts`, `/maintenance-windows`, `/packages`, `/repositories` |
| Compliance | `/compliance`, `/frameworks`, `/frameworks/{framework}`, `/frameworks/{framework}/{control}`, `/evidence`, `/findings`, `/risks`, `/risks/{id}`, `/benchmarks`, `/reports` |
| Platform | `/enroll`, `/agent-updates`, `/integrations`, `/customers`, `/users`, `/roles`, `/audit`, `/account`, `/settings` |

`pages/history.rs` holds the charts of the past that several pages share.

## Breakpoints

Above 1000px the sidebar is fixed and can be collapsed. Below 1000px it opens
from the menu button. Below 720px cards stack and wide tables scroll inside
their own card, so the page never scrolls sideways.

## Live updates

`GET /api/v1/events` is a stream of server-sent events that name what changed
(`hosts`, `vulnerabilities`, `patch_jobs`, `alerts`, `intel`, `integrations`,
`runbooks`) and never carry data. Database triggers raise them, so changes by the
worker count too, and a user hears only topics they may read. A page subscribes with
`use_live().on(topics, min_secs, reload)`, which loads at most once per
`min_secs` and waits while a menu, a dialog or a form field is in use.

- The stream is open only while the tab is visible and ends after five
  minutes; reconnecting checks the session again and reloads the page's data.
- Heartbeats are not announced. The host list, the dashboard and the sidebar
  counts therefore also refresh every minute, which shows hosts going offline.
- On the dashboard the user can choose a time between 30 seconds and an hour
  instead of *Live*, or *Off*. Changes then no longer reload its panels; the counts of
  the sidebar, which the headline and *Hosts online* share, stay live. A hidden
  tab does not load and catches up when it is shown.
- Without a stream the top bar says "Timed" and pages refresh on timers.

## Limits

- OpenBao is configured on the server, so its card states that
  instead of showing a connection status the interface cannot know.

# Dashboards, CRM, ERP and admin screens

People use these all day. Optimise for scanning, keyboard entry and few surprises.

## Before choosing components
List the roles, the 3 to 5 jobs each does daily, the main record (lead, order, booking, invoice), its status flow and the largest realistic row count. The main record's list and detail screens are the product; design them before the dashboard.

## Screen patterns
| Screen | Must answer | Structure |
|---|---|---|
| Overview | What needs me now? | one attention panel, 3 to 5 KPIs with comparison, one main chart or timeline, one work list |
| List | Find and act on records | search, visible filters with a clear action, table, bulk bar on selection, pagination, saved views for heavy use |
| Detail | What is the state and what next? | header with status and one primary action, summary, tabs or sections, activity log |
| Create or edit | Get it right the first time | grouped fields, one column by default, inline validation, draft protection, sticky actions on long forms |
| Schedule | Who or what is free? | resources down, time across, now line, conflicts marked, list alternative on phones |

## Shell
Sidebar 224 to 264px, collapsible to about 64px, grouped by job with 5 to 9 top items; active item marked by more than colour. Top bar: page title or breadcrumb, global search, create button, notifications, account. On phones the sidebar becomes a sheet, or 4 to 5 bottom tabs for daily tasks.

## Tables
- Row height 40 to 48px, 32 to 36px in a dense mode. Sticky header. First column identifies the record and links to it.
- Right-align numbers with `font-variant-numeric: tabular-nums`; show currency and units in the header or consistently in cells.
- Status is a labelled chip with an icon or dot. Keep to 5 or fewer colours with fixed meanings across the app.
- Real `<table>` with `scope`. Sort buttons inside headers with `aria-sort`. Virtualise above about 200 visible rows.
- On phones show a card or two-line row with identity, status, one number and a menu, not a squeezed table.
- Keep filters, sort and page in the URL so views can be shared and the back button works.

## KPIs and charts
Each KPI has a plain label, value, unit, period and comparison. Colour the change by whether it is good, not by direction. Choose the chart by question: trend is a line, comparison is a bar, part of a whole is a stacked bar, progress is a bullet or bar. Label directly, start bars at zero, use at most 6 series, and provide a table or text summary. Reuse the project's chart library.

## States to build for every data view
Loading (skeleton with the same shape), empty for a new account (what it is for and one action), no results (show active filters and a clear button), error (what failed, retry, data kept), partial or stale data, no permission, and long names or huge numbers.

## Feedback
Optimistic updates only when they can be undone. Toasts for background results; inline messages for form errors. Confirm destructive actions by naming the record. Prefer undo over confirmation for reversible ones. Motion is 120 to 200ms and only shows what changed.

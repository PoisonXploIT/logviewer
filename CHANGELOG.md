# Changelog

All notable changes to this project are documented in this file.
The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [2.2] - 2026-12-22

### Added
- Graphite theme for light and dark, with higher contrast across the whole
  interface; the logo and the favicon were redrawn to match.
- Three tabs per file: Eventos (the table), Patrones (templates) and
  Gráficos (charts), with arrow-key navigation and full ARIA markup.
- Simplify mode: consecutive identical rows collapse into one row with a
  "×N" badge that expands them, and columns that never change on the page
  move to a single summary line. Nothing is deleted, it is toggled with the
  "Simplificar" button, the choice is remembered, and exports always carry
  every row.
- The activity histogram stacks errors and warnings in their own colors.
- Contrast tests for both themes (WCAG relative luminance) in the UI suite.

### Changed
- Error clustering became the Patrones tab and now groups every line of the
  file, not just errors: lines that differ only in numbers, IPs or dates
  share a template with its count and first/last occurrence.
- The histogram now reflects the activity of the whole file; paging or
  filtering no longer redraws it.
- Fewer boxes and shadows, no uppercase headings, and error rows are tinted
  with the error color in both themes.
- The exact-template filter can be filled with one click from Patrones.
- Python 3.11 or newer is now stated as the minimum; older versions could
  not read some ISO dates.

### Fixed
- The activity histogram no longer shows meaningless segments when the log
  has no dates: it is hidden in that case.
- The error and warning KPI cards no longer appear when the log has no
  levels; only lines, unique IPs and unique paths are shown.
- Files with more than 200,000 lines got stuck on "Loading": the table never appeared.

## [2.1] - 2026-12-22

### Added
- The log is now the main focus: the results table sits at the top, with
  "Errores agrupados" (grouped errors) and "Gráficos" (charts) collapsed
  below it.
- Clickable KPI cards: clicking the 5xx/4xx or ERR/WRN counts applies that
  filter to the table in one click, and each card shows its share of all the
  lines in the file.
- A per-file sidebar: every loaded file gets its own card with format, size
  and line count; click to switch, x to remove.
- The search box and the level/code chips sit on a single line, and
  "Más filtros" expands IP, path, date range and template.
- Dialogs are keyboard accessible: Escape closes them and Tab stays inside.
- UI contract tests (`test_ui.py`) and a CI workflow that runs the whole
  suite on Linux and Windows with Python 3.11 and 3.12.
- Screenshots of the main dark view, the row detail and the mobile layout.

### Changed
- One visual scale for the whole interface: colors follow the theme
  (light/dark) and every font size comes from a single set of variables.
- Charts follow the theme and share a tooltip; the histogram shows the
  selected time range and redraws on resize.
- Table headers use readable names, numeric columns are right-aligned, and
  long cells truncate with an ellipsis.
- On small screens the filters stay in a scrollable row and the sidebar
  opens as an overlay panel.
- "Quitar todos" (remove all) now asks for confirmation when more than one
  file is loaded.

### Fixed
- Columns were lost when switching between loaded files.
- Saved views lost their filters when restored.
- The file selector only allowed choosing one file at a time.
- Row detail required a double click; a single click now opens it.
- JSON Lines files (.jsonl) were rejected by the upload form.

## [2.0] - 2026-10-30

### Added
- OperVanta support: the `piloop` and `triage` formats are parsed out of
  the box, with normalized severity and a usage guide.
- Alert/triage correlation and a SOC dashboard aggregated by severity,
  source and task.
- A universal log format verified end to end with real logs.
- Java/Log4j log format, newest-first ordering, and a `datetime-local` date
  range filter.
- Hardening for deployments behind an access proxy.

### Fixed
- Splunk REST index listing (endpoint and `output_mode=json`).
- UI bugs found during review and residual session hardening.

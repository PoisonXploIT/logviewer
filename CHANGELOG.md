# Changelog

All notable changes to this project are documented in this file.
The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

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

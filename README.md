# Unified Log Viewer

[![tests](https://github.com/PoisonXploIT/logviewer/actions/workflows/tests.yml/badge.svg)](https://github.com/PoisonXploIT/logviewer/actions/workflows/tests.yml)

A **100% local** web tool (Python, stdlib only) to view
and filter log files in your browser. Your logs **never** leave your
machine: all filtering happens server-side on your own computer, and the
LLM analysis runs against a model on `127.0.0.1`. Built for SOC analysts
and security students who want fast triage without shipping sensitive logs
anywhere.

![Main view](docs/img/principal-oscuro.png)

**Version 2.2** — local-first, offline-capable, nothing goes to the cloud.
[Changelog](CHANGELOG.md)

## Why local

Your logs are your most sensitive data. Most "free" log analyzers upload
your logs to a third party to process them. This tool does the opposite:

- The whole tool runs on your machine (Python stdlib, no installs).
- The LLM analysis connects only to a model on `127.0.0.1`
  (LM Studio / Ollama / llama.cpp). No line of a log is ever sent to an
  external server.
- Splunk ingestion talks only to your own local Splunk.
- Run it, analyze, close. No account, no telemetry, no data leaving home.

If you want to deploy it somewhere, that's up to you: fork the repo and
adapt it to your own setup. Out of the box it is a local tool.

## Features

- **Multi-format ingestion**: Apache/NCS (CLF), W3C Extended (IIS), JSON
  Lines, generic. Auto-detection of format and encoding (utf-8, cp1252,
  latin-1). Compressed files `.gz`, `.bz2`, `.xz`, `.zip` (magic-byte
  detection, not extension).
- **Server-side filtering**: level, HTTP code, IP, path, free text, date
  range — combinable. Multi-value with commas (`200,301`) and exclusion with
  `!` (`!10.0.0.5`).
- **Full-text search**: FTS5 (SQLite) for instant search over millions of
  lines on large datasets.
- **Patterns tab**: every line of the file (not just errors) is grouped
  into templates: lines that differ only in numbers, IPs or dates share a
  template, shown with its count and first/last occurrence. Clicking a
  template filters the table by it.
- **Line context**: click any row to open a drawer with the parsed fields,
  the raw line, and a "view context" button showing surrounding lines.
- **Live tail**: follow lines appended to the active file in real time.
- **Activity histogram**: activity of the whole file (not the filtered
  rows), per minute or hour, with errors and warnings stacked in their
  colors; click a bar to filter that period. Hidden when the log has no
  dates.
- **Simplify mode**: consecutive identical rows collapse into a single row
  with a ×N badge that expands them; columns that never change on the
  page move to one summary line. Nothing is deleted: turn it off with the
  «Simplificar» button, and exports always carry every row.
- **Runbooks**: your own local "known error -> solution" database, with
  regex/glob pattern matching against each line.
- **Local LLM analysis**: "Analyze this line" and "Quick diagnosis" send
  content to a local model on `127.0.0.1`. Nothing leaves your machine.
- **Local Splunk ingestion**: run a SPL query against your own local Splunk
  and load the result as a dataset.
- **Export**: filtered rows to CSV or JSON Lines (streamed, chunked).
- **Dashboard**: KPIs, Chart.js charts, presets, presentation mode,
  keyboard shortcuts, audit log.

## Requirements

- Python 3.11+. The local viewer runs on the standard library alone:
  no pip packages are needed to use it on your own machine. Older versions
  are not supported: the parser reads ISO timestamps with
  `datetime.fromisoformat`, which only accepts full ISO dates from 3.11
  (on 3.10 three tests fail).
- Optional: `requirements.txt` lists `cryptography`, used only to validate
  the Cloudflare Access JWT when the tool is deployed behind Cloudflare
  Access. Not needed for local use.
- Optional, for LLM analysis: a local OpenAI-compatible model server on
  `127.0.0.1` (LM Studio, Ollama, or llama.cpp).
- Optional, for Splunk: a local Splunk instance with REST API access.

## Getting started

```bash
git clone https://github.com/PoisonXploIT/logviewer.git
cd logviewer
python server.py
```

Then open in your browser:

```
http://127.0.0.1:8765/
```

- Custom port: `python server.py 9000`
- Tail a file from the terminal without starting the HTTP server:
  `python server.py --tail path/to/file.log --lines 50`
- By default the server only listens on `127.0.0.1` (not exposed to the
  network). Use `--host 0.0.0.0` or `PORT=<n>` to bind elsewhere if you
  really want to.
- On startup the temp folder `%TEMP%\logviewer\` is cleaned.
- File limits: 500 MB per file, 1 GB per upload batch, 2 GB decompressed.
- Accepted extensions: `.log .txt .csv .json .jsonl .gz .bz2 .xz .zip`
  (`.jsonl` = JSON Lines, one JSON object per line with `ts`/`level`/`msg`; auto-detected as format `json`)
- Large datasets (over a threshold) automatically use a SQLite backend, so
  logs with millions of lines don't exhaust memory.

## Configuration

Local settings, all optional (the tool works without any of them):

| Variable | Default | What it does |
|---|---|---|
| `LOGVIEWER_TAIL_LINES` | `5000` | Lines drained per live-tail poll. |
| `LOGVIEWER_SQLITE_THRESHOLD` | `200000` | Lines above which a dataset uses the SQLite backend instead of memory. |
| `LOGVIEWER_LLM_URL` | empty | Base URL of the local OpenAI-compatible model server. |
| `LOGVIEWER_LLM_MODEL` | `local` | Model name sent to the LLM. |
| `LOGVIEWER_LLM_TIMEOUT` | `10` | Timeout (seconds) for LLM requests. |
| `LOGVIEWER_SPLUNK_VERIFY` | on (`1`) | Verify the Splunk TLS certificate; `0` only for a local self-signed Splunk. |
| `LOGVIEWER_SPLUNK_CAFILE` | empty | CA bundle used to verify the Splunk certificate. |
| `LOGVIEWER_SESSION_SECRET` | generated, persisted in `%TEMP%\logviewer\` | HMAC secret for session cookies; overrides the persisted one. |
| `LOGVIEWER_MAX_THREADS` | `32` | Max worker threads of the server. |
| `LOGVIEWER_MAX_CONNECTIONS` | same as `LOGVIEWER_MAX_THREADS` | Max concurrent connections. |
| `LOGVIEWER_TAIL_DIRS` | empty (mode disabled) | Allowlist of directories for the "follow file" mode (`/api/open-file`); loopback only. |
| `LOGVIEWER_REPO_URL` | empty | Repository URL advertised by `/api/config`. |
| `SPLUNK_URL` | `https://localhost:8089` | Base URL of your local Splunk. |
| `SPLUNK_USER` | empty | Splunk user (set together with `SPLUNK_PASS`). |
| `SPLUNK_PASS` | empty | Splunk password; with it empty the Splunk section is hidden. |
| `SPLUNK_TIMEOUT` | `120` | Timeout (seconds) for SPL queries. |
| `PORT` | none (the server uses `8765`) | Port to bind; only meaningful in a deployment (the platform injects it). |

The deployment-only variables (`LOGVIEWER_REQUIRE_CF`, `CF_ACCESS_TEAM`,
`CF_ACCESS_AUD`, `CF_ACCESS_TIMEOUT`, `CF_ACCESS_CERTS_TTL`) are optional
and not needed for local use.

## Using the tool

1. Start the server and open `http://127.0.0.1:8765/`.
2. Drag one or more log files onto the page, or click "Cargar archivo"
   (Upload). The browser uploads them to the server, which detects format
   and encoding and parses each file in the background (progress bar per
   file).
3. Each loaded file appears in the **Archivos** (Files) panel. Click to switch, `x`
   to remove. The active file drives the dashboard.
4. **Filters** are combinable and applied server-side: level chips, HTTP
   code chips, IP, path, free text, date/time. Commas mean OR, `!` means
   exclude. Clicking a chart segment or a chip applies it as a filter.
5. **Export** the filtered rows to CSV or JSON Lines via the format selector.
6. **Runbooks**: manage known errors from the row drawer.
7. **Diagnosis**: open a row and click "Analyze", or use "Quick diagnosis"
   to have the local LLM summarize all error templates.
8. **Presentation mode**: the "Presentacion" button (or `p`) hides the
   sidebar/header/filters and shows the table full-screen. `Esc` closes it.

The 2.2 layout keeps the log first. The KPI cards are clickable: clicking
5xx/4xx or ERR/WRN applies that filter in one click. The search box and the
level/code chips sit on a single line, and «Más filtros» expands IP, path,
date range and template. Below them, the «Actividad» histogram covers the
whole file. The results area has three tabs: **Eventos** (the table),
**Patrones** (lines grouped by template) and **Gráficos** (charts). A single
click on a row opens its detail.

![Simplify mode](docs/img/simplificar-oscuro.png)

![Row detail](docs/img/detalle-claro.png)

<img src="docs/img/movil.png" width="280" alt="Mobile view">

## Uso con OperVanta (piloop / buzón / SOC)

El visor entiende de serie los logs que genera OperVanta. No hay que
convertir nada: se cargan los ficheros tal cual y el servidor detecta el
formato.

### Qué subir

| Fichero OperVanta | Ruta típica | Formato detectado |
|---|---|---|
| `buzon.log`, `orquestador.log` | `piloop-proyectos\buzon\` | `piloop` |
| `soc\triage.log` | `piloop-proyectos\buzon\soc\` | `triage` |
| `soc\alertas.jsonl`, `soc\eventos.jsonl` | `piloop-proyectos\buzon\soc\` | `json` (JSON Lines) |
| `soc\dataset.jsonl`, `soc\triage-dataset.jsonl` | `piloop-proyectos\buzon\soc\` | `json` (registro envuelto en `datos`/`alerta`/`data`) |

Se pueden arrastrar varios ficheros a la vez o usar "Cargar archivo". Cada
fichero queda como una sesión en el panel **Archivos**; el dashboard y los
filtros actúan sobre la sesión activa.

### Cómo se detecta cada formato

- **`piloop`** — `2026-10-12 20:40:16 logs: rotado buzon.log (>0.0 MB)`.
  Fecha, hora y componente opcional; la línea no lleva nivel, así que se
  infiere del texto (`error`, `except`, `traceback`, `denied` -> `ERR`;
  `warn`, `aviso` -> `WRN`; `ok`, `completado`, `rotado`, `iniciado` ->
  `INF`; si no hay pistas, `INF`). Las líneas sin timestamp (stack traces,
  continuaciones) se guardan como `RAW` y se ven igual en la tabla.
- **`triage`** — `23:36:54 [x] F-LAYA2 -> real_incident conf 0.8 sev 2.0
  accion yes | ESCALADA t4f87df76`. Se extraen hora, fuente, firma,
  veredicto, confianza, severidad, acción y tarea. La hora va sin fecha: se
  completa con la fecha del fichero cuando se conoce. El nivel se deduce:
  `sev >= 2.0` o `accion yes` -> `ERR`; `sev >= 1.0`, o confianza alta con
  veredicto de incidente -> `WRN`; el resto -> `INF`.
- **`json`** — una línea por objeto JSON. El nivel se toma de `level`/`lvl`
  o, si no viene, de `sev` (`baja` -> `WRN`, `media` -> `INF`, `alta` ->
  `ERR`, `critica` -> `CRIT`; también se aceptan números 0..3: >=3 CRIT,
  >=2 ERR, >=1 WRN). La IP se busca en `ip`, `src`, `dst`, `client_ip`...

### Columnas de OperVanta que se conservan

Al parsear JSON Lines del SOC no se pierde ninguna columna: además de
`ts`, `level`, `ip` y `msg` se guardan `fuente`, `firma`, `tenant`, `tarea`,
`dedupe`, `evidencia`, `riesgo`, `url`, `sev` (original, sin transformar),
`src` y `dst`. Aparecen en el drawer de la fila y en la exportación a CSV o
JSON Lines. En el formato `piloop` se conserva además el `comp` (componente).

### Panel Dashboard SOC (severidad, fuente, tarea)

Con una sesión de alertas cargada, el botón **Dashboard SOC** abre un modal
con el agregado calculado en el servidor (`GET /api/soc/dashboard`). Se
filtra por severidad, fuente y tarea, y muestra:

- **Chips de severidad**: `CRIT = n`, `ERR = n`, `WRN = n`, `INF = n`.
- **Chips de tarea**: `abierta`, `encolada`, `descartada`, `sin_dato`.
- **Tabla "Por fuente"**: Fuente | Alertas | CRIT | ERR | WRN | INF.
- **Tabla "Alertas"**: ts | Fuente | Firma | Sev | Tarea | Estado. La
  columna Sev muestra el nivel normalizado y, entre paréntesis, el valor
  original del fichero (p. ej. `err (alta)`).

### Correlación alertas x triage

El botón **Correlación SOC** cruza `alertas.jsonl` con `triage.log` por
firma (`GET /api/correlate`). La tabla resultante tiene las columnas Firma,
Estado, Motivo, Tarea y Triage (veredicto, confianza y tarea de escalado de
cada línea de triage).

### Filtros aplicables

Los filtros de nivel (`CRIT`, `ERR`, `WRN`, `INF`), texto libre, rango de
fecha (`dt_from`/`dt_to`, timestamps normalizados a ISO) e IP funcionan sobre
estos formatos igual que sobre un Apache o un W3C. Comas = OR, `!` =
exclusión.

## Local LLM (Analyze line and Quick diagnosis)

- Sends one line (or the error templates) to an OpenAI-compatible LLM running
  on **your** machine (LM Studio, Ollama, llama.cpp). Nothing goes online.
- The LLM destination is **loopback only** (`localhost` / `127.x`). External
  servers are rejected (anti-SSRF, enforced in three layers: when saving the
  URL, when making the request, and against redirects).
- **Setup:**
  1. Start your model (e.g. `llama-server` on a port like 8096).
  2. Open the LLM settings in the UI (settings icon in the header).
  3. Set the base URL (`http://127.0.0.1:8096/v1`), the model name, a
     generous timeout (reasoning models are slow), and the response language
     (Auto / Spanish / English). Save.
- Environment variables: `LOGVIEWER_LLM_URL`, `LOGVIEWER_LLM_MODEL`
  (default "local"), `LOGVIEWER_LLM_TIMEOUT` (default 10 s). Values can also
  be changed from the UI (persisted in `%TEMP%\logviewer\settings.json`).

## Local Splunk (Import from Splunk)

- Runs a SPL query against your own local Splunk and loads the result as a
  dataset (filter, export, diagnose). The SPL runs on your Splunk (that is
  where the computational load goes); the viewer only fetches the result
  (capped row count).
- The connection is configured via environment variables; the viewer does
  not connect to third-party Splunks.
- **Setup:** environment variables
  - `SPLUNK_URL` (default `https://localhost:8089`)
  - `SPLUNK_USER` (no default; empty if not set - there is no `admin`
    fallback). Set it together with `SPLUNK_PASS`: with an empty user the
    basic auth will be rejected by Splunk.
  - `SPLUNK_PASS` (required; if missing, the Splunk section is hidden)
  - `LOGVIEWER_SPLUNK_VERIFY` (default: verification ON). The TLS certificate
    is verified by default. Set `LOGVIEWER_SPLUNK_VERIFY=0` only for a local
    Splunk with a self-signed certificate that cannot be validated; it is
    never off by default. Better option: `LOGVIEWER_SPLUNK_CAFILE=/path/ca.pem`
    to trust the Splunk CA without disabling verification.
- Note: for Azure AD JSON events (sourcetype `ms:aad:signin`) use `| spath`
  to extract the fields (`userPrincipalName`, `ipAddress`, `failureReason`)
  that live inside the `_raw` field.

## Security

- **SQL injection**: all queries are parameterized (`?`), including FTS5.
- **XSS**: all log content is escaped on render; CSP `default-src 'self'`,
  `X-Frame-Options: DENY`, no inline scripts.
- **CSRF**: every mutating request requires an `X-CSRF-Token` (403 if
  missing).
- **Path traversal**: `resolve_static()` and `safe_session_name()` prevent
  escaping the static and session directories.
- **Zip bombs / DoS**: decompression is capped at 2 GB during streaming;
  max 2 concurrent uploads (503 when busy).
- **CSV injection**: cells starting with `=`, `+`, `-`, `@` (or tab/newline)
  are prefixed with `'`.
- **SSRF (local LLM)**: the LLM destination is loopback-only, enforced at
  save time, request time, and against HTTP redirects.
- **No hardcoded credentials**: Splunk and LLM settings come from
  environment variables, never from the source.
- **Audit log**: tracks actions with user and remote IP for attribution.

## API

| Method | Route | Purpose |
|---|---|---|
| GET | `/` | UI (static/index.html) |
| GET | `/static/*` | Assets (path-traversal protected) |
| POST | `/upload` | Multipart upload, multiple files, threaded |
| GET | `/api/sessions` | List datasets + active |
| POST | `/api/activate` | Set active dataset |
| POST | `/api/remove` | Remove a dataset |
| GET | `/api/progress?name=` | Upload progress |
| GET | `/api/summary?name=` | KPIs (mem or sqlite backend) |
| GET | `/api/rows?name=&level=&code=&ip=&path=&q=&dt=&page=&size=` | Filtered rows |
| GET | `/api/top?name=&field=&limit=` | Top N |
| GET | `/api/templates?name=&level=` | Error templates (clustering) |
| GET | `/api/histogram?name=&gran=` | Temporal histogram |
| GET | `/api/context?name=&row=&n=` | Line context (before/after) |
| GET | `/api/runbooks` | List runbooks |
| POST | `/api/runbooks` | Create a runbook |
| PUT | `/api/runbooks?id=` | Edit a runbook |
| DELETE | `/api/runbooks?id=` | Delete a runbook |
| GET | `/api/runbooks/match?msg=` | Runbooks matching a message |
| GET | `/api/config` | {llm, url, model, timeout, splunk, repo_url} |
| GET/POST | `/api/settings` | Read/save local LLM settings |
| POST | `/api/analyze` | Local: analyze one line with the local LLM |
| POST | `/api/diagnose` | Local: quick diagnosis over error templates |
| GET | `/api/splunk/sources` | Local: list indexes |
| POST | `/api/splunk/search` | Local: run a SPL query into a dataset |
| POST | `/api/watch` | Toggle live tail |
| GET | `/api/tail?name=&last=` | Drain new lines |
| GET | `/api/audit` | Audit log |
| GET | `/api/health` | Service status: version, backend (mem/sqlite), uptime |
| GET | `/api/export?name=&format=csv\|json` | Streamed export |
| GET | `/api/csrf` | CSRF token required by every mutating request |
| GET | `/api/views` | List saved filter views |
| POST | `/api/views` | Save a filter view by name |
| POST | `/api/views/delete` | Delete a saved view |
| POST | `/api/open-file` | Follow a server-side file by path (loopback only, allowlist via `LOGVIEWER_TAIL_DIRS`) |
| GET | `/api/correlate` | Correlate SOC alerts with triage lines by signature |
| GET | `/api/soc/dashboard` | SOC dashboard aggregates (severity, source, task) |

## Project structure

```
server.py            Entry point + CLI (imports the modules below)
config.py            Constants and environment configuration
security.py          Session cookie, headers, CSRF, rate limiting
parsers.py           Format detection, parsers and row filters
stores.py            Global state and dataset backend (MemStore/SqlStore)
api.py               HTTP handler, routes, LLM, Splunk, tail, audit, server
static/index.html    UI
static/app.js        Frontend logic
static/styles.css    Styles
static/vendor/       Vendored Chart.js
test_parsers.py      558 unit tests (parsers OperVanta incluidos)
test_ui.py           11 UI contract tests (static checks)
CHANGELOG.md         Release history
docs/img/            Screenshots referenced above
LICENSE
```

## Tests

```bash
python -m unittest test_parsers -q
python -m unittest test_ui -q
```

**569 tests, todo verde** (558 de test_parsers + 11 de test_ui; verificado
el 2026-12-22 con Python 3.12).
El test de Simplificar usa Node si está instalado; si no, se salta.
Cubren: parsers Apache/W3C/syslog/generic/JSON, detección de formato,
formatos OperVanta (`piloop` y `triage`), normalización de severidad y de
timestamps, templates/clustering, runbooks, correlación alertas x triage,
dashboard SOC, ajustes y caché del LLM, ingesta Splunk y comprobaciones
SSRF.

## License

See `LICENSE`.

---

## Contacto

- Pagina: [sammideblas.com](https://sammideblas.com)
- Email: analista@sammideblas.com

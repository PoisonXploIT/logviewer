/* ============================================================
   Visor de Logs Unificado - app.js (Fase 2)
   Modulos internos: api, theme, ui, filters, charts, table.
   Sesiones multi-archivo, cola de carga con progreso, compresion.
   Sin bundler: todo en este archivo, solo dependencias locales.
   ============================================================ */
"use strict";

/* ---------- api ---------- */
// Token anti-CSRF por proceso: lo pide el servidor en /api/csrf y viaja
// en el header X-CSRF-Token de todos los POST (sin el header, 403).
let csrfToken = "";
const csrfHeaders = () => ({ "X-CSRF-Token": csrfToken });

const api = {
  csrf: () => fetch("/api/csrf").then((r) => r.json()),
  summary: (name) =>
    fetch("/api/summary" + (name ? "?name=" + encodeURIComponent(name) : ""))
      .then((r) => r.json()),
  sessions: () => fetch("/api/sessions").then((r) => r.json()),
  progress: (name) =>
    fetch("/api/progress?name=" + encodeURIComponent(name)).then((r) => r.json()),
  activate: (name) =>
    fetch("/api/activate", {
      method: "POST",
      headers: { "Content-Type": "application/json", ...csrfHeaders() },
      body: JSON.stringify({ name }),
    }).then((r) => r.json()),
  remove: (name) =>
    fetch("/api/remove", {
      method: "POST",
      headers: { "Content-Type": "application/json", ...csrfHeaders() },
      body: JSON.stringify({ name }),
    }).then((r) => r.json()),
  rows: (params) => fetch("/api/rows?" + new URLSearchParams(params)).then((r) => r.json()),
  // P3.1: vistas guardadas de filtros (persistentes en el servidor)
  views: () => fetch("/api/views").then((r) => r.json()),
  viewSave: (name, query) =>
    fetch("/api/views", {
      method: "POST",
      headers: { "Content-Type": "application/json", ...csrfHeaders() },
      body: JSON.stringify({ name, query }),
    }).then((r) => r.json()),
  viewDelete: (name) =>
    fetch("/api/views/delete", {
      method: "POST",
      headers: { "Content-Type": "application/json", ...csrfHeaders() },
      body: JSON.stringify({ name }),
    }).then((r) => r.json()),
  templates: (name, min, level) =>
    fetch("/api/templates?name=" + encodeURIComponent(name) +
      "&min=" + (min || 1)
      + (level ? "&level=" + encodeURIComponent(level) : ""))
      .then((r) => r.json()),
  histogram: (name, gran, extra) =>
    fetch("/api/histogram?" + new URLSearchParams(
      Object.assign({ name, gran: gran || "min" }, extra || {})))
      .then((r) => r.json()),
  context: (params) =>
    fetch("/api/context?" + new URLSearchParams(params)).then((r) => r.json()),
  // Fase 10B: runbooks (errores conocidos)
  runbookMatch: (msg) =>
    fetch("/api/runbooks/match?msg=" + encodeURIComponent(msg || ""))
      .then((r) => r.json()),
  runbookCreate: (body) =>
    fetch("/api/runbooks", {
      method: "POST",
      headers: { "Content-Type": "application/json", ...csrfHeaders() },
      body: JSON.stringify(body),
    }).then((r) => r.json()),
  runbookUpdate: (id, body) =>
    fetch("/api/runbooks?id=" + id, {
      method: "PUT",
      headers: { "Content-Type": "application/json", ...csrfHeaders() },
      body: JSON.stringify(body),
    }).then((r) => r.json()),
  runbookRemove: (id) =>
    fetch("/api/runbooks?id=" + id, {
      method: "DELETE",
      headers: csrfHeaders(),
    }).then((r) => r.json()),
  // Fase 12A: LLM local
  config: () => fetch("/api/config").then((r) => r.json()),
  settings: () => fetch("/api/settings").then((r) => r.json()),
  settingsSave: (data) =>
    fetch("/api/settings", {
      method: "POST",
      headers: { "Content-Type": "application/json", ...csrfHeaders() },
      body: JSON.stringify(data),
    }).then((r) => r.json()),
  analyze: (line) =>
    fetch("/api/analyze", {
      method: "POST",
      headers: { "Content-Type": "application/json", ...csrfHeaders() },
      body: JSON.stringify({ line }),
    }).then((r) => r.json()),
  // Fase 12C: diagnostico rapido (LLM local resume las plantillas de error)
  diagnose: (name, level) =>
    fetch("/api/diagnose", {
      method: "POST",
      headers: { "Content-Type": "application/json", ...csrfHeaders() },
      body: JSON.stringify({ name, level }),
    }).then((r) => r.json()),
  // Fase 13: ingesta desde Splunk local
  splunkSearch: (search, name, count) =>
    fetch("/api/splunk/search", {
      method: "POST",
      headers: { "Content-Type": "application/json", ...csrfHeaders() },
      body: JSON.stringify({ search, name, count }),
    }).then((r) => r.json()),
  top: (field, limit, name) =>
    fetch("/api/top?field=" + field + "&limit=" + limit +
      (name ? "&name=" + encodeURIComponent(name) : ""))
      .then((r) => r.json()),
  // P4.1: correlacion alertas <-> triage por firma (filtrado en servidor)
  correlate: (params) =>
    fetch("/api/correlate?" + new URLSearchParams(params)).then((r) => r.json()),
  // P4.2: dashboard SOC (severidad, fuente, tarea) agregado en el servidor
  socDashboard: (params) =>
    fetch("/api/soc/dashboard?" + new URLSearchParams(params))
      .then((r) => r.json()),
  exportUrl: (params) => "/api/export?" + new URLSearchParams(params),
  watch: (name, enabled) =>
    fetch("/api/watch", {
      method: "POST",
      headers: { "Content-Type": "application/json", ...csrfHeaders() },
      body: JSON.stringify({ name, enabled }),
    }).then((r) => r.json()),
  tail: (name, last) =>
    fetch("/api/tail?name=" + encodeURIComponent(name) + "&last=" + last)
      .then((r) => r.json()),
  // P3.2: modo 'seguir archivo' (solo con LOGVIEWER_TAIL_DIRS + allowlist)
  openFile: (path) =>
    fetch("/api/open-file", {
      method: "POST",
      headers: { "Content-Type": "application/json", ...csrfHeaders() },
      body: JSON.stringify({ path }),
    }).then(async (r) => {
      const data = await r.json().catch(() => ({}));
      if (!r.ok) throw new Error(data.error || ("error HTTP " + r.status));
      return data;
    }),
  upload: (files) => {
    const fd = new FormData();
    files.forEach((f) => fd.append("file", f));
    return fetch("/upload", {
      method: "POST",
      headers: csrfHeaders(),
      body: fd,
    }).then((r) => r.json());
  },
};

/* ---------- theme ---------- */
const theme = {
  KEY: "lv-theme",
  get() {
    try {
      const saved = localStorage.getItem(this.KEY);
      if (saved === "dark" || saved === "light") return saved;
    } catch (e) { /* storage bloqueado (Brave/incognito): usa el del sistema */ }
    return matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light";
  },
  apply(t) {
    document.documentElement.setAttribute("data-theme", t);
    try { localStorage.setItem(this.KEY, t); } catch (e) { /* storage bloqueado */ }
    const u = document.querySelector("#theme-icon use");
    if (u) u.setAttribute("href", t === "dark" ? "#i-sun" : "#i-moon");
  },
  toggle() {
    this.apply(this.get() === "dark" ? "light" : "dark");
  },
};

/* ---------- ui ---------- */
const ui = {
  toastTimer: null,
  esc(s) {
    return String(s == null ? "" : s)
      .replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;")
      .replace(/'/g, "&#39;").replace(/"/g, "&quot;");
  },
  fmtNum(n) {
    return (n == null ? 0 : n).toLocaleString("es", { useGrouping: "always" });
  },
  fmtBytes(n) {
    if (n == null) return "";
    if (n < 1024) return n + " B";
    if (n < 1024 * 1024) return (n / 1024).toFixed(1) + " KB";
    if (n < 1024 * 1024 * 1024) return (n / 1024 / 1024).toFixed(1) + " MB";
    return (n / 1024 / 1024 / 1024).toFixed(2) + " GB";
  },
  toast(msg) {
    const t = document.getElementById("toast");
    t.textContent = msg;
    t.classList.add("show");
    clearTimeout(this.toastTimer);
    this.toastTimer = setTimeout(() => t.classList.remove("show"), 2500);
  },
  status(state, text) {
    const pill = document.getElementById("status-pill");
    pill.dataset.state = state;
    document.getElementById("status-text").textContent = text;
  },
  async copy(text) {
    try {
      await navigator.clipboard.writeText(text);
      this.toast("Copiado al portapapeles");
    } catch (e) {
      const ta = document.createElement("textarea");
      ta.value = text;
      ta.style.position = "fixed";
      ta.style.opacity = "0";
      document.body.appendChild(ta);
      ta.select();
      try {
        document.execCommand("copy");
        this.toast("Copiado al portapapeles");
      } catch (e2) {
        this.toast("No se pudo copiar");
      }
      document.body.removeChild(ta);
    }
  },
};

/* ---------- estado de la app ---------- */
const app = {
  llmEnabled: false, // Fase 12A: lo pone /api/config al arrancar
  repoUrl: "",      // URL publica del repo (avisos de funciones SOLO local)
  fmt: "",
  name: "",
  size: 0,
  total: 0,
  page: 1,
  pageSize: 500,
  pageRows: [],
  tidy: true,            // UI 2.2: modo Simplificar
  filteredTotal: 0,
  templates: [],
  gran: "min",
  hist: [],
  top: {},
  sessions: [],
  active: "",
  encoding: "",
  compressed: "",
  // P3.1: columnas visibles y su orden (selector de columnas)
  cols: [],
  availableCols: [],
  // U2.1 (2026-10-30): lineas RAW/continuacion detectadas por el parser
  rawLines: 0,
  contLines: 0,
  rawPct: 0,
};

const SUPPORTED_EXTS = [".log", ".txt", ".csv", ".json", ".jsonl",
                        ".gz", ".bz2", ".xz", ".zip"];
const MAX_FILE_SIZE = 500 * 1024 * 1024;

function extOf(name) {
  const i = name.lastIndexOf(".");
  return i >= 0 ? name.slice(i).toLowerCase() : "";
}

/* ---------- filters ---------- */
const filters = {
  state: { level: "", code: "", ip: "", path: "", q: "", dt: "",
           tpl: "", dtFrom: "", dtTo: "" },
  params() {
    const p = {};
    for (const [k, v] of Object.entries(this.state)) if (v) p[k] = v;
    // Los rangos viajan con nombre de servidor
    if (p.dtFrom) { p.dt_from = p.dtFrom; delete p.dtFrom; }
    if (p.dtTo) {
      // U4 (2026-10-30): el calendario entrega YYYY-MM-DD. "Hasta" una fecha
      // es inclusive hasta el final del dia; sin el arrastre a 23:59:59 se
      // perderian todas las filas de esa jornada.
      // U4b (2026-10-30): el calendario+hora (datetime-local) entrega
      // YYYY-MM-DDTHH:MM. 'Hasta' es inclusive: si solo hay fecha se arrastra
      // al final del dia; si hay hora se arrastra al final del minuto (:59).
      p.dt_to = /^\d{4}-\d{2}-\d{2}$/.test(p.dtTo)
        ? p.dtTo + "T23:59:59"
        : (/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}$/.test(p.dtTo) ? p.dtTo + ":59" : p.dtTo);
      delete p.dtTo;
    }
    return p;
  },
  activeCount() {
    return Object.values(this.state).filter((v) => v !== "").length;
  },
  syncInputs() {
    document.getElementById("fip").value = this.state.ip;
    document.getElementById("fpath").value = this.state.path;
    document.getElementById("fq").value = this.state.q;
    document.getElementById("ftpl").value = this.state.tpl;
    document.getElementById("fdfrom").value = this.state.dtFrom;
    document.getElementById("fdto").value = this.state.dtTo;
  },
  reset() {
    this.state = { level: "", code: "", ip: "", path: "", q: "", dt: "",
                   tpl: "", dtFrom: "", dtTo: "" };
    this.syncInputs();
    this.paintChips();
  },
  paintChips() {
    document.querySelectorAll("#lvchips .chip").forEach((c) =>
      c.classList.toggle("on", c.dataset.val === this.state.level));
    document.querySelectorAll("#codechips .chip").forEach((c) =>
      c.classList.toggle("on", c.dataset.val === this.state.code));
    const n = this.activeCount();
    const badge = document.getElementById("filters-count");
    badge.textContent = n + (n === 1 ? " activo" : " activos");
    badge.classList.toggle("hidden", n === 0);
  },
  // P3.1: hidrata el estado desde una query string (la URL o una vista)
  fromQuery(query) {
    const p = (typeof query === "string")
      ? new URLSearchParams(query)
      : new URLSearchParams(query || {});
    this.state = {
      level: p.get("level") || "",
      code: p.get("code") || "",
      ip: p.get("ip") || "",
      path: p.get("path") || "",
      q: p.get("q") || "",
      dt: p.get("dt") || "",
      tpl: p.get("tpl") || "",
      dtFrom: p.get("dt_from") || "",
      dtTo: p.get("dt_to") || "",
    };
    this.syncInputs();
    this.paintChips();
  },
};

/* ---------- P3.1: filtros en la URL (vistas compartibles) ---------- */
function currentQuery() {
  const p = new URLSearchParams();
  for (const [k, v] of Object.entries(filters.params())) p.set(k, v);
  if (app.active) p.set("name", app.active);
  if (app.page > 1) p.set("page", String(app.page));
  if (app.cols.length) p.set("cols", app.cols.join(","));
  return p.toString();
}

// Refleja los filtros activos en la query string: la URL se puede compartir,
// pegar o recargar y el servidor ya filtra por esos parametros.
function syncUrl() {
  const qs = currentQuery();
  const url = location.pathname + (qs ? "?" + qs : "");
  try {
    history.replaceState(null, "", url);
  } catch (e) {
    /* entornos sin history: la URL simplemente no se actualiza */
  }
}

function readUrl() {
  const p = new URLSearchParams(location.search);
  filters.fromQuery(p);
  app.urlFilters = filters.activeCount() > 0 || !!p.get("page") || !!p.get("cols");
  app.page = Math.max(1, parseInt(p.get("page") || "1", 10) || 1);
  const cols = (p.get("cols") || "").split(",").map((c) => c.trim()).filter(Boolean);
  if (cols.length) app.cols = cols;
  return p.get("name") || "";
}

/* ---------- P3.1: vistas guardadas (persistentes en el servidor) ----------
   Una vista es un nombre + la query de filtros (lo que se ve en la URL).
   Se guarda en views.json del servidor: sobrevive a reinicios y no depende
   del navegador, a diferencia de los presets antiguos de localStorage. */
const views = {
  cache: [],
  async load() {
    try {
      const res = await api.views();
      this.cache = Array.isArray(res.views) ? res.views : [];
    } catch (e) {
      this.cache = [];
      ui.toast("No se pudieron leer las vistas: " + e.message);
    }
    return this.cache;
  },
  save(name, query) {
    return api.viewSave(name, query).then((res) => {
      if (res && res.view) {
        const i = this.cache.findIndex((v) => v.name === res.view.name);
        if (i >= 0) this.cache[i] = res.view; else this.cache.push(res.view);
      }
      renderViews();
      ui.toast("Vista guardada: " + name);
      return res;
    }).catch((e) => {
      ui.toast("Error al guardar la vista: " + e.message);
    });
  },
  remove(name) {
    return api.viewDelete(name).then(() => {
      this.cache = this.cache.filter((v) => v.name !== name);
      renderViews();
      ui.toast("Vista borrada: " + name);
    }).catch((e) => {
      ui.toast("Error al borrar la vista: " + e.message);
    });
  },
};

function viewUrl(v) {
  const base = location.origin + location.pathname;
  return base + "?" + new URLSearchParams(v.query || {}).toString();
}

function renderViews() {
  const el = document.getElementById("presets");
  if (!el) return;
  const items = views.cache;
  if (!items.length) {
    el.innerHTML = '<p class="muted">Sin vistas guardadas: filtra y pulsa '
      + '"Guardar vista".</p>';
  } else {
    el.innerHTML = items.map((v) =>
      '<div class="preset-item" data-name="' + ui.esc(v.name) + '" '
      + 'role="button" tabindex="0" title="Aplicar vista">' +
      '<span class="preset-name">' + ui.esc(v.name) + "</span>" +
      '<button class="preset-copy" data-name="' + ui.esc(v.name) + '" '
      + 'title="Copiar enlace de la vista" aria-label="Copiar enlace de la vista ' +
      ui.esc(v.name) + '">' +
      '<svg class="icon"><use href="#i-copy"></use></svg></button>' +
      '<button class="preset-remove" data-name="' + ui.esc(v.name) + '" '
      + 'title="Borrar vista" aria-label="Borrar vista ' + ui.esc(v.name) + '">' +
      '<svg class="icon"><use href="#i-x"></use></svg></button>' +
      "</div>"
    ).join("");
  }
  el.querySelectorAll(".preset-item").forEach((item) => {
    const act = () => applyView(item.dataset.name);
    item.addEventListener("click", (e) => {
      if (e.target.closest(".preset-remove") || e.target.closest(".preset-copy")) return;
      act();
    });
    item.addEventListener("keydown", (e) => {
      if (e.key === "Enter" || e.key === " ") { e.preventDefault(); act(); }
    });
  });
  el.querySelectorAll(".preset-copy").forEach((btn) => {
    btn.addEventListener("click", (e) => {
      e.stopPropagation();
      const v = views.cache.find((x) => x.name === btn.dataset.name);
      if (!v) return;
      ui.copy(viewUrl(v));
      ui.toast("Enlace de la vista copiado");
    });
  });
  el.querySelectorAll(".preset-remove").forEach((btn) => {
    btn.addEventListener("click", (e) => {
      e.stopPropagation();
      views.remove(btn.dataset.name);
    });
  });
  const saveBtn = document.getElementById("preset-save");
  if (saveBtn) saveBtn.disabled = !app.active;
}

function applyView(name) {
  const v = views.cache.find((x) => x.name === name);
  if (!v) return;
  const q = v.query || {};
  filters.fromQuery(new URLSearchParams(q));
  const cols = String(q.cols || "").split(",").map((c) => c.trim()).filter(Boolean);
  if (cols.length) app.cols = cols;
  app.page = Math.max(1, parseInt(q.page || "1", 10) || 1);
  if (q.name && q.name !== app.active &&
      app.sessions.some((s) => s.name === q.name)) {
    api.activate(q.name).then(() => {
      app.active = q.name;
      renderSessions();
      app.urlFilters = true; // conserva los filtros de la vista al cambiar de archivo
      loadDashboard(app.active);
    }).catch(() => {});
  } else {
    syncUrl();
    renderRows();
  }
  ui.toast("Vista aplicada: " + name);
}

function saveCurrentView() {
  if (!app.active) return;
  const def = "Vista " + (views.cache.length + 1);
  const name = prompt("Nombre de la vista", def);
  if (!name || !name.trim()) return;
  views.save(name.trim(), currentQuery());
}

/* ---------- charts ---------- */
const charts = {
  registry: [],
  cssVar(name) {
    return getComputedStyle(document.documentElement).getPropertyValue(name).trim();
  },
  destroy() {
    this.registry.forEach((c) => c.destroy());
    this.registry = [];
  },
  tooltip() {
    return {
      backgroundColor: this.cssVar("--ink"), titleColor: this.cssVar("--bg"),
      bodyColor: this.cssVar("--bg"), displayColors: false, padding: 8, cornerRadius: 6,
      callbacks: { label: (c) => ui.fmtNum(c.raw) + " líneas" },
    };
  },
  bar(canvasId, data, onPick) {
    const el = document.getElementById(canvasId);
    if (!el) return;
    const top = data.slice(0, 10); // las 10 primeras: mas no se leen
    const c = new Chart(el, {
      type: "bar",
      data: {
        labels: top.map((x) => x[0]),
        datasets: [{
          data: top.map((x) => x[1]),
          backgroundColor: this.cssVar("--bar"),
          borderRadius: 2,
          maxBarThickness: 14,
        }],
      },
      options: {
        indexAxis: "y",
        responsive: true,
        maintainAspectRatio: false,
        onClick: (evt, elements) => {
          if (!elements.length) return;
          onPick(top[elements[0].index][0]);
        },
        plugins: { legend: { display: false }, tooltip: this.tooltip() },
        scales: {
          x: {
            ticks: { color: this.cssVar("--mut"), font: { size: 11 }, maxTicksLimit: 5,
                     callback: (v) => ui.fmtNum(v) },
            grid: { color: this.cssVar("--line-2") },
            border: { display: false },
          },
          y: {
            ticks: { color: this.cssVar("--ink"), font: { size: 11 }, autoSkip: false },
            grid: { display: false },
            border: { display: false },
          },
        },
      },
    });
    this.registry.push(c);
  },
  donut(canvasId, data, colorFn) {
    const el = document.getElementById(canvasId);
    if (!el) return;
    const c = new Chart(el, {
      type: "doughnut",
      data: {
        labels: data.map((x) => x[0]),
        datasets: [{
          data: data.map((x) => x[1]),
          backgroundColor: data.map((x) => colorFn(x[0])),
          borderColor: this.cssVar("--panel"),
          borderWidth: 2,
        }],
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        cutout: "68%",
        plugins: {
          tooltip: this.tooltip(),
          legend: {
            position: "right",
            labels: { color: this.cssVar("--ink"), usePointStyle: true, pointStyle: "circle",
                      boxWidth: 8, boxHeight: 8, font: { size: 11 } },
          },
        },
      },
    });
    this.registry.push(c);
  },
};

function codeColor(code) {
  const n = parseInt(code, 10);
  if (isNaN(n)) return charts.cssVar("--mut");
  if (n < 300) return charts.cssVar("--bar");
  if (n < 400) return charts.cssVar("--mut");
  if (n < 500) return charts.cssVar("--warn");
  return charts.cssVar("--bad");
}

function levelColor(lv) {
  const map = {
    INF: "--bar", WRN: "--warn", ERR: "--bad", CRIT: "--crit", DBG: "--dbg", RAW: "--mut",
  };
  return charts.cssVar(map[lv] || "--mut");
}

/* ---------- KPIs ---------- */
function sumTop(list, test) {
  return (list || []).reduce((n, x) => n + (test(String(x[0])) ? x[1] : 0), 0);
}

// Valores presentes en el dataset que cumplen la condicion, separados por coma:
// el filtro del servidor admite varios valores (coma = O).
function topValues(list, test) {
  return (list || []).map((x) => String(x[0])).filter(test).join(",");
}

function renderKpis(s) {
  const isErr = (l) => l === "ERR" || l === "CRIT";
  const isWrn = (l) => l === "WRN";
  const is5 = (c) => c[0] === "5";
  const is4 = (c) => c[0] === "4";
  const cards = [{ label: "Líneas", value: s.total }];
  const add = (label, field, list, test, tone) => cards.push({
    label, field, tone, value: sumTop(list, test), val: topValues(list, test), pct: true });
  if (app.top.codes) {
    add("Errores 5xx", "code", app.top.codes, is5, "bad");
    add("Errores 4xx", "code", app.top.codes, is4, "warn");
  } else if ((app.top.levels || []).some((x) => x[0] && x[0] !== "RAW")) {
    add("Errores", "level", app.top.levels, isErr, "bad");
    add("Avisos", "level", app.top.levels, isWrn, "warn");
  }
  if (s.ips) cards.push({ label: "IPs únicas", value: s.ips });
  if (s.paths) cards.push({ label: "Paths únicos", value: s.paths });
  const el = document.getElementById("kpis");
  el.innerHTML = cards.map((k) => {
    const pct = k.pct && s.total
      ? '<span class="kpi-pct">' + (k.value / s.total * 100).toFixed(1).replace(".", ",") + " %</span>" : "";
    const body = '<span class="kpi-label">' + k.label + '</span><span class="kpi-value">' +
      ui.fmtNum(k.value) + "</span>" + pct;
    return k.val
      ? '<button class="kpi-card" data-tone="' + k.tone + '" data-field="' + k.field +
        '" data-val="' + ui.esc(k.val) + '" title="Filtrar la tabla">' + body + "</button>"
      : '<div class="kpi-card">' + body + "</div>";
  }).join("");
  el.querySelectorAll("button.kpi-card").forEach((b) => b.addEventListener("click", () => {
    const same = filters.state[b.dataset.field] === b.dataset.val;
    applyTopFilter(b.dataset.field, same ? "" : b.dataset.val);
  }));
}

/* ---------- segmentacion ---------- */
async function fetchTops(name) {
  app.top = {};
  if (app.fmt === "apache" || app.fmt === "w3c") {
    const [ips, paths, codes] = await Promise.all([
      api.top("ip", 30, name), api.top("path", 40, name), api.top("code", 100, name),
    ]);
    app.top.ips = ips.top;
    app.top.paths = paths.top;
    app.top.codes = codes.top;
  } else {
    const [lv, ips] = await Promise.all([
      api.top("level", 100, name), api.top("ip", 30, name),
    ]);
    app.top.levels = lv.top;
    app.top.ips = ips.top;
    if (app.fmt === "syslog") {
      const [hosts, apps] = await Promise.all([
        api.top("host", 30, name), api.top("app", 30, name),
      ]);
      app.top.hosts = hosts.top;
      app.top.apps = apps.top;
    }
  }
}

function segPanel(title, canvasId) {
  return '<div class="seg-panel"><h2>' + title + "</h2>" +
    '<div class="chart-box"><canvas id="' + canvasId + '"></canvas></div></div>';
}

function renderSeg() {
  charts.destroy();
  const seg = document.getElementById("seg");
  if (document.getElementById("segwrap").classList.contains("hidden")) return; // se pinta al abrir la pestana
  const panels = [];
  const pick = (field) => (val) => applyTopFilter(field, val);

  if (app.fmt === "apache" || app.fmt === "w3c") {
    if (app.top.ips && app.top.ips.length)
      panels.push([segPanel("Top IPs", "chart-ips"),
        () => charts.bar("chart-ips", app.top.ips, pick("ip"))]);
    if (app.top.paths && app.top.paths.length)
      panels.push([segPanel("Top Paths", "chart-paths"),
        () => charts.bar("chart-paths", app.top.paths, pick("path"))]);
    if (app.top.codes && app.top.codes.length)
      panels.push([segPanel("Códigos HTTP", "chart-codes"),
        () => charts.donut("chart-codes", app.top.codes, codeColor)]);
  } else {
    if (app.top.levels && app.top.levels.length)
      panels.push([segPanel("Niveles", "chart-levels"),
        () => charts.donut("chart-levels", app.top.levels, levelColor)]);
    if (app.top.ips && app.top.ips.length)
      panels.push([segPanel("Top IPs", "chart-ips"),
        () => charts.bar("chart-ips", app.top.ips, pick("ip"))]);
    if (app.fmt === "syslog") {
      if (app.top.hosts && app.top.hosts.length)
        panels.push([segPanel("Top Hosts", "chart-hosts"),
          () => charts.bar("chart-hosts", app.top.hosts, pick("host"))]);
      if (app.top.apps && app.top.apps.length)
        panels.push([segPanel("Top Apps", "chart-apps"),
          () => charts.bar("chart-apps", app.top.apps, pick("app"))]);
    }
  }

  seg.innerHTML = panels.map((p) => p[0]).join("");
  panels.forEach((p) => p[1]());
}

/* ---------- UI 2.2: pestanas ---------- */
const TABS = { events: "panel-events", patterns: "tplwrap", charts: "segwrap" };

function showTab(name) {
  Object.keys(TABS).forEach((k) => {
    const on = k === name;
    const tab = document.getElementById("tab-" + k);
    tab.setAttribute("aria-selected", String(on));
    tab.tabIndex = on ? 0 : -1;
    document.getElementById(TABS[k]).classList.toggle("hidden", !on);
  });
  document.getElementById("events-actions").classList.toggle("hidden", name !== "events");
  if (name === "patterns") paintTemplates();
  if (name === "charts") renderSeg();
}

// Clic y flechas izquierda/derecha entre pestanas
function wireTabs() {
  const names = Object.keys(TABS);
  names.forEach((name, i) => {
    const tab = document.getElementById("tab-" + name);
    tab.addEventListener("click", () => showTab(name));
    tab.addEventListener("keydown", (e) => {
      const step = { ArrowRight: 1, ArrowLeft: -1 }[e.key];
      if (!step) return;
      const next = names[(i + step + names.length) % names.length];
      showTab(next);
      document.getElementById("tab-" + next).focus();
    });
  });
}

function applyTopFilter(field, val) {
  if (field === "ip") filters.state.ip = val;
  else if (field === "path") filters.state.path = val;
  else if (field === "code") filters.state.code = val;
  else if (field === "level") filters.state.level = val;
  else filters.state.q = val;
  showTab("events");
  filters.syncInputs();
  filters.paintChips();
  app.page = 1;
  renderRows();
}

/* ---------- chips ---------- */
function chipHtml(field, val, label) {
  return '<span class="chip" data-field="' + field + '" data-val="' +
    ui.esc(val) + '" role="button" tabindex="0">' + label + "</span>";
}

function renderLevelChips(top) {
  const order = ["INF", "WRN", "ERR", "CRIT", "DBG", "RAW"];
  const present = order.filter((l) => top.some((x) => x[0] === l));
  top.forEach((x) => { if (!present.includes(x[0])) present.push(x[0]); });
  const counts = {};
  top.forEach((x) => { counts[x[0]] = x[1]; });
  const el = document.getElementById("lvchips");
  el.innerHTML =
    chipHtml("level", "", "Todos") +
    present.map((l) =>
      chipHtml("level", l,
        '<span class="badge lv-' + ui.esc(l) + '">' + ui.esc(l) + "</span>" +
        '<span class="cnt">x' + ui.fmtNum(counts[l] || 0) + "</span>")
    ).join("");
  bindChips(el);
}

function renderCodeChips(top) {
  const el = document.getElementById("codechips");
  el.innerHTML =
    chipHtml("code", "", "Todos") +
    top.map((x) =>
      chipHtml("code", x[0],
        '<span class="badge ' + codeClass(x[0]) + '">' + ui.esc(x[0]) + "</span>" +
        '<span class="cnt">x' + ui.fmtNum(x[1]) + "</span>")
    ).join("");
  bindChips(el);
}

function codeClass(c) {
  const n = parseInt(c, 10);
  if (isNaN(n)) return "";
  if (n < 300) return "c2";
  if (n < 400) return "c3";
  if (n < 500) return "c4";
  return "c5";
}

function bindChips(container) {
  container.querySelectorAll(".chip").forEach((c) => {
    const act = () => {
      filters.state[c.dataset.field] = c.dataset.val;
      filters.paintChips();
      app.page = 1;
      renderRows();
    };
    c.addEventListener("click", act);
    c.addEventListener("keydown", (e) => {
      if (e.key === "Enter" || e.key === " ") { e.preventDefault(); act(); }
    });
  });
}

/* ---------- tabla ---------- */
/* P3.1: columnas por formato. app.cols es la seleccion ordenada que usa la
   tabla; se cambia en el selector de columnas y viaja en la URL (?cols=...). */
/* U2.1 (2026-10-30): formatos que pueblan columnas dinamicas (clave=valor del
   parser auto, logfmt, CSV, python logging, syslog, nginx error). Para ellos el
   default no se queda en ts/level/msg: saca todas las columnas reales, con msg
   al final y un tope de 12 para no abrir la tabla. */
const DYNAMIC_FMTS = ["auto", "logfmt", "csv", "tsv", "python", "syslog3164",
                      "nginx_error", "generic", "piloop", "triage", "json"];
const MAX_DEFAULT_COLS = 12;

function defaultCols(available) {
  const avail = available || [];
  let d;
  if (app.fmt === "apache" || app.fmt === "w3c")
    d = ["ts", "ip", "method", "path", "code", "bytes"];
  else if (app.fmt === "syslog")
    d = ["ts", "host", "app", "pid", "msg"];
  else if (DYNAMIC_FMTS.includes(app.fmt)) {
    const dyn = avail.filter((c) => c !== "ts" && c !== "level" && c !== "msg");
    d = ["ts", "level"].concat(dyn.slice(0, MAX_DEFAULT_COLS - 2));
    if (avail.includes("msg")) d.push("msg");
  } else {
    d = ["ts", "level", "msg"];
  }
  const fit = d.filter((c) => (available || []).includes(c));
  return fit.length ? fit : (available || []).slice(0, 5);
}

// Deja solo columnas validas (existentes en el dataset) sin duplicados.
function normalizeCols(cols, available) {
  const avail = available || [];
  const out = [];
  for (const c of cols || []) {
    if (avail.includes(c) && !out.includes(c)) out.push(c);
  }
  return out.length ? out : defaultCols(avail);
}

function theadCols() {
  return normalizeCols(app.cols, app.availableCols);
}

const MONO_COLS = ["ts", "ip", "path", "host", "app", "pid"];
const NUM_COLS = ["bytes", "duration", "conf"];
// Nombre visible de cada columna; las que no estan aqui salen con su nombre original
const COL_LABELS = {
  ts: "Fecha", level: "Nivel", msg: "Mensaje", ip: "IP", method: "Método", path: "Path",
  code: "Código", bytes: "Bytes", host: "Host", app: "Aplicación", pid: "PID",
  comp: "Componente", duration: "Duración", status: "Estado", fuente: "Fuente",
  firma: "Firma", sev: "Severidad", tarea: "Tarea", verdict: "Veredicto",
  conf: "Confianza", accion: "Acción", src: "Origen", dst: "Destino",
};

function colLabel(c) {
  return COL_LABELS[c] || c.charAt(0).toUpperCase() + c.slice(1);
}

function colClass(c) {
  return NUM_COLS.includes(c) ? "num" : (MONO_COLS.includes(c) ? "lbl" : "");
}

/* ---------- P3.1: empty state y selector de columnas ---------- */
function showEmptyState(total, activeFilters) {
  const el = document.getElementById("no-results");
  const tbl = document.getElementById("tblwrap");
  const pager = document.getElementById("pager");
  if (!el) return;
  if (total > 0) {
    el.classList.add("hidden");
    if (tbl) tbl.classList.remove("hidden");
    if (pager) pager.classList.remove("hidden");
    return;
  }
  el.classList.remove("hidden");
  if (tbl) tbl.classList.add("hidden");
  if (pager) pager.classList.add("hidden");
  const msg = el.querySelector(".no-results-msg");
  if (msg) {
    msg.textContent = activeFilters
      ? "0 filas con estos filtros: ninguna linea coincide con " +
        activeFilters + (activeFilters === 1 ? " filtro activo." : " filtros activos.")
      : "0 filas en este archivo (sin filtros).";
  }
  const clearBtn = el.querySelector(".no-results-clear");
  if (clearBtn) clearBtn.classList.toggle("hidden", !activeFilters);
}

function renderColSelector() {
  const list = document.getElementById("cols-list");
  if (!list) return;
  const avail = app.availableCols || [];
  const cols = theadCols();
  list.innerHTML = avail.map((c) => {
    const on = cols.includes(c);
    const pos = on ? cols.indexOf(c) + 1 : 0;
    return '<div class="col-item' + (on ? " on" : "") + '" data-col="' +
      ui.esc(c) + '">' +
      '<button class="col-toggle" title="Mostrar u ocultar ' + ui.esc(c) + '">' +
      ui.esc(c) + "</button>" +
      (on ? '<span class="col-pos">' + pos + "</span>" +
            '<button class="col-up" title="Subir columna">sube</button>' +
            '<button class="col-down" title="Bajar columna">baja</button>'
        : "") +
      "</div>";
  }).join("");
  list.querySelectorAll(".col-item").forEach((item) => {
    const c = item.dataset.col;
    item.querySelector(".col-toggle").addEventListener("click", () => {
      const cur = theadCols();
      if (cur.includes(c)) app.cols = cur.filter((x) => x !== c);
      else app.cols = cur.concat([c]);
      persistCols();
      renderRows();
    });
    const up = item.querySelector(".col-up");
    const down = item.querySelector(".col-down");
    if (up) up.addEventListener("click", () => moveCol(c, -1));
    if (down) down.addEventListener("click", () => moveCol(c, 1));
  });
}

function moveCol(col, delta) {
  const cur = theadCols();
  const i = cur.indexOf(col);
  if (i < 0) return;
  const j = i + delta;
  if (j < 0 || j >= cur.length) return;
  cur.splice(i, 1);
  cur.splice(j, 0, col);
  app.cols = cur;
  persistCols();
  renderRows();
}

function persistCols() {
  try { localStorage.setItem("lv-cols-" + app.fmt, app.cols.join(",")); }
  catch (e) { /* storage bloqueado */ }
  syncUrl();
}

function resetColsToDefault() {
  app.cols = defaultCols(app.availableCols || []);
  persistCols();
  renderRows();
  ui.toast("Columnas: las del formato");
}

function showAllCols() {
  app.cols = (app.availableCols || []).slice();
  persistCols();
  renderRows();
  ui.toast("Mostradas todas las columnas del archivo");
}

function copyBtn(i, col) {
  return '<button class="copy-cell" data-idx="' + i + '" data-col="' + col + '" ' +
    'title="Copiar" aria-label="Copiar ' + col + '">' +
    '<svg class="icon"><use href="#i-copy"></use></svg></button>';
}

/* ---------- Fase 7C: resaltado seguro de terminos ---------- */
function escapeRe(s) {
  return s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function hlTerms() {
  const p = filters.params();
  return [p.q, p.ip, p.path].filter((t) => t && String(t).trim());
}

// Escapa el texto y envuelve las coincidencias de los filtros activos
// (q/ip/path) en <mark>. El resaltado se hace sobre el texto original y
// cada trozo se escapa por separado: un "<script>" del log no se inyecta.
function hlText(s) {
  s = s == null ? "" : String(s);
  const terms = hlTerms().map(escapeRe);
  if (!terms.length) return ui.esc(s);
  const re = new RegExp("(" + terms.join("|") + ")", "gi");
  const parts = s.split(re);
  let out = "";
  for (let i = 0; i < parts.length; i++) {
    if (!parts[i]) continue;
    out += (i % 2 === 1)
      ? "<mark>" + ui.esc(parts[i]) + "</mark>"
      : ui.esc(parts[i]);
  }
  return out;
}

/* ---------- UI 2.2: modo Simplificar ---------- */
// Lo que queda del mensaje al quitar los pares clave=valor que ya tienen columna
function msgRest(r) {
  let m = String(r.msg || "");
  Object.keys(r).forEach((k) => {
    if (k === "msg" || k === "raw" || r[k] == null || r[k] === "") return;
    [k + '="' + r[k] + '"', k + "=" + r[k]].forEach((p) => { m = m.split(p).join(" "); });
  });
  return m.trim();
}

// Que columnas pintar, cuales no cambian en la pagina y que filas seguidas son iguales.
// groups = [[primera fila, cuantas]]; sin simplificar, cada fila es su propio grupo.
function tidyPage(rows, cols) {
  if (!app.tidy || rows.length < 5)
    return { cols, same: [], groups: rows.map((r, i) => [i, 1]), reps: false };
  const val = (r, c) => String(r[c] == null ? "" : r[c]);
  const fixed = cols.filter((c) => c !== "ts" && c !== "msg" &&
    rows.every((r) => val(r, c) === val(rows[0], c)));
  let keep = cols.filter((c) => !fixed.includes(c));
  // el mensaje sobra si solo repite las demas columnas
  if (keep.some((c) => c !== "ts" && c !== "msg") && rows.every((r) => !msgRest(r)))
    keep = keep.filter((c) => c !== "msg");
  const key = (r) => JSON.stringify(keep.filter((c) => c !== "ts").map((c) => val(r, c)));
  const groups = [];
  let prev = null;
  rows.forEach((r, i) => {
    const k = key(r);
    if (k === prev) groups[groups.length - 1][1]++;
    else groups.push([i, 1]);
    prev = k;
  });
  return { cols: keep, groups, reps: groups.length < rows.length,
           same: fixed.map((c) => [c, val(rows[0], c)]).filter((x) => x[1]) };
}

function paintTidy(t, total) {
  const strip = document.getElementById("same-strip");
  strip.innerHTML = '<span class="same-title">Igual en toda la página</span>' +
    t.same.map(([c, v]) => '<span class="same-item"><span class="muted">' +
      ui.esc(colLabel(c)) + "</span> " + ui.esc(v) + "</span>").join("");
  strip.classList.toggle("hidden", !t.same.length);
  document.getElementById("tidy-info").textContent = t.reps
    ? "En esta página: " + ui.fmtNum(total) + " en " + ui.fmtNum(t.groups.length) + " grupos" : "";
  document.getElementById("btn-tidy").setAttribute("aria-pressed", String(app.tidy));
}

function repCell(rows, [first, n]) {
  if (n === 1) return '<td class="rep"></td>';
  return '<td class="rep"><button class="rep-btn" data-first="' + first + '" aria-expanded="false" title="' +
    n + " filas iguales, desde " + ui.esc(rows[first + n - 1].ts || "") + '">×' + n + "</button></td>";
}

function groupHtml(rows, group, t) {
  const [first, n] = group;
  let out = rowHtml(rows[first], first, t.cols, t.reps ? repCell(rows, group) : "");
  for (let i = first + 1; i < first + n; i++)
    out += rowHtml(rows[i], i, t.cols, '<td class="rep"></td>', first);
  return out;
}

function toggleGroup(btn) {
  const open = btn.getAttribute("aria-expanded") !== "true";
  btn.setAttribute("aria-expanded", String(open));
  document.querySelectorAll('#tbody tr[data-of="' + btn.dataset.first + '"]')
    .forEach((tr) => tr.classList.toggle("hidden", !open));
}

// rep: celda "Veces" (va detras de la fecha); of: fila repetida de ese grupo, oculta
function rowHtml(r, i, cols, rep, of) {
  const attrs = of === undefined ? "" : ' class="rep-row hidden" data-of="' + of + '"';
  return "<tr data-idx=\"" + i + "\"" + attrs + ">" + cols.map((c) => {
    if (c === "code" && r.code)
      return '<td><span class="badge ' + codeClass(r.code) + '">' +
        ui.esc(r.code) + "</span>" + copyBtn(i, "code") + "</td>";
    if (c === "level" && r.level)
      return '<td><span class="badge lv-' + ui.esc(r.level) + '">' +
        ui.esc(r.level) + "</span>" + copyBtn(i, "level") + "</td>";
    if (c === "msg")
      return '<td class="msg"><span class="celltext">' + hlText(r.msg) +
        "</span>" + copyBtn(i, "msg") + "</td>";
    return '<td class="' + colClass(c) + '">' + hlText(r[c] || "") + copyBtn(i, c) +
      "</td>" + (c === "ts" ? rep || "" : "");
  }).join("") + "</tr>";
}

async function renderRows(opts) {
  const follow = !!(opts && opts.follow);
  // Si seguia el final (tail), mantenerse en la ultima pagina
  const wasLast = follow && app.filteredTotal > 0 &&
    app.page >= Math.max(1, Math.ceil(app.filteredTotal / app.pageSize));
  const params = Object.assign({}, filters.params(),
    { name: app.active, page: app.page, size: app.pageSize });
  document.getElementById("count").textContent = "Cargando...";
  try {
    let res = await api.rows(params);
    const pages0 = Math.max(1, Math.ceil(res.total / res.size));
    if (wasLast && res.page < pages0) {
      // Llegaron lineas nuevas: salta a la ultima pagina
      res = await api.rows(Object.assign({}, params, { page: pages0 }));
    }
    app.total = res.total;
    app.filteredTotal = res.total;
    app.page = res.page;
    app.pageRows = res.rows;
    app.fmt = res.format || app.fmt;
    app.availableCols = res.columns || app.availableCols;
    app.rawLines = res.raw_lines || 0;
    app.contLines = res.cont_lines || 0;
    app.rawPct = res.raw_pct || 0;
    renderFmtBadge();
    // P3.1: la seleccion de columnas viene de la URL; si no, de lo guardado
    // por formato; si no, del default del formato.
    if (!app.cols.length) {
      let saved = "";
      try { saved = localStorage.getItem("lv-cols-" + app.fmt) || ""; }
      catch (e) { /* storage bloqueado */ }
      app.cols = normalizeCols(saved.split(",").map((c) => c.trim()),
                              app.availableCols);
    } else {
      app.cols = normalizeCols(app.cols, app.availableCols);
    }
    const tidy = tidyPage(res.rows, theadCols());
    const cols = tidy.cols;
    paintTidy(tidy, res.rows.length);
    renderColSelector();
    document.getElementById("thead").innerHTML =
      "<tr>" + cols.map((c) =>
        '<th class="' + colClass(c) + '" title="' + ui.esc(c) + '">' +
        ui.esc(colLabel(c)) + "</th>" +
        (c === "ts" && tidy.reps ? '<th class="rep">Veces</th>' : "")).join("") + "</tr>";
    document.getElementById("tbody").innerHTML =
      tidy.groups.map((g) => groupHtml(res.rows, g, tidy)).join("");
    const pages = Math.max(1, Math.ceil(res.total / res.size));
    document.getElementById("count").textContent =
      ui.fmtNum(res.total) + " filas";
    document.getElementById("pageinfo").textContent =
      "Página " + ui.fmtNum(res.page) + " de " + ui.fmtNum(pages);
    document.getElementById("prev").disabled = res.page <= 1;
    document.getElementById("next").disabled = res.page >= pages;
    // P3.1: empty state explicativo en lugar de una tabla vacia
    showEmptyState(res.total, filters.activeCount());
    syncUrl();
    renderHistogram();
  } catch (e) {
    document.getElementById("count").textContent = "Error: " + e.message;
  }
}

function ctxLineHtml(no, text, cur) {
  return '<div class="ctx-line' + (cur ? " cur" : "") + '">'
    + '<span class="ctx-no">' + no + "</span><span>"
    + hlText(text) + "</span></div>";
}

/* ---------- Fase 9B: Errores agrupados por plantilla ---------- */
async function renderTemplates() {
  if (!app.active) return;
  try {
    const res = await api.templates(app.active);
    app.templates = res.templates || [];
  } catch (e) {
    app.templates = [];
  }
  const badge = document.getElementById("tpl-count");
  if (!badge) return;
  badge.textContent = ui.fmtNum(app.templates.length);
  badge.classList.remove("hidden");
  if (!document.getElementById("tplwrap").classList.contains("hidden")) {
    paintTemplates();
  }
}

function tplCell(t, max) {
  const s = t || "";
  return '<span class="celltext">' + ui.esc(s.length > max ? s.slice(0, max) : s) +
    (s.length > max ? "&hellip;" : "") + "</span>";
}

function paintTemplates() {
  const tb = document.getElementById("tpl-tbody");
  if (!tb) return;
  // la fecha del principio siempre es "*-*-* *:*:*": no aporta nada
  const clean = (s) => s.replace(/^[*:.,\-+TZ\s]+(?=\S)/, "");
  document.getElementById("tpl-table").classList.toggle("no-dates",
    !app.templates.some((t) => t.first));
  tb.innerHTML = app.templates.map((t, i) =>
    '<tr class="tpl-row" data-i="' + i + '" title="' + ui.esc(t.template) + '">'
    + '<td class="num">' + ui.fmtNum(t.count) + "</td>"
    + '<td class="msg">' + tplCell(clean(t.template), 300) + "</td>"
    + '<td class="lbl">' + ui.esc((t.first || "").replace("T", " ")) + "</td>"
    + '<td class="lbl">' + ui.esc((t.last || "").replace("T", " ")) + "</td>"
    + "</tr>").join("");
  tb.querySelectorAll(".tpl-row").forEach((row) => {
    row.addEventListener("click", () => {
      const t = app.templates[parseInt(row.dataset.i, 10)];
      if (!t) return;
      filters.state.tpl = t.template;
      showTab("events");
      filters.syncInputs();
      filters.paintChips();
      app.page = 1;
      renderRows();
    });
  });
}

/* ---------- Fase 9C: histograma temporal ---------- */
async function renderHistogram() {
  if (!app.active) return;
  const key = [app.active, app.gran, app.total].join("|");
  if (key === app.histKey) return; // paginar o filtrar no cambia la actividad
  app.histKey = key;
  const http = !!app.top.codes;
  const field = http ? "code" : "level";
  const top = http ? app.top.codes : app.top.levels;
  const bad = topValues(top, (x) => (http ? x[0] === "5" : x === "ERR" || x === "CRIT"));
  const warn = topValues(top, (x) => (http ? x[0] === "4" : x === "WRN"));
  // recuento por tramo de las lineas con esos niveles o codigos
  const counts = async (vals) => {
    if (!vals) return {};
    const r = await api.histogram(app.active, app.gran, { [field]: vals });
    return Object.fromEntries((r.buckets || []).map((b) => [b.t, b.count]));
  };
  try {
    const [res, nBad, nWarn] = await Promise.all([
      api.histogram(app.active, app.gran), counts(bad), counts(warn)]);
    app.hist = (res.buckets || []).map((b) => ({
      t: b.t, count: b.count, bad: nBad[b.t] || 0, warn: nWarn[b.t] || 0 }));
  } catch (e) {
    app.hist = [];
    app.histKey = "";
  }
  drawHistogram();
}

// Junta tramos vecinos para que cada barra tenga un ancho legible
function histBins(width) {
  const src = app.hist || [];
  const step = Math.max(1, Math.ceil(src.length / (width / 9)));
  const bins = [];
  for (let i = 0; i < src.length; i += step) {
    const part = src.slice(i, i + step);
    const sum = (k) => part.reduce((n, b) => n + b[k], 0);
    bins.push({ first: part[0].t, last: part[part.length - 1].t,
                count: sum("count"), bad: sum("bad"), warn: sum("warn") });
  }
  return bins;
}

function drawHistogram() {
  const cv = document.getElementById("hiscanvas");
  if (!cv) return;
  const buckets = app.hist || [];
  // sin fechas el servidor reparte por numero de linea: no aporta nada
  const dated = buckets.length > 0 && /^\d{4}-/.test(buckets[0].t);
  document.getElementById("histwrap").classList.toggle("hidden", !dated);
  app.bins = [];
  if (!dated) return;
  const ps = getComputedStyle(cv.parentElement);
  const W = Math.max(120, cv.parentElement.clientWidth
    - parseFloat(ps.paddingLeft) - parseFloat(ps.paddingRight));
  const H = 48;
  const dpr = window.devicePixelRatio || 1;
  cv.width = W * dpr; cv.height = H * dpr;
  cv.style.width = W + "px"; cv.style.height = H + "px";
  const ctx = cv.getContext("2d");
  ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
  ctx.clearRect(0, 0, W, H);
  document.getElementById("hist-range").textContent =
    histLabel(buckets[0].t) + " – " + histLabel(buckets[buckets.length - 1].t);
  app.bins = histBins(W);
  const max = Math.max(...app.bins.map((b) => b.count));
  const bw = W / app.bins.length;
  // de abajo arriba: errores, avisos y el resto
  const parts = [["bad", "--bad"], ["warn", "--warn"], ["rest", "--bar"]];
  app.bins.forEach((b, i) => {
    let y = H;
    parts.forEach(([k, color]) => {
      const n = k === "rest" ? b.count - b.bad - b.warn : b[k];
      if (n <= 0) return;
      const h = Math.max(1, n / max * (H - 2));
      y -= h;
      ctx.fillStyle = charts.cssVar(color);
      ctx.fillRect(i * bw, y, Math.max(1, bw - 2), h);
    });
  });
}

// "2026-12-21T17:36" -> "21/12 17:36" (con la hora suelta anade ":00")
function histLabel(t) {
  const m = /^\d{4}-(\d{2})-(\d{2})T(\d{2})(?::(\d{2}))?/.exec(t || "");
  return m ? m[2] + "/" + m[1] + " " + m[3] + ":" + (m[4] || "00") : String(t || "");
}

function binAt(e) {
  const bins = app.bins || [];
  const rect = e.currentTarget.getBoundingClientRect();
  const i = Math.floor((e.clientX - rect.left) / (rect.width / bins.length));
  return bins[Math.min(bins.length - 1, Math.max(0, i))];
}

// Al pasar el raton: periodo de la barra y cuantas lineas, errores y avisos tiene
function histHover(e) {
  const b = binAt(e);
  if (!b) return;
  e.currentTarget.title = histLabel(b.first) + (b.last !== b.first ? " – " + histLabel(b.last) : "") +
    ": " + ui.fmtNum(b.count) + " líneas, " + ui.fmtNum(b.bad) + " errores, " +
    ui.fmtNum(b.warn) + " avisos. Clic para filtrar";
}

function setGran(g) {
  app.gran = g;
  document.getElementById("gran-min")
    .classList.toggle("on", g === "min");
  document.getElementById("gran-hour")
    .classList.toggle("on", g === "h");
  renderHistogram();
}

// Convierte el inicio de un bucket en su rango cerrado [from, to].
// El to es el ultimo segundo del bucket para que barras adyacentas
// no se solapen (el filtro dt_to es inclusivo).
function histRange(t) {
  if (!t.match(/^(\d{4}-\d{2}-\d{2})T\d{2}(?::\d{2})?$/)) return null;
  // Ultimo segundo del bucket (min: HH:MM:59; hora: HH:59:59)
  const to = t.length === 16 ? t + ":59" : t + ":59:59";
  return { from: t, to };
}

function histClick(e) {
  const b = binAt(e);
  const from = b && histRange(b.first);
  const to = b && histRange(b.last);
  if (!from || !to) return;
  filters.state.dtFrom = from.from;
  filters.state.dtTo = to.to;
  filters.syncInputs();
  app.page = 1;
  renderRows();
}

/* ---------- drawer ---------- */
const drawer = {
  KV_FIELDS: [
    ["ts", "Fecha"], ["level", "Nivel"], ["ip", "IP"], ["host", "Host"],
    ["app", "App"], ["pid", "PID"], ["method", "Método"], ["path", "Path"],
    ["code", "Código"], ["bytes", "Bytes"], ["msg", "Mensaje"],
    ["fuente", "Fuente"], ["firma", "Firma"], ["tenant", "Tenant"],
    ["tarea", "Tarea"], ["dedupe", "Dedupe"], ["url", "URL"],
  ],
  // P3.2: el drawer muestra una vista previa de la linea raw; el resto se
  // despliega con "Mostrar todo". La copia va SIEMPRE con la linea completa.
  RAW_PREVIEW: 600,
  get closed() {
    return !document.getElementById("drawer").classList.contains("open");
  },
  open(row) {
    document.getElementById("drawer-kv").innerHTML =
      this.KV_FIELDS
        .filter(([k]) => row[k] !== undefined && row[k] !== "")
        .map(([k, label]) =>
          "<tr><th>" + label + "</th><td>" + ui.esc(row[k]) + "</td></tr>")
        .join("");
    // Fase 7C: raw con escape + resaltado de los terminos activos.
    // P3.2: vista previa + "Mostrar todo" + copia de la linea completa.
    this.rawRow = row;
    this.rawExpanded = false;
    this._paintRaw();
    this._setCtxAvailability(row);
    renderDrawerRunbooks(row); // Fase 10B: errores conocidos
    this.anRow = row;          // Fase 12A: fila que mandara "Analizar"
    this._resetAnalyze();     // limpiar el resultado anterior
    const el = document.getElementById("drawer");
    el.classList.add("open");
    el.setAttribute("aria-hidden", "false");
    document.getElementById("drawer-backdrop").classList.remove("hidden");
  },
  close() {
    const el = document.getElementById("drawer");
    el.classList.remove("open");
    el.setAttribute("aria-hidden", "true");
    document.getElementById("drawer-backdrop").classList.add("hidden");
  },
  rawFull() {
    return String((this.rawRow && this.rawRow.raw) || "");
  },
  _paintRaw() {
    const full = this.rawFull();
    const pre = document.getElementById("drawer-raw");
    const btn = document.getElementById("drawer-expand");
    const len = document.getElementById("raw-len");
    const line = document.getElementById("raw-line");
    if (line) {
      line.textContent = (this.rawRow && this.rawRow._line != null)
        ? "Línea " + (this.rawRow._line + 1) + " del archivo" : "";
    }
    if (full.length <= this.RAW_PREVIEW) {
      pre.innerHTML = hlText(full);
      btn.classList.add("hidden");
      btn.setAttribute("aria-expanded", "false");
      if (len) len.textContent = full.length + " caracteres (completa)";
      return;
    }
    if (this.rawExpanded) {
      pre.innerHTML = hlText(full);
      btn.textContent = "Ocultar";
      btn.setAttribute("aria-expanded", "true");
      if (len) len.textContent = full.length + " de " + full.length +
        " caracteres (completa)";
    } else {
      pre.innerHTML = hlText(full.slice(0, this.RAW_PREVIEW)) +
        "<span class='raw-cut'>[...]</span>";
      btn.textContent = "Mostrar todo";
      btn.setAttribute("aria-expanded", "false");
      if (len) len.textContent = this.RAW_PREVIEW + " de " + full.length +
        " caracteres (faltan " + (full.length - this.RAW_PREVIEW) +
        " por mostrar)";
    }
    btn.classList.remove("hidden");
  },
  toggleRaw() {
    this.rawExpanded = !this.rawExpanded;
    this._paintRaw();
  },
  copyRaw() {
    ui.copy(this.rawFull());
  },
  _setCtxAvailability(row) {
    // Fase 7B: solo se ofrece contexto si la fila expone su rowid
    // (Fase 13: un dataset de Splunk no tiene archivo original)
    const btn = document.getElementById("drawer-ctx-btn");
    const pre = document.getElementById("drawer-ctx");
    if (app.fmt !== "splunk" &&
        row && row.rowid !== undefined && row.rowid >= 0) {
      this.ctxRow = row;
      btn.classList.remove("hidden");
    } else {
      this.ctxRow = null;
      btn.classList.add("hidden");
    }
    pre.hidden = true;
  },
  _resetAnalyze() {
    // Fase 12A: la seccion LLM del drawer. Con llm:true, boton Analizar;
    // con llm:false, aviso de funcion SOLO local (visible siempre)
    const wrap = document.getElementById("anwrap");
    const res = document.getElementById("an-result");
    wrap.hidden = false;
    applyAnLocalNote();
    res.hidden = true;
    res.textContent = "";
  },
};

async function showDrawerContext() {
  const btn = document.getElementById("drawer-ctx-btn");
  const pre = document.getElementById("drawer-ctx");
  if (!drawer.ctxRow) return;
  btn.disabled = true;
  pre.textContent = "Cargando contexto...";
  pre.hidden = false;
  try {
    const res = await api.context({
      name: app.active,
      row: drawer.ctxRow.rowid,
      n: 5,
    });
    let no = res.line - res.before.length;
    let html = "";
    for (const t of res.before) html += ctxLineHtml(no++, t, false);
    html += ctxLineHtml(no++, res.current, true);
    for (const t of res.after) html += ctxLineHtml(no++, t, false);
    pre.innerHTML = html;
  } catch (e) {
    pre.textContent = "Error: " + e.message;
  } finally {
    btn.disabled = false;
  }
}

/* ---------- Fase 10B: runbooks (errores conocidos) ---------- */
let rbModalId = null; // id del runbook en edicion; null = alta nueva

function rbCardHtml(rb) {
  const bits = [];
  if (rb.nombre) bits.push(
    "<div><b>Nombre:</b> " + ui.esc(rb.nombre) + "</div>");
  if (rb.severidad) bits.push(
    '<div><b>Severidad sugerida:</b> <span class="rb-sev rb-sev-' +
    ui.esc(rb.severidad) + '">' + ui.esc(rb.severidad) + "</span></div>");
  if (rb.explicacion) bits.push(
    "<div><b>Que es:</b> " + ui.esc(rb.explicacion) + "</div>");
  if (rb.causa) bits.push(
    "<div><b>Causa probable:</b> " + ui.esc(rb.causa) + "</div>");
  if (rb.solucion) bits.push(
    "<div><b>Solucion:</b> " + ui.esc(rb.solucion) + "</div>");
  if (rb.accion) bits.push(
    "<div><b>Accion recomendada:</b> " + ui.esc(rb.accion) + "</div>");
  if (rb.ref) bits.push(
    '<div class="rb-ref"><b>Referencia interna:</b> ' +
    ui.esc(rb.ref) + "</div>");
  return '<div class="rb-card" data-id="' + rb.id + '">' +
    '<code class="rb-pattern">' + ui.esc(rb.pattern) + "</code>" +
    '<span class="rb-kind">' + ui.esc(rb.kind) + "</span>" +
    bits.join("") +
    '<div class="rb-actions">' +
    '<button class="btn tiny rb-edit" data-id="' + rb.id + '">Editar</button> ' +
    '<button class="btn tiny ghost rb-del" data-id="' + rb.id +
    '">Borrar</button>' +
    "</div></div>";
}

async function renderDrawerRunbooks(row) {
  const list = document.getElementById("rb-list");
  const count = document.getElementById("rb-count");
  if (!row) { drawer.rbRow = null; list.innerHTML = ""; return; }
  drawer.rbRow = row;
  count.textContent = "Errores conocidos: cargando...";
  list.innerHTML = "";
  try {
    const res = await api.runbookMatch(row.msg || "");
    if (res.error) throw new Error(res.error);
    const ms = res.matches || [];
    drawer.rbMatches = ms;
    count.textContent = "Errores conocidos: " + ms.length;
    list.innerHTML = ms.map(rbCardHtml).join("") ||
      '<p class="rb-empty">Sin errores conocidos para esta línea.</p>';
  } catch (e) {
    count.textContent = "Errores conocidos";
    list.innerHTML = '<p class="rb-empty">Error: ' + ui.esc(e.message) +
      "</p>";
  }
}

function openRbModal(rb, presetPattern) {
  const setVal = (id, v) => {
    document.getElementById(id).value = v || "";
  };
  if (rb) {
    rbModalId = rb.id;
    document.getElementById("rb-modal-title").textContent =
      "Editar runbook";
    setVal("rbf-pattern", rb.pattern);
    setVal("rbf-nombre", rb.nombre);
    setVal("rbf-kind", rb.kind);
    setVal("rbf-severidad", rb.severidad);
    setVal("rbf-explicacion", rb.explicacion);
    setVal("rbf-causa", rb.causa);
    setVal("rbf-solucion", rb.solucion);
    setVal("rbf-accion", rb.accion);
    setVal("rbf-ref", rb.ref);
  } else {
    rbModalId = null;
    document.getElementById("rb-modal-title").textContent =
      "Nuevo runbook";
    // Alta desde la linea: patron prellenado con la plantilla (glob)
    setVal("rbf-pattern", presetPattern || "");
    setVal("rbf-kind", presetPattern ? "glob" : "regex");
    setVal("rbf-nombre", "");
    setVal("rbf-severidad", "WRN");
    setVal("rbf-explicacion", "");
    setVal("rbf-causa", "");
    setVal("rbf-solucion", "");
    setVal("rbf-accion", "");
    setVal("rbf-ref", "");
  }
  document.getElementById("rb-modal").classList.remove("hidden");
}

function closeRbModal() {
  document.getElementById("rb-modal").classList.add("hidden");
}

async function saveRbModal() {
  const body = {
    pattern: document.getElementById("rbf-pattern").value.trim(),
    nombre: document.getElementById("rbf-nombre").value.trim(),
    kind: document.getElementById("rbf-kind").value,
    severidad: document.getElementById("rbf-severidad").value,
    explicacion: document.getElementById("rbf-explicacion").value.trim(),
    causa: document.getElementById("rbf-causa").value.trim(),
    solucion: document.getElementById("rbf-solucion").value.trim(),
    accion: document.getElementById("rbf-accion").value.trim(),
    ref: document.getElementById("rbf-ref").value.trim(),
  };
  if (!body.pattern) { ui.toast("Falta el patron"); return; }
  const btn = document.getElementById("rb-save");
  btn.disabled = true;
  try {
    const res = rbModalId
      ? await api.runbookUpdate(rbModalId, body)
      : await api.runbookCreate(body);
    if (res && res.error) throw new Error(res.error);
    closeRbModal();
    ui.toast("Runbook guardado");
    renderDrawerRunbooks(drawer.rbRow);
  } catch (e) {
    ui.toast("Error: " + e.message);
  } finally {
    btn.disabled = false;
  }
}

/* ---------- Ajustes del LLM local (config editable desde la UI) ---------- */
async function openLlmModal() {
  const setVal = (id, v) => {
    document.getElementById(id).value = (v === undefined || v === null) ? "" : v;
  };
  try {
    const s = await api.settings();
    setVal("llmf-url", s.url || "");
    setVal("llmf-model", s.model || "local");
    setVal("llmf-timeout", s.timeout || 45);
    setVal("llmf-lang", s.lang || "auto");
  } catch (e) {
    setVal("llmf-url", "");
    setVal("llmf-model", "local");
    setVal("llmf-timeout", 45);
    setVal("llmf-lang", "auto");
  }
  document.getElementById("llm-modal").classList.remove("hidden");
}

function closeLlmModal() {
  document.getElementById("llm-modal").classList.add("hidden");
}

async function saveLlmModal() {
  const btn = document.getElementById("llm-save");
  btn.disabled = true;
  try {
    const body = {
      url: document.getElementById("llmf-url").value.trim(),
      model: document.getElementById("llmf-model").value.trim(),
      timeout: parseInt(document.getElementById("llmf-timeout").value, 10),
      lang: document.getElementById("llmf-lang").value,
    };
    const res = await api.settingsSave(body);
    if (res && res.error) throw new Error(res.error);
    app.llmEnabled = !!res.llm;
    setDiagnoseVisible(app.llmEnabled);
    drawer._resetAnalyze();
    closeLlmModal();
    ui.toast("Ajustes del LLM guardados");
  } catch (e) {
    ui.toast("Error: " + e.message);
  } finally {
    btn.disabled = false;
  }
}

/* ---------- Fase 12A: analisis con LLM local ---------- */
/* Fase 12A: aviso de version sin LLM local (llm:false) en el drawer.
   Con llm:true, boton Analizar y sin aviso; con llm:false, aviso
   legible de funcion SOLO local, siempre visible al abrir una fila,
   con enlace a la version local si /api/config da repo_url. */
function applyAnLocalNote() {
  const note = document.getElementById("an-local-note");
  const btn = document.getElementById("an-btn");
  if (app.llmEnabled) {
    note.hidden = true;
    btn.hidden = false;
  } else {
    note.hidden = false;
    btn.hidden = true;
    const line = document.getElementById("an-repo-line");
    const a = document.getElementById("an-repo-link");
    if (app.repoUrl) {
      a.href = app.repoUrl;
      a.textContent = app.repoUrl;
      line.classList.remove("hidden");
    } else {
      line.classList.add("hidden");
    }
  }
}

async function runAnalyze() {
  const btn = document.getElementById("an-btn");
  const res = document.getElementById("an-result");
  if (!drawer.anRow) return;
  btn.disabled = true;
  res.hidden = false;
  res.textContent = "Preguntando al LLM local...";
  try {
    const r = await api.analyze(drawer.anRow.raw || "");
    if (r.error) throw new Error(r.error);
    res.textContent = (r.cached ? "[cache] \n\n" : "") + r.answer;
  } catch (e) {
    // Nunca se pinta un exito con explicacion vacia: el error se muestra
    // tal cual (el servidor ya lo envia amigable y sin content vacio)
    res.textContent = "Error: " + e.message;
  } finally {
    btn.disabled = false;
  }
}

/* ---------- Fase 13: ingesta desde Splunk local ---------- */
function setSplunkVisible(v) {
  // La seccion SIEMPRE es visible: con splunk:true la caja SPL; con
  // splunk:false el aviso del operador (sin caja de texto ni boton)
  document.getElementById("splunk-wrap").classList.remove("hidden");
  document.getElementById("splunk-local-note")
    .classList.toggle("hidden", !!v);
  const ta = document.getElementById("splunk-spl");
  const go = document.getElementById("splunk-go");
  ta.classList.toggle("hidden", !v);
  go.classList.toggle("hidden", !v);
  if (v) document.getElementById("integrations").open = true;
}

/* ---------- P3.2: modo 'seguir archivo' (allowlist de directorios) ---------- */
function setFollowVisible(v) {
  // El panel se muestra siempre: con follow:true la caja de ruta y el
  // boton; con follow:false el aviso de que esta desactivado.
  document.getElementById("follow-wrap").classList.remove("hidden");
  document.getElementById("follow-note").classList.toggle("hidden", !!v);
  document.getElementById("follow-path").hidden = !v;
  document.getElementById("follow-go").hidden = !v;
  if (v) document.getElementById("integrations").open = true;
}

async function runFollowFile() {
  const path = document.getElementById("follow-path").value.trim();
  const status = document.getElementById("follow-status");
  const btn = document.getElementById("follow-go");
  if (!path) { ui.toast("Indica la ruta del archivo de log"); return; }
  btn.disabled = true;
  status.textContent = "Abriendo y cargando...";
  try {
    const res = await api.openFile(path);
    status.textContent = res.name + ": " + ui.fmtNum(res.total) +
      " filas. Tail en vivo sobre el original.";
    app.sessions = res.sessions || app.sessions;
    app.active = res.active || res.name;
    renderSessions();
    await loadDashboard(app.active);
    tail.start(app.active);
    ui.toast("Siguiendo " + res.name + " en vivo");
  } catch (e) {
    status.textContent = "";
    ui.toast("No se pudo seguir el archivo: " + e.message);
  } finally {
    btn.disabled = false;
  }
}

async function runSplunkImport() {
  const spl = document.getElementById("splunk-spl").value.trim();
  if (!spl) { ui.toast("Pega primero una query SPL"); return; }
  const btn = document.getElementById("splunk-go");
  const status = document.getElementById("splunk-status");
  btn.disabled = true;
  status.textContent = "Consultando Splunk local...";
  try {
    const r = await api.splunkSearch(spl, "", 1000);
    if (r.error) throw new Error(r.error);
    status.textContent = ui.fmtNum(r.rows) + " filas cargadas";
    ui.toast("Splunk: " + ui.fmtNum(r.rows) + " filas en \"" + r.name + "\"");
    // Deja la sesion activa con la maquinaria normal (filtros, export,
    // diagnostico rapido)
    await refreshSessions();
    await loadDashboard(r.name);
  } catch (e) {
    status.textContent = "Error: " + e.message;
    ui.toast("Error Splunk: " + e.message);
  } finally {
    btn.disabled = false;
  }
}

/* ---------- Fase 12C: diagnostico rapido (LLM local, plantillas ERR) ---------- */
function setDiagnoseVisible(v) {
  document.getElementById("act-diagnose")
    .classList.toggle("hidden", !v);
}

async function runDiagnose() {
  if (!app.name) { ui.toast("No hay dataset activo"); return; }
  const modal = document.getElementById("diag-modal");
  const status = document.getElementById("diag-status");
  const concl = document.getElementById("diag-conclusion");
  const topEl = document.getElementById("diag-top");
  // Re-inicio del panel (si se reabre con un analisis anterior pintado)
  concl.classList.add("hidden");
  topEl.classList.add("hidden");
  topEl.innerHTML = "";
  status.textContent = "Recogiendo plantillas de error...";
  modal.classList.remove("hidden");
  const btn = document.getElementById("act-diagnose");
  btn.disabled = true;
  let n = 0;
  try {
    // Mismo computo que hara el servidor: para poder decir "N plantillas"
    const t = await api.templates(app.name, 1, "ERR");
    n = t.total || 0;
  } catch (e) { /* sin recuento: sigue sin el numero */ }
  status.textContent = ("Analizando " + ui.fmtNum(n) +
                        " plantillas... (el LLM local puede tardar)");
  try {
    const r = await api.diagnose(app.name, "ERR");
    if (r.error) throw new Error(r.error);
    status.textContent = ((r.cached ? "[cache] " : "") +
                          "Analizadas " + ui.fmtNum(r.analyzed) +
                          " plantillas. Conclusion:");
    concl.textContent = r.conclusion || "";
    concl.classList.remove("hidden");
    for (const t of r.top || []) {
      const li = document.createElement("li");
      li.innerHTML = ("<span class=\"diag-count\">"
                      + ui.fmtNum(t.count) + "</span>"
                      + "<code class=\"diag-tpl\">" + ui.esc(t.template)
                      + "</code><div class=\"diag-ex\">" + ui.esc(t.linea)
                      + "</div>");
      topEl.appendChild(li);
    }
    topEl.classList.remove("hidden");
  } catch (e) {
    status.textContent = "Error: " + e.message;
  } finally {
    btn.disabled = false;
  }
}

/* ---------- P4.1: correlacion alertas <-> triage por firma ---------- */
const CORR_STATUS_CLASS = {
  escalada: "corr-escalada",
  encolada: "corr-encolada",
  descartada: "corr-descartada",
  sin_triage: "corr-sin",
};

async function runCorrelate() {
  const modal = document.getElementById("corr-modal");
  const status = document.getElementById("corr-status");
  const countsEl = document.getElementById("corr-counts");
  const table = document.getElementById("corr-table");
  const body = table.querySelector("tbody");
  countsEl.innerHTML = "";
  body.innerHTML = "";
  status.textContent = "Cruzando alertas y triage por firma...";
  modal.classList.remove("hidden");
  try {
    const r = await api.correlate({ limit: 200 });
    if (r.error) throw new Error(r.error);
    status.textContent = (r.alerts_total + " alertas x " + r.triage_total +
                          " lineas de triage: " + r.matched +
                          " alertas encontradas en el triage" +
                          (r.truncated ? " (mostrando " + r.limit + ")" : ""));
    countsEl.innerHTML = Object.keys(r.counts).map((k) =>
      '<span class="corr-chip ' + (CORR_STATUS_CLASS[k] || "") + '">' +
      ui.esc(k) + " = " + ui.fmtNum(r.counts[k]) + "</span>").join("");
    countsEl.classList.remove("hidden");
    body.innerHTML = (r.items || []).map((it) =>
      "<tr><td><code>" + ui.esc(it.firma) + "</code></td>" +
      '<td class="' + (CORR_STATUS_CLASS[it.status] || "") + '">' +
      ui.esc(it.status) + "</td>" +
      "<td>" + ui.esc(it.motivo) + "</td>" +
      "<td><code>" + ui.esc(it.tarea || "-") + "</code></td>" +
      "<td>" + ui.esc((it.triage || []).map((t) =>
        t.verdict + " | " + (t.tarea || "sin tarea")).join(" ; ") || "-") +
      "</td></tr>").join("");
    table.classList.remove("hidden");
  } catch (e) {
    status.textContent = "Error: " + e.message;
  }
}

/* ---------- P4.2: dashboard SOC (severidad, fuente, tarea) ---------- */
const SOC_SEV_CLASS = {
  CRIT: "soc-crit",
  ERR: "soc-err",
  WRN: "soc-wrn",
  INF: "soc-inf",
};
const SOC_TASK_CLASS = {
  abierta: "soc-abierta",
  encolada: "soc-encolada",
  descartada: "soc-descartada",
  sin_dato: "soc-sin",
};
let socLast = null;   // ultimo resultado del dashboard (para el filtro)

async function runSocDashboard() {
  const modal = document.getElementById("soc-modal");
  const status = document.getElementById("soc-status");
  const sevChips = document.getElementById("soc-sev-chips");
  const taskChips = document.getElementById("soc-tarea-chips");
  const fBody = document.getElementById("soc-fuente-table").querySelector("tbody");
  const aBody = document.getElementById("soc-alert-table").querySelector("tbody");
  status.textContent = "Agregando alertas SOC en el servidor...";
  modal.classList.remove("hidden");
  try {
    const r = await api.socDashboard({
      sev: document.getElementById("soc-sev").value,
      fuente: document.getElementById("soc-fuente").value,
      tarea: document.getElementById("soc-tarea").value,
      limit: 100,
    });
    if (r.error) throw new Error(r.error);
    socLast = r;
    status.textContent = r.alerts_total + " alertas" +
      (r.triage_total ? " x " + r.triage_total + " lineas de triage" : "") +
      " (dataset: " + r.alerts_name + ")" +
      (r.truncated ? ": mostrando " + r.limit : "");
    sevChips.innerHTML = (r.sev || []).length === 0 ? "" : Object.keys(r.sev).map((k) =>
      '<span class="soc-chip ' + (SOC_SEV_CLASS[k] || "") + '">' +
      ui.esc(k) + " = " + ui.fmtNum(r.sev[k]) + "</span>").join("");
    taskChips.innerHTML = Object.keys(r.tarea).map((k) =>
      '<span class="soc-chip ' + (SOC_TASK_CLASS[k] || "") + '">' +
      ui.esc(k) + " = " + ui.fmtNum(r.tarea[k]) + "</span>").join("");
    fBody.innerHTML = (r.fuente || []).map((f) =>
      "<tr><td>" + ui.esc(f.fuente) + "</td><td>" + ui.fmtNum(f.count) + "</td>" +
      ["CRIT", "ERR", "WRN", "INF"].map((s) =>
        "<td class=" + (SOC_SEV_CLASS[s] || "") + ">" + ui.fmtNum(f.sev[s] || 0) + "</td>").join("") +
      "</tr>").join("") || "<tr><td colspan=6>Sin fuentes</td></tr>";
    aBody.innerHTML = (r.items || []).map((it) =>
      "<tr><td>" + ui.esc(it.ts) + "</td><td>" + ui.esc(it.fuente) + "</td>" +
      "<td><code>" + ui.esc(it.firma || "-") + "</code></td>" +
      "<td class=" + (SOC_SEV_CLASS[it.sev] || "") + ">" +
      ui.esc(it.sev) + (it.sev_raw && it.sev_raw !== it.sev.toLowerCase()
        ? " (" + ui.esc(it.sev_raw) + ")" : "") + "</td>" +
      "<td><code>" + ui.esc(it.tarea || "-") + "</code></td>" +
      "<td class=" + (SOC_TASK_CLASS[it.status] || "") + ">" +
      ui.esc(it.status) + "</td></tr>").join("") ||
      "<tr><td colspan=6>Sin alertas con ese filtro</td></tr>";
  } catch (e) {
    status.textContent = "Error: " + e.message;
  }
}

async function delRb(id) {
  if (!confirm("Borrar este runbook?")) return;
  try {
    const res = await api.runbookRemove(id);
    if (res && res.error) throw new Error(res.error);
    ui.toast("Runbook borrado");
    renderDrawerRunbooks(drawer.rbRow);
  } catch (e) {
    ui.toast("Error: " + e.message);
  }
}

/* ---------- sesiones ---------- */
async function refreshSessions() {
  const res = await api.sessions();
  app.sessions = res.sessions;
  app.active = res.active;
  renderSessions();
  // P4.1: la correlacion SOC solo tiene sentido si hay alertas y triaje
  const names = (res.sessions || []).map((s) => s.name.toLowerCase());
  document.getElementById("act-correlate")
    .classList.toggle("hidden",
                      !(names.some((n) => n.includes("alerta")) &&
                        names.some((n) => n.includes("triage"))));
  // P4.2: el dashboard SOC necesita solo el dataset de alertas
  document.getElementById("act-soc")
    .classList.toggle("hidden", !names.some((n) => n.includes("alerta")));
}

function sessionMeta(s) {
  const bits = [s.format];
  bits.push(ui.fmtNum(s.total) + " líneas");
  if (s.encoding) bits.push(s.encoding);
  if (s.compressed) bits.push(s.compressed);
  return bits.join(" · ");
}

function renderSessions() {
  const el = document.getElementById("sessions");
  el.innerHTML = app.sessions.map((s) =>
    '<div class="session-item' + (s.active ? " active" : "") +
    '" data-name="' + ui.esc(s.name) + '">' +
    '<div class="s-name"><span>' + ui.esc(s.name) + "</span>" +
    '<button class="session-remove" data-name="' + ui.esc(s.name) +
    '" title="Quitar de la sesion" aria-label="Quitar ' + ui.esc(s.name) + '">' +
    '<svg class="icon"><use href="#i-x"></use></svg></button></div>' +
    '<div class="s-meta">' + ui.esc(sessionMeta(s)) + "</div>" +
    "</div>"
  ).join("");
  el.querySelectorAll(".session-item").forEach((item) => {
    item.addEventListener("click", (e) => {
      if (e.target.closest(".session-remove")) return;
      closeSidebar();
      switchSession(item.dataset.name);
    });
  });
  el.querySelectorAll(".session-remove").forEach((btn) => {
    btn.addEventListener("click", (e) => {
      e.stopPropagation();
      removeSession(btn.dataset.name);
    });
  });
}

async function switchSession(name) {
  if (name === app.active) return;
  if (tail.on()) {
    try { await api.watch(app.active, false); } catch (e) { /* */ }
    tail.stop();
  }
  try {
    const res = await api.activate(name);
    app.sessions = res.sessions;
    app.active = res.active;
    renderSessions();
    await loadDashboard(name);
  } catch (e) {
    ui.toast("Error: " + e.message);
  }
}

async function removeSession(name) {
  const wasActive = app.active === name;
  if (tail.on() && tail.name === name) {
    tail.stop();
  }
  try {
    await api.remove(name);
    await refreshSessions();
    if (wasActive) {
      if (app.active && app.sessions.length) {
        await loadDashboard(app.active);
      } else {
        clearView();
      }
    }
    ui.toast("Quitado: " + name);
  } catch (e) {
    ui.toast("Error: " + e.message);
  }
}

/* ---------- progreso ---------- */
function progressItem(name, phase, pct, message) {
  const isErr = phase === "error";
  return '<div class="progress-item' + (isErr ? " error" : "") +
    '" id="prog-' + ui.esc(name) + '">' +
    '<div class="p-name"><span>' + ui.esc(name) + "</span>" +
    '<span class="p-pct">' + (isErr ? "error" : pct + "%") + "</span></div>" +
    '<div class="progress-bar"><div class="fill" style="width:' +
    (isErr ? 100 : pct) + '%"></div></div>' +
    (isErr ? '<div class="s-meta">' + ui.esc(message) + "</div>" : "") +
    "</div>";
}

function updateProgressUI(name, p) {
  const el = document.getElementById("prog-" + name);
  const list = document.getElementById("progress-list");
  if (!el) {
    list.insertAdjacentHTML("beforeend", progressItem(name, p.phase, p.pct, p.message));
  } else if (p.phase === "error") {
    el.classList.add("error");
    el.querySelector(".p-pct").textContent = "error";
    el.querySelector(".fill").style.width = "100%";
    el.insertAdjacentHTML("beforeend",
      '<div class="s-meta">' + ui.esc(p.message) + "</div>");
  } else {
    el.querySelector(".p-pct").textContent = p.pct + "%";
    el.querySelector(".fill").style.width = p.pct + "%";
  }
  list.classList.toggle("hidden",
    !document.querySelectorAll(".progress-item").length);
}

function removeProgressUI(name) {
  const el = document.getElementById("prog-" + name);
  if (el) el.remove();
  const list = document.getElementById("progress-list");
  list.classList.toggle("hidden",
    !document.querySelectorAll(".progress-item").length);
}

function pollProgress(name) {
  return new Promise((resolve) => {
    const t = setInterval(async () => {
      try {
        const p = await api.progress(name);
        updateProgressUI(name, p);
        if (p.phase === "done" || p.phase === "error") {
          clearInterval(t);
          setTimeout(() => {
            removeProgressUI(name);
            resolve();
          }, p.phase === "done" ? 700 : 1500);
        }
      } catch (e) {
        /* reintentar en el siguiente tick */
      }
    }, 500);
  });
}

/* ---------- carga de archivo(s) ---------- */
async function upload(files) {
  const list = Array.from(files || []);
  if (!list.length) return;
  const ok = list.filter((f) => SUPPORTED_EXTS.includes(extOf(f.name)));
  const bad = list.filter((f) => !SUPPORTED_EXTS.includes(extOf(f.name)));
  const tooBig = ok.filter((f) => f.size > MAX_FILE_SIZE);
  if (bad.length)
    ui.toast("Extensión no soportada: " + bad.map((f) => f.name).join(", "));
  if (tooBig.length)
    ui.toast("Supera 500 MB: " + tooBig.map((f) => f.name).join(", "));
  const toSend = ok.filter((f) => f.size <= MAX_FILE_SIZE);
  if (!toSend.length) return;

  ui.status("loading", "Cargando " + toSend.length + " archivo(s)");
  try {
    const res = await api.upload(toSend);
    if (res.error) throw new Error(res.error);
    await Promise.all(res.started.map((name) => pollProgress(name)));
    // El ultimo archivo subido pasa a ser el activo (si se cargo bien)
    if (res.started.length) {
      const act = await api.activate(res.started[res.started.length - 1]);
      if (act.active) {
        app.sessions = act.sessions;
        app.active = act.active;
      }
    }
    // Si el tail apuntaba a otro dataset, se apaga
    if (tail.on() && tail.name !== app.active) {
      try { await api.watch(tail.name, false); } catch (e) { /* */ }
      tail.stop();
    }
    await refreshSessions();
    if (app.active) {
      await loadDashboard(app.active);
    }
  } catch (e) {
    ui.status("error", "Error de carga");
    ui.toast("Error: " + e.message);
  }
}

async function loadDashboard(name) {
  try {
    const s = await api.summary(name);
    if (!s) throw new Error("dataset no disponible");
    app.fmt = s.format;
    app.name = s.name;
    app.size = s.size;
    app.total = s.total;
    app.encoding = s.encoding || "";
    app.compressed = s.compressed || "";
    // P3.1: si la URL trajo filtros/pagina, se conservan al cargar el dashboard
    if (!app.urlFilters) {
      app.page = 1;
      app.cols = []; // cada formato recupera sus propias columnas
      filters.reset();
    }
    app.urlFilters = false; // la URL solo manda en la primera carga
    showDash();
    await fetchTops(name);
    renderKpis(s);
    renderChipsFromTops();
    renderSeg();
    renderRows();
    renderTemplates();
    renderViews();
    ui.status("ok", ui.fmtNum(s.total) + " líneas · " + s.format);
  } catch (e) {
    ui.status("error", "Error de carga");
    ui.toast("Error: " + e.message);
  }
}

/* U2.1 (2026-10-30): badge visible del formato detectado y del numero de
   lineas RAW/continuacion, junto al nombre del archivo. Se refresca en cada
   carga y en cada render de filas (el tail puede cambiar el total). */
function renderFmtBadge() {
  const el = document.getElementById("file-fmt");
  if (!el) return;
  // el formato y las lineas ya salen en la lista: aqui solo lo que no se pudo leer
  const raw = app.rawLines || 0;
  const cont = app.contLines || 0;
  document.getElementById("filecard").classList.toggle("hidden", !(raw || cont));
  el.innerHTML = '<span class="fmt-badge raw" title="' +
    ui.esc(ui.fmtNum(raw) + " líneas sin formato reconocido y " + ui.fmtNum(cont) +
      " continuaciones unidas a la fila anterior") + '">' +
    ui.fmtNum(raw + cont) + " líneas sin formato (" + (app.rawPct || 0) + " %)</span>";
  el.classList.remove("hidden");
}

function showDash() {
  document.getElementById("empty").classList.add("hidden");
  document.getElementById("dash").classList.remove("hidden");
  document.getElementById("file-name").textContent = app.name;
  renderFmtBadge();
  document.getElementById("act-export").disabled = false;
  document.getElementById("act-clear").disabled = false;
  document.getElementById("act-tail").disabled = false;
  document.getElementById("act-diagnose").disabled = !app.llmEnabled;
}

function renderChipsFromTops() {
  const hasCodes = !!(app.top.codes && app.top.codes.length);
  const hasLevels = !!(app.top.levels && app.top.levels.length);
  if (hasCodes) renderCodeChips(app.top.codes);
  if (hasLevels) renderLevelChips(app.top.levels);
  document.getElementById("fgroup-code").style.display = hasCodes ? "" : "none";
  document.getElementById("fgroup-level").style.display = hasLevels ? "" : "none";
  filters.paintChips();
}

async function clearView() {
  const n = app.sessions.length;
  if (n > 1 && !confirm("¿Quitar los " + n + " archivos cargados?")) return;
  if (tail.on()) {
    try { await api.watch(tail.name, false); } catch (e) { /* */ }
    tail.stop();
  }
  drawer.close();
  charts.destroy();
  for (const s of app.sessions.slice()) {
    try { await api.remove(s.name); } catch (e) { /* ya no existe */ }
  }
  app.fmt = "";
  app.name = "";
  app.total = 0;
  app.page = 1;
  app.pageRows = [];
  app.filteredTotal = 0;
  app.top = {};
  app.sessions = [];
  app.active = "";
  filters.reset();
  document.getElementById("dash").classList.add("hidden");
  document.getElementById("empty").classList.remove("hidden");
  document.getElementById("filecard").classList.add("hidden");
  document.getElementById("act-export").disabled = true;
  document.getElementById("act-clear").disabled = true;
  document.getElementById("act-tail").disabled = true;
  document.getElementById("act-diagnose").disabled = true;
  renderSessions();
  renderViews();
  ui.status("idle", "Sin archivo");
}

/* ---------- tail en vivo ---------- */
const tail = {
  name: "",
  timer: null,
  on() { return this.timer !== null; },
  start(name) {
    this.stop();
    this.name = name;
    document.getElementById("act-tail").classList.add("on");
    this.timer = setInterval(() => this.poll(), 2000);
    this.poll();
    ui.status("live", "LIVE · " + name);
  },
  stop() {
    if (this.timer !== null) {
      clearInterval(this.timer);
      this.timer = null;
    }
    this.name = "";
    document.getElementById("act-tail").classList.remove("on");
    // Solo restaura si el indicador sigue en LIVE (no pisar otros estados)
    if (document.getElementById("status-pill").dataset.state === "live") {
      ui.status("ok", ui.fmtNum(app.total) + " lineas · " + app.fmt);
    }
  },
  async poll() {
    if (!this.on() || this.name !== app.active) return;
    try {
      const res = await api.tail(this.name, 500);
      if (!res.watching) {
        // El servidor lo apago (dataset quitado): sincroniza la UI
        this.stop();
        return;
      }
      if (res.total_new > 0) {
        await refreshLive();
      }
    } catch (e) {
      /* reintentar en el siguiente tick */
    }
  },
};

async function toggleTail() {
  if (!app.active) {
    ui.toast("Carga un archivo primero");
    return;
  }
  if (tail.on()) {
    try { await api.watch(app.active, false); } catch (e) { /* sin servidor */ }
    tail.stop();
  } else {
    try {
      await api.watch(app.active, true);
      tail.start(app.active);
    } catch (e) {
      ui.toast("Error: " + e.message);
    }
  }
}

/* Refresco en vivo: KPIs, chips, graficos y tabla sin perder filtros ni pagina.
   Re-entrante: si llega otro refresco mientras uno corre, se repite al
   terminar para no dejar la UI atrasada. */
let liveBusy = false;
let livePending = false;
async function refreshLive() {
  if (liveBusy) {
    livePending = true;
    return;
  }
  liveBusy = true;
  try {
    do {
      livePending = false;
      const s = await api.summary(app.active);
      if (!s) return;
      app.total = s.total;
      await fetchTops(app.active);
      renderKpis(s);
      renderChipsFromTops();
      renderSeg();
      await renderRows({ follow: true });
      renderTemplates();
    } while (livePending);
  } catch (e) {
    /* reintentar en el siguiente tick */
  } finally {
    liveBusy = false;
  }
}

/* ---------- export (Fase 5: CSV o JSON Lines) ---------- */
function exportData() {
  const fmt = document.getElementById("export-format").value;
  const params = Object.assign({}, filters.params(), {
    name: app.active, format: fmt,
  });
  window.open(api.exportUrl(params), "_blank");
}

/* ---------- auditoria (Fase 5) ---------- */
async function refreshAudit() {
  try {
    const res = await fetch("/api/audit").then((r) => r.json());
    const el = document.getElementById("audit-body");
    const badge = document.getElementById("audit-count");
    const items = res.audit || [];
    badge.textContent = String(items.length);
    badge.classList.toggle("hidden", items.length === 0);
    el.innerHTML = items.slice(0, 100).map((e) =>
      '<div class="audit-item">' +
      '<span class="audit-ts">' + ui.esc(e.ts) + "</span>" +
      '<span class="audit-action">' + ui.esc(e.action) + "</span>" +
      '<span class="audit-detail">' + ui.esc(auditDetail(e)) + "</span>" +
      "</div>"
    ).join("") || '<div class="muted">Sin entradas</div>';
  } catch (e) {
    /* sin servidor */
  }
}

function auditDetail(e) {
  const bits = [];
  if (e.user && e.user !== "local") bits.push(e.user);
  if (e.file) bits.push(e.file);
  if (e.format) bits.push(e.format);
  if (e.total) bits.push(e.total + " lineas");
  if (e.rows) bits.push(e.rows + " filas");
  if (e.size) bits.push(ui.fmtBytes(e.size));
  if (e.backend) bits.push(e.backend);
  if (e.ip) bits.push(e.ip);
  return bits.join(" · ");
}

/* ---------- modo presentacion (Fase 5) ---------- */
function togglePresent() {
  const on = document.body.classList.toggle("present");
  const btn = document.getElementById("btn-present");
  btn.classList.toggle("on", on);
  btn.setAttribute("aria-pressed", String(on));
  if (on) {
    document.getElementById("filters-panel").classList.add("collapsed");
  }
}

/* ---------- UI 2.1: ventanas (foco, Tab y Escape) ---------- */
function openModal() {
  return document.querySelector(".modal-backdrop:not(.hidden)");
}

// Tab y Mayus+Tab dan la vuelta dentro de la ventana abierta
function trapTab(modal, e) {
  const items = [...modal.querySelectorAll("button, input, select, textarea, a[href]")]
    .filter((x) => !x.disabled && x.offsetParent !== null);
  if (!items.length) return;
  const first = items[0], last = items[items.length - 1];
  const cur = document.activeElement;
  const out = !modal.contains(cur);
  if (e.shiftKey && (cur === first || out)) { e.preventDefault(); last.focus(); }
  else if (!e.shiftKey && (cur === last || out)) { e.preventDefault(); first.focus(); }
}

// Al abrir una ventana el foco entra en ella; al cerrarla vuelve a donde estaba
function watchModals() {
  document.querySelectorAll(".modal-backdrop").forEach((m) => {
    let open = false, back = null;
    new MutationObserver(() => {
      const now = !m.classList.contains("hidden");
      if (now === open) return;
      open = now;
      if (now) {
        back = document.activeElement;
        if (!m.contains(back)) m.querySelector(".modal-head .icon-btn").focus();
      } else if (back && back.isConnected) back.focus();
    }).observe(m, { attributes: true, attributeFilter: ["class"] });
  });
}


/* ---------- cableado ---------- */
function wire() {
  watchModals();
  const fileInput = document.getElementById("file");

  // Si el logo no carga, se oculta (sin handler inline: CSP estricta)
  const logo = document.querySelector("img.logo");
  if (logo)
    logo.addEventListener("error", () => { logo.style.display = "none"; });

  document.getElementById("btn-theme").addEventListener("click", () => {
    theme.toggle();
    if (app.fmt) { renderSeg(); drawHistogram(); }
  });

  const openPicker = () => fileInput.click();
  document.getElementById("act-load").addEventListener("click", openPicker);
  document.getElementById("empty-load").addEventListener("click", openPicker);
  fileInput.addEventListener("change", () => {
    upload(fileInput.files);
    fileInput.value = "";
  });

  document.getElementById("act-export").addEventListener("click", exportData);
  document.getElementById("btn-export").addEventListener("click", exportData);
  document.getElementById("act-clear").addEventListener("click", clearView);
  document.getElementById("act-tail").addEventListener("click", toggleTail);
  document.getElementById("btn-present").addEventListener("click", togglePresent);
  document.getElementById("preset-save").addEventListener("click", saveCurrentView);
  // P3.1: selector de columnas, copiar enlace y empty state
  const colsPanel = document.getElementById("cols-panel");
  const colsToggle = document.getElementById("cols-toggle");
  if (colsToggle && colsPanel) {
    colsToggle.addEventListener("click", () => {
      const hidden = colsPanel.classList.toggle("hidden");
      colsToggle.setAttribute("aria-expanded", String(!hidden));
    });
  }
  const colsDefault = document.getElementById("cols-default");
  if (colsDefault) colsDefault.addEventListener("click", resetColsToDefault);
  const colsAll = document.getElementById("cols-all");
  if (colsAll) colsAll.addEventListener("click", showAllCols);
  const copyLink = document.getElementById("btn-copy-link");
  if (copyLink) {
    copyLink.addEventListener("click", () => {
      syncUrl();
      ui.copy(location.href);
      ui.toast("Enlace de la vista copiado (filtros en la URL)");
    });
  }
  const nrClear = document.getElementById("no-results-clear");
  if (nrClear) {
    nrClear.addEventListener("click", () => {
      filters.reset();
      app.page = 1;
      renderRows();
    });
  }
  document.getElementById("audit-toggle").addEventListener("click", () => {
    const body = document.getElementById("audit-body");
    const isHidden = body.classList.toggle("hidden");
    document.getElementById("audit-toggle").setAttribute(
      "aria-expanded", String(!isHidden));
    if (!isHidden) refreshAudit();
  });

  // Tail: al volver a primer plano, recupera las lineas que el navegador
  // pudo haber retrasado (throttling de timers en segundo plano)
  document.addEventListener("visibilitychange", () => {
    if (!document.hidden && tail.on()) tail.poll();
  });

  // Drag & drop (varios archivos a la vez)
  const empty = document.getElementById("empty");
  document.addEventListener("dragover", (e) => {
    e.preventDefault();
    if (!empty.classList.contains("hidden")) empty.classList.add("over");
  });
  document.addEventListener("dragleave", (e) => {
    if (!e.relatedTarget) empty.classList.remove("over");
  });
  document.addEventListener("drop", (e) => {
    e.preventDefault();
    empty.classList.remove("over");
    if (e.dataTransfer.files.length) upload(e.dataTransfer.files);
  });

  // Filtros: inputs con debounce
  let debounce = null;
  ["fip", "fpath", "fq", "ftpl", "fdfrom", "fdto"].forEach((id) => {
    document.getElementById(id).addEventListener("input", (e) => {
      const key = { fip: "ip", fpath: "path", fq: "q",
                   ftpl: "tpl", fdfrom: "dtFrom", fdto: "dtTo" }[id];
      clearTimeout(debounce);
      debounce = setTimeout(() => {
        filters.state[key] = e.target.value.trim();
        filters.paintChips();
        app.page = 1;
        renderRows();
      }, 300);
    });
  });

  document.getElementById("filters-reset").addEventListener("click", () => {
    filters.reset();
    app.page = 1;
    renderRows();
  });

  // Panel de filtros plegable (persistido)
  const panel = document.getElementById("filters-panel");
  const toggle = document.getElementById("filters-toggle");
  let collapsed = true;
  try { collapsed = localStorage.getItem("lv-filters-collapsed") !== "0"; }
  catch (e) { /* storage bloqueado */ }
  panel.classList.toggle("collapsed", collapsed);
  toggle.setAttribute("aria-expanded", String(!collapsed));
  toggle.addEventListener("click", () => {
    const isCollapsed = panel.classList.toggle("collapsed");
    toggle.setAttribute("aria-expanded", String(!isCollapsed));
    try { localStorage.setItem("lv-filters-collapsed", isCollapsed ? "1" : "0"); }
    catch (e) { /* storage bloqueado */ }
  });

  // UI 2.2: pestanas y modo Simplificar
  wireTabs();
  try { app.tidy = localStorage.getItem("lv-tidy") !== "0"; }
  catch (e) { /* storage bloqueado */ }
  document.getElementById("btn-tidy").addEventListener("click", () => {
    app.tidy = !app.tidy;
    try { localStorage.setItem("lv-tidy", app.tidy ? "1" : "0"); }
    catch (e) { /* storage bloqueado */ }
    renderRows();
  });

  // Fase 9C: granularidad del histograma
  document.getElementById("gran-min").addEventListener(
    "click", () => setGran("min"));
  document.getElementById("gran-hour").addEventListener(
    "click", () => setGran("h"));
  document.getElementById("hiscanvas").addEventListener("click",
    (e) => histClick(e));
  document.getElementById("hiscanvas").addEventListener("mousemove", histHover);

  let resizeTimer = null;
  window.addEventListener("resize", () => {
    clearTimeout(resizeTimer);
    resizeTimer = setTimeout(() => { if (app.active) drawHistogram(); }, 150);
  });

  // P3.2: en movil la sidebar es un drawer lateral
  const sideBtn = document.getElementById("btn-sidebar");
  const sideBackdrop = document.getElementById("side-backdrop");
  sideBtn.addEventListener("click", () => {
    const open = document.body.classList.toggle("side-open");
    sideBtn.setAttribute("aria-expanded", String(open));
    sideBackdrop.classList.toggle("hidden", !open);
  });
  sideBackdrop.addEventListener("click", closeSidebar);

  // Paginacion
  document.getElementById("prev").addEventListener("click", () => {
    if (app.page > 1) { app.page--; renderRows(); }
  });
  document.getElementById("next").addEventListener("click", () => {
    if (app.page * app.pageSize < app.total) { app.page++; renderRows(); }
  });

  // Copia por celda
  document.getElementById("tbody").addEventListener("click", (e) => {
    const btn = e.target.closest(".copy-cell");
    if (!btn) return;
    const row = app.pageRows[parseInt(btn.dataset.idx, 10)];
    if (row) ui.copy(row[btn.dataset.col] || "");
  });

  // Drawer
  document.getElementById("tbody").addEventListener("click", (e) => {
    const tr = e.target.closest("tr[data-idx]");
    const rep = e.target.closest(".rep-btn");
    if (rep) { toggleGroup(rep); return; }
    // copiar una celda o seleccionar texto no abre el detalle
    if (!tr || e.target.closest(".copy-cell") || String(getSelection())) return;
    const row = app.pageRows[parseInt(tr.dataset.idx, 10)];
    if (row) drawer.open(row);
  });
  document.getElementById("drawer-close").addEventListener("click", drawer.close);
  document.getElementById("drawer-backdrop").addEventListener("click", drawer.close);
  // Fase 7B: contexto de la linea en el log original
  document.getElementById("drawer-ctx-btn")
    .addEventListener("click", showDrawerContext);
  // P3.2: drawer con linea completa (Mostrar todo) y copia al portapapeles
  document.getElementById("drawer-expand")
    .addEventListener("click", () => drawer.toggleRaw());
  document.getElementById("drawer-copy")
    .addEventListener("click", () => drawer.copyRaw());

  // Fase 12A: boton "Analizar" del drawer (solo si /api/config dice que si)
  document.getElementById("an-btn").addEventListener("click", runAnalyze);

  // Fase 13: seccion "Importar de Splunk" (visible solo si esta configurado)
  document.getElementById("splunk-go")
    .addEventListener("click", runSplunkImport);
  // P3.2: abrir un log por ruta y hacer tail del original (allowlist)
  document.getElementById("follow-go")
    .addEventListener("click", runFollowFile);

  // Fase 12C: boton "Diagnostico rapido" (solo si /api/config dice llm:true)
  document.getElementById("act-diagnose")
    .addEventListener("click", runDiagnose);
  // P4.1: boton "Correlacion SOC" (alertas x triage por firma)
  document.getElementById("act-correlate")
    .addEventListener("click", runCorrelate);
  document.getElementById("corr-close")
    .addEventListener("click", () => {
      document.getElementById("corr-modal").classList.add("hidden");
    });
  // P4.2: boton "Dashboard SOC" (reparto por severidad, fuente y tarea)
  document.getElementById("act-soc")
    .addEventListener("click", runSocDashboard);
  document.getElementById("soc-go")
    .addEventListener("click", runSocDashboard);
  document.getElementById("soc-close")
    .addEventListener("click", () => {
      document.getElementById("soc-modal").classList.add("hidden");
    });
  document.getElementById("diag-close")
    .addEventListener("click", () => {
      document.getElementById("diag-modal").classList.add("hidden");
    });

  // Fase 10B: runbooks (errores conocidos) desde el drawer
  document.getElementById("rb-new-btn").addEventListener("click", () => {
    // El matcher prueba el patron contra msg: prellenamos con msg (glob)
    const row = drawer.rbRow;
    openRbModal(null, row ? (row.msg || "") : "");
  });
  document.getElementById("rb-list").addEventListener("click", (e) => {
    const btn = e.target.closest("button[data-id]");
    if (!btn) return;
    const id = parseInt(btn.dataset.id, 10);
    if (btn.classList.contains("rb-edit")) {
      // Busca el runbook en la lista pintada (solo hay matches)
      const res = drawer.rbMatches || [];
      const rb = res.find((x) => x.id === id);
      if (rb) openRbModal(rb);
    } else if (btn.classList.contains("rb-del")) {
      delRb(id);
    }
  });
  document.getElementById("rb-save")
    .addEventListener("click", saveRbModal);
  document.getElementById("rb-cancel").addEventListener(
    "click", closeRbModal);
  document.getElementById("rb-modal-close").addEventListener(
    "click", closeRbModal);

  // Ajustes del LLM local (config editable desde la UI)
  const btnLlm = document.getElementById("btn-llm-settings");
  if (btnLlm) btnLlm.addEventListener("click", openLlmModal);
  document.getElementById("llm-save").addEventListener(
    "click", saveLlmModal);
  document.getElementById("llm-cancel").addEventListener(
    "click", closeLlmModal);
  document.getElementById("llm-modal-close").addEventListener(
    "click", closeLlmModal);

  // Guia de uso (boton de interrogacion en la cabecera)
  const btnHelp = document.getElementById("btn-help");
  if (btnHelp) btnHelp.addEventListener("click", () => {
    document.getElementById("help-modal").classList.remove("hidden");
  });
  document.getElementById("help-close").addEventListener("click", () => {
    document.getElementById("help-modal").classList.add("hidden");
  });

  // Atajos de teclado (Fase 5). No se disparan si el foco esta en un input.
  document.addEventListener("keydown", (e) => {
    // tagName va en MAYUSCULAS ('INPUT'): la regex sin 'i' nunca cuadraba y los
    // atajos (t=tail, e=export...) se disparaban mientras escribias en un campo
    // (p. ej. 't' de 'http' en la URL del LLM activaba el tail).
    const inField = /^(input|textarea|select)$/i.test(e.target.tagName)
      || (e.target && e.target.isContentEditable);
    const modal = openModal();
    if (modal && e.key === "Tab") { trapTab(modal, e); return; }
    if (e.key === "Escape") {
      if (modal) modal.querySelector(".modal-head .icon-btn").click();
      else if (!drawer.closed) drawer.close();
      else if (document.body.classList.contains("side-open")) closeSidebar();
      else if (document.body.classList.contains("present")) togglePresent();
      return;
    }
    if (inField || modal) return;
    const k = e.key.toLowerCase();
    if (k === "p") { e.preventDefault(); togglePresent(); }
    else if (k === "t") { e.preventDefault(); toggleTail(); }
    else if (k === "e") { e.preventDefault(); exportData(); }
    else if (e.key === "/") { e.preventDefault(); document.getElementById("fq").focus(); }
    else if (k === "g") { e.preventDefault(); document.getElementById("fip").focus(); }
    // P3.2: j/k = pagina siguiente/anterior; [ ] = recorrer los filtros
    else if (k === "j") { e.preventDefault(); stepPage(1); }
    else if (k === "k") { e.preventDefault(); stepPage(-1); }
    else if (e.key === "]") { e.preventDefault(); focusFilter(1); }
    else if (e.key === "[") { e.preventDefault(); focusFilter(-1); }
  });
}

/* ---------- P3.2: navegacion con teclado y drawer de sidebar ---------- */
const FILTER_FIELDS = ["fq", "fip", "fpath", "fdfrom", "fdto", "ftpl"];

function stepPage(delta) {
  if (!app.active) return;
  const pages = Math.max(1, Math.ceil((app.filteredTotal || app.total || 0) / app.pageSize));
  const next = app.page + delta;
  if (next < 1 || next > pages) return;
  app.page = next;
  renderRows();
}

function focusFilter(step) {
  const panel = document.getElementById("filters-panel");
  if (panel.classList.contains("collapsed")) {
    panel.classList.remove("collapsed");
    document.getElementById("filters-toggle").setAttribute("aria-expanded", "true");
    try { localStorage.setItem("lv-filters-collapsed", "0"); } catch (e) { /* storage bloqueado */ }
  }
  const current = FILTER_FIELDS.indexOf(document.activeElement.id);
  const idx = current < 0 ? (step > 0 ? 0 : FILTER_FIELDS.length - 1) : current;
  const target = FILTER_FIELDS[(idx + step + FILTER_FIELDS.length) % FILTER_FIELDS.length];
  const el = document.getElementById(target);
  if (el) el.focus();
}

function closeSidebar() {
  document.body.classList.remove("side-open");
  const b = document.getElementById("btn-sidebar");
  if (b) b.setAttribute("aria-expanded", "false");
  document.getElementById("side-backdrop").classList.add("hidden");
}

/* ---------- init ---------- */
async function init() {
  try {
    const c = await api.csrf();
    csrfToken = c.token;
  } catch (e) {
    /* sin servidor: los POST fallaran con 403, como el resto */
  }
  // Fase 12A: si no hay LLM configurado, el boton Analizar NO aparece
  // (Fase 13: igual para Splunk: sin contrasena no aparece la seccion)
  try {
    const cfg = await api.config();
    app.llmEnabled = !!cfg.llm;
    app.repoUrl = cfg.repo_url || "";
    setSplunkVisible(!!cfg.splunk);
    setFollowVisible(!!cfg.follow);
  } catch (e) {
    app.llmEnabled = false;
    app.repoUrl = "";
    setSplunkVisible(false);
    setFollowVisible(false);
  }
  // Fase 12C: el boton "Diagnostico rapido" sigue la misma regla
  setDiagnoseVisible(app.llmEnabled);
  theme.apply(theme.get());
  wire();
  // P3.1: la URL puede traer filtros, pagina, columnas y sesion activa
  const urlName = readUrl();
  views.load();
  refreshAudit();
  // Recupera la sesion si el servidor ya tiene datasets
  try {
    const res = await api.sessions();
    if (res.sessions && res.sessions.length) {
      app.sessions = res.sessions;
      app.active = (urlName && res.sessions.some((s) => s.name === urlName))
        ? urlName
        : (res.active || res.sessions[0].name);
      if (app.active !== res.active) {
        try { await api.activate(app.active); } catch (e) { /* */ }
      }
      renderSessions();
      await loadDashboard(app.active);
      // Recupera el estado LIVE si el servidor sigue vigilando
      const act = res.sessions.find((s) => s.name === app.active);
      if (act && act.watching) {
        tail.start(app.active);
      }
    }
  } catch (e) {
    /* primer arranque: sin sesion */
  }
  renderViews();
}

init();

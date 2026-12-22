"""Contrato de la interfaz (UI 2.1): comprobaciones estaticas, sin navegador."""
import json
import os
import re
import shutil
import subprocess
import unittest
from html.parser import HTMLParser

STATIC = os.environ.get("LOGVIEWER_TEST_STATIC") or os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "static")


def _read(name):
    with open(os.path.join(STATIC, name), encoding="utf-8") as f:
        return f.read()


class TestUiContract(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.html = _read("index.html")
        cls.js = _read("app.js")
        cls.css = re.sub(r"/\*.*?\*/", "", _read("styles.css"), flags=re.S)

    def test_variables_css_definidas(self):
        used = set(re.findall(r"var\(\s*(--[\w-]+)", self.css + self.js))
        used |= set(re.findall(r"""(?:getPropertyValue|cssVar)\(\s*["'](--[\w-]+)""", self.js))
        self.assertEqual(used - set(re.findall(r"(--[\w-]+)\s*:", self.css)), set())

    def test_ids_unicos(self):
        ids = re.findall(r'\bid="([^"]+)"', self.html)
        self.assertEqual(sorted({i for i in ids if ids.count(i) > 1}), [])

    def test_ids_usados_en_js_existen(self):
        ids = set(re.findall(r'\bid="([^"]+)"', self.html + self.js))
        used = set(re.findall(r'getElementById\("([\w-]+)"\)', self.js))
        self.assertEqual(used - ids, set())

    def test_iconos_existen(self):
        syms = set(re.findall(r'<symbol id="([^"]+)"', self.html))
        used = set(re.findall(r'href="#(i-[\w-]+)"', self.html + self.js))
        self.assertEqual(used - syms, set())

    def test_escala_tipografica(self):
        self.assertEqual(re.findall(r"font-size:\s*\d[^;}]*", self.css), [])

    def test_ventanas_accesibles(self):
        dialogs = re.findall(r'<div[^>]*role="dialog"[^>]*>', self.html)
        self.assertTrue(dialogs)
        for d in dialogs:
            self.assertIn('aria-modal="true"', d)
            self.assertIn("aria-label=", d)

    def test_extensiones_iguales_que_el_servidor(self):
        import config
        m = re.search(r"const SUPPORTED_EXTS = \[(.*?)\];", self.js, re.S)
        self.assertEqual(set(re.findall(r'"(\.\w+)"', m.group(1))), set(config.SUPPORTED_EXTS))

    def test_sin_scripts_ni_estilos_en_linea(self):
        # La CSP es estricta: nada de <script> con codigo ni atributos on*=
        self.assertEqual(re.findall(r"<script(?![^>]*\bsrc=)", self.html), [])
        self.assertEqual(re.findall(r"<[^>]*\son\w+=", self.html), [])
        self.assertNotIn(" style=", self.html)

    def test_contraste_de_los_temas(self):
        def colores(sel):
            m = re.search(re.escape(sel) + r"\s*\{(.*?)\}", self.css, re.S)
            self.assertIsNotNone(m, "bloque %s no encontrado" % sel)
            return dict(re.findall(r"(--[\w-]+)\s*:\s*(#[0-9a-fA-F]{6})", m.group(1)))

        def lum(h):
            canales = []
            for i in (1, 3, 5):
                c = int(h[i:i + 2], 16) / 255
                canales.append(c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4)
            return 0.2126 * canales[0] + 0.7152 * canales[1] + 0.0722 * canales[2]

        def contraste(a, b):
            la, lb = lum(a), lum(b)
            return (max(la, lb) + 0.05) / (min(la, lb) + 0.05)

        claro = colores(":root")
        oscuro = dict(claro)
        oscuro.update(colores('[data-theme="dark"]'))

        pares = [("ink", "bg", 7), ("ink", "panel", 7), ("mut", "bg", 7), ("mut", "panel", 7),
                 ("warn", "warn-soft", 4.5), ("bad", "bad-soft", 4.5), ("crit", "crit-soft", 4.5),
                 ("btn-ink", "btn", 4.5), ("acc", "panel", 4.5)]
        for tema, paleta in (("claro", claro), ("oscuro", oscuro)):
            for fg, fondo, minimo in pares:
                with self.subTest(tema=tema, par=fg + "/" + fondo):
                    self.assertIn("--" + fg, paleta)
                    self.assertIn("--" + fondo, paleta)
                    self.assertGreaterEqual(
                        contraste(paleta["--" + fg], paleta["--" + fondo]), minimo)

    def test_pestanas_accesibles(self):
        class TabParser(HTMLParser):
            def __init__(self):
                super().__init__()
                self.tablists = 0
                self.tabs = []
                self.panels = {}

            def handle_starttag(self, tag, attrs):
                d = dict(attrs)
                role = d.get("role")
                if role == "tablist":
                    self.tablists += 1
                elif role == "tab":
                    self.tabs.append(d)
                elif role == "tabpanel" and d.get("id"):
                    self.panels[d["id"]] = d

        p = TabParser()
        p.feed(self.html)
        self.assertGreaterEqual(p.tablists, 1, "no hay role=tablist")
        self.assertTrue(p.tabs, "no hay role=tab")
        seleccionadas = 0
        for tab in p.tabs:
            self.assertIn("id", tab, "falta id en una pestana")
            self.assertIn("aria-selected", tab, "falta aria-selected en una pestana")
            ctrl = tab.get("aria-controls")
            self.assertTrue(ctrl, "falta aria-controls en la pestana %r" % tab.get("id"))
            panel = p.panels.get(ctrl)
            self.assertIsNotNone(panel,
                                 "aria-controls=%r no apunta a un role=tabpanel" % ctrl)
            self.assertEqual(panel.get("aria-labelledby"), tab["id"],
                             "aria-labelledby de %r no coincide con la pestana" % ctrl)
            if tab["aria-selected"] == "true":
                seleccionadas += 1
        self.assertEqual(seleccionadas, 1,
                         "debe haber exactamente una pestana con aria-selected=true")

    def test_simplificar_no_pierde_filas(self):
        node = shutil.which("node")
        if not node:
            self.skipTest("node no disponible")
        js = self.js
        if "function msgRest(" not in js or "function paintTidy(" not in js:
            self.fail("app.js no contiene msgRest/tidyPage/paintTidy")
        code = js[js.index("function msgRest("):js.index("function paintTidy(")]
        program = "const app = { tidy: true };\n" + code + """
function run(name, tidy, rows, cols) {
  app.tidy = tidy;
  const t = tidyPage(rows, cols);
  return { name: name, n: rows.length, cols: t.cols, groups: t.groups,
           reps: t.reps, same: t.same };
}
const titles = ["A", "A", "A", "B", "A", "A"];
const rows = titles.map((t, i) => ({
  ts: "2026-12-22T10:00:0" + i + "Z",
  pid: "4242",
  title: t,
  msg: "pid=4242 title=" + t
}));
const cols = ["ts", "pid", "title", "msg"];
const rowsExtra = rows.map((r, i) =>
  i === 3 ? Object.assign({}, r, { msg: "pid=4242 title=B fallo de disco" }) : r);
const rowsSame = rows.map((r) => Object.assign({}, r, { title: "A", msg: "pid=4242 title=A" }));
const rowsDiff = rows.map((r, i) => Object.assign({}, r, {
  pid: String(1000 + i), title: i % 2 ? "A" : "B", msg: "" }));
const results = [
  run("base", true, rows, cols),
  run("extra", true, rowsExtra, cols),
  run("off", false, rows, cols),
  run("small", true, rows.slice(0, 4), cols),
  run("same", true, rowsSame, cols),
  run("diff", true, rowsDiff, cols)
];
console.log(JSON.stringify(results));
"""
        proc = subprocess.run([node, "-"], input=program, encoding="utf-8",
                              capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, "node fallo: %s" % proc.stderr)
        try:
            datos = {r["name"]: r for r in json.loads(proc.stdout)}
        except ValueError as exc:
            self.fail("salida de node no es JSON: %s" % exc)
        self.assertEqual(set(datos), {"base", "extra", "off", "small", "same", "diff"})
        for r in datos.values():
            self.assertEqual(sum(g[1] for g in r["groups"]), r["n"],
                             "la suma de los grupos debe ser el numero de filas")
        base = datos["base"]
        self.assertEqual(base["cols"], ["ts", "title"])
        self.assertEqual(base["same"], [["pid", "4242"]])
        self.assertTrue(base["reps"])
        self.assertEqual(base["groups"], [[0, 3], [3, 1], [4, 2]])
        self.assertIn("msg", datos["extra"]["cols"],
                      "msg con informacion nueva debe conservarse")
        off = datos["off"]
        self.assertEqual(off["cols"], ["ts", "pid", "title", "msg"])
        self.assertEqual(off["groups"], [[i, 1] for i in range(6)])
        self.assertFalse(off["reps"])
        small = datos["small"]
        self.assertEqual(small["cols"], ["ts", "pid", "title", "msg"])
        self.assertEqual(small["groups"], [[i, 1] for i in range(4)])
        self.assertFalse(small["reps"])


if __name__ == "__main__":
    unittest.main()

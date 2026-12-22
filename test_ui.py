"""Contrato de la interfaz (UI 2.1): comprobaciones estaticas, sin navegador."""
import os
import re
import unittest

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


if __name__ == "__main__":
    unittest.main()

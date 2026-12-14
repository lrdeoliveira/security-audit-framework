import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import yaml

from audit_records import compare, validate_cvss

CLI = Path(__file__).resolve().with_name("audit_tool.py")
V3 = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
V4 = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"


def audit(*items):
    return dict(meta=dict(produto="Teste", data_inicio="2026-01-01"), achados=list(items),
                resumo=dict(total=len(items), alto=len(items), critico=0, medio=0, baixo=0, info=0))


def finding(number=1, **fields):
    return dict(dict(id=f"AUD-{number:03}", titulo="Teste", localizacao="app.py",
                     descricao="Descrição", remediacao="Revisar", status="confirmado",
                     pilar="analisar", severidade="alto", reteste="pendente", cvss=V4), **fields)


class TestRecords(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.folder = Path(temp.name)
        self.source = self.folder / "achados.yaml"

    def cli(self, *args, code=0):
        proc = subprocess.run([sys.executable, CLI, *args], cwd=self.folder, capture_output=True, text=True)
        self.assertNotIn("Traceback", proc.stderr)
        self.assertEqual(proc.returncode, code, proc.stderr + proc.stdout)
        return proc.stdout

    def test_scores(self):
        self.assertEqual(validate_cvss(V3 + " (9.8)"), "9.8")
        self.assertEqual(validate_cvss(V4 + " (9.3)"), "9.3")
        self.assertEqual(validate_cvss(V4 + "/E:X/U:Red"), "9.3")

    def test_malformed_vectors(self):
        for value in (None, V4 + " (9.2)", V4 + "/AV:N", V4 + "/AAA:N", V4 + "/E:Z",
                      V4.replace("AV:N/AC:L", "AC:L/AV:N"), V4[:-5], V3 + "/UI:N",
                      V3.replace("3.1", "3.0"), V3 + "/", "extra " + V3):
            with self.subTest(value=value), self.assertRaises(ValueError):
                validate_cvss(value)

    def test_bad_score_blocks_report(self):
        self.source.write_text(yaml.safe_dump(audit(finding(cvss=V4 + " (9.2)"))))
        self.cli("report", ".", code=1)
        self.assertFalse((self.folder / "relatorio-final.md").exists())

    def test_compare_reassigned_ids(self):
        old = audit(finding(), finding(2, titulo="Antigo"))
        new = audit(finding(2, status="corrigido"), finding(1, titulo="Novo"))
        self.source.write_text(yaml.safe_dump(old))
        (self.folder / "new.yaml").write_text(yaml.safe_dump(new))
        result = json.loads(self.cli("compare", ".", "new.yaml"))
        self.assertEqual(result["alterados"][0]["mudancas"]["status"], ["confirmado", "corrigido"])
        self.assertEqual(result["ausentes"][0]["titulo"], "Antigo")
        self.assertEqual(result["novos"][0]["titulo"], "Novo")

    def test_compare_rejects_ambiguity(self):
        with self.assertRaises(ValueError):
            compare(audit(finding(), finding(2)), audit())
        other = audit()
        other["meta"]["produto"] = "Outro"
        with self.assertRaises(ValueError):
            compare(other, audit())

    def test_exports(self):
        self.source.write_text(yaml.safe_dump(audit(finding(descricao="<script>teste</script>"))))
        for fmt in ("html", "pdf"):
            self.cli("report", ".", "--format", fmt)
        html = (self.folder / "relatorio-final.html").read_text()
        self.assertIn("&lt;script&gt;", html)
        self.assertNotIn("<script>", html)
        self.assertIn("AUD-001", html)
        pdf = (self.folder / "relatorio-final.pdf").read_bytes()
        self.assertTrue(pdf.startswith(b"%PDF-") and pdf.rstrip().endswith(b"%%EOF"))

    def test_inventory_detects_changes(self):
        folder = self.folder / "evidencias" / "AUD-001"
        folder.mkdir(parents=True)
        for name in ("a", "b"):
            (folder / name).write_bytes(b"original")
        self.cli("evidence", "create", ".")
        self.cli("evidence", "verify", ".")
        (folder / "a").write_bytes(b"alterado")
        (folder / "b").unlink()
        (folder / "c").touch()
        self.cli("evidence", "create", ".", code=1)
        result = json.loads(self.cli("evidence", "verify", ".", code=1))
        self.assertEqual(result, dict(adicionados=["AUD-001/c"], removidos=["AUD-001/b"],
                                      modificados=["AUD-001/a"]))

    def test_inventory_rejects_symlinks(self):
        folder = self.folder / "evidencias"
        folder.mkdir()
        (folder / "x").symlink_to(CLI)
        self.cli("evidence", "create", ".", code=1)
        self.assertFalse((self.folder / "evidencias.sha256.json").exists())

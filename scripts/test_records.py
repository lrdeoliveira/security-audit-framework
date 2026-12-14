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

    def test_corrupt_sources_never_replace_previous_audit(self):
        raw = self.folder / "raw-scans"
        raw.mkdir()
        original = yaml.safe_dump(audit(finding()))
        self.source.write_text(original)
        self.cli("ingest", ".", code=1)
        for name, text in (("semgrep", "{"), ("gitleaks", "{}"), ("checkov", "null"),
                           ("trufflehog", '{"DetectorName":"X"}\nbad'),
                           ("trivy", '{"Results":{}}'), ("osv", '{"results":[], "results":[]}')):
            with self.subTest(name=name):
                report = raw / (name + ".json")
                report.write_text(text)
                self.cli("ingest", ".", code=1)
                self.assertEqual(self.source.read_text(), original)
                report.unlink()

    def test_source_changes_require_reingest(self):
        raw = self.folder / "raw-scans"
        raw.mkdir()
        (self.folder / "evidencias").mkdir()
        source = raw / "gitleaks.json"
        source.write_text("[]")
        self.cli("ingest", ".")
        self.cli("report", ".")
        self.assertIn("parcial", (self.folder / "relatorio-final.md").read_text())
        source.write_text("[")
        self.cli("ingest", ".", code=1)
        self.cli("validate", ".", code=1)
        self.cli("report", ".", code=1)

    def test_metadata_only_import(self):
        raw = self.folder / "raw-scans"
        raw.mkdir()
        marker = "SENSITIVE_FIXTURE"
        package = dict(package=dict(name="exemplo", version="1"), vulnerabilities=[dict(id="OSV-1")])
        sources = {
            "osv": dict(results=[dict(source=dict(path="lock"), packages=[package])]),
            "gitleaks": [dict(RuleID="test", File="demo", Secret=marker)],
            "checkov": dict(results=dict(failed_checks=[])),
            "semgrep": dict(results=[]),
            "trivy": dict(Results=[dict(Target="demo", Secrets=[dict(RuleID="test", Match=marker)],
                                        Misconfigurations=[dict(ID="demo")])]),
        }
        for name, data in sources.items():
            (raw / (name + ".json")).write_text(json.dumps(data))
        (raw / "trufflehog.json").touch()
        self.cli("ingest", ".", "--min-severity", "info", "--include-vendor")
        self.cli("report", ".")
        data = yaml.safe_load(self.source.read_text())
        self.assertEqual(data["ingestao"]["estado"], "completa")
        self.assertEqual(data["resumo"]["total"], 4)
        self.assertTrue(all(item["cvss"] is None for item in data["achados"]))
        self.assertNotIn(marker, self.source.read_text())
        self.assertNotIn(marker, (self.folder / "relatorio-final.md").read_text())

    def test_duplicate_yaml_and_circular_links(self):
        for content in (yaml.safe_dump(audit()) + "achados: []\n",
                        "meta: {produto: A, produto: B}\n",
                        yaml.safe_dump(audit(finding(deriva_de="AUD-001"))),
                        yaml.safe_dump(audit(finding(deriva_de="AUD-002"), finding(2, deriva_de="AUD-001"))),
                        yaml.safe_dump(audit(finding(cvss=None)))):
            self.source.write_text(content)
            self.cli("validate", ".", code=1)

    def test_compare_by_stable_key(self):
        old = audit(finding(chave="estavel"))
        new = audit(finding(2, chave="estavel", titulo="Novo", localizacao="novo.py"))
        delta = compare(old, new)
        self.assertEqual(len(delta["alterados"]), 1)
        self.assertEqual(delta["novos"], [])
        self.assertIn("localizacao", delta["alterados"][0]["mudancas"])

    def test_protected_output_and_tampering(self):
        folder = self.folder / "evidencias"
        folder.mkdir()
        file = folder / "original.md"
        file.write_text("original")
        self.source.write_text(yaml.safe_dump(audit(finding(evidencias="evidencias/original.md"))))
        self.cli("report", ".", code=1)
        self.cli("evidence", "create", ".")
        self.cli("report", ".")
        for dest in ("evidencias.sha256.json", "evidencias/relatorio-final.md", "evidencias/original.md"):
            self.cli("report", ".", "-o", dest, code=1)
        self.cli("evidence", "verify", ".")
        file.write_text("alterado")
        for fmt in ("md", "html", "pdf"):
            self.cli("report", ".", "--format", fmt, code=1)

    def test_signed_manifest(self):
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from cryptography.hazmat.primitives.serialization import Encoding, PrivateFormat, PublicFormat, NoEncryption
        private = Ed25519PrivateKey.generate()
        (self.folder / "priv.pem").write_bytes(private.private_bytes(
            Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()))
        (self.folder / "pub.pem").write_bytes(private.public_key().public_bytes(
            Encoding.PEM, PublicFormat.SubjectPublicKeyInfo))
        directory = self.folder / "audit"
        (directory / "evidencias").mkdir(parents=True)
        (directory / "evidencias/sample").write_text("ok")
        (directory / "achados.yaml").write_text(yaml.safe_dump(audit()))
        self.cli("evidence", "create", "audit", "--private-key", "priv.pem")
        self.cli("report", "audit", code=1)
        self.cli("report", "audit", "--public-key", "pub.pem")
        manifest = directory / "evidencias.sha256.json"
        manifest.write_bytes(manifest.read_bytes() + b" ")
        self.cli("evidence", "verify", "audit", "--public-key", "pub.pem", code=1)
        self.cli("report", "audit", "--public-key", "pub.pem", code=1)

    def test_distinct_rules_same_display_name_and_stable_keys(self):
        raw = self.folder / "raw-scans"
        raw.mkdir()
        records = [dict(check_id=rule, path="demo.py", start={"line": 1}, extra=dict(severity="WARNING"))
                   for rule in ("alpha.test", "beta.test")]
        for batch in (records, records[::-1]):
            (raw / "semgrep.json").write_text(json.dumps({"results": batch}))
            self.cli("ingest", ".")
            items = yaml.safe_load(self.source.read_text())["achados"]
            self.assertEqual(len(items), 2)
            self.assertEqual(len({i["chave"] for i in items}), 2)
            self.assertIn("alpha.test", items[0]["descricao"])
            self.assertEqual(items[0]["id"], "AUD-001")

    def test_recurrence_and_severity_history(self):
        raw = self.folder / "raw-scans"
        raw.mkdir()
        path = raw / "semgrep.json"
        entry = dict(check_id="demo", path="app", extra=dict(severity="WARNING"))
        path.write_text(json.dumps(dict(results=[entry])))
        self.cli("ingest", ".")
        data = yaml.safe_load(self.source.read_text())
        item = data["achados"][0]
        key = item["chave"]
        item.update(status="corrigido", reteste="aprovado", cvss=V4, remediacao="Plano revisado")
        self.source.write_text(yaml.safe_dump(data))
        self.cli("ingest", ".")
        self.assertEqual(yaml.safe_load(self.source.read_text())["achados"][0]["status"], "corrigido")
        entry["extra"]["severity"] = "ERROR"
        path.write_text(json.dumps(dict(results=[entry])))
        self.cli("ingest", ".")
        self.cli("ingest", ".")
        data = yaml.safe_load(self.source.read_text())
        self.assertEqual(data["resumo"]["alto"], 1)
        item = data["achados"][0]
        self.assertEqual(item["chave"], key)
        self.assertEqual(item["remediacao"], "Plano revisado")
        self.assertEqual(item["reteste"], "pendente")
        self.assertEqual(item["status"], "rascunho")
        self.assertIsNone(item["cvss"])
        self.assertEqual(len(item["historico"]), 1)
        self.assertEqual(item["historico"][0]["cvss"], V4)
        self.assertEqual(item["historico"][0]["severidade"], "medio")
        entry["extra"]["severity"] = "WARNING"
        path.write_text(json.dumps(dict(results=[entry])))
        self.cli("ingest", ".")
        item = yaml.safe_load(self.source.read_text())["achados"][0]
        self.assertEqual(item["historico"][-1]["motivo"], "mudanca_de_severidade")

    def test_renamed_file_checks_sources_everywhere(self):
        raw = self.folder / "raw-scans"
        raw.mkdir()
        path = raw / "gitleaks.json"
        path.write_text("[]")
        self.cli("ingest", ".")
        self.source.rename(self.folder / "outro.yaml")
        self.cli("validate", "outro.yaml")
        path.write_text("{")
        for command in ("validate", "stats", "report"):
            self.cli(command, "outro.yaml", code=1)
        self.cli("compare", "outro.yaml", "outro.yaml", code=1)

    def test_comparison_preserves_changed_text(self):
        new = finding(descricao="Nova descrição", impacto="Novo impacto", remediacao="Novo plano")
        result = compare(audit(finding()), audit(new))
        self.assertEqual(set(result["alterados"][0]["mudancas"]), {"descricao", "impacto", "remediacao"})
        self.assertFalse(result["inalterados"])

    def test_dates_are_iso_calendar_dates_in_order(self):
        for fields in ({"data_inicio": "2026-02-29"}, {"data_fim": "2025-12-31"},
                       {"data_inicio": "20260101"}, {"data_inicio": "31/02/2026"}):
            data = audit()
            data["meta"].update(fields)
            self.source.write_text(yaml.safe_dump(data))
            self.cli("validate", ".", code=1)
        self.source.write_text(yaml.safe_dump(audit(finding(data_descoberta="2024-02-29",
                                                           data_correcao="2024-02-28"))))
        self.cli("validate", ".", code=1)
        data = audit()
        data["meta"]["data_inicio"] = "2024-02-29"
        self.source.write_text(yaml.safe_dump(data))
        self.cli("validate", ".")

    def test_contiguous_ids_independent_of_sort_order(self):
        for numbers in ((0,), (7,), (1, 3), (1, 1), (2, 1)):
            self.source.write_text(yaml.safe_dump(audit(*(finding(n) for n in numbers))))
            self.cli("validate", ".", code=0 if numbers == (2, 1) else 1)

    def test_rendered_content_equivalence(self):
        from html.parser import HTMLParser
        from markdown_it import MarkdownIt
        from pypdf import PdfReader

        class Text(HTMLParser):
            def __init__(self, markup):
                super().__init__()
                self.parts = []
                self.feed(markup)

            def handle_data(self, value):
                self.parts.append(value)

            def content(self):
                return " ".join(" ".join(self.parts).split())

        fields = dict(titulo="Exemplo | relatório", localizacao="a_b.py:12", impacto="Risco & custo",
                      descricao="Ação *literal* e <valor>", remediacao="A | B", poc="um\n```\nfim")
        data = audit(finding(**fields))
        meta = dict(escopo="Portal | Aplicativo\nServiço", produto="A | B", auditor="João | Luís")
        data["meta"].update(meta)
        self.source.write_text(yaml.safe_dump(data))
        for fmt in ("md", "html", "pdf"):
            self.cli("report", ".", "--format", fmt)
        md = (self.folder / "relatorio-final.md").read_text()
        html = (self.folder / "relatorio-final.html").read_text().split("<main>")[1]
        pdf = PdfReader(self.folder / "relatorio-final.pdf")
        contents = {
            "md": Text(MarkdownIt().enable("table").render(md)).content(),
            "html": Text(html).content(),
            "pdf": " ".join(" ".join(page.extract_text() for page in pdf.pages).split()),
        }
        for fmt, text in contents.items():
            for value in [*meta.values(), *fields.values()]:
                with self.subTest(fmt=fmt, value=value):
                    self.assertIn(" ".join(value.split()), text)

    def test_legacy_import_and_explicit_new_round(self):
        raw = self.folder / "raw-scans"
        raw.mkdir()
        (raw / "gitleaks.json").write_text('[{"File":"demo","RuleID":"test"}]')
        self.cli("ingest", ".")
        old = yaml.safe_load(self.source.read_text())
        for field in ("chave", "origem_id", "severidade_origem"):
            old["achados"][0].pop(field)
        old["achados"][0].update(status="corrigido", cvss=V4, reteste="aprovado")
        self.source.write_text(yaml.safe_dump(old))
        self.cli("ingest", ".", "--nova-rodada", "--dry-run")
        self.assertEqual(yaml.safe_load(self.source.read_text()), old)
        self.cli("ingest", ".", "--nova-rodada")
        new = yaml.safe_load(self.source.read_text())
        self.assertEqual(len(new["achados"]), 1)
        self.assertEqual(new["achados"][0]["status"], "rascunho")
        self.assertEqual(len(compare(old, new)["alterados"]), 1)

    def test_failed_retest_blocks_closure(self):
        self.source.write_text(yaml.safe_dump(audit(finding(status="corrigido", reteste="reprovado"))))
        self.assertIn("reteste", self.cli("validate", ".", code=1))
        self.cli("report", ".", code=1)
        self.assertFalse((self.folder / "relatorio-final.md").exists())

    def test_column_identity_and_migration(self):
        raw = self.folder / "raw-scans"
        raw.mkdir()
        path = raw / "semgrep.json"
        rule = dict(check_id="demo", path="demo.py", start={"line": 2}, extra={"severity": "WARNING"})
        path.write_text(json.dumps(dict(results=[rule])))
        self.cli("ingest", ".")
        for order in ((30, 1), (1, 30)):
            rows = [dict(rule, start={"line": 2, "col": c}) for c in order]
            path.write_text(json.dumps(dict(results=rows)))
            self.cli("ingest", ".")
            items = yaml.safe_load(self.source.read_text())["achados"]
            self.assertEqual([(i["id"], i["coluna"]) for i in items], [("AUD-001", 1), ("AUD-002", 30)])
            self.assertEqual(len({i["origem_id"] for i in items}), 2)
        self.cli("report", ".")
        report = (self.folder / "relatorio-final.md").read_text()
        self.assertIn("demo.py:2:30", report)
        self.assertIn("demo.py:2:1", report)

    def test_reimport_preserves_review_and_latest_message(self):
        raw = self.folder / "raw-scans"
        raw.mkdir()
        path = raw / "semgrep.json"
        rule = dict(check_id="demo", path="demo.py", extra=dict(message="Anterior", severity="WARNING"))
        path.write_text(json.dumps(dict(results=[rule])))
        self.cli("ingest", ".")
        data = yaml.safe_load(self.source.read_text())
        data["achados"][0]["descricao"] = "Revisão manual"
        self.source.write_text(yaml.safe_dump(data))
        rule["extra"].update(message="Mensagem atualizada", severity="ERROR")
        path.write_text(json.dumps(dict(results=[rule])))
        self.cli("ingest", ".")
        item = yaml.safe_load(self.source.read_text())["achados"][0]
        self.assertEqual(item["descricao"], "Revisão manual")
        self.assertIn("Mensagem atualizada", item["descricao_origem"])
        self.cli("report", ".")
        report = (self.folder / "relatorio-final.md").read_text()
        self.assertIn("Revisão manual", report)
        self.assertIn("Mensagem atualizada", report)
        item["descricao"] = item["descricao_origem"]
        updated = yaml.safe_load(self.source.read_text())
        updated["achados"] = [item]
        self.source.write_text(yaml.safe_dump(updated))
        rule["extra"]["message"] = "Nova versão"
        path.write_text(json.dumps(dict(results=[rule])))
        self.cli("ingest", ".")
        self.assertIn("Nova versão", yaml.safe_load(self.source.read_text())["achados"][0]["descricao"])

    def test_unicode_pdf_or_clear_error_without_data_loss(self):
        from pypdf import PdfReader
        from unittest.mock import patch
        import os

        data = audit()
        data["meta"]["escopo"] = "Portal | São Paulo | 東京"
        self.source.write_text(yaml.safe_dump(data))
        pdf = self.folder / "relatorio-final.pdf"
        pdf.write_bytes(b"anterior")
        with patch.dict(os.environ, {"AUDIT_PDF_FONT": "inexistente.ttf"}):
            result = subprocess.run([sys.executable, CLI, "report", ".", "--format", "pdf"],
                                    cwd=self.folder, text=True, capture_output=True)
        self.assertEqual(result.returncode, 1)
        self.assertIn("U+6771", result.stderr)
        self.assertIn("AUDIT_PDF_FONT", result.stderr)
        self.assertEqual(pdf.read_bytes(), b"anterior")
        font = Path(os.environ.get("AUDIT_PDF_FONT", "/System/Library/Fonts/STHeiti Light.ttc"))
        if font.is_file():
            self.cli("report", ".", "--format", "pdf")
            self.assertIn(data["meta"]["escopo"], PdfReader(pdf).pages[0].extract_text())

    def test_product_must_be_nonempty_text(self):
        from datetime import date
        for product in (date(2026, 1, 1), "   ", 123, ["app"]):
            data = audit()
            data["meta"]["produto"] = product
            self.source.write_text(yaml.safe_dump(data))
            self.assertIn("produto", self.cli("validate", ".", code=1))
            self.cli("compare", ".", ".", code=1)
        data["meta"]["produto"] = "2026-01-01"
        self.source.write_text(yaml.safe_dump(data))
        self.assertEqual(json.loads(self.cli("compare", ".", "."))["produto"], "2026-01-01")

    def test_history_requires_valid_events(self):
        event = dict(data="2026-01-01", motivo="reincidencia", status="corrigido", reteste="aprovado",
                     severidade="alto", severidade_origem="alto", nova_severidade="medio", cvss=V4)
        for invalid in (42, {}, dict(event, data="2026-02-30"), dict(event, motivo="outro"),
                        dict(event, severidade=[]), dict(event, nova_severidade="errada"),
                        dict(event, status="invalido"), dict(event, cvss="sem vetor")):
            self.source.write_text(yaml.safe_dump(audit(finding(historico=[invalid]))))
            self.assertIn("historico[0]", self.cli("validate", ".", code=1))
        self.source.write_text(yaml.safe_dump(audit(finding(historico=[event]))))
        self.cli("validate", ".")

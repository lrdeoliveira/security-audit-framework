#!/usr/bin/env python3
"""
test_audit_tool.py — Suíte de testes unitários e de integração para audit_tool.py
"""

import json
import subprocess
from unittest.mock import patch
import shutil
import tempfile
import unittest
from pathlib import Path

import yaml

import sys
sys.path.insert(0, str(Path(__file__).resolve().parent))

from audit_tool import (
    Finding,
    write_atomic,
    generate_markdown_report,
    ingest_raw_scans,
    map_checkov_to_finding,
    map_gitleaks_to_finding,
    map_semgrep_to_finding,
    map_trivy_vuln_to_finding,
    map_trufflehog_to_finding,
    validate_audit_file,
)


class TestAuditTool(unittest.TestCase):

    def setUp(self):
        self.test_dir = Path(tempfile.mkdtemp(prefix="test_audit_"))

    def tearDown(self):
        shutil.rmtree(self.test_dir, ignore_errors=True)

    def cli(self, command, *args):
        return subprocess.run(
            [sys.executable, str(Path(__file__).resolve().with_name("audit_tool.py")), command, self.test_dir, *args],
            capture_output=True, text=True, cwd=self.test_dir,
        )

    def test_template_starts_empty_and_valid(self):
        template = Path(__file__).resolve().parents[1] / "templates/registro-de-achado.yaml"
        errors, data = validate_audit_file(template)
        self.assertEqual(errors, [])
        self.assertEqual(data["achados"], [])

    def test_invalid_input_preserves_report(self):
        report = self.test_dir / "relatorio-final.md"
        report.write_text("anterior")
        source = self.test_dir / "achados.yaml"
        for content in (None, "[", "achados: [42]", "meta: {}"):
            with self.subTest(content=content):
                if content is not None:
                    source.write_text(content)
                result = self.cli("report")
                self.assertEqual(result.returncode, 1)
                self.assertNotIn("Traceback", result.stderr)
                self.assertEqual(report.read_text(), "anterior")

    def test_atomic_write_failure_preserves_original(self):
        path = self.test_dir / "anterior.md"
        path.write_text("original")
        with patch.object(Path, "replace", side_effect=OSError), self.assertRaises(OSError):
            write_atomic(path, "novo")
        self.assertEqual(path.read_text(), "original")
        self.assertEqual(list(self.test_dir.iterdir()), [path])

    def test_ingest_requires_input_directory(self):
        self.assertEqual(self.cli("ingest").returncode, 1)
        self.assertFalse((self.test_dir / "achados.yaml").exists())

    def test_ingest_preserves_extensions_and_recalculates_summary(self):
        (self.test_dir / "raw-scans").mkdir()
        source = self.test_dir / "achados.yaml"
        source.write_text("meta: {produto: Demo, data_inicio: 2026-01-01}\nachados: []\nextra: abc")
        result = self.cli("ingest")
        self.assertEqual(result.returncode, 0, result.stderr)
        errors, data = validate_audit_file(source)
        self.assertEqual(errors, [])
        self.assertEqual(data["extra"], "abc")

    def test_invalid_yaml_blocks_ingest_and_stats(self):
        (self.test_dir / "raw-scans").mkdir()
        source = self.test_dir / "achados.yaml"
        source.write_text("achados: [")
        for command in ("ingest", "stats"):
            result = self.cli(command)
            self.assertEqual(result.returncode, 1)
            self.assertNotIn("Traceback", result.stderr)
            self.assertEqual(source.read_text(), "achados: [")

    def test_report_protects_source_and_accepts_valid_data(self):
        source = self.test_dir / "achados.yaml"
        template = Path(__file__).resolve().parents[1] / "templates/registro-de-achado.yaml"
        source.write_bytes(template.read_bytes())
        self.assertEqual(self.cli("report", "-o", source).returncode, 1)
        self.assertEqual(source.read_bytes(), template.read_bytes())
        self.assertEqual(self.cli("report").returncode, 0)
        self.assertIn("Resumo Executivo", (self.test_dir / "relatorio-final.md").read_text())

    def test_summary_requires_all_integer_counts(self):
        source = self.test_dir / "achados.yaml"
        template = Path(__file__).resolve().parents[1] / "templates/registro-de-achado.yaml"
        data = yaml.safe_load(template.read_text())
        del data["resumo"]["alto"]
        data["resumo"]["total"] = False
        del data["achados"]
        source.write_text(yaml.safe_dump(data))
        self.assertIn("achados", [e.field for e in validate_audit_file(source)[0]])
        data["achados"] = []
        source.write_text(yaml.safe_dump(data))
        self.assertEqual({e.field for e in validate_audit_file(source)[0]}, {"alto", "total"})

    def test_roadmap_only_lists_open_findings(self):
        for status in ("corrigido", "falso_positivo", "confirmado", "rascunho"):
            with self.subTest(status=status):
                item = dict(id="AUD-001", severidade="alto", status=status, impacto=None, poc=None)
                report = generate_markdown_report({"achados": [item]})
                detail, roadmap = report.split("## Roadmap")
                self.assertIn("AUD-001", detail)
                self.assertEqual("AUD-001" in roadmap, status in ("confirmado", "rascunho"))

    def test_map_semgrep(self):
        raw = {
            "check_id": "python.flask.security.audit.render-template-string.render-template-string",
            "path": "app.py",
            "start": {"line": 42},
            "extra": {
                "severity": "ERROR",
                "message": "Template injection detected",
                "metadata": {
                    "cwe": ["CWE-1336: Improper Neutralization of Special Elements used in a Template Engine"],
                    "owasp": ["A03:2021 - Injection"],
                },
            },
        }
        f = map_semgrep_to_finding(raw, next_id=1)
        self.assertEqual(f.id, "AUD-001")
        self.assertEqual(f.severidade, "alto")
        self.assertEqual(f.cwe, "CWE-1336")
        self.assertEqual(f.owasp, "A03:2021 - Injection")
        self.assertEqual(f.localizacao, "app.py:42")
        self.assertEqual(f.prompt_origem, "02-analisar/revisao-de-injection-e-execucao-arbitraria.md")

    def test_map_gitleaks(self):
        raw = {
            "RuleID": "aws-access-token",
            "File": ".env.sample",
            "StartLine": 10,
            "Commit": "abc123456789",
            "Secret": "AKIAIOSFODNN7EXAMPLE",
        }
        f = map_gitleaks_to_finding(raw, next_id=2)
        self.assertEqual(f.id, "AUD-002")
        self.assertEqual(f.severidade, "alto")
        self.assertEqual(f.cwe, "CWE-798")
        self.assertIn("commit abc12345", f.localizacao)

    def test_map_trufflehog_verified(self):
        raw = {
            "DetectorName": "Slack",
            "Verified": True,
            "SourceMetadata": {
                "Data": {
                    "Filesystem": {"file": "config/slack.py", "line": 15}
                }
            },
        }
        f = map_trufflehog_to_finding(raw, next_id=3)
        self.assertEqual(f.id, "AUD-003")
        self.assertEqual(f.severidade, "critico")
        self.assertIn("VERIFICADO", f.titulo)

    def test_map_trivy(self):
        vuln = {
            "VulnerabilityID": "CVE-2026-12345",
            "PkgName": "urllib3",
            "InstalledVersion": "1.26.5",
            "FixedVersion": "1.26.18",
            "Severity": "HIGH",
            "Description": "Header injection vulnerability",
            "CweIDs": ["CWE-113"],
        }
        f = map_trivy_vuln_to_finding(vuln, "requirements.txt", next_id=4)
        self.assertEqual(f.id, "AUD-004")
        self.assertEqual(f.severidade, "alto")
        self.assertEqual(f.cwe, "CWE-113")
        self.assertIn("urllib3@1.26.5", f.localizacao)

    def test_map_checkov(self):
        check = {
            "check_id": "CKV_DOCKER_2",
            "check_name": "Ensure that HEALTHCHECK instructions have been added to container images",
            "file_path": "Dockerfile",
            "file_line_range": [1, 20],
            "guideline": "https://docs.bridgecrew.io/docs/ensure-that-healthcheck-instructions-have-been-added-to-container-images",
        }
        f = map_checkov_to_finding(check, next_id=5)
        self.assertEqual(f.id, "AUD-005")
        self.assertEqual(f.severidade, "medio")
        self.assertEqual(f.cwe, "CWE-16")

    def test_ingest_and_validation_cycle(self):
        raw_dir = self.test_dir / "raw-scans"
        raw_dir.mkdir(parents=True)

        # Criar fixture de semgrep
        semgrep_sample = {
            "results": [
                {
                    "check_id": "python.jwt.hardcoded-jwt-secret",
                    "path": "auth.py",
                    "start": {"line": 12},
                    "extra": {
                        "severity": "ERROR",
                        "message": "Hardcoded JWT secret",
                        "metadata": {"cwe": ["CWE-798"], "owasp": ["A02:2021"]},
                    },
                }
            ]
        }
        with open(raw_dir / "semgrep.json", "w", encoding="utf-8") as f:
            json.dump(semgrep_sample, f)

        findings = ingest_raw_scans(self.test_dir, min_severity="medio")
        self.assertEqual(len(findings), 1)

        # Salvar achados.yaml
        achados_file = self.test_dir / "achados.yaml"
        payload = {
            "meta": {
                "produto": "SistemaTeste",
                "data_inicio": "2026-10-02",
                "auditor": "Tester",
                "escopo": "Teste",
            },
            "resumo": {
                "total": 1,
                "critico": 0,
                "alto": 1,
                "medio": 0,
                "baixo": 0,
                "info": 0,
            },
            "achados": [findings[0].to_dict()],
        }
        with open(achados_file, "w", encoding="utf-8") as f:
            yaml.dump(payload, f)

        errors, data = validate_audit_file(achados_file)
        fatal = [e for e in errors if not e.is_warning]
        self.assertEqual(len(fatal), 0, f"Erros inesperados: {fatal}")

        # Gerar relatório
        report_md = generate_markdown_report(data)
        self.assertIn("# Relatório de Auditoria de Segurança — SistemaTeste", report_md)
        self.assertIn("AUD-001", report_md)
        self.assertIn("auth.py:12", report_md)

    def test_validation_detects_errors(self):
        achados_file = self.test_dir / "invalid.yaml"
        invalid_payload = {
            "meta": {"produto": "App"},  # falta data_inicio
            "resumo": {"total": 5, "critico": 0, "alto": 0, "medio": 0, "baixo": 0, "info": 0},  # contagem errada
            "achados": [
                {
                    "id": "INVALID-ID",
                    "titulo": "Titulo",
                    "severidade": "super_grave",  # severidade inválida
                    "pilar": "analisar",
                    "status": "ativo",  # status inválido
                    "reteste": "talvez",  # reteste inválido
                    "deriva_de": "AUD-999",  # id inexistente
                }
            ],
        }
        with open(achados_file, "w", encoding="utf-8") as f:
            yaml.dump(invalid_payload, f)

        errors, _ = validate_audit_file(achados_file)
        err_fields = [e.field for e in errors]
        self.assertIn("data_inicio", err_fields)
        self.assertIn("id", err_fields)
        self.assertIn("severidade", err_fields)
        self.assertIn("status", err_fields)
        self.assertIn("reteste", err_fields)
        self.assertIn("deriva_de", err_fields)
        self.assertIn("total", err_fields)


if __name__ == "__main__":
    unittest.main()

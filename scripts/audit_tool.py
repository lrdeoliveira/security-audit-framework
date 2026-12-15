#!/usr/bin/env python3
"""
audit_tool.py — Ferramenta unificada de automação do Security Audit Framework
v1.5.4 — Ingestão automática, validação de schema, geração de laudo e seleção de prompts.

Comandos:
  ingest    Ingere saídas brutas de scanners (semgrep, trivy, gitleaks, trufflehog, checkov, osv)
            e gera rascunhos estruturados em achados.yaml.
  validate  Valida o arquivo achados.yaml contra o schema do framework (regras, enums, CVSS, coerência).
  report    Compila achados.yaml no relatório final relatorio-final.md com métricas, matriz e cards.
  select    Filtra e retorna prompts recomendados para o stack/contexto do alvo (economiza tokens).
  stats     Exibe um resumo tabular rápido dos achados no terminal.
"""

from __future__ import annotations

if __package__:
    from . import audit_history
    from . import audit_integrity as integrity
    from .audit_records import compare, evidence, validate_cvss
    from .audit_exports import render_html, render_pdf
else:
    import audit_history
    import audit_integrity as integrity
    from audit_records import compare, evidence, validate_cvss
    from audit_exports import render_html, render_pdf

import argparse
import json
import os
import re
import sys
import tempfile
from dataclasses import dataclass, field
from datetime import date
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

try:
    import yaml
except ImportError:
    print("ERRO: PyYAML não está instalado. Instale com: pip install pyyaml", file=sys.stderr)
    sys.exit(1)


# ==============================================================================
# Constantes e Vocabulário Controlado (AUDITORIA.md v1.5.4)
# ==============================================================================

VALID_SEVERITIES = {"critico", "alto", "medio", "baixo", "info"}
VALID_STATUS = {"rascunho", "confirmado", "falso_positivo", "corrigido"}
VALID_PILARES = {"descobrir", "analisar", "validar", "entregar"}
VALID_SUBPILARES = {"dast", "red-team", "ia", None}
VALID_RETESTE = {"pendente", "aprovado", "reprovado"}

SEVERITY_ORDER = {
    "critico": 0,
    "alto": 1,
    "medio": 2,
    "baixo": 3,
    "info": 4,
}

FRAMEWORK_VERSION = "1.5.5"


# ==============================================================================
# Utilitários de Formatação de Terminal (ANSI)
# ==============================================================================

class Colors:
    RED = "\033[91m"
    GREEN = "\033[92m"
    YELLOW = "\033[93m"
    BLUE = "\033[94m"
    MAGENTA = "\033[95m"
    CYAN = "\033[96m"
    BOLD = "\033[1m"
    RESET = "\033[0m"


def colorize(text: str, color: str) -> str:
    if sys.stdout.isatty():
        return f"{color}{text}{Colors.RESET}"
    return text


def severity_color(sev: str) -> str:
    m = {
        "critico": Colors.RED + Colors.BOLD,
        "alto": Colors.RED,
        "medio": Colors.YELLOW,
        "baixo": Colors.BLUE,
        "info": Colors.CYAN,
    }
    return m.get(sev.lower(), "")


# ==============================================================================
# Modelos de Dados
# ==============================================================================

@dataclass
class Finding:
    id: str
    titulo: str
    severidade: str
    cvss: Optional[str]
    owasp: str
    cwe: str
    pilar: str
    subpilar: Optional[str] = None
    status: str = "rascunho"
    prompt_origem: str = ""
    deriva_de: Optional[str] = None
    localizacao: str = ""
    descricao: str = ""
    poc: str = ""
    impacto: str = ""
    remediacao: str = ""
    referencias: List[str] = field(default_factory=list)
    evidencias: str = ""
    data_descoberta: str = field(default_factory=lambda: date.today().isoformat())
    data_correcao: Optional[str] = None
    reteste: str = "pendente"
    conformidade: Dict[str, Optional[str]] = field(default_factory=dict)

    origem_id: str = ""
    coluna: Optional[int] = None

    def to_dict(self) -> Dict[str, Any]:
        d = {
            "id": self.id,
            "titulo": self.titulo,
            "severidade": self.severidade,
            "cvss": self.cvss,
            "owasp": self.owasp,
            "cwe": self.cwe,
            "pilar": self.pilar,
            "subpilar": self.subpilar,
            "status": self.status,
            "prompt_origem": self.prompt_origem,
            "deriva_de": self.deriva_de,
            "conformidade": self.conformidade or {
                "lgpd": None,
                "gdpr": None,
                "soc2": None,
                "iso27001": None,
                "asvs": None,
                "pci_dss": None,
                "nist_csf": None,
                "cis": None,
            },
            "localizacao": self.localizacao,
            "descricao": self.descricao.strip(),
            "poc": self.poc.strip(),
            "impacto": self.impacto.strip(),
            "remediacao": self.remediacao.strip(),
            "referencias": self.referencias,
            "evidencias": self.evidencias,
            "data_descoberta": self.data_descoberta,
            "data_correcao": self.data_correcao,
            "reteste": self.reteste,
        }
        if self.coluna is not None:
            d["coluna"] = self.coluna
        if self.origem_id:
            d["titulo_origem"] = self.titulo
            d["descricao_origem"] = d["descricao"]
            d.update(chave=self.origem_id, origem_id=self.origem_id, severidade_origem=self.severidade)
        return d


# ==============================================================================
# Parsers de Scanners (Ingestão Automatizada)
# ==============================================================================

def map_semgrep_to_finding(result: Dict[str, Any], next_id: int) -> Finding:
    check_id = result.get("check_id", "semgrep.finding")
    path = result.get("path", "")
    line = result.get("start", {}).get("line", 1)
    column = result.get("start", {}).get("col")
    if column is not None and (type(column) is not int or column < 1):
        raise ValueError("Coluna inválida")
    extra = result.get("extra", {})
    msg = extra.get("message", "").strip()
    semgrep_sev = extra.get("severity", "WARNING").upper()
    metadata = extra.get("metadata", {})

    # Mapear severidade
    if semgrep_sev == "ERROR":
        sev = "alto"
    elif semgrep_sev == "WARNING":
        sev = "medio"
    else:
        sev = "baixo"

    # Mapear CWE e OWASP
    cwe_raw = metadata.get("cwe", [])
    if isinstance(cwe_raw, list) and cwe_raw:
        cwe_str = cwe_raw[0]
        cwe_match = re.search(r"CWE-\d+", cwe_str)
        cwe = cwe_match.group(0) if cwe_match else "CWE-20"
    elif isinstance(cwe_raw, str):
        cwe_match = re.search(r"CWE-\d+", cwe_raw)
        cwe = cwe_match.group(0) if cwe_match else "CWE-20"
    else:
        cwe = "CWE-20"

    owasp_raw = metadata.get("owasp", [])
    if isinstance(owasp_raw, list) and owasp_raw:
        owasp = owasp_raw[0]
    elif isinstance(owasp_raw, str):
        owasp = owasp_raw
    else:
        owasp = "A05:2021 - Security Misconfiguration"

    # Prompts de origem aproximados
    prompt_origem = "02-analisar/revisao-de-injection-e-execucao-arbitraria.md"
    cid_lower = check_id.lower()
    if any(k in cid_lower for k in ["secret", "key", "token", "password"]):
        prompt_origem = "02-analisar/analise-de-segredos-e-configuracao-insegura.md"
    elif any(k in cid_lower for k in ["auth", "jwt", "session", "permission", "rbac"]):
        prompt_origem = "02-analisar/revisao-de-autenticacao-e-controle-de-acesso.md"
    elif any(k in cid_lower for k in ["xss", "dangerously", "innerhtml"]):
        prompt_origem = "02-analisar/revisao-de-xss-e-seguranca-client-side.md"
    elif any(k in cid_lower for k in ["ssrf", "traversal", "urllib", "requests"]):
        prompt_origem = "02-analisar/path-traversal-ssrf-e-validacao-de-entrada.md"
    elif any(k in cid_lower for k in ["cors", "csrf", "header"]):
        prompt_origem = "02-analisar/revisao-de-cors-csrf-e-headers-de-seguranca.md"
    elif any(k in cid_lower for k in ["crypto", "des", "md5", "sha1", "cipher", "tls"]):
        prompt_origem = "02-analisar/analise-de-criptografia-e-protecao-de-dados.md"

    title = f"[Semgrep] {check_id.split('.')[-1].replace('-', ' ').title()}"
    loc = f"{path}:{line}"

    refs = []
    if "references" in metadata and isinstance(metadata["references"], list):
        refs = metadata["references"][:3]

    return Finding(
        id=f"AUD-{next_id:03d}",
        titulo=title,
        coluna=column,
        severidade=sev,
        cvss=None,
        owasp=owasp,
        cwe=cwe,
        pilar="analisar",
        subpilar=None,
        status="rascunho",
        prompt_origem=prompt_origem,
        localizacao=loc,
        descricao=f"Regra Semgrep `{check_id}`:\n{msg}",
        poc=f"# Reprodução estática:\nsemgrep scan --config auto --severity {semgrep_sev} {path}",
        impacto=f"Violação de segurança detectada pela regra {check_id}.",
        remediacao=f"Revisar o trecho em {loc} e implementar as práticas recomendadas pelo CWE {cwe}.",
        referencias=refs,
    )


def map_gitleaks_to_finding(result: Dict[str, Any], next_id: int) -> Finding:
    rule = result.get("RuleID", "Secret")
    file_path = result.get("File", "")
    line = result.get("StartLine", 1)
    commit = result.get("Commit", "")[:8]

    return Finding(
        id=f"AUD-{next_id:03d}",
        titulo=f"[Gitleaks] Possível segredo exposto no histórico: {rule}",
        severidade="alto",
        cvss=None,
        owasp="A02:2021 - Security Misconfiguration",
        cwe="CWE-798",
        pilar="analisar",
        subpilar=None,
        status="rascunho",
        prompt_origem="02-analisar/analise-de-segredos-e-configuracao-insegura.md",
        localizacao=f"{file_path}:{line} (commit {commit})",
        descricao=f"Gitleaks detectou correspondência com a regra `{rule}` no commit `{commit}`.",
        poc=f"git show {commit}:{file_path}",
        impacto="Exposição de credenciais ou chaves secretas pode permitir acesso indevido a serviços e infraestrutura.",
        remediacao="1. Revogar e rotacionar o segredo imediatamente.\n2. Remover o segredo do histórico git com bfg-repo-cleaner ou git-filter-repo.\n3. Configurar pré-commit hooks com gitleaks.",
        referencias=["https://cwe.mitre.org/data/definitions/798.html"],
    )


def map_trufflehog_to_finding(result: Dict[str, Any], next_id: int) -> Finding:
    detector = result.get("DetectorName", "Secret")
    verified = result.get("Verified", False)
    if not isinstance(verified, bool):
        raise ValueError("Estado de verificação inválido.")
    src_meta = result.get("SourceMetadata", {}).get("Data", {}).get("Filesystem", {})
    file_path = src_meta.get("file", "desconhecido")
    line = src_meta.get("line", 1)

    sev = "critico" if verified else "alto"
    title_suffix = "VERIFICADO E ATIVO" if verified else "detectado no filesystem"

    return Finding(
        id=f"AUD-{next_id:03d}",
        titulo=f"[TruffleHog] Segredo {detector} {title_suffix}",
        severidade=sev,
        cvss=None,
        owasp="A02:2021 - Security Misconfiguration",
        cwe="CWE-798",
        pilar="analisar",
        subpilar=None,
        status="rascunho",
        prompt_origem="02-analisar/analise-de-segredos-e-configuracao-insegura.md",
        localizacao=f"{file_path}:{line}",
        descricao=f"TruffleHog detectou credencial do tipo `{detector}`.\nVerificado pelo provedor: **{verified}**.",
        poc=f"trufflehog filesystem --only-verified {file_path}",
        impacto="Comprometimento de credencial com acesso direto aos serviços associados.",
        remediacao="Revogar e rotacionar a chave no provedor imediatamente e mover para cofre de segredos (1Password, Vault, AWS Secrets Manager).",
        referencias=["https://cwe.mitre.org/data/definitions/798.html"],
    )


def map_trivy_vuln_to_finding(vuln: Dict[str, Any], target: str, next_id: int) -> Finding:
    vuln_id = vuln.get("VulnerabilityID", "VULN")
    pkg = vuln.get("PkgName", "unknown")
    installed = vuln.get("InstalledVersion", "")
    fixed = vuln.get("FixedVersion", "N/A")
    raw_sev = vuln.get("Severity", "MEDIUM").upper()
    title = vuln.get("Title") or f"Vulnerabilidade em dependência: {pkg}"
    desc = vuln.get("Description", "")
    cwe_list = vuln.get("CweIDs", [])
    cwe = cwe_list[0] if cwe_list else "CWE-1395"

    sev_map = {
        "CRITICAL": "critico",
        "HIGH": "alto",
        "MEDIUM": "medio",
        "LOW": "baixo",
    }
    sev = sev_map.get(raw_sev, "medio")


    return Finding(
        id=f"AUD-{next_id:03d}",
        titulo=f"[Trivy/SCA] {vuln_id} em {pkg} {installed}",
        severidade=sev,
        cvss=None,
        owasp="A06:2021 - Vulnerable and Outdated Components",
        cwe=cwe,
        pilar="descobrir",
        subpilar=None,
        status="rascunho",
        prompt_origem="01-descobrir/analise-de-package-manifest-e-dependencias.md",
        localizacao=f"{target} ({pkg}@{installed})",
        descricao=f"Dependência `{pkg}` ({installed}) possui vulnerabilidade conhecida `{vuln_id}`:\n{desc[:300]}...",
        poc=f"trivy fs --scanners vuln {target}",
        impacto=f"Exploração conhecida vinculada a {vuln_id}.",
        remediacao=f"Atualizar `{pkg}` para a versão corrigida `{fixed}` ou superior.",
        referencias=vuln.get("References", [])[:3] if vuln.get("References") else [f"https://nvd.nist.gov/vuln/detail/{vuln_id}"],
    )


def map_checkov_to_finding(check: Dict[str, Any], next_id: int) -> Finding:
    cid = check.get("check_id", "CKV")
    cname = check.get("check_name", "IaC Misconfiguration")
    fpath = check.get("file_path", "")
    lines = check.get("file_line_range", [1, 1])
    guideline = check.get("guideline", "")

    return Finding(
        id=f"AUD-{next_id:03d}",
        titulo=f"[Checkov/IaC] {cid}: {cname}",
        severidade="medio",
        cvss=None,
        owasp="A05:2021 - Security Misconfiguration",
        cwe="CWE-16",
        pilar="analisar",
        subpilar=None,
        status="rascunho",
        prompt_origem="02-analisar/revisao-de-iac-gerado-por-ia.md",
        localizacao=f"{fpath}:{lines[0]}",
        descricao=f"Checkov apontou falha de configuração `{cid}` ({cname}) no arquivo `{fpath}`.",
        poc=f"checkov -f {fpath} --check {cid}",
        impacto="Configuração insegura de infraestrutura como código (IaC/Docker/K8s).",
        remediacao=f"Adequar a configuração conforme diretriz: {guideline or 'Aplicar hardening recomendado pela documentação oficial.'}",
        referencias=[guideline] if guideline else [],
    )


# ==============================================================================
# Ingestão Central
# ==============================================================================

def excluded_location(location):
    parts = location.replace("\\", "/").split("/")
    return bool({"vendor", "node_modules", ".git"}.intersection(parts[:-1]))


def ingest_raw_scans(
    audit_dir: Path,
    min_severity: str = "medio",
    skip_vendor: bool = True,
    dry_run: bool = False,
    existing_data: Optional[Dict[str, Any]] = None,
    sources=None,
    new_round: bool = False,
) -> List[Finding]:
    """Lê todos os JSONs em audit_dir/raw-scans e retorna uma lista de Findings deduplicados."""
    raw_dir = audit_dir / "raw-scans"
    if not raw_dir.is_dir():
        raise ValueError("Pasta raw-scans ausente.")

    min_sev_rank = SEVERITY_ORDER.get(min_severity.lower(), 2)

    # Carregar achados já existentes se houver achados.yaml
    achados_file = audit_dir / "achados.yaml"
    if existing_data is None and achados_file.is_file():
        with achados_file.open(encoding="utf-8") as source:
            existing_data = integrity.load_yaml(source)

    items = (existing_data or {}).get("achados", [])
    def excluded(location):
        return skip_vendor and excluded_location(location)

    batches = {}
    for source in sorted(sources or integrity.snapshot(audit_dir)):
        path = raw_dir / (source + ".json")
        try:
            records = (record for record in read_records(path) if not excluded(record.localizacao))
            batches[source] = audit_history.normalize(source, records)
        except audit_history.ReconciliationError:
            raise
        except (ValueError, KeyError, TypeError, AttributeError, IndexError) as exc:
            raise ValueError(f"Ingestão inconclusiva. Revise {path.name} ({type(exc).__name__}).") from exc

    updated, additions = audit_history.plan_round(
        items, batches, lambda f: SEVERITY_ORDER[f.severidade] <= min_sev_rank, excluded, new_round)
    if existing_data is not None:
        existing_data["achados"] = updated
    return additions


def rows(value):
    if not isinstance(value, list) or any(not isinstance(item, dict) for item in value):
        raise ValueError("Lista de objetos esperada.")
    return value


def required(item, key):
    value = item[key]
    if not isinstance(value, str) or not value.strip():
        raise ValueError("Campo ausente ou inválido.")
    return value


def read_records(path):
    """Importa metadados de relatórios locais sem copiar valores de segredos."""
    kind = path.stem
    if kind == "trufflehog":
        with path.open(encoding="utf-8") as stream:
            for line in stream:
                if line.strip():
                    record = integrity.parse_json(line)
                    required(record, "DetectorName")
                    yield map_trufflehog_to_finding(record, 0)
        return
    data = integrity.parse_json(path.read_text(encoding="utf-8"))
    if kind == "semgrep":
        if data.get("errors"):
            raise ValueError("Resultados incompletos.")
        for item in rows(data["results"]):
            required(item, "check_id")
            required(item, "path")
            yield map_semgrep_to_finding(item, 0)
    elif kind == "gitleaks":
        for item in rows(data):
            required(item, "File")
            required(item, "RuleID")
            yield map_gitleaks_to_finding(item, 0)
    elif kind == "checkov":
        for group in rows(data if isinstance(data, list) else [data]):
            if group["results"].get("parsing_errors"):
                raise ValueError("Resultados incompletos.")
            for item in rows(group["results"]["failed_checks"]):
                required(item, "check_id")
                required(item, "file_path")
                yield map_checkov_to_finding(item, 0)
    elif kind == "trivy":
        for group in rows(data["Results"]):
            target = required(group, "Target")
            for item in rows(group.get("Vulnerabilities", [])):
                required(item, "VulnerabilityID")
                required(item, "PkgName")
                yield map_trivy_vuln_to_finding(item, target, 0)
            for category, field in (("Secrets", "RuleID"), ("Misconfigurations", "ID")):
                for item in rows(group.get(category, [])):
                    code = required(item, field)
                    line = item.get("StartLine") or item.get("CauseMetadata", {}).get("StartLine")
                    severity = {"CRITICAL": "critico", "HIGH": "alto", "LOW": "baixo",
                                "UNKNOWN": "info"}.get(item.get("Severity"), "medio")
                    yield Finding(id="", titulo=f"[Trivy/{category}] {code}", severidade=severity,
                                  cvss=None, owasp="", cwe="", pilar="analisar",
                                  localizacao=f"{target}:{line}" if line else target,
                                  descricao=f"Registro {category} do Trivy, regra {code}.",
                                  remediacao="Revisar a ocorrência e documentar a correção na triagem.")
    elif kind == "osv":
        for group in rows(data["results"]):
            source = required(group["source"], "path")
            for package in rows(group["packages"]):
                name = required(package["package"], "name")
                version = package["package"].get("version", "")
                for advisory in rows(package["vulnerabilities"]):
                    code = required(advisory, "id")
                    yield Finding(id="", titulo=f"[OSV] {code} em {name}", severidade="medio",
                                  cvss=None, owasp="", cwe="", pilar="descobrir",
                                  localizacao=f"{source} ({name}@{version})",
                                  descricao=f"Aviso {code} associado a {name}. Prioridade provisória.",
                                  remediacao="Confirmar versão afetada e revisar a atualização da dependência.")
    else:
        raise ValueError("Fonte não suportada.")


def execute_ingest(args: argparse.Namespace) -> int:
    audit_dir = Path(args.audit_dir).resolve()
    print(colorize(f"==> Iniciando ingestão em: {audit_dir}", Colors.CYAN + Colors.BOLD))

    if not (audit_dir / "raw-scans").is_dir():
        print(f"ERRO: pasta raw-scans não encontrada em {audit_dir}", file=sys.stderr)
        return 1

    achados_file = audit_dir / "achados.yaml"
    existing_data: Dict[str, Any] = {}
    if achados_file.is_symlink():
        raise ValueError("Arquivo de achados simbólico.")
    if achados_file.exists():
        errors, existing_data = validate_audit_file(achados_file, check_summary=False)
        if any(not e.is_warning for e in errors):
            for error in errors:
                print(f"ERRO [{error.finding_id}] {error.field}: {error.message}", file=sys.stderr)
            return 1

    sources = integrity.snapshot(audit_dir)
    new_findings = ingest_raw_scans(
        audit_dir=audit_dir,
        min_severity=args.min_severity,
        skip_vendor=not args.include_vendor,
        dry_run=args.dry_run,
        existing_data=existing_data,
        sources=sources,
        new_round=args.nova_rodada,
    )

    print(f"Total de novos achados pré-processados: {len(new_findings)}")
    for f in new_findings[:5]:
        location = f"{f.localizacao}:{f.coluna}" if f.coluna else f.localizacao
        print(f"  - [{colorize(f.severidade.upper(), severity_color(f.severidade))}] {f.id}: {f.titulo} ({location})")
    if len(new_findings) > 5:
        print(f"  ... e mais {len(new_findings) - 5} achados.")


    meta = existing_data.get("meta") or {
        "produto": re.sub(r"-\d{4}-\d{2}-\d{2}$", "", audit_dir.name),
        "data_inicio": date.today().isoformat(),
        "data_fim": None,
        "auditor": "Security Audit Framework",
        "escopo": f"Scan automático de {audit_dir.name}",
        "versao_framework": FRAMEWORK_VERSION,
    }

    meta["versao_framework"] = FRAMEWORK_VERSION
    current_findings_dict = existing_data.get("achados") or []
    all_findings = audit_history.append_records(current_findings_dict, new_findings)

    counts = audit_history.totals(all_findings)
    active = audit_history.current_items(all_findings)

    cobertura = existing_data.get("cobertura") or {
        "endpoints_total": 0,
        "endpoints_testados": 0,
        "componentes_ia_total": 0,
        "componentes_ia_testados": 0,
        "observacao": "Ingestão automatizada de raw-scans.",
    }

    if sources != integrity.snapshot(audit_dir):
        raise ValueError("Fontes alteradas durante a ingestão.")
    record = {"fontes": sources, "minimo": args.min_severity, "inclui_vendor": args.include_vendor}
    record["estado"] = integrity.coverage(record)
    payload = {
        **existing_data,
        "ingestao": record,
        "meta": meta,
        "resumo": counts,
        "cobertura": cobertura,
        "achados": all_findings,
    }

    problems, _ = validate_data(payload)
    if problems:
        raise ValueError(f"Registro inválido após importação: {problems[0].field}")
    print(f"Rodada atual: {len(active)}. Histórico fora da rodada: {len(all_findings) - len(active)}.")
    print(f"Ingestão {record['estado']}. Fontes lidas: {', '.join(sources)}")
    if args.dry_run:
        print("[Dry-run] Nenhuma alteração gravada.")
        return 0
    try:
        write_atomic(achados_file, yaml.safe_dump(payload, sort_keys=False, allow_unicode=True, indent=2))
    except OSError as exc:
        print(f"ERRO ao gravar achados: {exc}", file=sys.stderr)
        return 1

    print(colorize(f"\n[OK] achados.yaml atualizado com sucesso: {achados_file}", Colors.GREEN + Colors.BOLD))
    counts = audit_history.totals(active)
    print(f"Estatísticas atuais: Crítico={counts['critico']}, Alto={counts['alto']}, Médio={counts['medio']}, Baixo={counts['baixo']}, Total={counts['total']}")
    return 0


# ==============================================================================
# Validação de Schema (Quality Gate)
# ==============================================================================

@dataclass
class ValidationError:
    finding_id: str
    field: str
    message: str
    is_warning: bool = False


def write_atomic(path: Path, content: str | bytes) -> None:
    """Só substitui o arquivo após concluir a escrita no mesmo diretório."""
    tmp = tempfile.NamedTemporaryFile(mode="wb", dir=path.parent, delete=False)
    temporary = Path(tmp.name)
    try:
        with tmp:
            tmp.write(content.encode("utf-8") if isinstance(content, str) else content)
        temporary.replace(path)
    finally:
        temporary.unlink(missing_ok=True)


def validate_audit_file(file_path: Path, *, check_summary: bool = True) -> Tuple[List[ValidationError], Dict[str, Any]]:
    errors: List[ValidationError] = []

    if not file_path.is_file():
        errors.append(ValidationError("Geral", "file", f"Arquivo não encontrado: {file_path}"))
        return errors, {}

    try:
        with open(file_path, "r", encoding="utf-8") as f:
            data = integrity.load_yaml(f)
    except Exception as e:
        errors.append(ValidationError("Geral", "yaml_syntax", f"Erro de sintaxe YAML: {e}"))
        return errors, {}

    errors, data = validate_data(data, check_summary=check_summary)
    if check_summary and not errors:
        try:
            integrity.check_sources(file_path.parent, data)
        except (OSError, ValueError) as exc:
            errors.append(ValidationError("Geral", "ingestao", str(exc)))
    if not errors:
        try:
            integrity.check_references(file_path.parent, data)
        except (ValueError, OSError, RuntimeError) as exc:
            errors.append(ValidationError("Geral", "evidencias", str(exc)))
    if not errors:
        # SAF-038: Verificação semântica de consistência entre registro e origem
        try:
            integrity.check_semantic_consistency(file_path.parent, data)
        except (OSError, ValueError, RuntimeError) as exc:
            errors.append(ValidationError("Geral", "consistencia_semantica", str(exc)))
    return errors, data


def validate_dates(record, label, start, end):
    parsed = {}
    for field in (start, end):
        value = record.get(field)
        if value is None:
            continue
        try:
            day = date.fromisoformat(str(value))
            if day.isoformat() != str(value):
                raise ValueError
            parsed[field] = day
        except ValueError:
            yield ValidationError(label, field, "Use uma data válida no formato AAAA-MM-DD")
    if start in parsed and end in parsed and parsed[end] < parsed[start]:
        yield ValidationError(label, end, f"Data anterior a {start}")


def validate_history(events, fid):
    if not isinstance(events, list):
        yield ValidationError(fid, "historico", "Histórico deve ser uma lista")
        return
    options = {
        "motivo": {"reincidencia", "mudanca_de_severidade"},
        "status": VALID_STATUS, "reteste": VALID_RETESTE,
        "severidade": VALID_SEVERITIES, "severidade_origem": VALID_SEVERITIES,
        "nova_severidade": VALID_SEVERITIES,
    }
    for index, event in enumerate(events):
        field = f"historico[{index}]"
        if not isinstance(event, dict):
            yield ValidationError(fid, field, "Evento deve ser um mapeamento")
            continue
        if event.get("data") is None:
            yield ValidationError(fid, field, "Evento sem data")
        for error in validate_dates(event, fid, "data_correcao", "data"):
            yield ValidationError(fid, f"{field}.{error.field}", error.message)
        for name, choices in options.items():
            if str(event.get(name)).lower() not in choices:
                yield ValidationError(fid, f"{field}.{name}", "Valor ausente ou inválido")
        if event.get("cvss") is not None:
            try:
                validate_cvss(event["cvss"])
            except ValueError as exc:
                yield ValidationError(fid, f"{field}.cvss", str(exc))


def validate_data(data, *, check_summary=True):
    errors = []
    if not isinstance(data, dict):
        errors.append(ValidationError("Geral", "root", "O arquivo deve ser um dicionário YAML"))
        return errors, {}

    if "ingestao" in data and not isinstance(data["ingestao"], dict):
        errors.append(ValidationError("Geral", "ingestao", "Ingestão inválida"))

    # Validar meta
    meta = data.get("meta")
    if not isinstance(meta, dict):
        errors.append(ValidationError("meta", "meta", "Bloco 'meta' ausente ou inválido"))
    else:
        if not isinstance(meta.get("produto"), str) or not meta["produto"].strip():
            errors.append(ValidationError("meta", "produto", "Informe texto não vazio. Use aspas para nomes que pareçam datas."))
        if not meta.get("data_inicio"):
            errors.append(ValidationError("meta", "data_inicio", "Data de início obrigatória"))

        errors.extend(validate_dates(meta, "meta", "data_inicio", "data_fim"))

    # Validar achados
    achados = data.get("achados")
    if not isinstance(achados, list):
        errors.append(ValidationError("achados", "achados", "Bloco 'achados' deve ser uma lista"))
        return errors, data

    known_ids: Set[str] = set()
    actual_counts = {"total": len(achados), "critico": 0, "alto": 0, "medio": 0, "baixo": 0, "info": 0}

    for idx, item in enumerate(achados):
        if not isinstance(item, dict):
            errors.append(ValidationError(f"item_{idx}", "item", "Item de achado deve ser um mapeamento"))
            continue

        fid = item.get("id") or f"SEM_ID_{idx}"
        if not re.match(r"^AUD-\d{3,}$", str(fid)):
            errors.append(ValidationError(str(fid), "id", f"ID deve seguir padrão AUD-NNN (recebido: '{fid}')"))
        if str(fid) in known_ids:
            errors.append(ValidationError(str(fid), "id", f"ID duplicado: '{fid}'"))
        known_ids.add(str(fid))

        if "rodada" in item and (item["rodada"] not in ("observado", "ausente", "nao_avaliado")
                                 or (item["rodada"] != "observado" and not item.get("origem_id"))):
            errors.append(ValidationError(str(fid), "rodada", "Estado da rodada ou origem inválidos"))
        if "evidencias" in item and not isinstance(item["evidencias"], str):
            errors.append(ValidationError(str(fid), "evidencias", "Informe o caminho como texto"))
        errors.extend(validate_dates(item, str(fid), "data_descoberta", "data_correcao"))
        errors.extend(validate_history(item.get("historico", []), str(fid)))
        if "coluna" in item and (type(item["coluna"]) is not int or item["coluna"] < 1):
            errors.append(ValidationError(str(fid), "coluna", "Coluna deve ser um inteiro positivo"))
        if "severidade_origem" in item and str(item["severidade_origem"]) not in VALID_SEVERITIES:
            errors.append(ValidationError(str(fid), "severidade_origem", "Severidade de origem inválida"))

        # Severidade
        sev = str(item.get("severidade", "")).lower()
        if sev not in VALID_SEVERITIES:
            errors.append(ValidationError(str(fid), "severidade", f"Severidade inválida '{sev}'. Opções: {sorted(VALID_SEVERITIES)}"))
        else:
            actual_counts[sev] += 1

        # Status
        st = str(item.get("status", "")).lower()
        if st not in VALID_STATUS:
            errors.append(ValidationError(str(fid), "status", f"Status inválido '{st}'. Opções: {sorted(VALID_STATUS)}"))

        # Pilar
        pilar = str(item.get("pilar", "")).lower()
        if pilar not in VALID_PILARES:
            errors.append(ValidationError(str(fid), "pilar", f"Pilar inválido '{pilar}'. Opções: {sorted(VALID_PILARES)}"))

        # Subpilar
        sub = item.get("subpilar")
        if sub is not None and str(sub).lower() not in VALID_SUBPILARES:
            errors.append(ValidationError(str(fid), "subpilar", f"Subpilar inválido '{sub}'. Opções: dast, red-team, ia, null"))

        # Reteste
        ret = str(item.get("reteste", "")).lower()
        if st == "corrigido" and ret == "reprovado":
            errors.append(ValidationError(str(fid), "reteste", "Reteste reprovado exige reabertura do achado corrigido"))
        if ret not in VALID_RETESTE:
            errors.append(ValidationError(str(fid), "reteste", f"Reteste inválido '{ret}'. Opções: {sorted(VALID_RETESTE)}"))

        # Campos obrigatórios de conteúdo
        for req_field in ["titulo", "descricao", "remediacao", "localizacao"]:
            val = item.get(req_field)
            if not isinstance(val, str) or not val.strip():
                errors.append(ValidationError(str(fid), req_field, f"Campo '{req_field}' deve conter texto não vazio"))

        for optional in ("impacto", "poc", "descricao_origem", "titulo_origem"):
            if item.get(optional) is not None and not isinstance(item[optional], str):
                errors.append(ValidationError(str(fid), optional, f"Campo '{optional}' deve ser texto ou null"))

        if item.get("cvss") is None and st in {"rascunho", "falso_positivo"}:
            continue
        try:
            validate_cvss(item.get("cvss"))
        except ValueError as exc:
            errors.append(ValidationError(str(fid), "cvss", str(exc)))

    expected = {f"AUD-{i:03d}" for i in range(1, len(achados) + 1)}
    if known_ids != expected:
        errors.append(ValidationError("achados", "id", "IDs devem ser consecutivos a partir de AUD-001"))
    origins = set()
    for item in achados:
        if isinstance(item, dict) and "origem_id" in item:
            origin = item["origem_id"]
            if not isinstance(origin, str) or not origin.strip() or origin in origins:
                errors.append(ValidationError(str(item.get("id")), "origem_id", "Origem inválida ou duplicada"))
            else:
                origins.add(origin)

    # Validar integridade referencial deriva_de
    for item in achados:
        if isinstance(item, dict):
            deriva = item.get("deriva_de")
            if deriva is not None and (not isinstance(deriva, str) or deriva not in known_ids):
                errors.append(ValidationError(str(item.get("id")), "deriva_de", f"deriva_de referencia ID inexistente: '{deriva}'"))

    for fid in integrity.cycles(achados):
        errors.append(ValidationError(fid, "deriva_de", "Referência circular"))
    keys = set()
    for item in achados:
        if isinstance(item, dict) and "chave" in item:
            key = item["chave"]
            if not isinstance(key, str) or not key.strip() or key.strip() != key or key in keys:
                errors.append(ValidationError(str(item.get("id")), "chave", "Chave inválida ou repetida"))
            else:
                keys.add(key)

    # A ingestão recalcula o resumo após incorporar novos registros.
    if not check_summary:
        return errors, data

    # Validar sincronia com resumo
    resumo = data.get("resumo")
    if not isinstance(resumo, dict):
        errors.append(ValidationError("resumo", "resumo", "Bloco 'resumo' ausente ou inválido"))
    else:
        for k in ["total", "critico", "alto", "medio", "baixo", "info"]:
            declared = resumo.get(k)
            actual = actual_counts.get(k, 0)
            if type(declared) is not int or declared != actual:
                errors.append(ValidationError("resumo", k, f"Contagem divergente no resumo para '{k}': declarado={declared}, real={actual}"))

    return errors, data


def execute_validate(args: argparse.Namespace) -> int:
    target = Path(args.target).resolve()
    if target.is_dir():
        target = target / "achados.yaml"

    print(colorize(f"==> Validando: {target}", Colors.CYAN + Colors.BOLD))
    errors, data = validate_audit_file(target)

    fatal_errors = [e for e in errors if not e.is_warning]
    warnings = [e for e in errors if e.is_warning]

    if warnings:
        print(colorize(f"\n[AVISOS] ({len(warnings)}):", Colors.YELLOW + Colors.BOLD))
        for w in warnings:
            print(f"  - [{w.finding_id}] {w.field}: {w.message}")

    if fatal_errors:
        print(colorize(f"\n[FALHAS DE VALIDAÇÃO] ({len(fatal_errors)}):", Colors.RED + Colors.BOLD))
        for err in fatal_errors:
            print(f"  - [{err.finding_id}] {err.field}: {err.message}")
        print(colorize(f"\nResultado: REPROVADO ({len(fatal_errors)} erro(s)).", Colors.RED + Colors.BOLD))
        return 1

    total = len(data.get("achados", []))
    print(colorize(f"\n[OK] Validação aprovada! ({total} achados verificados sem erros de schema)", Colors.GREEN + Colors.BOLD))
    return 0


# ==============================================================================
# Geração de Relatório (Report Compiler)
# ==============================================================================

def literal(value):
    """Protege texto de campos YAML contra interpretação como sintaxe Markdown."""
    text = str(value).replace("\r\n", "\n").replace("\r", "\n")
    pattern = r"[&<>|\\`*#~\[\]\n]|(?<!\w)_|_(?!\w)|^[-+]|(?<=^\d)\.(?= )"
    return re.sub(pattern, lambda m: f"&#{ord(m[0])};", text)


def report_location(item):
    location = literal(item.get("localizacao", "N/A"))
    return f"{location}:{item['coluna']}" if item.get("coluna") else location


def generate_markdown_report(data: Dict[str, Any]) -> str:
    meta = data.get("meta", {})
    records = data.get("achados", [])
    achados = audit_history.current_items(records)
    resumo = audit_history.totals(achados)

    produto = literal(meta.get("produto", "Produto"))
    dt_inicio = meta.get("data_inicio", date.today().isoformat())
    dt_fim = meta.get("data_fim") or date.today().isoformat()
    auditor = literal(meta.get("auditor", "Security Audit Framework"))
    escopo = literal(meta.get("escopo", "Escopo da auditoria"))

    # Ordenar achados por severidade
    sorted_achados = sorted(
        achados,
        key=lambda x: (SEVERITY_ORDER.get(str(x.get("severidade", "")).lower(), 99), str(x.get("id", "")))
    )

    lines: List[str] = [
        f"# Relatório de Auditoria de Segurança — {produto}",
        "",
        "> **CONFIDENCIAL — uso restrito.** Este documento descreve a avaliação de segurança,",
        f"> conformidade e vulnerabilidades do sistema {produto}.",
        "",
        "---",
        "",
        "## Informações gerais",
        "",
        "| Campo | Valor |",
        "|-------|-------|",
        f"| **Ingestão** | {data.get('ingestao', {}).get('estado', 'manual')} |",
        f"| **Produto** | {produto} |",
        f"| **Período** | {dt_inicio} a {dt_fim} |",
        f"| **Auditor** | {auditor} |",
        f"| **Escopo** | {escopo} |",
        f"| **Metodologia** | Security Audit Framework v{FRAMEWORK_VERSION} (4 pilares) |",
        f"| **Data do Laudo** | {date.today().isoformat()} |",
        "",
        "---",
        "",
        "## Resumo Executivo e Estatísticas",
        "",
        f"Rodada atual: {len(achados)} registros. Fora da rodada: {len(records)-len(achados)}.",
        "",
        "| Severidade | Quantidade |",
        "|------------|------------|",
        f"| **Crítico** | {resumo.get('critico', 0)} |",
        f"| **Alto** | {resumo.get('alto', 0)} |",
        f"| **Médio** | {resumo.get('medio', 0)} |",
        f"| **Baixo** | {resumo.get('baixo', 0)} |",
        f"| **Info** | {resumo.get('info', 0)} |",
        f"| **Total** | **{resumo.get('total', len(achados))}** |",
        "",
        "### Matriz de Risco",
        "",
        "| Severidade / Status | Confirmado | Rascunho | Corrigido | Falso Positivo |",
        "|---|---|---|---|---|",
    ]

    for s in ["critico", "alto", "medio", "baixo", "info"]:
        s_items = [a for a in sorted_achados if str(a.get("severidade", "")).lower() == s]
        conf = sum(1 for a in s_items if str(a.get("status", "")).lower() == "confirmado")
        rasc = sum(1 for a in s_items if str(a.get("status", "")).lower() == "rascunho")
        corr = sum(1 for a in s_items if str(a.get("status", "")).lower() == "corrigido")
        fp = sum(1 for a in s_items if str(a.get("status", "")).lower() == "falso_positivo")
        lines.append(f"| **{s.capitalize()}** | {conf} | {rasc} | {corr} | {fp} |")

    lines.extend([
        "",
        "---",
        "",
        "## Detalhamento Técnico dos Achados",
        "",
    ])

    for a in sorted_achados:
        aid = a.get("id", "AUD-XXX")
        title = literal(a.get("titulo", "Achado"))
        sev = str(a.get("severidade", "info")).upper()
        status = str(a.get("status", "rascunho")).upper()
        cvss = a.get("cvss") or "Sem avaliação"
        owasp = literal(a.get("owasp", "N/A"))
        cwe = literal(a.get("cwe", "N/A"))
        loc = report_location(a)
        desc = literal(a.get("descricao", "").strip())
        latest = a.get("descricao_origem")
        origin_title = a.get("titulo_origem")
        if origin_title and origin_title != a["titulo"]:
            desc += "\n\n#### Último título da origem\n" + literal(origin_title)
        if latest and latest.strip() != a.get("descricao", "").strip():
            desc += "\n\n#### Última descrição da origem\n" + literal(latest)
        poc = (a.get("poc") or "").strip()
        impact = literal((a.get("impacto") or "").strip())
        remed = literal(a.get("remediacao", "").strip())
        fence = "`" * max(3, 1 + max(map(len, re.findall(r"`+", poc)), default=0))
        reteste = str(a.get("reteste", "pendente")).upper()

        lines.extend([
            f"### [{aid}] {title}",
            "",
            f"- **Severidade:** `{sev}` | **Status:** `{status}` | **Reteste:** `{reteste}`",
            f"- **CVSS:** `{cvss}`",
            f"- **OWASP:** {owasp} | **CWE:** {cwe}",
            f"- **Localização:** {loc}",
            "",
            "#### Descrição e Causa Raiz",
            desc or "_Sem descrição detalhada._",
            "",
            "#### Prova de Conceito (PoC)",
            fence + "bash",
            poc or "# Sem PoC cadastrada",
            fence,
            "",
            "#### Impacto",
            impact or "_Impacto não especificado._",
            "",
            "#### Remediação Recomendada",
            remed or "_Remediação não especificada._",
            "",
            "---",
            "",
        ])

    historical = [a for a in records if a.get("rodada") in ("ausente", "nao_avaliado")]
    if historical:
        lines.extend(["## Histórico fora da rodada", "",
                      "A ausência de uma ocorrência não comprova sua correção.", ""])
        for a in historical:
            reason = "ausente" if a["rodada"] == "ausente" else "não avaliado"
            lines.append(f"- {a['id']} ({reason}, {a['status']}) — {literal(a['titulo'])} ({report_location(a)})")
        lines.append("")

    pendentes = [a for a in sorted_achados if a["status"].lower() in {"confirmado", "rascunho"}]
    lines.extend([
        "## Roadmap de Remediação por Sprint",
        "",
        "### Sprint 1 — Emergencial (Críticos)",
    ])
    criticos = [a for a in pendentes if str(a.get("severidade", "")).lower() == "critico"]
    if criticos:
        for a in criticos:
            lines.append(f"- [ ] **{a.get('id')}**: {literal(a.get('titulo'))} ({report_location(a)})")
    else:
        lines.append("_Nenhum achado crítico pendente._")

    lines.extend([
        "",
        "### Sprint 2 — Alta Prioridade (Altos)",
    ])
    altos = [a for a in pendentes if str(a.get("severidade", "")).lower() == "alto"]
    if altos:
        for a in altos:
            lines.append(f"- [ ] **{a.get('id')}**: {literal(a.get('titulo'))} ({report_location(a)})")
    else:
        lines.append("_Nenhum achado de alta severidade pendente._")

    lines.extend([
        "",
        "### Sprint 3 — Qualidade e Hardening (Médios e Baixos)",
    ])
    medios = [a for a in pendentes if str(a.get("severidade", "")).lower() in ["medio", "baixo"]]
    if medios:
        for a in medios:
            lines.append(f"- [ ] **{a.get('id')}**: {literal(a.get('titulo'))} ({report_location(a)})")
    else:
        lines.append("_Nenhum achado médio/baixo pendente._")

    lines.extend([
        "",
        "---",
        f"_Relatório gerado automaticamente por audit_tool.py — Security Audit Framework v{FRAMEWORK_VERSION}_",
        "",
    ])

    return "\n".join(lines)


def execute_report(args: argparse.Namespace) -> int:
    target = Path(args.target).resolve()
    if target.is_dir():
        achados_file = target / "achados.yaml"
        output_file = target / "relatorio-final.md"
    else:
        achados_file = target
        output_file = achados_file.parent / "relatorio-final.md"

    output_file = output_file.with_suffix("." + args.format)
    if args.output:
        output_file = Path(args.output).absolute()


    print(colorize(f"==> Compilando laudo a partir de: {achados_file}", Colors.CYAN + Colors.BOLD))
    errors, data = validate_audit_file(achados_file)
    if any(not error.is_warning for error in errors):
        print("ERRO: laudo não gerado. Corrija os erros de validação.", file=sys.stderr)
        for error in errors:
            print(f"  [{error.finding_id}] {error.field}: {error.message}", file=sys.stderr)
        return 1

    try:
        integrity.report_guard(achados_file, output_file, args.format, data, args.public_key, evidence)
    except (OSError, ValueError) as exc:
        print(f"ERRO: {exc}", file=sys.stderr)
        return 1

    try:
        markdown = generate_markdown_report(data)
        render = {"html": render_html, "pdf": render_pdf, "md": str}
        write_atomic(output_file, render[args.format](markdown))
    except (OSError, ValueError) as exc:
        print(f"ERRO ao gravar laudo: {exc}", file=sys.stderr)
        return 1

    print(colorize(f"[OK] Relatório gerado com sucesso: {output_file}", Colors.GREEN + Colors.BOLD))
    return 0


# ==============================================================================
# Estatísticas Rápidas (CLI Stats)
# ==============================================================================

def execute_stats(args: argparse.Namespace) -> int:
    target = Path(args.target).resolve()
    if target.is_dir():
        target = target / "achados.yaml"

    errors, data = validate_audit_file(target)
    if any(not error.is_warning for error in errors):
        print("ERRO: dados inválidos. Execute validate antes de consultar as estatísticas.", file=sys.stderr)
        return 1

    meta = data.get("meta", {})
    records = data.get("achados", [])
    achados = audit_history.current_items(records)
    resumo = audit_history.totals(achados)

    print(colorize(f"\n--- Auditoria: {meta.get('produto', 'N/A')} ({meta.get('data_inicio', '')}) ---", Colors.BOLD))
    print(f"Rodada atual: {len(achados)}. Histórico fora da rodada: {len(records)-len(achados)}.")
    print(f"Total: {resumo.get('total', len(achados))} | "
          f"{colorize('Crítico: ' + str(resumo.get('critico', 0)), Colors.RED + Colors.BOLD)} | "
          f"{colorize('Alto: ' + str(resumo.get('alto', 0)), Colors.RED)} | "
          f"{colorize('Médio: ' + str(resumo.get('medio', 0)), Colors.YELLOW)} | "
          f"{colorize('Baixo: ' + str(resumo.get('baixo', 0)), Colors.BLUE)}")

    print("\n" + "=" * 95)
    print(f"{'ID':<9} {'SEV':<8} {'STATUS':<11} {'RETESTE':<10} {'TÍTULO'}")
    print("=" * 95)
    for a in achados:
        aid = a.get("id", "")
        sev = str(a.get("severidade", "")).lower()
        st = str(a.get("status", ""))
        ret = str(a.get("reteste", ""))
        title = a.get("titulo", "")[:50]
        sev_str = colorize(f"{sev:<8}", severity_color(sev))
        print(f"{aid:<9} {sev_str} {st:<11} {ret:<10} {title}")
    print("=" * 95 + "\n")
    return 0


# ==============================================================================
# Seleção Eficiente de Prompts para Agentes de IA (Token Saver)
# ==============================================================================

def execute_select(args: argparse.Namespace) -> int:
    """Carrega o catálogo de prompts e filtra os mais relevantes para o stack."""
    root_dir = Path(__file__).resolve().parent.parent
    catalog_file = root_dir / "catalog" / "prompts.json"

    if not catalog_file.is_file():
        print(f"ERRO: catálogo de prompts não encontrado em {catalog_file}", file=sys.stderr)
        return 1

    with open(catalog_file, "r", encoding="utf-8") as f:
        catalog = json.load(f)

    stack_terms = [t.strip().lower() for t in args.stack.split(",") if t.strip()]

    print(colorize(f"==> Selecionando prompts para stack: {', '.join(stack_terms)}", Colors.CYAN + Colors.BOLD))

    selected = []
    for item in catalog:
        triggers = [tr.lower() for tr in item.get("triggers", [])]
        # Prompts obrigatórios de core
        is_core = item.get("pilar") in ["analisar", "descobrir"] and item.get("categoria") in ["auth", "injection", "recon", "surface"]
        matches_stack = any(st in triggers for st in stack_terms) or not triggers

        if is_core or matches_stack:
            selected.append(item)

    print(f"Prompts selecionados: {len(selected)} de {len(catalog)} disponíveis\n")
    for p in selected:
        print(f"• [{colorize(p.get('pilar', '').upper(), Colors.BOLD)}] {p.get('title')} ({p.get('path')})")
        if args.verbose:
            print(f"  OWASP: {p.get('owasp', 'N/A')} | Triggers: {', '.join(p.get('triggers', []))}")
            print(f"  Intenção: {p.get('intencao', '')}\n")

    return 0


# ==============================================================================
# CLI Entrypoint
# ==============================================================================

def main() -> int:
    parser = argparse.ArgumentParser(
        description="audit_tool.py — Automação do Security Audit Framework v1.5.4",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    # Subcomando: ingest
    p_ingest = subparsers.add_parser("ingest", help="Ingerir raw-scans/*.json em achados.yaml")
    p_ingest.add_argument("audit_dir", help="Caminho da pasta da auditoria (ex: auditorias/produto-data)")
    p_ingest.add_argument("--min-severity", default="medio", choices=["critico", "alto", "medio", "baixo", "info"], help="Severidade mínima para criar rascunho (default: medio)")
    p_ingest.add_argument("--include-vendor", action="store_true", help="Incluir diretórios vendor e node_modules (default: false)")
    p_ingest.add_argument("--nova-rodada", action="store_true",
                          help="Reavaliar corrigidos presentes mesmo em fontes idênticas")
    p_ingest.add_argument("--dry-run", action="store_true", help="Simular sem alterar achados.yaml")

    # Subcomando: validate
    p_validate = subparsers.add_parser("validate", help="Validar schema e consistência do achados.yaml")
    p_validate.add_argument("target", help="Caminho do achados.yaml ou da pasta da auditoria")

    # Subcomando: report
    p_report = subparsers.add_parser("report", help="Gerar relatorio-final.md a partir de achados.yaml")
    p_report.add_argument("target", help="Caminho do achados.yaml ou da pasta da auditoria")
    p_report.add_argument("-o", "--output", help="Caminho de saída customizado do laudo")

    p_report.add_argument("--format", choices=["md", "html", "pdf"], default="md")
    comparison = subparsers.add_parser("compare", help="Comparar auditorias do mesmo produto")
    comparison.add_argument("anterior", type=Path)
    comparison.add_argument("atual", type=Path)
    p_integrity = subparsers.add_parser("evidence", help="Criar ou verificar manifesto SHA-256")
    p_integrity.add_argument("action", choices=["create", "verify"])
    p_integrity.add_argument("directory", type=Path)
    p_integrity.add_argument("--private-key", type=Path)
    p_integrity.add_argument("--public-key", type=Path)
    p_report.add_argument("--public-key", type=Path)

    # Subcomando: stats
    p_stats = subparsers.add_parser("stats", help="Exibir resumo tabular dos achados no terminal")
    p_stats.add_argument("target", help="Caminho do achados.yaml ou da pasta da auditoria")

    # Subcomando: select
    p_select = subparsers.add_parser("select", help="Selecionar prompts ideais por stack para economizar tokens")
    p_select.add_argument("--stack", required=True, help="Lista separada por vírgula (ex: laravel,vue,ai,docker,mcp)")
    p_select.add_argument("-v", "--verbose", action="store_true", help="Exibir detalhes do prompt")

    args = parser.parse_args()

    try:
        if args.command == "ingest":
            return execute_ingest(args)
        if args.command == "evidence":
            return evidence(args.directory, args.action, private_key=args.private_key, public_key=args.public_key)
        if args.command == "compare":
            records = []
            for path in (args.anterior, args.atual):
                source = path / "achados.yaml" if path.is_dir() else path
                errors, data = validate_audit_file(source)
                if any(not e.is_warning for e in errors):
                    raise ValueError(f"Execute validate em {source} antes de comparar.")
                records.append(data)
            print(json.dumps(compare(*records), ensure_ascii=False, indent=2))
            return 0
    except (ValueError, OSError) as exc:
        print(f"ERRO: {exc}", file=sys.stderr)
        return 1

    if args.command == "validate":
        return execute_validate(args)
    elif args.command == "report":
        return execute_report(args)
    elif args.command == "stats":
        return execute_stats(args)
    elif args.command == "select":
        return execute_select(args)
    else:
        parser.print_help()
        return 1


if __name__ == "__main__":
    sys.exit(main())

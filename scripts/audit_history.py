"""Identidade e transições dos registros importados."""
import hashlib
import json
import re
from datetime import date


def identity(source, item):
    """Usa metadados estáveis, sem incluir mensagens, valores de segredos ou severidade."""
    rule = item["titulo"]
    if source == "semgrep":
        match = re.match(r"Regra Semgrep `([^`]+)`:", item["descricao"])
        if match:
            rule = match.group(1)
    elif source == "trufflehog":
        rule = re.sub(r" (VERIFICADO E ATIVO|detectado no filesystem)$", "", rule)
    elif source == "checkov":
        rule = rule.split(":", 1)[0]
    parts = [source, rule, item["localizacao"]]
    if item.get("coluna") is not None:
        parts.append(item["coluna"])
    raw = json.dumps(parts, ensure_ascii=False).encode()
    return source + ":" + hashlib.sha256(raw).hexdigest()


def origin_key(item):
    if item.get("origem_id"):
        return item["origem_id"]
    # A versão 1.5 não registrava a identidade separadamente.
    source = item["titulo"].split("]", 1)[0].lstrip("[").split("/")[0].lower()
    if source in {"semgrep", "trivy", "trufflehog", "osv", "checkov", "gitleaks"}:
        return identity(source, item)
    return None


def prior_index(items):
    index = {}
    for item in items:
        key = origin_key(item)
        if not key:
            continue
        if key in index:
            raise ValueError(f"Identidade de origem ambígua: {index[key]['id']} e {item['id']}")
        index[key] = item
    return index


def reconcile(item, incoming, source_changed):
    if incoming.coluna is not None:
        item["coluna"] = incoming.coluna
    latest = incoming.descricao.strip()
    if item.get("descricao_origem") == item["descricao"]:
        item["descricao"] = latest
    item["descricao_origem"] = latest
    item["origem_id"] = incoming.origem_id
    item.setdefault("chave", incoming.origem_id)
    previous = item.get("severidade_origem", item["severidade"].lower())
    changed = previous != incoming.severidade
    item["severidade_origem"] = incoming.severidade
    reopened = source_changed and item["status"].lower() == "corrigido"
    if not (changed or reopened):
        return
    snapshot = {k: item.get(k) for k in ("status", "reteste", "data_correcao", "cvss", "severidade")}
    snapshot.update(data=date.today().isoformat(), severidade_origem=previous,
                    nova_severidade=incoming.severidade,
                    motivo="reincidencia" if reopened else "mudanca_de_severidade")
    item.setdefault("historico", []).append(snapshot)
    item.update(status="rascunho", reteste="pendente", data_correcao=None,
                cvss=None, severidade=incoming.severidade)

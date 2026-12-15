"""Identidade e transições dos registros importados."""
from collections import defaultdict
from copy import deepcopy
import hashlib
import json
import re
from datetime import date


def identity(source, item):
    """Usa metadados estáveis, sem incluir mensagens, valores de segredos ou severidade."""
    rule = item["titulo"]
    if source == "semgrep":
        match = re.match(r"Regra Semgrep `([^`]+)`:", item.get("descricao_origem") or item["descricao"])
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


def append_records(existing, findings):
    """Uma posição reutilizada não pode tomar a chave de um registro que mudou."""
    result = list(existing)
    reserved = {item.get("chave") or origin_key(item) for item in existing}
    for finding in findings:
        item = finding.to_dict()
        item["rodada"] = "observado"
        base = item["chave"]
        suffix = 1
        while item["chave"] in reserved:
            suffix += 1
            item["chave"] = f"{base}:{suffix}"
        reserved.add(item["chave"])
        result.append(item)
    return result


class ReconciliationError(ValueError):
    """Conflito que impede a atualização sem perder dados."""


def current_items(items):
    return [item for item in items if item.get("rodada", "observado") == "observado"]


def totals(items):
    result = dict(total=len(items), critico=0, alto=0, medio=0, baixo=0, info=0)
    for item in items:
        result[item["severidade"].lower()] += 1
    return result


def normalize(source, records):
    """Consolida repetições exatas e recusa versões divergentes antes de aplicar mudanças."""
    unique = {}
    fields = {}
    for record in records:
        data = record.to_dict()
        key = identity(source, data)
        if key in fields:
            differences = sorted(k for k in fields[key].keys() | data.keys()
                                 if fields[key].get(k) != data.get(k))
            if differences:
                raise ReconciliationError(
                    f"{source}.json: registros conflitantes em {record.localizacao} "
                    f"({', '.join(differences)}). Revise a origem antes de importar.")
            continue
        unique[key] = record
        fields[key] = data
    ordered = sorted(unique, key=lambda k: (unique[k].localizacao, unique[k].coluna or 0,
                                            unique[k].descricao, k))
    return {key: unique[key] for key in ordered}


def column_matches(previous, current):
    """Preserva pares exatos. Só infere deslocamentos coletivos uniformes."""
    def grouped(index, other):
        groups = defaultdict(list)
        for key, item in index.items():
            if key in other:
                continue
            base = identity("semgrep", dict(item, coluna=None))
            groups[base].append((item.get("coluna") or 0, key))
        return groups

    old = grouped(previous, current)
    new = grouped(current, previous)
    matches = {}
    for base in sorted(old.keys() & new.keys()):
        before, after = sorted(old[base]), sorted(new[base])
        if len(before) == 1 and (not before[0][0] or len(after) == 1):
            matches[after[0][1]] = before[0][1]
        elif len(before) > 1 and not after[0][0]:
            raise ReconciliationError("Coluna ausente e mais de uma ocorrência anterior na linha.")
        elif len(before) == len(after) and before[0][0] and after[0][0]:
            pairs = list(zip(before, after))
            offsets = {b - a for (a, _), (b, _) in pairs}
            if len(offsets) == 1:
                matches.update({new_key: old_key for (_, old_key), (_, new_key) in pairs})
    return matches


def plan_round(items, batches, include, excluded, new_round=False):
    """Prepara uma rodada em cópia. A lista recebida permanece intacta em caso de erro."""
    updated = deepcopy(items)
    previous = prior_index(updated)
    additions = []
    observed = set()
    for source in sorted(batches):
        batch = batches[source]
        aliases = {}
        if source == "semgrep":
            prior = {key: item for key, item in previous.items()
                     if key.startswith("semgrep:") and item.get("rodada", "observado") == "observado"}
            current = {key: f.to_dict() for key, f in batch.items() if key not in previous or key in prior}
            aliases = column_matches(prior, current)
        for key, incoming in batch.items():
            incoming.origem_id = key
            prior_key = aliases.get(key, key)
            item = previous.get(prior_key)
            if item is None:
                if include(incoming):
                    incoming.id = f"AUD-{len(items) + len(additions) + 1:03d}"
                    additions.append(incoming)
                continue
            observed.add(prior_key)
            changed = (new_round or item.get("rodada", "observado") == "ausente"
                       or prior_key != key or item.get("descricao_origem", item["descricao"]) != incoming.descricao.strip()
                       or item.get("titulo_origem", item["titulo"]) != incoming.titulo)
            reconcile(item, incoming, changed)
            item["rodada"] = "observado"
    for key, item in previous.items():
        if key not in observed:
            item.setdefault("origem_id", key)
            checked = key.partition(":")[0] in batches and not excluded(item["localizacao"])
            # Preserva o estado anterior de rodada para detectar reincidência quando o item reaparecer
            previous_round = item.get("rodada", "observado")
            item["rodada_anterior"] = previous_round
            item["rodada"] = "ausente" if checked else "nao_avaliado"
    return updated, additions


def generated_title(item, incoming):
    """Reconhece também títulos automáticos desatualizados da versão 1.5.2."""
    if "titulo_origem" in item:
        return item["titulo"] == item["titulo_origem"]
    if incoming.origem_id.startswith("trufflehog:"):
        suffix = r" (VERIFICADO E ATIVO|detectado no filesystem)$"
        return re.sub(suffix, "", item["titulo"]) == re.sub(suffix, "", incoming.titulo)
    return False


def reconcile(item, incoming, source_changed):
    item.setdefault("chave", origin_key(item) or incoming.origem_id)
    if generated_title(item, incoming):
        item["titulo"] = incoming.titulo
    item["titulo_origem"] = incoming.titulo
    if incoming.coluna is None:
        item.pop("coluna", None)
    else:
        item["coluna"] = incoming.coluna
    latest = incoming.descricao.strip()
    if item.get("descricao_origem") == item["descricao"]:
        item["descricao"] = latest
    item["descricao_origem"] = latest
    item["origem_id"] = incoming.origem_id
    previous = item.get("severidade_origem", item["severidade"].lower())
    changed = previous != incoming.severidade
    item["severidade_origem"] = incoming.severidade
    # Detecta reincidência: item volta de "ausente" ou "nao_avaliado"
    previous_round = item.get("rodada_anterior", item.get("rodada", "observado"))
    reopened = source_changed and item["status"].lower() == "corrigido"
    recidiva = previous_round in ("ausente", "nao_avaliado")
    if not (changed or reopened or recidiva):
        return
    motivo = "reincidencia" if (reopened or recidiva) else "mudanca_de_severidade"
    snapshot = {k: item.get(k) for k in ("status", "reteste", "data_correcao", "cvss", "severidade")}
    snapshot.update(data=date.today().isoformat(), severidade_origem=previous,
                    nova_severidade=incoming.severidade, motivo=motivo)
    item.setdefault("historico", []).append(snapshot)
    item.update(status="rascunho", reteste="pendente", data_correcao=None,
                cvss=None, severidade=incoming.severidade)

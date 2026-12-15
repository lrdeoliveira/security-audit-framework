"""Validação de vetores, comparação de registros e inventário de evidências."""
if __package__:
    from .audit_history import column_matches, current_items, origin_key
    from .audit_integrity import sign, authenticate, parse_json
else:
    from audit_history import column_matches, current_items, origin_key
    from audit_integrity import sign, authenticate, parse_json

import hashlib
import json
import os
import re

from pathlib import Path
from cvss import CVSS3, CVSS4
from cvss.constants4 import METRICS_VALUE_NAMES
from cvss.exceptions import CVSSError


def validate_cvss(value):
    match = re.fullmatch(r"(CVSS:(4\.0|3\.1)/\S+?)(?: \((10\.0|[0-9]\.[0-9])\))?", str(value))
    if not match:
        raise ValueError("Use CVSS:4.0/... ou CVSS:3.1/... com nota opcional (0.0 a 10.0).")
    vector, version, declared = match.groups()
    try:
        if version == "4.0":
            parsed = CVSS4(vector)
            keys = [field.split(":")[0] for field in vector.split("/")[1:]]
            if keys != [key for key in METRICS_VALUE_NAMES if key in keys]:
                raise ValueError("Métricas CVSS 4.0 fora da ordem padrão.")
        else:
            parsed = CVSS3(vector)
    except CVSSError as exc:
        raise ValueError(f"Vetor inválido: {exc}") from exc
    score = f"{parsed.scores()[0]:.1f}"
    if declared and declared != score:
        raise ValueError(f"Nota declarada {declared} diverge da calculada ({score}).")
    return score


def index_findings(items):
    index = {}
    for item in items:
        origin = origin_key(item)
        stable = item.get("chave") or origin
        # As chaves geradas acompanham o histórico local. A posição de origem
        # identifica a mesma observação entre auditorias independentes.
        if origin and re.fullmatch(r"semgrep:[0-9a-f]{64}(?::[0-9]+)?", stable):
            stable = origin
        key = ("id", stable) if stable else (
            "texto", item["titulo"].strip(), item["localizacao"].strip())
        if key in index:
            raise ValueError(f"Comparação ambígua entre {index[key]['id']} e {item['id']}.")
        index[key] = item
    return index


def compare(before, after):
    if before["meta"]["produto"] != after["meta"]["produto"]:
        raise ValueError("As auditorias devem pertencer ao mesmo produto.")
    old = index_findings(current_items(before["achados"]))
    new = index_findings(current_items(after["achados"]))
    unassessed = index_findings(i for i in after["achados"] if i.get("rodada") == "nao_avaliado")
    sources_before = before.get("ingestao", {}).get("fontes", {})
    sources_after = after.get("ingestao", {}).get("fontes", {})
    # Detecta diferença de escopo (configs de inclusão de diretórios) entre auditorias
    scope_changed = sources_before != sources_after

    def automatic(index):
        return {k: item for k, item in index.items()
                if k[0] == "id" and re.fullmatch(r"semgrep:[0-9a-f]{64}", k[1])}

    aliases = column_matches(automatic(old), automatic(new))
    for current, prior in aliases.items():
        new[prior] = new.pop(current)
    result = {"produto": after["meta"]["produto"],
              "anterior": str(before["meta"]["data_inicio"]),
              "atual": str(after["meta"]["data_inicio"]),
              "novos": [], "ausentes": [], "nao_avaliados": [], "alterados": [], "inalterados": []}
    for key in sorted(old.keys() | new.keys()):
        a, b = old.get(key), new.get(key)
        item = b or a
        entry = dict(titulo=item["titulo"], localizacao=item["localizacao"], coluna=item.get("coluna"), chave=item.get("chave"),
                     id_anterior=a and a["id"], id_atual=b and b["id"])
        if not a or not b:
            group = "novos" if b else "ausentes"
            if not b and (key in unassessed or (sources_after and a.get("origem_id")
                          and a["origem_id"].partition(":")[0] not in sources_after)):
                group = "nao_avaliados"
        else:
            changes = {k: [a.get(k), b.get(k)] for k in ("status", "severidade", "reteste", "cvss", "titulo", "localizacao",
                                                         "coluna", "titulo_origem", "impacto", "descricao", "descricao_origem", "remediacao")
                       if a.get(k) != b.get(k)}
            group = "alterados" if changes else "inalterados"
            entry["mudancas"] = changes
        result[group].append(entry)
    # Adiciona metadado sobre mudança de escopo para relatórios
    if scope_changed:
        result["escopo_alterado"] = True
        result["fontes_anterior"] = sources_before
        result["fontes_atual"] = sources_after
    return result


def inventory(folder):
    if folder.is_symlink() or not folder.is_dir():
        raise ValueError("Pasta evidencias/ ausente ou simbólica.")
    hashes = {}
    def fail(error):
        raise error

    for root, dirs, files in os.walk(folder, onerror=fail):
        for name in dirs + files:
            path = Path(root) / name
            if path.is_symlink():
                raise ValueError(f"Link simbólico não permitido: {path}")
            if path.is_dir():
                continue
            if not path.is_file():
                raise ValueError(f"Arquivo irregular: {path}")
            digest = hashlib.sha256()
            with path.open("rb") as stream:
                for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                    digest.update(chunk)
            hashes[path.relative_to(folder).as_posix()] = digest.hexdigest()
    return hashes


def evidence(directory, action, *, private_key=None, public_key=None):
    manifest = directory / "evidencias.sha256.json"
    signature = directory / "evidencias.sha256.json.sig"
    if (action == "create" and public_key) or (action == "verify" and private_key):
        raise ValueError("Use --private-key em create e --public-key em verify.")
    current = inventory(directory / "evidencias")
    if action == "create":
        if not current:
            raise ValueError("Nenhuma evidência encontrada.")
        payload = json.dumps(current, sort_keys=True, indent=2) + "\n"
        if signature.exists() or signature.is_symlink():
            raise ValueError("Assinatura já existente.")
        if private_key and directory.resolve() in private_key.resolve().parents:
            raise ValueError("Mantenha a chave privada fora da auditoria.")
        signed = sign(payload.encode(), private_key) if private_key else None
        with manifest.open("xb") as stream:
            try:
                stream.write(payload.encode())
                stream.flush()
                if signed:
                    with signature.open("xb") as out:
                        out.write(signed)
            except OSError:
                manifest.unlink()
                raise
        print(f"Manifesto criado com {len(current)} arquivo(s): {manifest}")
        return 0

    if manifest.is_symlink() or not manifest.is_file():
        raise ValueError("Manifesto ausente ou simbólico.")
    payload = manifest.read_bytes()
    if public_key or signature.exists() or signature.is_symlink():
        authenticate(payload, signature, public_key)
    saved = parse_json(payload)
    if not isinstance(saved, dict) or not saved or not all(
        isinstance(v, str) and re.fullmatch("[a-f0-9]{64}", v) for v in saved.values()
    ):
        raise ValueError("Manifesto inválido.")
    changes = {
        "adicionados": sorted(current.keys() - saved.keys()),
        "removidos": sorted(saved.keys() - current.keys()),
        "modificados": sorted(k for k in saved.keys() & current.keys() if saved[k] != current[k]),
    }
    print(json.dumps(changes, indent=2))
    return int(any(changes.values()))

"""Validação de vetores, comparação de registros e inventário de evidências."""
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


def index_findings(data):
    index = {}
    for item in data["achados"]:
        key = (item["titulo"].strip(), item["localizacao"].strip())
        if key in index:
            raise ValueError(f"Comparação ambígua entre {index[key]['id']} e {item['id']}.")
        index[key] = item
    return index


def compare(before, after):
    if before["meta"]["produto"] != after["meta"]["produto"]:
        raise ValueError("As auditorias devem pertencer ao mesmo produto.")
    old, new = index_findings(before), index_findings(after)
    result = {"produto": after["meta"]["produto"],
              "anterior": str(before["meta"]["data_inicio"]),
              "atual": str(after["meta"]["data_inicio"]),
              "novos": [], "ausentes": [], "alterados": [], "inalterados": []}
    for key in sorted(old.keys() | new.keys()):
        a, b = old.get(key), new.get(key)
        entry = dict(titulo=key[0], localizacao=key[1],
                     id_anterior=a and a["id"], id_atual=b and b["id"])
        if not a or not b:
            group = "novos" if b else "ausentes"
        else:
            changes = {k: [a.get(k), b.get(k)] for k in ("status", "severidade", "reteste", "cvss")
                       if a.get(k) != b.get(k)}
            group = "alterados" if changes else "inalterados"
            entry["mudancas"] = changes
        result[group].append(entry)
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


def evidence(directory, action):
    manifest = directory / "evidencias.sha256.json"
    current = inventory(directory / "evidencias")
    if action == "create":
        if not current:
            raise ValueError("Nenhuma evidência encontrada.")
        payload = json.dumps(current, sort_keys=True, indent=2) + "\n"
        with manifest.open("x", encoding="utf-8") as stream:
            stream.write(payload)
        print(f"Manifesto criado com {len(current)} arquivo(s): {manifest}")
        return 0

    if manifest.is_symlink() or not manifest.is_file():
        raise ValueError("Manifesto ausente ou simbólico.")
    saved = json.loads(manifest.read_text(encoding="utf-8"))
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

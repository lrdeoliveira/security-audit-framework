"""Regras de integridade dos arquivos locais de auditoria."""
from pathlib import Path
import hashlib
import json

import yaml


class StrictLoader(yaml.SafeLoader):
    def construct_mapping(self, node, deep=False):
        seen = set()
        for key_node, _ in node.value:
            key = self.construct_object(key_node, deep=deep)
            if key in seen:
                raise ValueError(f"Chave YAML duplicada na linha {key_node.start_mark.line + 1}")
            seen.add(key)
        return super().construct_mapping(node, deep)


def load_yaml(stream):
    return yaml.load(stream, Loader=StrictLoader)


def unique_pairs(pairs):
    result = dict(pairs)
    if len(pairs) != len(result):
        raise ValueError("Chave JSON duplicada")
    return result


def invalid_constant(value):
    raise ValueError(f"Constante JSON inválida: {value}")


def parse_json(text):
    return json.loads(text, object_pairs_hook=unique_pairs, parse_constant=invalid_constant)


def cycles(items):
    parents = {str(i.get("id")): str(i["deriva_de"]) for i in items
               if isinstance(i, dict) and i.get("deriva_de") is not None}
    done = set()
    for node in parents:
        path = set()
        while node in parents and node not in done:
            if node in path:
                yield node
                break
            path.add(node)
            node = parents[node]
        done.update(path)


SOURCES = {"semgrep", "trivy", "osv", "checkov", "gitleaks", "trufflehog"}


def snapshot(directory):
    folder = directory / "raw-scans"
    if folder.is_symlink() or not folder.is_dir():
        raise ValueError("Diretório raw-scans ausente ou simbólico.")
    hashes = {}
    for path in sorted(folder.glob("*.json")):
        if path.is_symlink() or not path.is_file() or path.stem not in SOURCES:
            raise ValueError(f"Fonte não reconhecida ou irregular: {path.name}")
        digest = hashlib.sha256()
        with path.open("rb") as stream:
            for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                digest.update(chunk)
        hashes[path.stem] = digest.hexdigest()
    if not hashes:
        raise ValueError("Auditoria inconclusiva. Nenhuma fonte reconhecida.")
    return hashes


def report_guard(source, output, fmt, data, public_key, verify):
    directory = source.parent
    if output.is_symlink() or output.suffix.lower() != "." + fmt:
        raise ValueError("Use um destino regular com a extensão do formato escolhido.")
    target = output.resolve()
    if {"raw-scans", "evidencias"} & {part.casefold() for part in target.parts}:
        raise ValueError("Destino reservado a arquivos originais.")
    if output.exists() and (not output.is_file() or output.samefile(source)):
        raise ValueError("Destino de laudo inválido.")
    if output.exists() and target != directory.resolve() / ("relatorio-final." + fmt):
        raise ValueError("O destino personalizado já existe.")
    root = directory / "evidencias"
    has_files = root.is_symlink() or (root.exists() and (not root.is_dir() or any(root.iterdir())))
    manifests = [directory / name for name in ("evidencias.sha256.json", "evidencias.sha256.json.sig")]
    has_manifest = any(p.exists() or p.is_symlink() for p in manifests)
    referenced = any(item.get("evidencias") for item in data["achados"])
    if public_key or has_files or has_manifest or referenced:
        if verify(directory, "verify", public_key=public_key):
            raise ValueError("Evidências divergentes. Laudo bloqueado.")


def check_references(directory, data):
    root = directory / "evidencias"
    for item in data["achados"]:
        ref = item.get("evidencias", "")
        if ref == "":
            continue
        path = directory / ref
        if (root.is_symlink() or path.is_symlink() or Path(ref).is_absolute()
                or ".." in Path(ref).parts or root.resolve() not in path.resolve().parents
                or not (path.is_file() or (path.is_dir() and any(
                    p.is_file() and not p.is_symlink() for p in path.rglob("*"))))):
            raise ValueError(f"{item['id']}: evidência ausente ou fora da pasta evidencias/")


def sign(payload, path):
    from cryptography.hazmat.primitives.serialization import load_pem_private_key
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    try:
        key = load_pem_private_key(path.read_bytes(), password=None)
    except TypeError as exc:
        raise ValueError("Chave protegida por senha não suportada.") from exc
    if not isinstance(key, Ed25519PrivateKey):
        raise ValueError("Informe chave privada Ed25519 PEM.")
    return key.sign(payload)


def authenticate(payload, signature, path):
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.serialization import load_pem_public_key
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    if not path or signature.is_symlink() or not signature.is_file():
        raise ValueError("Assinatura e chave pública confiável são obrigatórias.")
    key = load_pem_public_key(path.read_bytes())
    if not isinstance(key, Ed25519PublicKey):
        raise ValueError("Informe chave pública Ed25519 PEM.")
    try:
        key.verify(signature.read_bytes(), payload)
    except InvalidSignature as exc:
        raise ValueError("Assinatura inválida.") from exc


def check_sources(directory, data):
    folder = directory / "raw-scans"
    if "ingestao" not in data and not folder.exists() and not folder.is_symlink():
        return
    record = data.get("ingestao")
    if not isinstance(record, dict) or record.get("fontes") != snapshot(directory):
        raise ValueError("Auditoria inconclusiva. Refazer ingestão das fontes atuais.")
    if record.get("estado") != coverage(record):
        raise ValueError("Estado de ingestão inconsistente.")


def coverage(record):
    complete = (record["fontes"].keys() == SOURCES and record.get("minimo") == "info"
                and record.get("inclui_vendor") is True)
    return "completa" if complete else "parcial"


def check_semantic_consistency(directory, data):
    """
    SAF-038: Verifica consistência semântica entre registro e origem.
    Detecta quando o registro marca algo como 'ausente' mas a ocorrência está presente na origem.
    """
    import yaml
    
    raw_dir = directory / "raw-scans"
    if not raw_dir.exists() or raw_dir.is_symlink() or not raw_dir.is_dir():
        return  # Sem raw-scans para validar
    
    # Carrega todas as fontes brutas
    raw_data = {}
    for path in directory.glob("raw-scans/*.json"):
        if path.suffix != ".json" or path.stem not in SOURCES:
            continue
        try:
            with path.open("r", encoding="utf-8") as f:
                raw_data[path.stem] = yaml.safe_load(f)
        except Exception:
            continue  # Ignora arquivos inválidos
    
    # Índice de ocorrências por localização e regra
    source_index = {}
    for source_name, source_data in raw_data.items():
        if source_data is None:
            continue
        
        # Estruturas diferentes por scanner
        results = []
        if isinstance(source_data, dict) and "results" in source_data:
            results = source_data["results"]  # semgrep
        elif isinstance(source_data, list):
            results = source_data  # gitleaks, trivy, osv, etc.
        elif isinstance(source_data, dict) and "results" not in source_data:
            # trivy, osv, etc. podem ter estrutura diferente
            if "vulnerabilities" in source_data:
                results = source_data["vulnerabilities"]
            elif "leaks" in source_data:
                results = source_data["leaks"]
            elif "vulnerabilities" in str(source_data):
                # Busca recursiva por vulnerabilidades
                for key, val in source_data.items():
                    if isinstance(val, list) and val and isinstance(val[0], dict) and "VulnerabilityID" in val[0]:
                        results = val
                        break
        
        for result in results:
            if not isinstance(result, dict):
                continue
            
            # Extrai localização e identificador da regra
            loc = _extract_location(result)
            rule = _extract_rule(result)
            if loc and rule:
                key = (loc, rule)
                if key not in source_index:
                    source_index[key] = []
                source_index[key].append(result)
    
    # Verifica cada achado registrado
    for item in data.get("achados", []):
        if item.get("rodada") not in ("observado", "ausente"):
            continue
        
        loc = item.get("localizacao", "")
        rule = item.get("titulo", "").split("]", 1)[0].lstrip("[").split("/")[0].lower()
        if not loc:
            continue
        
        # Busca na fonte original
        key = (item.get("localizacao", ""), rule)
        found_in_source = key in source_index
        
        if item.get("rodada") == "ausente" and found_in_source:
            # SAF-038: Registro marcado como ausente mas presente na origem
            raise ValueError(
                f"SAF-038: Achado {item.get('id', '?')} marcado como 'ausente' "
                f"mas encontrado na origem ({item['localizacao']}). "
                f"Inconsistência semântica detectada."
            )
        
        if item.get("rodada") == "observado" and not found_in_source:
            # Aviso: registro observado mas não encontrado na fonte
            # Pode ser legítimo (ex: correção aplicada), apenas avisa
            pass  # Não bloqueia, apenas para informação


def _extract_location(result):
    """Extrai localização padrão de diferentes formatos de scanner."""
    if "path" in result and "start" in result:
        # semgrep
        line = result.get("start", {}).get("line", 1)
        return f"{result['path']}:{line}"
    elif "File" in result and "StartLine" in result:
        # gitleaks
        return f"{result['File']}:{result['StartLine']}"
    elif "SourceMetadata" in result:
        # trufflehog
        src = result.get("SourceMetadata", {}).get("Data", {}).get("Filesystem", {})
        return f"{src.get('file', '?')}:{src.get('line', '?')}"
    elif "Target" in result:
        # trivy
        return result.get("Target", "?")
    return ""


def _extract_rule(result):
    """Extrai identificador da regra/check de diferentes formatos."""
    if "check_id" in result:
        return result["check_id"]
    elif "RuleID" in result:
        return result["RuleID"]
    elif "DetectorName" in result:
        return result["DetectorName"]
    elif "VulnerabilityID" in result:
        return result["VulnerabilityID"]
    elif "check_id" in result:
        return result["check_id"]
    return ""

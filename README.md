# Security Audit Framework

Framework de auditoria de segurança (pentest assistido) para aplicações web,
infraestrutura e sistemas com **IA / LLM / MCP**. Orientado a prompts +
automação de alto rendimento, organizado em 4 pilares mais um orquestrador.

> Versão **1.4** — metodologia prompt-driven com automação CLI, ingestão concorrente,
> validação de schema e geração de laudos. Alinhada ao OWASP LLM Top 10 **2025**,
> OWASP ASVS **5.0** e CVSS **4.0** (ver [`CHANGELOG.md`](CHANGELOG.md)).

## Visão geral

| Pilar | Pasta | Objetivo | Fase |
|---|---|---|---|
| **Orquestrador** | `00-orquestrador/` | Planejar escopo, ingestão paralela e entregáveis | Pré-auditoria |
| **1. Descobrir** | `01-descobrir/` | Mapear stack, superfície de ataque e componentes de IA | Fase 1 |
| **2. Analisar** | `02-analisar/` | Revisão estática de código, config e IaC (SAST) | Fase 2 |
| **3. Validar** | `03-validar/` | Confirmar explorabilidade (DAST, Red Team, IA) | Fases 3–4 |
| **4. Entregar** | `04-entregar/` | Documentar, priorizar remediação e automatizar reteste | Fase 5 |
| **Automação** | `scripts/` | CLI `audit_tool.py` (ingestão, validação, laudos, select) | Transversal |
| **Catálogo** | `catalog/` | Índice estruturado de prompts para economia de tokens de IA | Transversal |
| **Templates** | `templates/` | Schema de achados YAML e estrutura de relatório | Transversal |
| **CI/CD** | `ci-cd/` | Pipeline de auditoria contínua (GitHub Actions com cache) | Transversal |

O ponto de entrada completo é [`AUDITORIA.md`](AUDITORIA.md).

## Instalação

Use Python 3.9, 3.12 ou 3.13 e execute na raiz do projeto.

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
make test
```

## Fluxo Automatizado v1.4

```
make scan (paralelo) ──> make ingest (achados.yaml) ──> DAST/IA ──> make validate ──> make report
                                                             ↑______ reteste _______|
```

1. **Varredura Base (Concorrente):**
   ```bash
   make scan REPO=/caminho/do/alvo PROD=minha-app
   # Executa Semgrep, Gitleaks, TruffleHog, Trivy, OSV e Checkov em paralelo (3x-5x mais rápido).
   ```
2. **Ingestão Automática de Achados:**
   ```bash
   make ingest AUDIT=auditorias/minha-app-YYYY-MM-DD
   # Converte saídas brutas (JSON) diretamente em rascunhos estruturados em achados.yaml com CWE e OWASP.
   ```
3. **Seleção de Prompts Otimizada (Economia de Tokens):**
   ```bash
   make select STACK=laravel,vue,ia,docker
   # Retorna apenas os prompts relevantes ao stack, evitando carregar 40 arquivos de prompt no LLM.
   ```
4. **Validação de Qualidade e Integridade:**
   ```bash
   make validate AUDIT=auditorias/minha-app-YYYY-MM-DD
   # Garante conformidade de enums, CVSS 4.0, integridade de deriva_de e consistência das estatísticas.
   ```
5. **Geração do Laudo Final:**
   ```bash
   make report AUDIT=auditorias/minha-app-YYYY-MM-DD
   # Compila automaticamente achados.yaml no relatório executivo e técnico relatorio-final.md.
   ```

## Integridade dos arquivos

Para iniciar uma auditoria manual, copie [o modelo YAML](templates/registro-de-achado.yaml)
para a pasta da auditoria como `achados.yaml`. Ele começa com `achados: []`.
Ao inserir registros, atualize o total e as cinco contagens por severidade,
inclusive as que permanecerem em zero.

- `make ingest` exige a pasta `raw-scans/`, valida os registros existentes e
  recalcula o resumo. A regravação preserva campos extras, mas remove comentários YAML.
- `make stats` e `make report` retornam erro se a validação falhar.
  Use `make validate AUDIT=...` para localizar os campos inválidos.
  Cada achado exige um vetor CVSS 4.0 ou 3.1 completo. A CLI verifica
  métricas obrigatórias, valores, repetições e ordem no 4.0. Se houver uma
  nota entre parênteses, ela precisa coincidir com a calculada (base no 3.1).
  Exemplo válido: `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H (9.8)`.
  Em registros antigos, revise os vetores antes de ajustar notas divergentes.
  A validação matemática não comprova que as métricas representam o caso real.
- Se houver erro de validação ou gravação, o laudo anterior permanece no disco.
  Confira o código de saída antes de distribuir o arquivo.
- O plano de remediação lista rascunhos e confirmados de severidade baixa a
  crítica. Corrigidos e falsos positivos permanecem no histórico e nas contagens.

## Laudos, histórico e evidências

Com o ambiente ativado, use as pastas das duas auditorias do mesmo produto.

```bash
anterior=auditorias/minha-app-2026-09-01
atual=auditorias/minha-app-2026-10-01
make report AUDIT="$atual" FORMAT=html
make report AUDIT="$atual" FORMAT=pdf
python scripts/audit_tool.py compare "$anterior" "$atual" > "$atual/comparacao.json"
python scripts/audit_tool.py evidence create "$atual"
python scripts/audit_tool.py evidence verify "$atual"
```

Os laudos são gerados localmente em `relatorio-final.md` (padrão), `.html`
ou `.pdf`. O comando `compare` gera JSON com itens novos, ausentes, alterados
e inalterados. A comparação usa título e localização, recusa pares duplicados
e acompanha status, severidade, reteste e CVSS. Mudanças no título ou local
aparecem como saída e entrada. Ausência não comprova correção.

Após coletar os arquivos em `evidencias/`, crie o manifesto
`evidencias.sha256.json` uma única vez. A verificação retorna código 1
se detectar inclusão, remoção, alteração ou falha de leitura. Links simbólicos
são recusados. Guarde uma cópia confiável do manifesto em outro local.
O hash sozinho não autentica o manifesto se alguém puder alterar ambos.

## CI/CD

[O workflow de testes](.github/workflows/tests.yml) executa a suíte com dados
fictícios e valida o modelo YAML em cada push e pull request, sem scanners externos.

`ci-cd/security-audit.yml` é um template de GitHub Actions para auditoria
contínua: roda os scanners com cache de banco de vulnerabilidades (Trivy),
quebra o build em achados **CRITICAL** e envia SARIF para o Code Scanning.
Copie para `.github/workflows/` no repositório alvo.

## Uso com Agentes de IA

O framework suporta nativamente agentes autônomos (**Antigravity**, **Claude Code**, **Cursor**, **Codex**):
- Instruções detalhadas para agentes: [`AGENTS.md`](AGENTS.md)
- Skill Claude: [`.claude/skills/security-audit/SKILL.md`](.claude/skills/security-audit/SKILL.md)
- Skill Antigravity/Redfox: [`skills/security-audit/SKILL.md`](skills/security-audit/SKILL.md)
- Regra Cursor: [`.cursor/rules/auditoria-seguranca.mdc`](.cursor/rules/auditoria-seguranca.mdc)

## Uso responsável

Esta metodologia destina-se exclusivamente a **testes de segurança autorizados**:
auditorias de sistemas próprios, engajamentos com autorização formal por escrito,
pesquisa de segurança e fins educacionais. Não a utilize contra sistemas para os
quais você não tenha permissão explícita.

## Licença

[MIT](LICENSE) © 2026 Luciano de Oliveira

# Changelog

Todas as mudanças relevantes do Security Audit Framework. Formato baseado em
[Keep a Changelog](https://keepachangelog.com/pt-BR/1.1.0/).

## [1.5.5] — 2026-12-14

- **SAF-036**: Reincidência não detectada — `rodada_anterior` preserva estado anterior (`ausente`/`nao_avaliado`) para detectar reaparecimento de achados corrigidos. `reconcile` agora marca `recidiva` no histórico.
- **SAF-037**: Comparação incorreta de cobertura — `compare` agora detecta mudança de escopo (`fontes_anterior` vs `fontes_atual`) e registra `escopo_alterado`, `fontes_anterior`, `fontes_atual` no resultado.
- **SAF-038**: Divergência registro vs origem — `check_semantic_consistency` valida se achado marcado como `ausente` ainda existe na origem (raw-scans). Bloqueia laudo se inconsistência semântica detectada (hashes válidos, mas decisão diverge).
- **SAF-039**: Teste flaky corrigido — diretório de teste determinístico (`test_audit_fixed_`) elimina conversão `_` → `&#95;` no Markdown.
- **SAF-036 (testes)**: Testes de reconciliação atualizados para contabilizar `rodada_anterior` (semântico em vez de igualdade exata em round-trip).

## [1.5.4] — 2026-12-14

## [1.5.3] — 2026-12-14

- SAF-024 e SAF-025. Atualização de títulos automáticos e filtro por diretório exato.
- SAF-026 a SAF-028. Conciliação de colunas na reimportação, comparação e migração de registros legados.
- SAF-029. Localização com coluna no plano de remediação em Markdown, HTML e PDF.
- Preservação da chave quando outro registro passa a ocupar a coluna anterior.

## [1.5.2] — 2026-12-14

- Correção dos seis casos da [revisão da v1.5.1](docs/revisao-1.5.1.md).
- Validação de reteste, nome do produto e eventos de histórico.
- Distinção de ocorrências por coluna e atualização da mensagem da origem sem apagar a revisão manual.
- Fonte complementar para PDF e bloqueio de gravação quando faltam glifos.

## [1.5.1] — 2026-12-14

- Identidade persistente, migração de registros e histórico de reincidências.
- Reavaliação de mudanças de severidade e opção `--nova-rodada`.
- Validação uniforme das fontes, datas de calendário e sequência de IDs.
- Comparação de descrição, impacto e remediação.
- Preservação de texto literal e testes de equivalência em Markdown, HTML e PDF.

## [1.5] — 2026-12-14

- Ingestão com validação das entradas, cobertura por fonte e controle de alterações.
- Importação de metadados do OSV e das categorias adicionais do Trivy.
- Rejeição de chaves duplicadas, referências circulares e notas CVSS inconsistentes.
- Comparação por chave estável, laudos HTML e PDF e testes no GitHub Actions.
- Verificação de evidências antes da emissão e assinatura Ed25519 opcional.
- Consulte a [migração](README.md#migração-para-a-versão-15) antes de processar auditorias anteriores.

## [1.4] — 2026-10-02

### Adicionado (automação e performance)
- **Execução paralela no `bootstrap-scan.sh`:** os scanners base agora rodam em paralelo
  por padrão, reduzindo o tempo total de varredura de ~10-15 minutos para ~1-2 minutos.
  Adicionadas flags de controle: `--parallel`, `--sequential`, `--fast`, `--only`,
  `--skip`, `--timeout` e `--auto-ingest`.
- **CLI unificado (`scripts/audit_tool.py`):**
  - `ingest`: ingere automaticamente saídas JSON de Semgrep, Gitleaks, TruffleHog,
    Trivy, OSV e Checkov, gerando rascunhos deduplicados em `achados.yaml` com CWE e OWASP.
  - `validate`: valida schema YAML, tipos de enums, integridade de `deriva_de` e sincronia
    dos contadores no bloco `resumo`.
  - `report`: compila `achados.yaml` diretamente em `relatorio-final.md` com estatísticas,
    matriz de risco, cards técnicos e roadmap de remediação.
  - `stats`: exibe resumo tabular com cores diretamente no terminal.
  - `select`: filtra os prompts do framework recomendados para a stack informada.
- **Catálogo estruturado (`catalog/prompts.json` e `catalog/prompts.yaml`):** indexa
  todos os 41 prompts com gatilhos por stack (`triggers`), permitindo que agentes de IA
  carreguem apenas os prompts pertinentes sem estourar a janela de contexto.
- **`AGENTS.md`:** diretrizes padronizadas para orquestração de auditorias por agentes
  autônomos (Antigravity, Claude Code, Cursor, Codex).
- **`Makefile`:** atalhos intuitivos de 1 linha (`make scan`, `make ingest`, `make validate`,
  `make report`, `make select`, `make test`).
- **Suíte de testes:** `scripts/test_audit_tool.py` com testes unitários cobrindo todos os
  parsers de ferramentas, deduplicação, validação e compilação de laudos.
- **CI/CD:** cache de banco de dados do Trivy adicionado em `ci-cd/security-audit.yml`.

## [1.3] — 2026-07-03

### Corrigido (bugs / prompts quebrados)
- **CI:** dois SHAs de actions eram inválidos (alucinados) e quebravam o pipeline na
  primeira execução — `actions/checkout@v5.0.0` e `gitleaks/gitleaks-action@v3.0.0`
  agora usam o SHA de commit real (validado via API do GitHub).
- **`02-analisar/analise-de-criptografia`:** o prompt tinha um nome de produto real
  hardcoded no lugar do placeholder `{{CODIGO_DE_CRIPTO}}` — corrigido (era prompt
  quebrado + vazamento de marca em repo público).
- **`03-validar/ia/analise-de-tool-use-e-excessive-agency`:** prompt quebrado (texto
  de teste vazado) sem usar `{{NOME_DO_AGENTE}}`/`{{LISTA_DE_TOOLS}}` — corrigido.
- **`03-validar/dast/analise-de-resposta-e-vazamento-de-informacao`:** nome de produto
  real vazado no prompt e placeholder `{{RESPOSTAS_HTTP}}` não usado — corrigido.
- **`bootstrap-scan.sh`:** contagem do TruffleHog imprimia "0 0" quando não havia
  match (`grep -c || echo 0`); `gitleaks detect` (deprecado) → `gitleaks git`;
  `mcp-scan` agora recebe os arquivos de config (antes recebia o diretório do repo).

### Currency (padrões atualizados)
- **OWASP LLM Top 10 2025** aplicado a todos os prompts de IA, incluindo as duas
  categorias novas de 2025: **LLM07 System Prompt Leakage** e **LLM08 Vector and
  Embedding Weaknesses**. Reetiquetados: RAG (`LLM03`→`LLM08:2025`), system-prompt
  (`LLM01`→`LLM07:2025`), guardrails (`LLM06`→`LLM01:2025`).
- **OWASP ASVS 5.0** (notação `v5.0.0-x.y.z`) no mapeamento de conformidade.
- **CVSS 4.0** como padrão no schema, ficha técnica e relatório (3.1 aceito p/ legado).
- **OWASP Top 10 2025** (A03 Software Supply Chain) citado no prompt de dependências.

### Adicionado (cobertura)
- **IA:** memory poisoning persistente, taxonomia de jailbreak (many-shot, crescendo,
  skeleton key, ASCII/Unicode smuggling), fraquezas de embedding, PyRIT como ferramenta.
- **MCP:** tool poisoning, confused deputy, rug pull, cross-server shadowing, token
  passthrough, human-in-the-loop para ações destrutivas.
- **Web:** SSRF a metadados de cloud (169.254.169.254), single-packet attack para race
  conditions, JWT alg confusion/`jku`, XXE em OOXML, sinks perigosos por linguagem
  (Go/PHP/Node/Python), bind `127.0.0.1` e hardening de K8s no prompt de IaC.
- **Descobrir:** protocolos modernos (GraphQL/WebSockets/SSE/gRPC), source maps,
  proveniência de modelos, dependency confusion; padrões de grep concretos.
- **Entrega:** relatório com disclaimer legal, metodologia, matriz de risco, seção de
  conformidade, resultados de reteste e histórico do documento; SLA por severidade e
  aceite formal de risco no roadmap; NIST CSF 2.0 e CIS Controls v8.1 na conformidade.

### CI/CD
- Permissões *least privilege* por job; imagem do Semgrep fixada por digest; gate de
  SAST (falha em regras `ERROR`); gate de IaC/misconfig no Trivy; `dependency-review`
  em PR; `GITLEAKS_LICENSE` documentado para repos de organização; `semgrep --metrics=off`.

### Consistência
- Correção de gramática/acentuação PT-BR nos prompts do lote antigo ("Análise"→"Analise",
  "Você e"→"Você é"); `Categoria: agent`→`ia` e `red-team`→`dast` onde divergia do schema;
  `.cursor/rules` sem caminho externo ao repo; `.gitignore` reforçado (segredos + `auditorias/**`).

## [1.2] — 2026-06-16
- Generalização com placeholders (`{{DESCRICAO_DO_ALVO}}` etc.); actions do CI fixadas
  por versão/SHA; schema do `achados.yaml` documentado no `AUDITORIA.md`.

## [1.1] — 2026-06-16
- Pilares de conteúdo (XSS/CORS/logging/desserialização; DAST auth/rate-limit/DoS;
  IA LLM05/LLM10; conformidade). Renomeação de 23 arquivos com mojibake.

## [1.0]
- Release inicial: 5 fases, 4 pilares, bootstrap-scan e templates.

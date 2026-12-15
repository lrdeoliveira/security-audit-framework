# Security Audit Framework

Framework de auditoria de segurança (pentest assistido) para aplicações web,
infraestrutura e sistemas com **IA / LLM / MCP**. Orientado a prompts +
automação de alto rendimento, organizado em 4 pilares mais um orquestrador.

> Versão **1.5.4** — metodologia prompt-driven com automação CLI, ingestão concorrente,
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

## Fluxo Automatizado v1.5.4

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
  Achados confirmados ou corrigidos exigem um vetor CVSS 4.0 ou 3.1 completo. A CLI verifica
  métricas obrigatórias, valores, repetições e ordem no 4.0. Se houver uma
  nota entre parênteses, ela precisa coincidir com a calculada (base no 3.1).
  Exemplo válido: `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H (9.8)`.
  Em registros antigos, revise os vetores antes de ajustar notas divergentes.
  A validação matemática não comprova que as métricas representam o caso real.
- Se houver erro de validação ou gravação, o laudo anterior permanece no disco.
  Confira o código de saída antes de distribuir o arquivo.
- O plano de remediação lista rascunhos e confirmados de severidade baixa a
  crítica. Corrigidos e falsos positivos permanecem no histórico e nas contagens.

### Reconciliação na versão 1.5.4

O importador normaliza todos os lotes antes de alterar o registro. Duplicatas
idênticas contam uma vez. Se a mesma identidade tiver mensagens, severidades
ou outros campos divergentes, a importação falha e informa o arquivo, a
localização e os campos em conflito. Revise a origem antes de tentar novamente.
O YAML anterior permanece no disco.

| Campo `rodada` | Significado |
|---|---|
| `observado` | O registro está presente na fonte da rodada. |
| `ausente` | A fonte foi lida e a ocorrência não apareceu. |
| `nao_avaliado` | A fonte faltou ou o diretório foi filtrado. |

O bloco `resumo` do YAML continua contando **todos** os registros para manter
o histórico e a sequência de IDs. O resumo do laudo, a matriz, o plano de
remediação e `stats` usam a rodada atual e os registros manuais. Registros
legados sem o campo `rodada` contam como atuais até a reimportação. Consulte
a seção **Histórico fora da rodada** antes de encerrar pendências. A ausência
por si só mantém a decisão anterior e não comprova correção.

Na comparação, `nao_avaliados` distingue fontes sem avaliação de ocorrências
ausentes. Entre auditorias independentes, as posições de origem têm preferência
sobre chaves automáticas do Semgrep. As chaves manuais continuam prioritárias.
Quando várias colunas de uma mesma regra e linha se deslocam pela mesma
distância, o importador alinha os pares restantes em ordem após os pares
exatos. Essa associação é uma inferência. Revise deslocamentos não uniformes,
que podem produzir registros novos e antigos fora da rodada.

Se `evidencias` estiver preenchido, informe um caminho relativo sob
`evidencias/` para arquivo ou pasta com conteúdo. Para indicar que não há
referência, omita o campo ou use uma string vazia. A emissão do laudo também
verifica o manifesto.

### Atualização para a versão 1.5.3

- A reimportação atualiza o título gerado pela fonte. Quando o auditor altera
  o título, o laudo preserva a revisão e apresenta o valor de `titulo_origem`
  separadamente. Para registros anteriores, a CLI reconhece os títulos
  automáticos do TruffleHog e preserva outros títulos sem referência anterior.
- O filtro de diretórios compara segmentos completos, com barras simples ou
  invertidas. Por exemplo, `vendor/` é ignorado e `myvendor/` é preservado.
- A conciliação prioriza correspondências exatas. Se restar apenas um par
  para a mesma regra, arquivo e linha, a CLI trata a mudança de coluna como
  alteração do registro. A coluna pode aparecer, mudar ou deixar de ser
  informada. O ID e a chave continuam associados ao registro. Uma posição
  reutilizada recebe uma chave distinta quando a anterior já estiver em uso.
- Na migração de uma ocorrência antiga sem coluna para várias posições, o
  histórico acompanha a menor coluna disponível. No sentido inverso, quando
  não há como identificar qual ocorrência perdeu a coluna, a importação
  falha e mantém o YAML anterior. Confira a fonte antes de repetir a operação.
- A comparação inclui mudanças de coluna. O detalhamento e o plano de
  remediação mostram arquivo, linha e coluna quando disponíveis.

### Atualização para a versão 1.5.2

- Informe `meta.produto` como texto não vazio. Use aspas se o nome se parecer com uma data.
- Reabra achados com reteste reprovado antes de gerar o laudo. A combinação
  `corrigido` e `reprovado` bloqueia a validação. Cada evento de `historico`
  deve registrar data, motivo, status, reteste e severidades anterior, de origem e nova.
- A coluna do Semgrep distingue ocorrências na mesma linha. Ao migrar uma
  ocorrência antiga sem coluna, o importador associa seu ID à menor coluna
  informada para a regra e o local. Confira essa associação quando houver
  várias ocorrências. Para recuperar registros antes agrupados, reimporte a fonte original.
- `descricao_origem` guarda o texto mais recente. A CLI atualiza `descricao`
  automaticamente quando ainda coincide com a origem anterior. Se houver
  revisão manual ou faltar a referência anterior, preserva o texto e mostra
  as duas versões no laudo quando forem diferentes.

Para caracteres ausentes na fonte padrão do PDF, defina `AUDIT_PDF_FONT`
com o caminho de uma fonte TrueType local que cubra esses caracteres e
permita incorporação. A CLI tenta usar STHeiti Light no macOS se a variável
estiver ausente. Se faltar um glifo, a geração falha, informa o código
Unicode e preserva o PDF anterior.

```bash
AUDIT_PDF_FONT="/caminho/fonte.ttf" make report AUDIT="$atual" FORMAT=pdf
```

### Atualização para a versão 1.5.1

Atualize as dependências com `python -m pip install -r requirements.txt`.
Use datas reais no formato `AAAA-MM-DD`, inclusive ao copiar o modelo.
O fim da auditoria deve ser igual ou posterior ao início. A mesma regra
vale para correção e descoberta. Os IDs devem formar uma sequência de
`AUD-001` até o total de registros. A ordem das linhas é livre. Ao corrigir
lacunas antigas, mantenha as referências `deriva_de` e os vínculos das evidências.

A importação grava `origem_id` e `chave` com base na fonte, na identidade da
regra e na localização. O Semgrep usa a regra completa, mesmo quando dois
títulos abreviados coincidem. O importador tenta reconhecer registros antigos
pelos metadados originais. Revise registros antigos com títulos, descrições
ou locais editados. Uma mudança de localização pode gerar outra identidade.
Para correlacionar esses casos entre auditorias, mantenha a mesma `chave`
manual em ambas. Preserve o campo `origem_id` usado pela reingestão.

Uma mudança de severidade na fonte exige nova triagem. Um corrigido também
volta para triagem quando reaparece após ausência ou quando sua posição,
título ou descrição de origem mudam. A CLI salva o estado anterior em `historico`,
mantém o ID, volta para `rascunho`, deixa o reteste pendente e limpa a data
de correção e o CVSS para reavaliação. A simples reordenação da fonte mantém as decisões. Ausência não marca um registro como corrigido.

Repetir a importação dos mesmos bytes mantém a triagem. Para registrar
uma nova rodada com resultados idênticos, use o comando abaixo.

```bash
python scripts/audit_tool.py ingest auditorias/minha-app-2026-10-01 --nova-rodada
```

A validação das fontes considera a pasta do YAML independentemente do nome
do arquivo. O comparativo registra mudanças de descrição, impacto e remediação,
além dos campos de classificação. Os campos de texto são tratados como texto
literal nos laudos. A suíte lê o Markdown renderizado, o HTML e o texto do PDF
para verificar a preservação dos campos de exemplo.

### Migração para a versão 1.5

Ative o ambiente e execute `python -m pip install -r requirements.txt`.
Mantenha uma cópia do YAML antes da migração. Se houver `raw-scans/`, execute
`make ingest AUDIT=...` para registrar o SHA-256 das fontes. A ingestão
mantém os registros anteriores e adiciona os novos. Para uma nova rodada,
use outra pasta. Revise notas preexistentes e remova eventuais valores de
segredos importados por versões anteriores. Rascunhos e falsos positivos
aceitam `cvss: null`. Novos rascunhos não recebem vetores estimados.
A prioridade média dos avisos OSV é provisória e deve passar por triagem.

O campo `ingestao.estado` descreve a leitura das fontes, sem certificar a
execução dos scanners ou a cobertura do produto.

- **Completa** indica leitura de todos os seis formatos suportados sem os
  filtros de severidade e diretórios do importador.
- **Parcial** indica leitura de um subconjunto ou aplicação de filtros.
  É o resultado esperado com a configuração padrão.
- **Inconclusiva** indica falha. A CLI retorna código 1 e preserva o YAML
  anterior. Uma pasta vazia, JSON inválido, duplicado ou desconhecido e
  mudanças nas fontes após a ingestão bloqueiam o fluxo.
- **Manual** identifica um registro sem fontes brutas nem bloco de ingestão.

O importador lê relatórios locais do Semgrep, Gitleaks, TruffleHog (NDJSON),
Trivy, Checkov e OSV. O Trivy inclui dependências, configurações e metadados
de segredos. Mantenha outros arquivos JSON fora de `raw-scans/`.

## Laudos, histórico e evidências

Com o ambiente ativado, use as pastas das duas auditorias do mesmo produto.

```bash
anterior=auditorias/minha-app-2026-09-01
atual=auditorias/minha-app-2026-10-01
python scripts/audit_tool.py compare "$anterior" "$atual" > "$atual/comparacao.json"
python scripts/audit_tool.py evidence create "$atual"
python scripts/audit_tool.py evidence verify "$atual"
make report AUDIT="$atual" FORMAT=html
make report AUDIT="$atual" FORMAT=pdf
```

Os laudos são gerados localmente em `relatorio-final.md` (padrão), `.html`
ou `.pdf`. O comando `compare` gera JSON com itens novos, ausentes, alterados
e inalterados. Defina a mesma `chave` única e estável nos dois registros
para acompanhar mudanças de título e localização. Sem chave, a comparação
usa o par título e localização. Nessa situação, uma mudança nesses campos
aparece como saída e entrada. Pares ambíguos são recusados. Ausência não comprova correção.

Após coletar os arquivos em `evidencias/`, crie o manifesto
`evidencias.sha256.json` uma única vez. A verificação retorna código 1
se detectar inclusão, remoção, alteração ou falha de leitura. Links simbólicos
são recusados. Guarde uma cópia confiável do manifesto em outro local.
O hash sozinho não autentica o manifesto se alguém puder alterar ambos.

### Assinatura opcional com Ed25519

Se houver arquivos ou referências de evidência, o laudo exige um manifesto
válido. Sem evidências, omita os comandos de criação e verificação.
Em uma auditoria nova, para assinar, substitua a criação simples pela
sequência abaixo. Use uma chave privada Ed25519 PKCS#8 em PEM sem senha,
com acesso restrito, fora do repositório. Obtenha a chave pública PEM
de uma fonte confiável independente da pasta da auditoria.

```bash
python scripts/audit_tool.py evidence create "$atual" --private-key "$PRIVADA"
python scripts/audit_tool.py evidence verify "$atual" --public-key "$PUBLICA"
python scripts/audit_tool.py report "$atual" --format pdf --public-key "$PUBLICA"
```

Sempre informe `--public-key` quando a assinatura for obrigatória. Assim,
a remoção do arquivo `.sig` também bloqueia a emissão. A assinatura cobre
os caminhos e hashes do manifesto, não o YAML nem o conteúdo do laudo.
A CLI rejeita destinos em pastas de evidências ou fontes brutas, extensões
incompatíveis e arquivos personalizados preexistentes.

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

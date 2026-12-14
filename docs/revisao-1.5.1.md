# Revisão da CLI na v1.5.1

**Atualização da v1.5.2** — Os seis casos abaixo foram corrigidos e receberam
testes de regressão em `scripts/test_records.py`. Os resultados a seguir
descrevem o comportamento da versão anterior. Consulte as [orientações de
migração](../README.md#atualização-para-a-versão-152).

Em 14 de dezembro de 2026, a revisão do commit `6a21097` identificou seis
casos fora da suíte existente. O uso do laudo para encerrar pendências requer
revisão manual dos retestes e das ocorrências agrupadas até a correção dos
dois primeiros itens.

Os 39 testes de `make test` passaram e `python -m pip check` confirmou a
consistência das dependências instaladas. A revisão adicional usou arquivos
temporários fictícios. Nenhum scanner ou serviço de terceiros foi testado.
As prioridades abaixo refletem o impacto sobre a confiabilidade do laudo.

## Alta prioridade

### SAF-018 — Reteste reprovado fora das pendências

Em um registro válido, definir `status: corrigido` e `reteste: reprovado`.
Tanto `validate` quanto `report` retornaram 0. O achado permaneceu no
detalhamento, mas desapareceu do plano de remediação.

A validação deve impedir essa combinação e indicar os campos em conflito.
Ver `scripts/audit_tool.py`, funções `validate_data` e `generate_markdown_report`.

### SAF-019 — Ocorrências na mesma linha agrupadas

Um relatório fictício com a mesma regra, arquivo e linha em duas colunas
distintas (1 e 30) gerou um único registro. A identidade usa a linha sem a
coluna. A correção deve preservar as ocorrências distintas e manter os IDs
estáveis ao inverter a ordem e repetir a importação.

Ver `map_semgrep_to_finding` e `ingest_raw_scans` em `scripts/audit_tool.py`
e `identity` em `scripts/audit_history.py`.

## Prioridade média

### SAF-020 — Mensagem da origem desatualizada

Reimportar uma ocorrência na mesma localização com mensagem e severidade
alteradas. A nova severidade foi aplicada, mas o YAML manteve apenas a mensagem
anterior. Registrar separadamente a última mensagem da origem e a descrição
revisada pelo auditor para preservar as duas. Ver `scripts/audit_history.py`,
função `reconcile`.

### SAF-021 — Perda de caracteres no PDF

Com o escopo `Portal | São Paulo | 東京`, a exportação PDF retornou 0.
A extração com pypdf devolveu dois caracteres nulos no lugar de `東京`.
A inspeção da página renderizada confirmou dois quadrados no lugar do texto. Usar uma fonte com os glifos necessários ou bloquear
a emissão com uma mensagem clara quando não houver cobertura.

Ver `scripts/audit_exports.py`, função `render_pdf`.

### SAF-022 — Produto aceito pela validação quebra a comparação

O YAML `produto: 2026-01-01` sem aspas é interpretado como data. O comando
`validate` retornou 0 e `compare` terminou com `TypeError` ao gerar JSON.
Exigir texto não vazio em `meta.produto` e orientar o uso de aspas para
nomes que se parecem com datas. Ver `validate_data` em `scripts/audit_tool.py`.

### SAF-023 — Eventos de histórico sem estrutura

Com `historico: [42]`, a validação e a geração do laudo retornaram 0.
A validação atual confere apenas se o campo é uma lista. Conferir também
o tipo de cada evento, data, motivo, classificação anterior e nova severidade.
Ver `validate_data` em `scripts/audit_tool.py`.

## Critério de encerramento

Repetir os seis casos com testes automatizados, confirmar o resultado em cada
versão de Python da integração contínua e conferir o PDF visualmente.

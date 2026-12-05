# webhook-replay-audit

Lê um log de webhooks assinados e mostra quais entregas uma verificação só de assinatura aceitaria, mas que não deveriam ser processadas.

Independent demo, not affiliated with Mollica IT. Demo independente, sem ligação com a Mollica IT nem com o cliente dela. Os dados de exemplo são inventados.

## Problema

Em fluxos de pagamento, o servidor recebe webhooks como `payment.succeeded`. Muita integração confere só o HMAC e processa. Só que um HMAC válido não diz que o evento é novo. O mesmo evento reenviado, um corpo antigo reaproveitado ou um evento atrasado passam na assinatura e podem gerar cobrança ou entrega em dobro. Isso importa mais quando quem consome o webhook é um agente de IA que age sozinho.

## O que a ferramenta confere

O esquema é o do tipo Stripe: cabeçalho `t=<segundos>,v1=<hex>`, com HMAC-SHA256 de `"<t>.<corpo>"`.

| Código | Quando aparece |
|---|---|
| `missing_signature` | sem cabeçalho de assinatura |
| `malformed_signature` | cabeçalho sem `t=` ou `v1=` legíveis |
| `bad_signature` | o HMAC não bate com o corpo (corpo alterado ou segredo errado) |
| `stale_timestamp` | assinatura válida, mas feita há mais de 300 s (muda com `--tolerance`) |
| `duplicate_event` | o mesmo `id` de evento já chegou antes |
| `out_of_order` | evento mais antigo que outro já visto para o mesmo `object_id` |

O relatório também compara quantas entregas um check só de HMAC aceitaria e quantas esta auditoria aceita.

## Como rodar

Python 3.12 (a versão do CI; rodei local com 3.15), sem dependências. Para os testes: `pip install pytest`.

```sh
python examples/make_sample.py
python -m webhook_replay_audit examples/deliveries.jsonl --secret whsec_example_not_real
python -m pytest -q
```

O comando sai com código 1 se achar algo e 0 se o log estiver limpo.

Formato do log: uma linha JSON por entrega, com `received_at` (ISO 8601), `signature` e `body`. O `body` é um JSON em texto com `id`, `object_id` e `created` (segundos).

## Resultado no exemplo

O arquivo de exemplo tem 8 entregas inventadas. Um check só de HMAC aceita 6. Três delas não deveriam passar: um evento duplicado, um corpo antigo reenviado e um evento atrasado. A auditoria aceita 3 e marca as outras 5 (a entrega 5 aparece com dois códigos).

## What was tested

- 13 testes automáticos, todos offline, rodam no GitHub Actions (`.github/workflows/test.yml`) e na minha máquina.
- Cada código de achado tem um teste. Também há teste da tolerância configurável, do `out_of_order` só dentro do mesmo objeto, do código de saída e dos números do exemplo acima.

## What was not tested

- Nenhum webhook real de provedor nenhum. A assinatura segue o formato do tipo Stripe, mas não conferi contra a documentação nem contra um provedor específico.
- Comparação de tempo constante: uso `hmac.compare_digest`, mas não medi vazamento por tempo.
- Logs grandes. Tudo é carregado em memória.
- Vários segredos ao mesmo tempo (rotação de chave) e outros esquemas de assinatura (várias versões `v1`, base64, cabeçalhos diferentes).
- Outro fuso ou formato de data além de ISO 8601 com `datetime.fromisoformat`.
- Não decide o que fazer com o achado: só aponta.

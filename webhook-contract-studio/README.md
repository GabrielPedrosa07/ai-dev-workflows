# Webhook Contract Studio — Validação de Payloads JSON em Integrações de APIs

![Fluxo de estudo: Validação de contratos JSON para webhooks com apoio de IA](preview.png)

Pequeno projeto de estudo em **Python 3.13** (apenas biblioteca padrão) para validar contratos JSON de eventos e webhooks comuns em integrações de delivery e social commerce/marketplaces (padrões semelhantes aos usados em plataformas como iFood e TikTok Shop).

## O que este estudo resolve
Ao integrar APIs externas, mudanças sutis no JSON — um campo inteiro vindo como string, booleano passando despercebido em Python (`isinstance(True, int)`), moeda inesperada ou campo novo de versionamento — costumam gerar erros silenciosos.

Este validador checa:
- Presença de campos obrigatórios na raiz e em objetos aninhados
- Tipagem estrita (tratando a pegadinha de `bool` como subclasse de `int` em Python)
- Moedas permitidas e valores negativos
- Alertas de campos extras para perceber mudanças de contrato da API cedo

## Como rodar
```bash
python validator.py delivery_order_event sample_delivery.json
python -m unittest discover -v
```

## Onde Claude, ChatGPT e Antigravity ajudam nesse fluxo
- **Mapear documentações grandes de API:** transformar exemplos JSON de webhooks em contratos explícitos e cenários de borda.
- **Gerar fixtures e testes rápidos:** criar casos válidos, payloads corrompidos e simulações de versionamento antes de integrar em produção.

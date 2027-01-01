# hmac-webhook-verifier

Estudo prático em **Python 3.13 (apenas biblioteca padrão)** sobre validação de assinaturas **HMAC-SHA256** em webhooks — padrão adotado por APIs de pagamentos, delivery e marketplaces — cobrindo preservação dos bytes originais da requisição, comparação em tempo constante, proteção contra *replay attacks* e rotação de chaves sem *downtime*.

![Interface interativa do hmac-webhook-verifier](preview.png)

## O que este laboratório demonstra

1. **Verificação sobre os bytes brutos (`raw_body`)**
   - A assinatura HMAC precisa ser calculada exatamente sobre os bytes recebidos antes de chamar `json.loads()`. Re-serializar um JSON altera espaçamento e ordem de chaves e invalida a assinatura legítima.
2. **Comparação em tempo constante (`hmac.compare_digest`)**
   - Evita vazamento por *timing attacks* na comparação hexadecimal do digest SHA-256.
3. **Proteção contra Replay Attack em duas camadas**
   - **Janela de timestamp (`±300s`)**: rejeita requisições com `X-Webhook-Timestamp` antigo (`401 TIMESTAMP_EXPIRED`) ou adiantado (`401 TIMESTAMP_IN_FUTURE`).
   - **Cache de entregas (`ReplayCache`)**: bloqueia reenvios duplicados do mesmo `X-Delivery-Id` dentro da janela ativa (`409 REPLAY_DETECTED`).
4. **Rotação de segredos sem indisponibilidade**
   - Aceita chaves `active` e `previous` durante a janela de transição e informa qual slot validou a requisição (`matched_key_slot`).

## Como executar e testar

Requer **Python 3.11+** (testado em Python 3.13.7, sem dependências externas):

```bash
cd hmac-webhook-verifier
python -m unittest discover -v
python verifier.py --demo
```

Para abrir o inspetor visual interativo conectado ao backend Python (`POST /webhooks/verify`):

```bash
python verifier.py --serve --port 8094
```

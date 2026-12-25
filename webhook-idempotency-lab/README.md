# webhook-idempotency-lab

Laboratório educacional em **Node.js (ES Modules, zero dependências externas)** para estudar como proteger consumidores de webhooks contra entregas duplicadas, payloads divergentes e falhas transitórias usando **chaves de idempotência + hash SHA-256 + fila com backoff exponencial e Dead-Letter Queue (DLQ)**.

![Preview da interface interativa](preview.png)

## O que este projeto resolve na prática

Em integrações de pedidos e marketplaces, o mesmo evento de webhook costuma ser reenviado mais de uma vez quando há instabilidade de rede ou timeout do consumidor. Sem controle de idempotência, isso gera duplicidade de cobrança, estoque ou despacho.

Este módulo implementa três camadas de proteção:

1. **`IdempotencyStore` (`src/idempotencyStore.js`)**
   - Normaliza o JSON recursivamente (independente da ordem das chaves) e gera um **SHA-256** (`hashPayload`).
   - Se a mesma `Idempotency-Key` chegar enquanto o evento está em andamento, devolve conflito `409 EVENT_IN_PROGRESS`.
   - Se a chave já foi concluída com o mesmo payload, devolve a resposta cacheada com `X-Idempotent-Replay: true` sem reexecutar efeitos colaterais.
   - Se a mesma chave for reutilizada com payload diferente, bloqueia com `422 PAYLOAD_MISMATCH`.
   - Suporta expiração automática por TTL.

2. **`RetryQueue` (`src/retryQueue.js`)**
   - Reexecuta falhas transitórias usando **backoff exponencial** (`baseDelayMs * 2^attempt`).
   - Move eventos que esgotam `maxRetries` para uma **Dead-Letter Queue (`deadLetterQueue`)** para inspeção manual.

3. **Servidor HTTP & Interface Workbench (`src/server.js` + `demo/index.html`)**
   - Endpoint `POST /webhooks/orders` e `GET /api/state`.
   - Interface web interativa em dark mode para testar entregas normais, rajadas de reenvio, divergência de hash (`422`) e recuperação com backoff.

## Como executar e testar

Requer **Node.js 20+** (testado no Node 22.17.1):

```bash
cd webhook-idempotency-lab
npm test
npm start
```

Depois de iniciar com `npm start`, acesse `http://127.0.0.1:3080` para usar a interface web ou envie um webhook para `POST /webhooks/orders`.

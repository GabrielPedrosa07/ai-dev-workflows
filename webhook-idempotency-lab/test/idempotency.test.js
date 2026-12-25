import test from "node:test";
import assert from "node:assert/strict";
import { IdempotencyStore, hashPayload } from "../src/idempotencyStore.js";
import { RetryQueue, computeBackoffDelay } from "../src/retryQueue.js";
import { createWebhookServer } from "../src/server.js";

test("hashPayload produces identical SHA-256 regardless of key order", () => {
  const a = { orderId: "ORD-101", totalCents: 5490, meta: { b: 2, a: 1 } };
  const b = { meta: { a: 1, b: 2 }, totalCents: 5490, orderId: "ORD-101" };
  assert.equal(hashPayload(a), hashPayload(b));
});

test("IdempotencyStore blocks duplicate replays and detects payload mismatch", () => {
  const store = new IdempotencyStore();
  const payload = { eventId: "evt-1", orderId: "ORD-101", totalCents: 5490 };

  const first = store.acquire("evt-1", payload);
  assert.equal(first.outcome, "NEW");

  const inFlight = store.acquire("evt-1", payload);
  assert.equal(inFlight.outcome, "IN_PROGRESS");

  store.complete("evt-1", 201, { ok: true });

  const replay = store.acquire("evt-1", payload);
  assert.equal(replay.outcome, "REPLAY");
  assert.equal(replay.record.replays, 1);

  const tampered = store.acquire("evt-1", { ...payload, totalCents: 9999 });
  assert.equal(tampered.outcome, "PAYLOAD_MISMATCH");
});

test("IdempotencyStore expires completed records after TTL", () => {
  let fakeNow = 1000;
  const store = new IdempotencyStore({ ttlMs: 500, now: () => fakeNow });
  const payload = { eventId: "evt-ttl", orderId: "ORD-202", totalCents: 1200 };

  assert.equal(store.acquire("evt-ttl", payload).outcome, "NEW");
  store.complete("evt-ttl", 201, { ok: true });

  fakeNow = 1600;
  const afterTtl = store.acquire("evt-ttl", payload);
  assert.equal(afterTtl.outcome, "NEW");
});

test("RetryQueue applies exponential backoff and recovers transient failures", async () => {
  const slept = [];
  const queue = new RetryQueue({
    maxRetries: 3,
    baseDelayMs: 50,
    maxDelayMs: 500,
    sleep: async (ms) => {
      slept.push(ms);
    },
  });

  let calls = 0;
  const outcome = await queue.process("evt-retry", { orderId: "ORD-303" }, async () => {
    calls += 1;
    if (calls < 3) {
      throw new Error("Transient 503 downstream");
    }
    return { confirmed: true };
  });

  assert.equal(outcome.status, "COMPLETED");
  assert.equal(outcome.attempts, 3);
  assert.deepEqual(slept, [50, 100]);
  assert.equal(computeBackoffDelay(2, 50, 500), 200);
});

test("RetryQueue sends exhausted jobs to Dead-Letter Queue", async () => {
  const queue = new RetryQueue({
    maxRetries: 2,
    baseDelayMs: 10,
    sleep: async () => {},
  });

  const outcome = await queue.process("evt-dlq", { orderId: "ORD-404" }, async () => {
    throw new Error("Permanent schema failure");
  });

  assert.equal(outcome.status, "DEAD_LETTER");
  assert.equal(outcome.attempts, 3);
  assert.deepEqual(outcome.delaysMs, [10, 20]);
  assert.equal(queue.deadLetterQueue.length, 1);
});

test("HTTP server enforces idempotency end-to-end on POST /webhooks/orders", async () => {
  let sideEffects = 0;
  const server = createWebhookServer({
    onOrderProcessed: async (payload) => {
      sideEffects += 1;
      return { orderId: payload.orderId, sideEffects };
    },
  });

  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address();
  const baseUrl = `http://127.0.0.1:${port}`;

  try {
    const payload = {
      eventId: "evt_ord_98421",
      eventType: "ORDER_CONFIRMED",
      orderId: "ORD-98421",
      totalCents: 6490,
    };

    const res1 = await fetch(`${baseUrl}/webhooks/orders`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "Idempotency-Key": "idem_98421",
      },
      body: JSON.stringify(payload),
    });
    assert.equal(res1.status, 201);
    assert.equal(res1.headers.get("x-idempotent-replay"), "false");
    const body1 = await res1.json();
    assert.equal(body1.status, "PROCESSED");
    assert.equal(sideEffects, 1);

    // Duplicate retry from marketplace webhook dispatcher
    const res2 = await fetch(`${baseUrl}/webhooks/orders`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "Idempotency-Key": "idem_98421",
      },
      body: JSON.stringify(payload),
    });
    assert.equal(res2.status, 201);
    assert.equal(res2.headers.get("x-idempotent-replay"), "true");
    const body2 = await res2.json();
    assert.equal(body2.replayed, true);
    assert.equal(body2.replaysCount, 1);
    assert.equal(sideEffects, 1);

    // Payload tampering with same Idempotency-Key
    const res3 = await fetch(`${baseUrl}/webhooks/orders`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "Idempotency-Key": "idem_98421",
      },
      body: JSON.stringify({ ...payload, totalCents: 100 }),
    });
    assert.equal(res3.status, 422);
    const body3 = await res3.json();
    assert.equal(body3.error, "PAYLOAD_MISMATCH");

    const stateRes = await fetch(`${baseUrl}/api/state`);
    assert.equal(stateRes.status, 200);
    const state = await stateRes.json();
    assert.equal(state.store.stats.uniqueAccepted, 1);
    assert.equal(state.store.stats.duplicatesBlocked, 1);
    assert.equal(state.store.stats.payloadMismatches, 1);
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});

import http from "node:http";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { IdempotencyStore } from "./idempotencyStore.js";
import { RetryQueue } from "./retryQueue.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const DEMO_DIR = path.resolve(__dirname, "..", "demo");

/**
 * Validates the incoming educational order webhook payload.
 *
 * @param {unknown} body
 * @returns {{ valid: boolean, errors: string[] }}
 */
export function validateWebhookPayload(body) {
  const errors = [];
  if (!body || typeof body !== "object" || Array.isArray(body)) {
    return { valid: false, errors: ["Payload must be a JSON object."] };
  }
  if (typeof body.eventId !== "string" || !body.eventId.trim()) {
    errors.push("Field 'eventId' (non-empty string) is required.");
  }
  if (typeof body.eventType !== "string" || !body.eventType.trim()) {
    errors.push("Field 'eventType' (non-empty string) is required.");
  }
  if (typeof body.orderId !== "string" || !body.orderId.trim()) {
    errors.push("Field 'orderId' (non-empty string) is required.");
  }
  if (typeof body.totalCents !== "number" || !Number.isInteger(body.totalCents) || body.totalCents < 0) {
    errors.push("Field 'totalCents' must be a non-negative integer.");
  }
  return { valid: errors.length === 0, errors };
}

/**
 * Creates the webhook HTTP server with idempotency + retry queue.
 *
 * @param {object} [options]
 * @param {IdempotencyStore} [options.store]
 * @param {RetryQueue} [options.queue]
 * @param {(payload: object, attempt: number) => Promise<object>} [options.onOrderProcessed]
 */
export function createWebhookServer(options = {}) {
  const store = options.store ?? new IdempotencyStore();
  const queue = options.queue ?? new RetryQueue({ maxRetries: 2, baseDelayMs: 25 });
  const processedEvents = [];

  const defaultHandler = async (payload) => {
    processedEvents.push({
      eventId: payload.eventId,
      orderId: payload.orderId,
      totalCents: payload.totalCents,
      processedAt: new Date().toISOString(),
    });
    return {
      accepted: true,
      orderId: payload.orderId,
      sideEffectCount: processedEvents.length,
    };
  };

  const handler = options.onOrderProcessed ?? defaultHandler;

  const server = http.createServer(async (req, res) => {
    const url = new URL(req.url ?? "/", "http://127.0.0.1");

    if (req.method === "GET" && (url.pathname === "/" || url.pathname === "/index.html")) {
      const htmlPath = path.join(DEMO_DIR, "index.html");
      if (fs.existsSync(htmlPath)) {
        res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
        fs.createReadStream(htmlPath).pipe(res);
        return;
      }
    }

    if (req.method === "GET" && url.pathname === "/api/state") {
      sendJson(res, 200, {
        store: store.snapshot(),
        queue: queue.snapshot(),
        processedCount: processedEvents.length,
      });
      return;
    }

    if (req.method === "POST" && url.pathname === "/webhooks/orders") {
      let rawBody = "";
      for await (const chunk of req) {
        rawBody += chunk;
      }

      let payload;
      try {
        payload = JSON.parse(rawBody || "{}");
      } catch {
        sendJson(res, 400, { error: "INVALID_JSON", message: "Request body is not valid JSON." });
        return;
      }

      const validation = validateWebhookPayload(payload);
      if (!validation.valid) {
        sendJson(res, 400, { error: "VALIDATION_ERROR", details: validation.errors });
        return;
      }

      const headerKey = req.headers["idempotency-key"];
      const idempotencyKey =
        typeof headerKey === "string" && headerKey.trim() ? headerKey.trim() : payload.eventId;

      const decision = store.acquire(idempotencyKey, payload);

      if (decision.outcome === "PAYLOAD_MISMATCH") {
        sendJson(res, 422, {
          error: "PAYLOAD_MISMATCH",
          idempotencyKey,
          expectedHash: decision.record.payloadHash,
          message: "Idempotency-Key reused with a different payload.",
        });
        return;
      }

      if (decision.outcome === "IN_PROGRESS") {
        sendJson(res, 409, {
          error: "EVENT_IN_PROGRESS",
          idempotencyKey,
          message: "An event with this Idempotency-Key is currently being processed.",
        });
        return;
      }

      if (decision.outcome === "REPLAY") {
        sendJson(
          res,
          decision.record.responseStatus ?? 200,
          {
            ...(decision.record.responseBody ?? {}),
            replayed: true,
            replaysCount: decision.record.replays,
          },
          { "X-Idempotent-Replay": "true" }
        );
        return;
      }

      const jobResult = await queue.process(idempotencyKey, payload, handler);

      if (jobResult.status === "DEAD_LETTER") {
        store.fail(idempotencyKey, jobResult.error ?? "Max retries exceeded");
        sendJson(res, 502, {
          error: "DOWNSTREAM_FAILED",
          idempotencyKey,
          attempts: jobResult.attempts,
          delaysMs: jobResult.delaysMs,
          deadLettered: true,
        });
        return;
      }

      const responseBody = {
        status: "PROCESSED",
        idempotencyKey,
        attempts: jobResult.attempts,
        delaysMs: jobResult.delaysMs,
        data: jobResult.result,
      };
      store.complete(idempotencyKey, 201, responseBody);
      sendJson(res, 201, responseBody, { "X-Idempotent-Replay": "false" });
      return;
    }

    sendJson(res, 404, { error: "NOT_FOUND" });
  });

  server.context = { store, queue, processedEvents };
  return server;
}

function sendJson(res, statusCode, body, extraHeaders = {}) {
  res.writeHead(statusCode, {
    "Content-Type": "application/json; charset=utf-8",
    ...extraHeaders,
  });
  res.end(JSON.stringify(body, null, 2));
}

const isMain = process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isMain) {
  const port = Number(process.env.PORT ?? 3080);
  const server = createWebhookServer();
  server.listen(port, "127.0.0.1", () => {
    console.log(`webhook-idempotency-lab listening on http://127.0.0.1:${port}`);
  });
}

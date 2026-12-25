import crypto from "node:crypto";

/**
 * Computes a deterministic SHA-256 hash for a JSON-serializable payload.
 * Keys are sorted recursively so equivalent JSON objects produce the same digest.
 *
 * @param {unknown} value
 * @returns {string}
 */
export function hashPayload(value) {
  const canonical = canonicalize(value);
  return crypto.createHash("sha256").update(canonical).digest("hex");
}

function canonicalize(value) {
  if (value === null || typeof value !== "object") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => canonicalize(item)).join(",")}]`;
  }
  const keys = Object.keys(value).sort();
  const entries = keys.map((key) => `${JSON.stringify(key)}:${canonicalize(value[key])}`);
  return `{${entries.join(",")}}`;
}

/**
 * In-memory idempotency store with TTL, in-flight lock detection, and payload hash verification.
 */
export class IdempotencyStore {
  /**
   * @param {object} [options]
   * @param {number} [options.ttlMs=86400000]
   * @param {() => number} [options.now]
   */
  constructor(options = {}) {
    this.ttlMs = options.ttlMs ?? 24 * 60 * 60 * 1000;
    this.now = options.now ?? (() => Date.now());
    /** @type {Map<string, object>} */
    this.records = new Map();
    this.stats = {
      uniqueAccepted: 0,
      duplicatesBlocked: 0,
      payloadMismatches: 0,
      inFlightConflicts: 0,
    };
  }

  /**
   * Attempts to acquire an idempotency lock or return a cached decision.
   *
   * @param {string} key
   * @param {unknown} payload
   * @returns {{ outcome: "NEW" | "REPLAY" | "IN_PROGRESS" | "PAYLOAD_MISMATCH", record: object }}
   */
  acquire(key, payload) {
    if (!key || typeof key !== "string" || !key.trim()) {
      throw new Error("Idempotency-Key must be a non-empty string.");
    }

    const normalizedKey = key.trim();
    const currentMs = this.now();
    this.pruneExpired(currentMs);

    const payloadHash = hashPayload(payload);
    const existing = this.records.get(normalizedKey);

    if (!existing) {
      const record = {
        key: normalizedKey,
        payloadHash,
        status: "PROCESSING",
        attempts: 1,
        replays: 0,
        createdAt: currentMs,
        updatedAt: currentMs,
        expiresAt: currentMs + this.ttlMs,
        responseStatus: null,
        responseBody: null,
      };
      this.records.set(normalizedKey, record);
      this.stats.uniqueAccepted += 1;
      return { outcome: "NEW", record };
    }

    if (existing.payloadHash !== payloadHash) {
      this.stats.payloadMismatches += 1;
      return { outcome: "PAYLOAD_MISMATCH", record: existing };
    }

    if (existing.status === "PROCESSING") {
      this.stats.inFlightConflicts += 1;
      return { outcome: "IN_PROGRESS", record: existing };
    }

    if (existing.status === "COMPLETED") {
      existing.replays += 1;
      existing.updatedAt = currentMs;
      this.stats.duplicatesBlocked += 1;
      return { outcome: "REPLAY", record: existing };
    }

    // Previous attempt failed permanently or rolled back; allow retry with same key and payload
    existing.status = "PROCESSING";
    existing.attempts += 1;
    existing.updatedAt = currentMs;
    return { outcome: "NEW", record: existing };
  }

  /**
   * Marks an acquired idempotency key as completed and caches its response.
   *
   * @param {string} key
   * @param {number} responseStatus
   * @param {unknown} responseBody
   * @returns {object}
   */
  complete(key, responseStatus, responseBody) {
    const record = this.records.get(key.trim());
    if (!record) {
      throw new Error(`Idempotency record not found for key: ${key}`);
    }
    record.status = "COMPLETED";
    record.responseStatus = responseStatus;
    record.responseBody = responseBody;
    record.updatedAt = this.now();
    return record;
  }

  /**
   * Marks an in-flight key as failed so a subsequent retry can re-acquire it.
   *
   * @param {string} key
   * @param {string} reason
   * @returns {object}
   */
  fail(key, reason) {
    const record = this.records.get(key.trim());
    if (!record) {
      throw new Error(`Idempotency record not found for key: ${key}`);
    }
    record.status = "FAILED";
    record.lastError = reason;
    record.updatedAt = this.now();
    return record;
  }

  /**
   * Removes expired entries based on TTL.
   *
   * @param {number} [currentMs]
   */
  pruneExpired(currentMs = this.now()) {
    for (const [key, record] of this.records.entries()) {
      if (record.expiresAt <= currentMs && record.status !== "PROCESSING") {
        this.records.delete(key);
      }
    }
  }

  /**
   * Returns a snapshot of records and counters for inspection.
   */
  snapshot() {
    return {
      stats: { ...this.stats },
      records: Array.from(this.records.values()),
    };
  }
}

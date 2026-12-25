/**
 * Computes exponential backoff delay in milliseconds.
 *
 * @param {number} attempt Zero-based retry attempt (0 = first retry)
 * @param {number} baseDelayMs
 * @param {number} maxDelayMs
 * @param {number} [jitterRatio=0]
 * @returns {number}
 */
export function computeBackoffDelay(attempt, baseDelayMs = 100, maxDelayMs = 10000, jitterRatio = 0) {
  const raw = Math.min(maxDelayMs, baseDelayMs * Math.pow(2, attempt));
  if (!jitterRatio) {
    return raw;
  }
  const jitter = Math.round(raw * jitterRatio * Math.random());
  return Math.min(maxDelayMs, raw + jitter);
}

/**
 * Educational async job queue with exponential backoff and Dead-Letter Queue (DLQ).
 */
export class RetryQueue {
  /**
   * @param {object} [options]
   * @param {number} [options.maxRetries=3]
   * @param {number} [options.baseDelayMs=50]
   * @param {number} [options.maxDelayMs=5000]
   * @param {(ms: number) => Promise<void>} [options.sleep]
   */
  constructor(options = {}) {
    this.maxRetries = options.maxRetries ?? 3;
    this.baseDelayMs = options.baseDelayMs ?? 50;
    this.maxDelayMs = options.maxDelayMs ?? 5000;
    this.sleep = options.sleep ?? ((ms) => new Promise((resolve) => setTimeout(resolve, ms)));
    /** @type {Array<object>} */
    this.jobs = [];
    /** @type {Array<object>} */
    this.deadLetterQueue = [];
    this.delaysRecorded = [];
  }

  /**
   * Executes a job with exponential backoff retries up to maxRetries.
   *
   * @param {string} idempotencyKey
   * @param {unknown} payload
   * @param {(payload: unknown, attempt: number) => Promise<unknown>} handler
   * @returns {Promise<{ status: "COMPLETED" | "DEAD_LETTER", attempts: number, delaysMs: number[], result?: unknown, error?: string }>}
   */
  async process(idempotencyKey, payload, handler) {
    const job = {
      idempotencyKey,
      status: "PROCESSING",
      attempts: 0,
      delaysMs: [],
      lastError: null,
    };
    this.jobs.push(job);

    for (let attempt = 0; attempt <= this.maxRetries; attempt++) {
      job.attempts = attempt + 1;
      try {
        const result = await handler(payload, job.attempts);
        job.status = "COMPLETED";
        job.result = result;
        return {
          status: "COMPLETED",
          attempts: job.attempts,
          delaysMs: [...job.delaysMs],
          result,
        };
      } catch (err) {
        const message = err instanceof Error ? err.message : String(err);
        job.lastError = message;

        if (attempt === this.maxRetries) {
          job.status = "DEAD_LETTER";
          this.deadLetterQueue.push({
            idempotencyKey,
            payload,
            attempts: job.attempts,
            delaysMs: [...job.delaysMs],
            error: message,
          });
          return {
            status: "DEAD_LETTER",
            attempts: job.attempts,
            delaysMs: [...job.delaysMs],
            error: message,
          };
        }

        const delayMs = computeBackoffDelay(attempt, this.baseDelayMs, this.maxDelayMs, 0);
        job.status = "RETRY_SCHEDULED";
        job.delaysMs.push(delayMs);
        this.delaysRecorded.push(delayMs);
        await this.sleep(delayMs);
        job.status = "PROCESSING";
      }
    }
  }

  snapshot() {
    return {
      jobs: this.jobs.map((job) => ({ ...job })),
      deadLetterQueue: this.deadLetterQueue.map((item) => ({ ...item })),
    };
  }
}

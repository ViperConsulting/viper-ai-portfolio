// Outbound calls that fail safely: a timeout on every request, retries with capped exponential backoff and
// full jitter, and a small circuit breaker so a dead upstream is not hammered.
//
// Used in front of third-party APIs (LLM providers, e-mail, payment status checks) from Workers and Node.
// Only idempotent requests should be retried; the caller decides via `retryOn`.

export class TimeoutError extends Error {
  constructor(ms) {
    super(`request timed out after ${ms} ms`);
    this.name = 'TimeoutError';
  }
}

export class CircuitOpenError extends Error {
  constructor(retryAt) {
    super('circuit open: upstream marked unhealthy');
    this.name = 'CircuitOpenError';
    this.retryAt = retryAt;
  }
}

/** fetch() with an AbortController timeout. `fetchImpl` is injectable for tests. */
export async function fetchWithTimeout(url, init = {}, { timeoutMs = 10_000, fetchImpl = fetch } = {}) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    return await fetchImpl(url, { ...init, signal: controller.signal });
  } catch (err) {
    if (controller.signal.aborted) throw new TimeoutError(timeoutMs);
    throw err;
  } finally {
    clearTimeout(timer);
  }
}

/** Delay before attempt n (0-based): random in [0, min(cap, base * 2^n)]  ("full jitter"). */
export function backoffDelay(attempt, { baseMs = 200, capMs = 5_000, random = Math.random } = {}) {
  const ceiling = Math.min(capMs, baseMs * 2 ** attempt);
  return Math.floor(random() * ceiling);
}

/** Default policy: retry network errors, timeouts, 429 and 5xx. Never retry other 4xx. */
export function defaultRetryOn({ error, response }) {
  if (error) return !(error instanceof CircuitOpenError);
  return response.status === 429 || response.status >= 500;
}

function retryAfterMs(response) {
  const value = response?.headers?.get?.('Retry-After');
  if (!value) return null;
  const seconds = Number(value);
  if (Number.isFinite(seconds)) return Math.max(0, seconds * 1000);
  const date = Date.parse(value);
  return Number.isNaN(date) ? null : Math.max(0, date - Date.now());
}

/**
 * Runs `task(attempt)` until it succeeds, the policy says stop, or attempts run out.
 * `task` returns a Response (or anything with .status) or throws.
 */
export async function withRetry(task, options = {}) {
  const {
    attempts = 3,
    retryOn = defaultRetryOn,
    sleep = (ms) => new Promise((r) => setTimeout(r, ms)),
    maxRetryAfterMs = 30_000,
    onRetry = () => {},
    ...backoff
  } = options;

  let last;
  for (let attempt = 0; attempt < attempts; attempt++) {
    try {
      const response = await task(attempt);
      last = { response };
      if (!retryOn({ response }) || attempt === attempts - 1) return response;
    } catch (error) {
      last = { error };
      if (!retryOn({ error }) || attempt === attempts - 1) throw error;
    }
    // Honor Retry-After when the server sends one, within a sane ceiling.
    const hinted = last.response ? retryAfterMs(last.response) : null;
    const delay = hinted !== null ? Math.min(hinted, maxRetryAfterMs) : backoffDelay(attempt, backoff);
    onRetry({ attempt: attempt + 1, delay, status: last.response?.status, error: last.error?.name });
    await sleep(delay);
  }
  // Unreachable: the loop always returns or throws on the last attempt.
  throw new Error('withRetry: no attempts made');
}

/**
 * Circuit breaker with three states.
 *   closed     calls pass; consecutive failures are counted
 *   open       calls fail fast with CircuitOpenError until `cooldownMs` has passed
 *   half-open  one trial call is let through; success closes, failure re-opens
 */
export class CircuitBreaker {
  #failures = 0;
  #state = 'closed';
  #openedAt = 0;
  #trialInFlight = false;

  constructor({ failureThreshold = 5, cooldownMs = 30_000, now = () => Date.now() } = {}) {
    this.failureThreshold = failureThreshold;
    this.cooldownMs = cooldownMs;
    this.now = now;
  }

  get state() {
    if (this.#state === 'open' && this.now() - this.#openedAt >= this.cooldownMs) return 'half-open';
    return this.#state;
  }

  async call(fn) {
    const state = this.state;
    if (state === 'open') throw new CircuitOpenError(this.#openedAt + this.cooldownMs);
    if (state === 'half-open') {
      if (this.#trialInFlight) throw new CircuitOpenError(this.#openedAt + this.cooldownMs);
      this.#trialInFlight = true;
    }
    try {
      const result = await fn();
      if (result && typeof result.status === 'number' && result.status >= 500) throw Object.assign(new Error('upstream 5xx'), { result });
      this.#onSuccess();
      return result;
    } catch (err) {
      this.#onFailure();
      if (err.result) return err.result; // hand the 5xx response back; the breaker has recorded it
      throw err;
    } finally {
      this.#trialInFlight = false;
    }
  }

  #onSuccess() {
    this.#failures = 0;
    this.#state = 'closed';
  }

  #onFailure() {
    this.#failures += 1;
    if (this.#state !== 'closed' || this.#failures >= this.failureThreshold) {
      this.#state = 'open';
      this.#openedAt = this.now();
    }
  }
}

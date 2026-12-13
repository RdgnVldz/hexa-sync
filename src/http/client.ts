export class HttpError extends Error {
  constructor(
    public readonly status: number,
    public readonly body: string,
    message?: string
  ) {
    super(message ?? `HTTP ${status}`);
    this.name = "HttpError";
  }
}

/** Thrown when the API asks us to wait longer than we are willing to sleep inside a request. */
export class RateLimitError extends HttpError {
  constructor(
    status: number,
    body: string,
    public readonly retryAfterMs: number,
    public readonly retryAt: Date = new Date(Date.now() + retryAfterMs)
  ) {
    super(status, body, `Rate limited, retry after ${Math.ceil(retryAfterMs / 1000)}s`);
    this.name = "RateLimitError";
  }
}


export interface HttpResponse<T> {
  status: number;
  headers: Headers;
  data: T;
}

export interface RequestOptions {
  method?: string;
  headers?: Record<string, string>;
  body?: unknown;
  /** Retry POST/PATCH on 5xx or network errors. Off by default (not idempotent). */
  retryNonIdempotent?: boolean;
}

export interface HttpClientConfig {
  baseUrl: string;
  defaultHeaders?: Record<string, string>;
  /** Called before every attempt, for example to add an OAuth2 bearer token. */
  getAuthHeaders?: () => Promise<Record<string, string>>;
  /** Called once on a 401, for example to drop a cached token. The request is then retried once. */
  onUnauthorized?: () => void | Promise<void>;
  timeoutMs?: number;
  maxRetries?: number;
  baseDelayMs?: number;
  maxDelayMs?: number;
  /** Injectable for tests. */
  fetchImpl?: typeof fetch;
  sleep?: (ms: number) => Promise<void>;
}

const IDEMPOTENT = new Set(["GET", "HEAD", "PUT", "DELETE", "OPTIONS"]);

/** Reads Retry-After (seconds or HTTP date) and GitHub-style x-ratelimit-reset. */
export function getRetryDelayMs(headers: Headers, now = Date.now()): number | null {
  const retryAfter = headers.get("retry-after");
  if (retryAfter) {
    const seconds = Number(retryAfter);
    if (Number.isFinite(seconds)) return Math.max(0, seconds * 1000);
    const date = Date.parse(retryAfter);
    if (!Number.isNaN(date)) return Math.max(0, date - now);
  }
  if (headers.get("x-ratelimit-remaining") === "0") {
    const reset = Number(headers.get("x-ratelimit-reset"));
    if (Number.isFinite(reset) && reset > 0) return Math.max(0, reset * 1000 - now);
  }
  return null;
}

export class HttpClient {
  private readonly cfg: Required<
    Pick<HttpClientConfig, "timeoutMs" | "maxRetries" | "baseDelayMs" | "maxDelayMs">
  > &
    HttpClientConfig;
  private readonly fetchImpl: typeof fetch;
  private readonly sleep: (ms: number) => Promise<void>;

  constructor(config: HttpClientConfig) {
    this.cfg = {
      timeoutMs: 10_000,
      maxRetries: 4,
      baseDelayMs: 500,
      maxDelayMs: 30_000,
      ...config,
    };
    this.fetchImpl = config.fetchImpl ?? fetch;
    this.sleep = config.sleep ?? ((ms) => new Promise((r) => setTimeout(r, ms)));
  }

  /** Full jitter exponential backoff. */
  private backoff(attempt: number): number {
    const cap = Math.min(this.cfg.maxDelayMs, this.cfg.baseDelayMs * 2 ** attempt);
    return Math.random() * cap;
  }

  async request<T = unknown>(
    pathOrUrl: string,
    opts: RequestOptions = {}
  ): Promise<HttpResponse<T>> {
    const method = (opts.method ?? "GET").toUpperCase();
    const url = new URL(pathOrUrl, this.cfg.baseUrl).toString();
    const canRetryOnServerError = IDEMPOTENT.has(method) || opts.retryNonIdempotent === true;

    let authRetried = false;
    for (let attempt = 0; ; attempt++) {
      const isLast = attempt >= this.cfg.maxRetries;
      let res: Response;

      try {
        const auth = this.cfg.getAuthHeaders ? await this.cfg.getAuthHeaders() : {};
        res = await this.fetchImpl(url, {
          method,
          headers: {
            Accept: "application/json",
            ...(opts.body !== undefined ? { "Content-Type": "application/json" } : {}),
            ...this.cfg.defaultHeaders,
            ...auth,
            ...opts.headers,
          },
          body: opts.body !== undefined ? JSON.stringify(opts.body) : undefined,
          signal: AbortSignal.timeout(this.cfg.timeoutMs),
        });
      } catch (err) {
        // Network error or timeout.
        if (isLast || !canRetryOnServerError) throw err;
        await this.sleep(this.backoff(attempt));
        continue;
      }

      if (res.ok) {
        const type = res.headers.get("content-type") ?? "";
        const data = (type.includes("json") ? await res.json() : await res.text()) as T;
        return { status: res.status, headers: res.headers, data };
      }

      const body = await res.text();
      if (res.status === 401 && this.cfg.onUnauthorized && !authRetried) {
        authRetried = true;
        await this.cfg.onUnauthorized();
        attempt--; // an auth refresh does not use up the retry budget
        continue;
      }
      const rateLimited =
        res.status === 429 ||
        (res.status === 403 && res.headers.get("x-ratelimit-remaining") === "0");
      const serverError = res.status >= 500 && res.status <= 599;

      const hinted = getRetryDelayMs(res.headers);
      if (rateLimited && hinted !== null && hinted > this.cfg.maxDelayMs) {
        // Too long to sleep inside a request: let the caller save progress and come back later.
        throw new RateLimitError(res.status, body, hinted);
      }

      if (!isLast && (rateLimited || (serverError && canRetryOnServerError))) {
        const delay = Math.min(hinted ?? this.backoff(attempt), this.cfg.maxDelayMs);
        await this.sleep(delay);
        continue;
      }

      throw new HttpError(res.status, body, `${method} ${url} failed with ${res.status}`);
    }
  }
}
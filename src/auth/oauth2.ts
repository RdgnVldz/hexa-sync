export class OAuth2TokenError extends Error {
  constructor(
    message: string,
    public readonly status?: number
  ) {
    super(message);
    this.name = "OAuth2TokenError";
  }
}

export interface OAuth2Config {
  tokenUrl: string;
  clientId: string;
  clientSecret: string;
  scope?: string;
  /** Refresh this long before the token really expires. Default 60 seconds. */
  skewMs?: number;
  timeoutMs?: number;
  /** Injectable for tests. */
  fetchImpl?: typeof fetch;
  now?: () => number;
}

interface CachedToken {
  value: string;
  expiresAt: number;
}

/**
 * OAuth2 client-credentials flow (machine to machine, no user involved).
 * Caches the access token and refreshes it shortly before it expires.
 * Concurrent callers share a single token request.
 */
export class OAuth2ClientCredentials {
  private token: CachedToken | null = null;
  private inflight: Promise<string> | null = null;
  private readonly fetchImpl: typeof fetch;
  private readonly now: () => number;
  private readonly skewMs: number;
  private readonly timeoutMs: number;

  constructor(private readonly config: OAuth2Config) {
    this.fetchImpl = config.fetchImpl ?? fetch;
    this.now = config.now ?? Date.now;
    this.skewMs = config.skewMs ?? 60_000;
    this.timeoutMs = config.timeoutMs ?? 10_000;
  }

  async getAccessToken(): Promise<string> {
    if (this.token && this.now() < this.token.expiresAt - this.skewMs) {
      return this.token.value;
    }
    if (!this.inflight) {
      this.inflight = this.requestToken().finally(() => {
        this.inflight = null;
      });
    }
    return this.inflight;
  }

  async getAuthHeaders(): Promise<Record<string, string>> {
    return { Authorization: `Bearer ${await this.getAccessToken()}` };
  }

  /** Forget the cached token, for example after the API answered 401. */
  invalidate(): void {
    this.token = null;
  }

  private async requestToken(): Promise<string> {
    const { tokenUrl, clientId, clientSecret, scope } = this.config;
    const form = new URLSearchParams({ grant_type: "client_credentials" });
    if (scope) form.set("scope", scope);

    // RFC 6749: HTTP Basic auth with the URL-encoded client id and secret.
    const basic = Buffer.from(
      `${encodeURIComponent(clientId)}:${encodeURIComponent(clientSecret)}`
    ).toString("base64");

    const res = await this.fetchImpl(tokenUrl, {
      method: "POST",
      headers: {
        Authorization: `Basic ${basic}`,
        "Content-Type": "application/x-www-form-urlencoded",
        Accept: "application/json",
      },
      body: form.toString(),
      signal: AbortSignal.timeout(this.timeoutMs),
    });

    if (!res.ok) {
      // Never put the client secret in an error message.
      throw new OAuth2TokenError(`Token request failed with status ${res.status}`, res.status);
    }

    const data = (await res.json()) as {
      access_token?: unknown;
      token_type?: unknown;
      expires_in?: unknown;
    };

    if (typeof data.access_token !== "string" || data.access_token.length === 0) {
      throw new OAuth2TokenError("Token response has no access_token");
    }
    if (typeof data.token_type === "string" && data.token_type.toLowerCase() !== "bearer") {
      throw new OAuth2TokenError(`Unsupported token_type: ${data.token_type}`);
    }

    const expiresInSeconds =
      typeof data.expires_in === "number" && data.expires_in > 0 ? data.expires_in : 3600;

    this.token = {
      value: data.access_token,
      expiresAt: this.now() + expiresInSeconds * 1000,
    };
    return this.token.value;
  }
}
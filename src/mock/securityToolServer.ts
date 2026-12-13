import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import { randomUUID } from "node:crypto";
import type { AddressInfo } from "node:net";

export interface MockServerOptions {
  clientId?: string;
  clientSecret?: string;
  tokenTtlSeconds?: number;
  /** Every Nth API request answers 429 (0 means never). */
  rateLimitEvery?: number;
  /** Seconds in the Retry-After header of those 429 responses. */
  retryAfterSeconds?: number;
  totalAlerts?: number;
  port?: number;
}

export interface MockServer {
  url: string;
  stats: { tokenRequests: number; apiRequests: number; rateLimited: number; unauthorized: number };
  /** Simulates the provider revoking every token. */
  revokeAllTokens(): void;
  close(): Promise<void>;
}

const PRIORITIES = ["P1", "P2", "P3", "P4"] as const;
const BASE_TIME = Date.parse("2026-12-01T00:00:00Z");

function makeAlerts(total: number) {
  return Array.from({ length: total }, (_, i) => ({
    id: `ALERT-${String(i + 1).padStart(4, "0")}`,
    cve: i % 3 === 0 ? `CVE-2026-${String(1000 + i)}` : null,
    title: `Vulnerable dependency finding #${i + 1}`,
    priority: PRIORITIES[i % 4],
    cvss: i % 5 === 0 ? null : Math.round((10 - (i % 4) * 2.5) * 10) / 10,
    created_at: new Date(BASE_TIME + i * 60_000).toISOString(),
    // Sorted by updated_at ascending, which the sync checkpoint relies on.
    updated_at: new Date(BASE_TIME + i * 60_000).toISOString(),
    package: {
      ecosystem: i % 2 === 0 ? "npm" : "pip",
      name: `package-${i % 7}`,
      version_range: "<2.0.0",
      fixed_in: i % 4 === 0 ? null : "2.0.0",
    },
  }));
}

function send(res: ServerResponse, status: number, body: unknown, headers: Record<string, string> = {}) {
  res.writeHead(status, { "content-type": "application/json", ...headers });
  res.end(JSON.stringify(body));
}

async function readBody(req: IncomingMessage): Promise<string> {
  const chunks: Buffer[] = [];
  for await (const chunk of req) chunks.push(chunk as Buffer);
  return Buffer.concat(chunks).toString("utf8");
}

export async function startMockServer(options: MockServerOptions = {}): Promise<MockServer> {
  const {
    clientId = "demo-client",
    clientSecret = "demo-secret",
    tokenTtlSeconds = 3600,
    rateLimitEvery = 0,
    retryAfterSeconds = 0,
    totalAlerts = 250,
    port = 0,
  } = options;

  const alerts = makeAlerts(totalAlerts);
  const tokens = new Map<string, number>(); // token -> expiry time in ms
  const stats = { tokenRequests: 0, apiRequests: 0, rateLimited: 0, unauthorized: 0 };

  const server = createServer(async (req, res) => {
    const url = new URL(req.url ?? "/", "http://localhost");

    if (req.method === "POST" && url.pathname === "/oauth/token") {
      stats.tokenRequests++;
      const basic = Buffer.from(
        `${encodeURIComponent(clientId)}:${encodeURIComponent(clientSecret)}`
      ).toString("base64");
      const form = new URLSearchParams(await readBody(req));

      if (req.headers.authorization !== `Basic ${basic}`) {
        return send(res, 401, { error: "invalid_client" });
      }
      if (form.get("grant_type") !== "client_credentials") {
        return send(res, 400, { error: "unsupported_grant_type" });
      }
      const token = randomUUID();
      tokens.set(token, Date.now() + tokenTtlSeconds * 1000);
      return send(res, 200, { access_token: token, token_type: "Bearer", expires_in: tokenTtlSeconds });
    }

    if (req.method === "GET" && url.pathname === "/api/v1/alerts") {
      stats.apiRequests++;

      const bearer = (req.headers.authorization ?? "").replace(/^Bearer /, "");
      const expiresAt = tokens.get(bearer);
      if (!expiresAt || expiresAt < Date.now()) {
        stats.unauthorized++;
        return send(res, 401, { error: "invalid_token" });
      }

      if (rateLimitEvery > 0 && stats.apiRequests % rateLimitEvery === 0) {
        stats.rateLimited++;
        return send(res, 429, { error: "rate_limited" }, { "retry-after": String(retryAfterSeconds) });
      }

      const offset = Math.max(0, Number(url.searchParams.get("offset") ?? 0));
      const limit = Math.min(100, Math.max(1, Number(url.searchParams.get("limit") ?? 50)));
      const since = url.searchParams.get("updated_since");
      const filtered = since ? alerts.filter((a) => Date.parse(a.updated_at) >= Date.parse(since)) : alerts;

      return send(res, 200, {
        total: filtered.length,
        items: filtered.slice(offset, offset + limit),
      });
    }

    send(res, 404, { error: "not_found" });
  });

  await new Promise<void>((resolve) => server.listen(port, "127.0.0.1", resolve));
  const address = server.address() as AddressInfo;

  return {
    url: `http://127.0.0.1:${address.port}`,
    stats,
    revokeAllTokens: () => tokens.clear(),
    close: () =>
      new Promise<void>((resolve, reject) =>
        server.close((err) => (err ? reject(err) : resolve()))
      ),
  };
}
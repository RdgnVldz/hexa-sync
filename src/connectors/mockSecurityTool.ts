import { HttpClient } from "../http/client.js";
import { OAuth2ClientCredentials } from "../auth/oauth2.js";
import { paginateOffset } from "../pagination.js";
import type { Advisory, Severity } from "./types.js";

export interface MockAlert {
  id: string;
  cve: string | null;
  title: string;
  priority: "P1" | "P2" | "P3" | "P4";
  cvss: number | null;
  created_at: string;
  updated_at: string;
  package?: {
    ecosystem: string;
    name: string;
    version_range: string | null;
    fixed_in: string | null;
  } | null;
}

const PRIORITY_TO_SEVERITY: Record<MockAlert["priority"], Severity> = {
  P1: "critical",
  P2: "high",
  P3: "medium",
  P4: "low",
};

export function normalizeMockAlert(a: MockAlert): Advisory {
  return {
    source: "acme-scanner",
    externalId: a.id,
    cveId: a.cve,
    title: a.title,
    description: null,
    severity: PRIORITY_TO_SEVERITY[a.priority] ?? "unknown",
    cvssScore: a.cvss,
    url: `https://scanner.example.com/alerts/${a.id}`,
    publishedAt: a.created_at,
    updatedAt: a.updated_at,
    withdrawnAt: null,
    packages: a.package
      ? [
          {
            ecosystem: a.package.ecosystem,
            name: a.package.name,
            vulnerableRange: a.package.version_range,
            patchedVersion: a.package.fixed_in,
          },
        ]
      : [],
  };
}

export interface MockToolConfig {
  baseUrl: string;
  clientId: string;
  clientSecret: string;
  fetchImpl?: typeof fetch;
}

/** An HTTP client for an OAuth2-protected API: it attaches tokens and refreshes them on 401. */
export function createMockToolClient(config: MockToolConfig): HttpClient {
  const oauth = new OAuth2ClientCredentials({
    tokenUrl: `${config.baseUrl}/oauth/token`,
    clientId: config.clientId,
    clientSecret: config.clientSecret,
    scope: "alerts:read",
    fetchImpl: config.fetchImpl,
  });

  return new HttpClient({
    baseUrl: config.baseUrl,
    getAuthHeaders: () => oauth.getAuthHeaders(),
    onUnauthorized: () => oauth.invalidate(),
    fetchImpl: config.fetchImpl,
  });
}

export async function* fetchMockAlerts(
  client: HttpClient,
  options: { updatedSince?: string | null; limit?: number } = {}
): AsyncGenerator<Advisory[], void, void> {
  const limit = options.limit ?? 100;

  const pages = paginateOffset<MockAlert>(async (offset, pageSize) => {
    const params = new URLSearchParams({ offset: String(offset), limit: String(pageSize) });
    if (options.updatedSince) params.set("updated_since", options.updatedSince);
    const { data } = await client.request<{ total: number; items: MockAlert[] }>(
      `/api/v1/alerts?${params}`
    );
    return { items: data.items, total: data.total };
  }, limit);

  for await (const page of pages) yield page.map(normalizeMockAlert);
}
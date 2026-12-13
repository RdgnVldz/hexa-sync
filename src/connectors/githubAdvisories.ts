import { HttpClient } from "../http/client.js";
import { paginateLinkHeader } from "../pagination.js";
import type { Advisory, Severity } from "./types.js";

/** The part of the GitHub response that we use. */
export interface GithubAdvisory {
  ghsa_id: string;
  cve_id: string | null;
  html_url: string;
  summary: string;
  description: string | null;
  severity: string;
  published_at: string;
  updated_at: string;
  withdrawn_at: string | null;
  cvss?: { score?: number | null } | null;
  vulnerabilities?: Array<{
    package?: { ecosystem?: string; name?: string } | null;
    vulnerable_version_range?: string | null;
    first_patched_version?: string | null;
  }> | null;
}

const SEVERITIES = new Set<Severity>(["critical", "high", "medium", "low"]);

export function normalizeGithubAdvisory(raw: GithubAdvisory): Advisory {
  const severity = SEVERITIES.has(raw.severity as Severity) ? (raw.severity as Severity) : "unknown";
  const score = raw.cvss?.score;

  return {
    source: "github",
    externalId: raw.ghsa_id,
    cveId: raw.cve_id ?? null,
    title: raw.summary,
    description: raw.description ?? null,
    severity,
    cvssScore: typeof score === "number" && score > 0 ? score : null,
    url: raw.html_url,
    publishedAt: raw.published_at,
    updatedAt: raw.updated_at,
    withdrawnAt: raw.withdrawn_at ?? null,
    packages: (raw.vulnerabilities ?? [])
      .filter((v) => v.package?.name && v.package?.ecosystem)
      .map((v) => ({
        ecosystem: v.package!.ecosystem!,
        name: v.package!.name!,
        vulnerableRange: v.vulnerable_version_range ?? null,
        patchedVersion: v.first_patched_version ?? null,
      })),
  };
}

export function createGithubClient(token?: string): HttpClient {
  return new HttpClient({
    baseUrl: "https://api.github.com",
    defaultHeaders: {
      Accept: "application/vnd.github+json",
      "X-GitHub-Api-Version": "2022-11-28",
      "User-Agent": "hexa-sync",
      ...(token ? { Authorization: `Bearer ${token}` } : {}),
    },
  });
}

export interface GithubAdvisoryQuery {
  /** Only advisories modified at or after this ISO date, for incremental syncs. */
  modifiedSince?: string;
  severity?: Exclude<Severity, "unknown">;
  ecosystem?: string;
  perPage?: number;
}

/** Yields one page of normalized advisories at a time. */
export async function* fetchGithubAdvisories(
  client: HttpClient,
  query: GithubAdvisoryQuery = {}
): AsyncGenerator<Advisory[], void, void> {
  const params = new URLSearchParams({
    per_page: String(Math.min(query.perPage ?? 100, 100)),
    sort: "updated",
    direction: "asc",
  });
  if (query.modifiedSince) params.set("modified", `>=${query.modifiedSince}`);
  if (query.severity) params.set("severity", query.severity);
  if (query.ecosystem) params.set("ecosystem", query.ecosystem);

  for await (const page of paginateLinkHeader<GithubAdvisory>(client, `/advisories?${params}`)) {
    yield page.map(normalizeGithubAdvisory);
  }
}
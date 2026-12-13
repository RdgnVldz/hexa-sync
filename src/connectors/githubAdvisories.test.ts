import { describe, expect, it, vi } from "vitest";
import { HttpClient } from "../http/client.js";
import { fetchGithubAdvisories, normalizeGithubAdvisory, type GithubAdvisory } from "./githubAdvisories.js";

const raw = (overrides: Partial<GithubAdvisory> = {}): GithubAdvisory => ({
  ghsa_id: "GHSA-abcd-1234-efgh",
  cve_id: "CVE-2050-00000",
  html_url: "https://github.com/advisories/GHSA-abcd-1234-efgh",
  summary: "Prototype pollution in a-package",
  description: "Details here",
  severity: "high",
  published_at: "2026-12-01T00:00:00Z",
  updated_at: "2026-12-02T00:00:00Z",
  withdrawn_at: null,
  cvss: { score: 7.6 },
  vulnerabilities: [
    {
      package: { ecosystem: "npm", name: "a-package" },
      vulnerable_version_range: "<=1.0.2",
      first_patched_version: "1.0.3",
    },
  ],
  ...overrides,
});

describe("normalizeGithubAdvisory", () => {
  it("maps fields into the shared Advisory shape", () => {
    expect(normalizeGithubAdvisory(raw())).toEqual({
      source: "github",
      externalId: "GHSA-abcd-1234-efgh",
      cveId: "CVE-2050-00000",
      title: "Prototype pollution in a-package",
      description: "Details here",
      severity: "high",
      cvssScore: 7.6,
      url: "https://github.com/advisories/GHSA-abcd-1234-efgh",
      publishedAt: "2026-12-01T00:00:00Z",
      updatedAt: "2026-12-02T00:00:00Z",
      withdrawnAt: null,
      packages: [
        { ecosystem: "npm", name: "a-package", vulnerableRange: "<=1.0.2", patchedVersion: "1.0.3" },
      ],
    });
  });

  it("handles missing optional data", () => {
    const result = normalizeGithubAdvisory(
      raw({ cve_id: null, severity: "weird", cvss: { score: 0 }, vulnerabilities: null })
    );
    expect(result.cveId).toBeNull();
    expect(result.severity).toBe("unknown");
    expect(result.cvssScore).toBeNull();
    expect(result.packages).toEqual([]);
  });
});

describe("fetchGithubAdvisories", () => {
  it("builds the query and follows the Link header", async () => {
    const urls: string[] = [];
    const pages = [
      new Response(JSON.stringify([raw({ ghsa_id: "GHSA-1" })]), {
        status: 200,
        headers: {
          "content-type": "application/json",
          link: '<https://api.github.com/advisories?after=abc>; rel="next"',
        },
      }),
      new Response(JSON.stringify([raw({ ghsa_id: "GHSA-2" })]), {
        status: 200,
        headers: { "content-type": "application/json" },
      }),
    ];
    const fetchImpl = vi.fn(async (url: string) => {
      urls.push(url);
      return pages.shift()!;
    });
    const client = new HttpClient({
      baseUrl: "https://api.github.com",
      fetchImpl: fetchImpl as unknown as typeof fetch,
      sleep: async () => {},
    });

    const ids: string[] = [];
    for await (const page of fetchGithubAdvisories(client, {
      modifiedSince: "2026-12-01T00:00:00Z",
      severity: "high",
    })) {
      ids.push(...page.map((a) => a.externalId));
    }

    expect(ids).toEqual(["GHSA-1", "GHSA-2"]);
    expect(urls[0]).toContain("per_page=100");
    expect(urls[0]).toContain("severity=high");
    expect(decodeURIComponent(urls[0])).toContain("modified=>=2026-12-01T00:00:00Z");
    expect(urls[1]).toBe("https://api.github.com/advisories?after=abc");
  });
});
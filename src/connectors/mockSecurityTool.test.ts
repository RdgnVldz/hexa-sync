import { afterEach, describe, expect, it } from "vitest";
import { createPgliteDb } from "../testing/pgliteDb.js";
import { migrate } from "../db/schema.js";
import { runSync } from "../sync/runner.js";
import { startMockServer, type MockServer } from "../mock/securityToolServer.js";
import { createMockToolClient, fetchMockAlerts } from "./mockSecurityTool.js";

let server: MockServer | undefined;
afterEach(async () => {
  await server?.close();
  server = undefined;
});

const clientFor = (s: MockServer) =>
  createMockToolClient({ baseUrl: s.url, clientId: "demo-client", clientSecret: "demo-secret" });

describe("mock security tool end to end", () => {
  it("authenticates once, pages through everything, and stores it in Postgres", async () => {
    server = await startMockServer({ totalAlerts: 250 });
    const db = await createPgliteDb();
    await migrate(db);
    const client = clientFor(server);

    const result = await runSync({
      db,
      source: "acme-scanner",
      fetchPages: (since) => fetchMockAlerts(client, { updatedSince: since, limit: 100 }),
    });

    expect(result.status).toBe("completed");
    expect(result.pages).toBe(3); // 100 + 100 + 50
    expect(result.inserted).toBe(250);
    expect(server.stats.tokenRequests).toBe(1); // the token was reused for all pages

    // A second run only asks for new data and writes nothing new.
    const again = await runSync({
      db,
      source: "acme-scanner",
      fetchPages: (since) => fetchMockAlerts(client, { updatedSince: since, limit: 100 }),
    });
    expect(again.inserted).toBe(0);
    expect(again.unchanged).toBe(1); // only the boundary item comes back
  });

  it("retries 429 responses and still finishes", async () => {
    server = await startMockServer({ totalAlerts: 150, rateLimitEvery: 2, retryAfterSeconds: 0 });
    const client = clientFor(server);

    const items: string[] = [];
    for await (const page of fetchMockAlerts(client, { limit: 50 })) {
      items.push(...page.map((a) => a.externalId));
    }
    expect(items).toHaveLength(150);
    expect(server.stats.rateLimited).toBeGreaterThan(0);
  });

  it("gets a new token when the provider revokes the old one mid-run", async () => {
    server = await startMockServer({ totalAlerts: 200 });
    const client = clientFor(server);

    const items: string[] = [];
    for await (const page of fetchMockAlerts(client, { limit: 100 })) {
      items.push(...page.map((a) => a.externalId));
      if (items.length === 100) server.revokeAllTokens(); // after page 1
    }

    expect(items).toHaveLength(200);
    expect(server.stats.unauthorized).toBe(1);
    expect(server.stats.tokenRequests).toBe(2);
  });
});
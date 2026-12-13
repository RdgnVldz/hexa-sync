import { createPgDb } from "./db/pg.js";
import { migrate } from "./db/schema.js";
import { runSync, type SyncResult } from "./sync/runner.js";
import { createGithubClient, fetchGithubAdvisories } from "./connectors/githubAdvisories.js";
import { createMockToolClient, fetchMockAlerts } from "./connectors/mockSecurityTool.js";
import { startMockServer } from "./mock/securityToolServer.js";
import { countBySeverity, topAffectedPackages, unpatchedSerious } from "./queries.js";

function printResult(result: SyncResult): void {
  console.log(JSON.stringify(result, null, 2));
  if (result.status === "rate_limited") {
    console.log(`Rate limited. Progress is saved. Run the same command again after ${result.retryAt}.`);
  }
  if (result.status !== "completed") process.exitCode = 1;
}

async function main(): Promise<void> {
  const command = process.argv[2];
  const databaseUrl = process.env.DATABASE_URL;

  if (!databaseUrl || !["github", "mock", "report"].includes(command ?? "")) {
    console.error("Usage: npm run dev -- <github|mock|report>");
    console.error("Set DATABASE_URL first, for example postgres://user:pass@localhost:5432/hexasync");
    process.exitCode = 1;
    return;
  }

  const db = createPgDb(databaseUrl);
  try {
    await migrate(db);

    if (command === "github") {
      const client = createGithubClient(process.env.GITHUB_TOKEN);
      const result = await runSync({
        db,
        source: "github",
        fetchPages: (since) =>
          fetchGithubAdvisories(client, { modifiedSince: since ?? undefined, severity: "critical" }),
      });
      printResult(result);
    }

    if (command === "mock") {
      // Starts the fake OAuth2-protected scanner API inside this process, then syncs from it.
      const server = await startMockServer({ rateLimitEvery: 4, port: 4010 });
      try {
        const client = createMockToolClient({
          baseUrl: server.url,
          clientId: "demo-client",
          clientSecret: "demo-secret",
        });
        const result = await runSync({
          db,
          source: "acme-scanner",
          fetchPages: (since) => fetchMockAlerts(client, { updatedSince: since, limit: 100 }),
        });
        printResult(result);
        console.log("Mock server stats:", server.stats);
      } finally {
        await server.close();
      }
    }

    if (command === "report") {
      console.log("Advisories by severity");
      console.table(await countBySeverity(db));
      console.log("Most affected packages");
      console.table(await topAffectedPackages(db, 10));
      console.log("High and critical issues with no fixed version");
      console.table(await unpatchedSerious(db));
    }
  } finally {
    await db.close();
  }
}

main().catch((err) => {
  console.error(err);
  process.exitCode = 1;
});
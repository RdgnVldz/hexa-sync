import { describe, expect, it, vi } from "vitest";
import { OAuth2ClientCredentials, OAuth2TokenError } from "./oauth2.js";

const tokenResponse = (token: string, expiresIn = 3600) =>
  new Response(JSON.stringify({ access_token: token, token_type: "Bearer", expires_in: expiresIn }), {
    status: 200,
    headers: { "content-type": "application/json" },
  });

function setup(responses: Array<Response>) {
  let time = 1_000_000;
  const fetchImpl = vi.fn(async () => {
    const next = responses.shift();
    if (!next) throw new Error("no more mock responses");
    return next;
  });
  const oauth = new OAuth2ClientCredentials({
    tokenUrl: "https://auth.example.com/oauth/token",
    clientId: "my-id",
    clientSecret: "my-secret",
    scope: "read:alerts",
    fetchImpl: fetchImpl as unknown as typeof fetch,
    now: () => time,
  });
  return { oauth, fetchImpl, advance: (ms: number) => (time += ms) };
}

describe("OAuth2ClientCredentials", () => {
  it("sends client credentials with Basic auth and a form body", async () => {
    const { oauth, fetchImpl } = setup([tokenResponse("abc")]);
    await oauth.getAccessToken();

    const [url, init] = fetchImpl.mock.calls[0] as unknown as [string, RequestInit];
    expect(url).toBe("https://auth.example.com/oauth/token");
    expect(init.method).toBe("POST");
    expect((init.headers as Record<string, string>).Authorization).toBe(
      `Basic ${Buffer.from("my-id:my-secret").toString("base64")}`
    );
    expect(init.body).toBe("grant_type=client_credentials&scope=read%3Aalerts");
  });

  it("caches the token until shortly before it expires", async () => {
    const { oauth, fetchImpl, advance } = setup([tokenResponse("one", 3600), tokenResponse("two", 3600)]);

    expect(await oauth.getAccessToken()).toBe("one");
    advance(3000 * 1000); // still valid
    expect(await oauth.getAccessToken()).toBe("one");
    expect(fetchImpl).toHaveBeenCalledTimes(1);

    advance(560 * 1000); // inside the 60 second safety margin
    expect(await oauth.getAccessToken()).toBe("two");
    expect(fetchImpl).toHaveBeenCalledTimes(2);
  });

  it("shares one token request between concurrent callers", async () => {
    const { oauth, fetchImpl } = setup([tokenResponse("shared")]);
    const tokens = await Promise.all([
      oauth.getAccessToken(),
      oauth.getAccessToken(),
      oauth.getAccessToken(),
    ]);
    expect(tokens).toEqual(["shared", "shared", "shared"]);
    expect(fetchImpl).toHaveBeenCalledTimes(1);
  });

  it("requests a new token after invalidate()", async () => {
    const { oauth, fetchImpl } = setup([tokenResponse("old"), tokenResponse("new")]);
    expect(await oauth.getAccessToken()).toBe("old");
    oauth.invalidate();
    expect(await oauth.getAccessToken()).toBe("new");
    expect(fetchImpl).toHaveBeenCalledTimes(2);
  });

  it("throws a clear error that does not leak the secret", async () => {
    const { oauth } = setup([new Response("bad client", { status: 401 })]);
    const error = await oauth.getAccessToken().catch((e) => e);
    expect(error).toBeInstanceOf(OAuth2TokenError);
    expect(error.status).toBe(401);
    expect(error.message).not.toContain("my-secret");
  });

  it("rejects a response without an access_token", async () => {
    const { oauth } = setup([
      new Response(JSON.stringify({ token_type: "Bearer" }), {
        status: 200,
        headers: { "content-type": "application/json" },
      }),
    ]);
    await expect(oauth.getAccessToken()).rejects.toBeInstanceOf(OAuth2TokenError);
  });
});
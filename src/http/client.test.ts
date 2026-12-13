import { describe, expect, it, vi } from "vitest";
import { HttpClient, HttpError, RateLimitError, getRetryDelayMs } from "./client.js";
import { paginateLinkHeader, paginateOffset, parseNextLink } from "../pagination.js";

const json = (body: unknown, init: ResponseInit = {}) =>
  new Response(JSON.stringify(body), {
    status: 200,
    ...init,
    headers: { "content-type": "application/json", ...(init.headers ?? {}) },
  });

function makeClient(responses: Array<Response | Error>) {
  const fetchImpl = vi.fn(async () => {
    const next = responses.shift();
    if (!next) throw new Error("no more mock responses");
    if (next instanceof Error) throw next;
    return next;
  });
  const sleep = vi.fn(async () => {});
  const client = new HttpClient({
    baseUrl: "https://api.example.com",
    fetchImpl: fetchImpl as unknown as typeof fetch,
    sleep,
    maxRetries: 3,
  });
  return { client, fetchImpl, sleep };
}

describe("HttpClient retries", () => {
  it("waits for Retry-After on 429, then succeeds", async () => {
    const { client, fetchImpl, sleep } = makeClient([
      new Response("slow down", { status: 429, headers: { "retry-after": "2" } }),
      json({ ok: true }),
    ]);
    const res = await client.request<{ ok: boolean }>("/items");
    expect(res.data.ok).toBe(true);
    expect(fetchImpl).toHaveBeenCalledTimes(2);
    expect(sleep).toHaveBeenCalledWith(2000);
  });

  it("retries 503 on GET and gives up after maxRetries", async () => {
    const { client, fetchImpl } = makeClient([
      new Response("x", { status: 503 }),
      new Response("x", { status: 503 }),
      new Response("x", { status: 503 }),
      new Response("x", { status: 503 }),
    ]);
    await expect(client.request("/items")).rejects.toBeInstanceOf(HttpError);
    expect(fetchImpl).toHaveBeenCalledTimes(4);
  });

  it("does not retry a 404", async () => {
    const { client, fetchImpl } = makeClient([new Response("nope", { status: 404 })]);
    await expect(client.request("/missing")).rejects.toMatchObject({ status: 404 });
    expect(fetchImpl).toHaveBeenCalledTimes(1);
  });

  it("does not retry a POST on 503 by default", async () => {
    const { client, fetchImpl } = makeClient([new Response("x", { status: 503 })]);
    await expect(client.request("/items", { method: "POST", body: {} })).rejects.toBeInstanceOf(
      HttpError
    );
    expect(fetchImpl).toHaveBeenCalledTimes(1);
  });

  it("retries a network error on GET", async () => {
    const { client, fetchImpl } = makeClient([new Error("ECONNRESET"), json({ ok: true })]);
    const res = await client.request<{ ok: boolean }>("/items");
    expect(res.data.ok).toBe(true);
    expect(fetchImpl).toHaveBeenCalledTimes(2);
  });
});

describe("HttpClient long rate limits", () => {
  it("throws RateLimitError instead of sleeping when the wait is too long", async () => {
    const { client, fetchImpl, sleep } = makeClient([
      new Response("limit", { status: 429, headers: { "retry-after": "3600" } }),
    ]);
    const error = await client.request("/items").catch((e) => e);
    expect(error).toBeInstanceOf(RateLimitError);
    expect(error.retryAfterMs).toBe(3_600_000);
    expect(fetchImpl).toHaveBeenCalledTimes(1);
    expect(sleep).not.toHaveBeenCalled();
  });
});

describe("HttpClient 401 handling", () => {
  it("calls onUnauthorized once and retries with fresh credentials", async () => {
    let token = "stale";
    const onUnauthorized = vi.fn(() => {
      token = "fresh";
    });
    const seen: string[] = [];
    const responses = [new Response("expired", { status: 401 }), json({ ok: true })];
    const fetchImpl = vi.fn(async (_url: string, init: RequestInit) => {
      seen.push((init.headers as Record<string, string>).Authorization);
      return responses.shift()!;
    });
    const client = new HttpClient({
      baseUrl: "https://api.example.com",
      fetchImpl: fetchImpl as unknown as typeof fetch,
      sleep: async () => {},
      getAuthHeaders: async () => ({ Authorization: `Bearer ${token}` }),
      onUnauthorized,
    });

    const res = await client.request<{ ok: boolean }>("/items");
    expect(res.data.ok).toBe(true);
    expect(onUnauthorized).toHaveBeenCalledTimes(1);
    expect(seen).toEqual(["Bearer stale", "Bearer fresh"]);
  });

  it("gives up if the second attempt is also 401", async () => {
    const responses = [new Response("no", { status: 401 }), new Response("no", { status: 401 })];
    const fetchImpl = vi.fn(async () => responses.shift()!);
    const client = new HttpClient({
      baseUrl: "https://api.example.com",
      fetchImpl: fetchImpl as unknown as typeof fetch,
      sleep: async () => {},
      onUnauthorized: () => {},
    });
    await expect(client.request("/items")).rejects.toMatchObject({ status: 401 });
    expect(fetchImpl).toHaveBeenCalledTimes(2);
  });
});

describe("getRetryDelayMs", () => {
  it("reads x-ratelimit-reset when remaining is 0", () => {
    const headers = new Headers({ "x-ratelimit-remaining": "0", "x-ratelimit-reset": "1010" });
    expect(getRetryDelayMs(headers, 1_000_000)).toBe(10_000);
  });
});

describe("pagination", () => {
  it("parses the next link", () => {
    const link =
      '<https://api.example.com/a?page=2>; rel="next", <https://api.example.com/a?page=9>; rel="last"';
    expect(parseNextLink(link)).toBe("https://api.example.com/a?page=2");
    expect(parseNextLink(null)).toBeNull();
  });

  it("follows Link headers across pages", async () => {
    const { client } = makeClient([
      json([1, 2], { headers: { link: '<https://api.example.com/a?page=2>; rel="next"' } }),
      json([3]),
    ]);
    const all: number[] = [];
    for await (const page of paginateLinkHeader<number>(client, "/a")) all.push(...page);
    expect(all).toEqual([1, 2, 3]);
  });

  it("walks offset pages until total is reached", async () => {
    const data = [1, 2, 3, 4, 5];
    const fetchPage = vi.fn(async (offset: number, limit: number) => ({
      items: data.slice(offset, offset + limit),
      total: data.length,
    }));
    const all: number[] = [];
    for await (const page of paginateOffset(fetchPage, 2)) all.push(...page);
    expect(all).toEqual(data);
    expect(fetchPage).toHaveBeenCalledTimes(3);
  });
});
import type { HttpClient } from "./http/client.js";

/** Extracts the rel="next" URL from a Link header, or null if there is none. */
export function parseNextLink(linkHeader: string | null): string | null {
  if (!linkHeader) return null;
  for (const part of linkHeader.split(",")) {
    const match = part.match(/<([^>]+)>\s*;\s*rel="?next"?/i);
    if (match) return match[1];
  }
  return null;
}

/** Cursor-style pagination that follows the Link header (GitHub, many REST APIs). */
export async function* paginateLinkHeader<T>(
  client: HttpClient,
  firstPath: string
): AsyncGenerator<T[], void, void> {
  let next: string | null = firstPath;
  while (next) {
    const res: { data: T[]; headers: Headers } = await client.request<T[]>(next);
    yield res.data;
    next = parseNextLink(res.headers.get("link"));
  }
}

export interface OffsetPage<T> {
  items: T[];
  total?: number;
}

/** Offset pagination (for example NVD: startIndex and resultsPerPage). */
export async function* paginateOffset<T>(
  fetchPage: (offset: number, limit: number) => Promise<OffsetPage<T>>,
  limit: number
): AsyncGenerator<T[], void, void> {
  let offset = 0;
  for (;;) {
    const page = await fetchPage(offset, limit);
    if (page.items.length === 0) return;
    yield page.items;
    offset += page.items.length;
    if (page.total !== undefined && offset >= page.total) return;
    if (page.items.length < limit && page.total === undefined) return;
  }
}
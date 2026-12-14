import { expect, test } from "@playwright/test";
import { NextRequest } from "next/server";
import { POST } from "../app/api/v1/scans/snippet/route";
import { createWorkspaceSession, sessionCookie } from "../lib/workspace-session";
import { testWorkspaceKey } from "./auth-fixture";

const originalFetch = globalThis.fetch;
const originalTimeout = AbortSignal.timeout;
let original: Record<string, string | undefined>;
const names = [
  "FLOWRUNE_WORKSPACE_KEY",
  "TRACEWARD_WORKSPACE_KEY",
  "FLOWRUNE_API_URL",
  "TRACEWARD_API_URL",
] as const;
const payload = { language: "java", code: "class Safe {}" };

test.beforeEach(() => {
  original = Object.fromEntries(names.map((name) => [name, process.env[name]]));
  for (const name of names) delete process.env[name];
  process.env.FLOWRUNE_WORKSPACE_KEY = testWorkspaceKey;
});

test.afterEach(() => {
  globalThis.fetch = originalFetch;
  AbortSignal.timeout = originalTimeout;
  for (const name of names) {
    if (original[name] === undefined) delete process.env[name];
    else process.env[name] = original[name];
  }
});

function request(signal?: AbortSignal, session = createWorkspaceSession()) {
  return new NextRequest("http://127.0.0.1/api/v1/scans/snippet", {
    method: "POST",
    headers: {
      "content-type": "application/json",
      cookie: `${sessionCookie}=${session}`,
    },
    body: JSON.stringify(payload),
    signal,
  });
}

test("scan proxy forwards a connected request and response unchanged", async () => {
  let forwarded: RequestInit | undefined;
  globalThis.fetch = (async (_input, init) => {
    forwarded = init;
    return Response.json({ scan_id: "connected" });
  }) as typeof fetch;
  const response = await POST(request());
  expect(response.status).toBe(200);
  expect(await response.json()).toEqual({ scan_id: "connected" });
  expect(response.headers.get("cache-control")).toBe("no-store");
  expect(JSON.parse(Buffer.from(forwarded!.body as Uint8Array).toString())).toEqual(payload);
  expect(forwarded!.signal?.aborted).toBe(false);
  expect(new Headers(forwarded!.headers).get("cookie")).toBeNull();
  expect(JSON.stringify(forwarded)).not.toContain(testWorkspaceKey);
});

for (const { canonical, legacy, expected } of [
  {
    canonical: "http://127.0.0.1:8200",
    legacy: "http://127.0.0.1:8300",
    expected: "http://127.0.0.1:8200",
  },
  { canonical: undefined, legacy: "http://127.0.0.1:8300", expected: "http://127.0.0.1:8300" },
  { canonical: undefined, legacy: undefined, expected: "http://127.0.0.1:8000" },
  { canonical: "", legacy: "http://127.0.0.1:8300", expected: undefined },
]) {
  test(`API origin uses nullish precedence (${canonical ?? "unset"}, ${legacy ?? "unset"})`, async () => {
    if (canonical !== undefined) process.env.FLOWRUNE_API_URL = canonical;
    if (legacy !== undefined) process.env.TRACEWARD_API_URL = legacy;
    let forwarded: string | undefined;
    globalThis.fetch = (async (input) => {
      forwarded = String(input);
      return Response.json({ scan_id: "configured-origin" });
    }) as typeof fetch;
    const response = await POST(request());
    expect(forwarded).toBe(expected && `${expected}/api/v1/scans/snippet`);
    expect(response.status).toBe(expected ? 200 : 503);
  });
}

test("scan proxy aborts upstream when the client disconnects", async () => {
  const client = new AbortController();
  let upstream: AbortSignal | null | undefined;
  globalThis.fetch = (async (_input, init) => {
    upstream = init?.signal;
    await Promise.resolve();
    client.abort();
    upstream?.throwIfAborted();
    return Response.json({ scan_id: "abandoned" });
  }) as typeof fetch;
  const response = await POST(request(client.signal));
  expect(upstream?.aborted).toBe(true);
  expect(response.status).toBe(400);
  expect((await response.json()).error.code).toBe("INVALID_INPUT");
});

test("scan proxy does not forward an already disconnected request", async () => {
  const client = new AbortController();
  client.abort();
  let forwarded = false;
  globalThis.fetch = (async () => {
    forwarded = true;
    return Response.json({ scan_id: "abandoned" });
  }) as typeof fetch;
  const response = await POST(request(client.signal));
  expect(forwarded).toBe(false);
  expect(response.status).toBe(400);
  expect((await response.json()).error.code).toBe("INVALID_INPUT");
});

test("scan proxy retains its upstream timeout for connected clients", async () => {
  const timeout = new AbortController();
  AbortSignal.timeout = (milliseconds) =>
    milliseconds === 10000 ? timeout.signal : originalTimeout(milliseconds);
  globalThis.fetch = (async (_input, init) => {
    timeout.abort(new DOMException("Test upstream timeout.", "TimeoutError"));
    init?.signal?.throwIfAborted();
    return Response.json({ scan_id: "late" });
  }) as typeof fetch;
  const response = await POST(request());
  expect(response.status).toBe(503);
  expect((await response.json()).error.code).toBe("API_UNAVAILABLE");
});

test("a pending upload holds one session slot and disconnect releases it", async () => {
  const session = createWorkspaceSession();
  const client = new AbortController();
  let cancelled = false;
  let calls = 0;
  globalThis.fetch = (async () => {
    calls++;
    return Response.json({});
  }) as typeof fetch;
  const pending = new NextRequest("http://localhost/api/v1/scans/snippet", {
    method: "POST",
    headers: { cookie: `${sessionCookie}=${session}`, "content-type": "application/json" },
    signal: client.signal,
    body: new ReadableStream({
      cancel() {
        cancelled = true;
      },
    }),
    ...{ duplex: "half" },
  });
  const first = POST(pending);
  const blocked = await POST(request(undefined, session));
  expect(blocked.status).toBe(429);
  expect(blocked.headers.get("retry-after")).toBe("1");
  expect(blocked.headers.get("cache-control")).toBe("no-store");
  expect((await blocked.json()).error.code).toBe("RATE_LIMITED");
  expect(calls).toBe(0);
  expect((await POST(request())).status).toBe(200);
  client.abort();
  expect((await first).status).toBe(400);
  expect(cancelled).toBe(true);
  expect((await POST(request(undefined, session))).status).toBe(200);
  expect(calls).toBe(2);
});

test("upstream failures release the same session", async () => {
  const session = createWorkspaceSession();
  globalThis.fetch = async () => {
    throw new Error("offline");
  };
  expect((await POST(request(undefined, session))).status).toBe(503);
  globalThis.fetch = async () => Response.json({});
  expect((await POST(request(undefined, session))).status).toBe(200);
});

test("repeated invalid submissions consume the session budget without reaching the API", async () => {
  const session = createWorkspaceSession();
  let calls = 0;
  globalThis.fetch = async () => {
    calls++;
    return Response.json({});
  };
  for (let i = 0; i < 30; i++) {
    const empty = new NextRequest("http://localhost/api/v1/scans/snippet", {
      method: "POST",
      headers: { cookie: `${sessionCookie}=${session}`, "content-type": "application/json" },
    });
    // Concurrent submissions would exercise the in-flight limit instead.
    // oxlint-disable-next-line no-await-in-loop
    expect((await POST(empty)).status).toBe(422);
  }
  const blocked = await POST(request(undefined, session));
  expect(blocked.status).toBe(429);
  expect(Number(blocked.headers.get("retry-after"))).toBeGreaterThan(0);
  expect(await blocked.text()).not.toContain(session);
  expect(calls).toBe(0);
});

import { expect, test } from "@playwright/test";
import { NextRequest } from "next/server";
import { POST } from "../app/api/v1/scans/snippet/route";
import { createWorkspaceSession, sessionCookie } from "../lib/workspace-session";
import { testWorkspaceKey } from "./auth-fixture";

const originalFetch = globalThis.fetch;
const originalTimeout = AbortSignal.timeout;
const originalKey = process.env.TRACEWARD_WORKSPACE_KEY;
const payload = { language: "java", code: "class Safe {}" };

test.beforeEach(() => {
  process.env.TRACEWARD_WORKSPACE_KEY = testWorkspaceKey;
});

test.afterEach(() => {
  globalThis.fetch = originalFetch;
  AbortSignal.timeout = originalTimeout;
  if (originalKey === undefined) delete process.env.TRACEWARD_WORKSPACE_KEY;
  else process.env.TRACEWARD_WORKSPACE_KEY = originalKey;
});

function request(signal?: AbortSignal) {
  return new NextRequest("http://127.0.0.1/api/v1/scans/snippet", {
    method: "POST",
    headers: {
      "content-type": "application/json",
      cookie: `${sessionCookie}=${createWorkspaceSession()}`,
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
});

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

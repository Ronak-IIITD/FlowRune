import { createHmac } from "node:crypto";
import { expect, test } from "@playwright/test";
import {
  createWorkspaceSession,
  isWorkspaceSession,
  sessionCookie,
  verifyWorkspaceKey,
  workspaceConfigured,
} from "../lib/workspace-session";
import { testWorkspaceKey } from "./auth-fixture";

let original: Record<string, string | undefined>;
const names = ["FLOWRUNE_WORKSPACE_KEY", "TRACEWARD_WORKSPACE_KEY"] as const;

test.beforeEach(() => {
  original = Object.fromEntries(names.map((name) => [name, process.env[name]]));
  for (const name of names) delete process.env[name];
});

test.afterEach(() => {
  for (const name of names) {
    if (original[name] === undefined) delete process.env[name];
    else process.env[name] = original[name];
  }
});

test("canonical workspace key takes precedence without exposing it in sessions", () => {
  process.env.FLOWRUNE_WORKSPACE_KEY = testWorkspaceKey;
  process.env.TRACEWARD_WORKSPACE_KEY = "legacy-key-must-not-win-over-canonical-key";
  expect(workspaceConfigured()).toBe(true);
  expect(verifyWorkspaceKey(testWorkspaceKey)).toBe(true);
  expect(verifyWorkspaceKey(process.env.TRACEWARD_WORKSPACE_KEY)).toBe(false);
  const session = createWorkspaceSession();
  expect(isWorkspaceSession(session)).toBe(true);
  expect(session).not.toContain(testWorkspaceKey);
});

test("legacy workspace key and signed sessions remain compatible", () => {
  process.env.TRACEWARD_WORKSPACE_KEY = testWorkspaceKey;
  expect(verifyWorkspaceKey(testWorkspaceKey)).toBe(true);
  const claims = `${Math.floor(Date.now() / 1000) + 60}.${"a".repeat(32)}`;
  const mac = createHmac("sha256", testWorkspaceKey)
    .update("traceward-workspace-v1:")
    .update(claims)
    .digest("hex");
  expect(sessionCookie).toBe("traceward_workspace");
  expect(isWorkspaceSession(`${claims}.${mac}`)).toBe(true);
  process.env.FLOWRUNE_WORKSPACE_KEY = testWorkspaceKey;
  delete process.env.TRACEWARD_WORKSPACE_KEY;
  expect(isWorkspaceSession(`${claims}.${mac}`)).toBe(true);
});

for (const key of ["", "too-short", "x".repeat(257)]) {
  test(`invalid canonical workspace key (${key.length} bytes) never falls back`, () => {
    process.env.FLOWRUNE_WORKSPACE_KEY = key;
    process.env.TRACEWARD_WORKSPACE_KEY = testWorkspaceKey;
    expect(workspaceConfigured()).toBe(false);
    expect(verifyWorkspaceKey(testWorkspaceKey)).toBe(false);
    expect(() => createWorkspaceSession()).toThrow("The workspace key is missing or invalid.");
  });
}

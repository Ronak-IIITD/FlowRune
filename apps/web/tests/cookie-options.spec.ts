import { execFile } from "node:child_process";
import { resolve } from "node:path";
import { promisify } from "node:util";
import { expect, test } from "@playwright/test";
import { testWorkspaceKey } from "./auth-fixture";

for (const { canonical, legacy, secure } of [
  { canonical: "1", legacy: "0", secure: true },
  { canonical: undefined, legacy: "1", secure: true },
  { canonical: "", legacy: "1", secure: false },
  { canonical: "0", legacy: "1", secure: false },
  { canonical: undefined, legacy: undefined, secure: false },
]) {
  test(`cookie flags use nullish precedence (${canonical ?? "unset"}, ${legacy ?? "unset"})`, async () => {
    // Isolate module-level cookie options and Next mocks from every other test.
    const env = { ...process.env };
    delete env.FLOWRUNE_SECURE_COOKIES;
    delete env.TRACEWARD_SECURE_COOKIES;
    if (canonical !== undefined) env.FLOWRUNE_SECURE_COOKIES = canonical;
    if (legacy !== undefined) env.TRACEWARD_SECURE_COOKIES = legacy;
    env.FLOWRUNE_WORKSPACE_KEY = testWorkspaceKey;
    env.TRACEWARD_WORKSPACE_KEY = testWorkspaceKey;
    const { stdout } = await promisify(execFile)(
      "bun",
      [
        "-e",
        `
          import { mock } from "bun:test";
          const writes = [];
          mock.module("next/headers", () => ({
            cookies: async () => ({ set: (...args) => writes.push(args) }),
          }));
          mock.module("next/navigation", () => ({ redirect: () => {} }));
          const { signIn, signOut } = await import("./app/login/actions");
          const form = new FormData();
          form.set("key", process.env.FLOWRUNE_WORKSPACE_KEY);
          await signIn("", form);
          await signOut();
          console.log(JSON.stringify(writes));
        `,
      ],
      { cwd: resolve(__dirname, ".."), env },
    );
    expect(stdout).not.toContain(testWorkspaceKey);
    const writes = JSON.parse(stdout);
    expect(writes).toHaveLength(2);
    for (const [name, , options] of writes) {
      expect(name).toBe("traceward_workspace");
      expect(options).toMatchObject({ httpOnly: true, sameSite: "strict", secure, path: "/" });
    }
    expect(writes[0][2].maxAge).toBe(8 * 60 * 60);
    expect(writes[1][1]).toBe("");
    expect(writes[1][2].maxAge).toBe(0);
  });
}

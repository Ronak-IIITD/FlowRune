import { expect, test } from "@playwright/test";
import { identify, recognized } from "../lib/identify";
import { examples, languageNames, languages } from "../lib/examples";
import { signInToWorkspace } from "./auth-fixture";

test("local language identification handles examples and declines weak evidence", () => {
  expect(recognized).toHaveLength(10);
  for (const language of languages) {
    for (const sample of Object.values(examples[language]))
      expect(identify(sample)).toBe(languageNames[language]);
  }
  for (const input of [
    "",
    "x = 3",
    "const x = 1;",
    "// fn main() { println!(); }",
    "/* using System; class App {} */",
    "print(1)",
    "z".repeat(65537),
  ])
    expect(identify(input)).toBeNull();
});
test("identifying a language never submits code, changes selection or replaces drafts", async ({
  page,
}) => {
  await signInToWorkspace(page);
  let requests = 0;
  page.on("request", (r) => {
    if (r.url().includes("/scans/snippet")) requests++;
  });
  const editor = page.getByRole("textbox", { name: "Java source code" });
  const guess = page.getByRole("button", { name: "Identify language" });
  const hint = page.locator(".language-hint");
  await editor.fill("package main\nfunc main(){ fmt.Println(2) }");
  await guess.click();
  await expect(hint).toContainText("Looks like Go. Scanning is unavailable");
  await editor.fill("def circle(radius):\n    return radius * radius");
  await expect(hint).not.toContainText("Looks like Go");
  await guess.click();
  await expect(hint).toContainText("Looks like Python");
  await expect(page.getByRole("combobox", { name: "Language" })).toHaveValue("java");
  await expect(editor).toContainText("circle");
  await editor.fill("x = 1");
  await guess.click();
  await expect(hint).toContainText("Uncertain");
  await hint.getByText("Language coverage").click();
  await expect(hint).toContainText("Identification only");
  expect(requests).toBe(0);
});

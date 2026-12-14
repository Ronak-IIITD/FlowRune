import { expect, test } from "@playwright/test";
import { readFileSync } from "node:fs";
import { resolve as resolvePath } from "node:path";
import type { ScanResult } from "../lib/contracts";
import { signInToWorkspace } from "./auth-fixture";

test("real Python CWE-22 shows keyword file-read evidence and guidance, never SQL remediation", async ({
  page,
}) => {
  const source = readFileSync(
    resolvePath(__dirname, "../../../fixtures/flask-paths/untrusted_read.py"),
    "utf8",
  );
  await signInToWorkspace(page);
  await page.getByRole("combobox", { name: "Language" }).selectOption("python");
  await expect(page.locator(".scope-pills")).toContainText("CWE-22");
  await expect(page.getByRole("button", { name: "Parameterized", exact: true })).toBeVisible();
  await page.getByRole("textbox", { name: "Python source code" }).fill(source);
  let finish!: () => void;
  const hold = new Promise<void>((resolve) => {
    finish = resolve;
  });
  await page.route("**/api/v1/scans/snippet", async (route) => {
    await hold;
    await route.continue();
  });
  const response = page.waitForResponse("**/api/v1/scans/snippet");
  await page.getByRole("button", { name: "Scan Python", exact: true }).click();
  await expect(
    page.getByText(
      "Checking Python source for supported SQL injection and file-read path traversal flows.",
    ),
  ).toBeVisible();
  finish();
  const result: ScanResult = await (await response).json();
  expect(result.summary.errors).toBe(0);
  expect(result.findings).toHaveLength(1);
  const finding = result.findings[0];
  expect(finding.rule_id).toBe("python.filesystem.untrusted-read-path");
  expect(finding.cwe).toEqual(["CWE-22"]);
  expect(result.coverage.partial).toBe(true);
  await expect(
    page.getByRole("heading", { name: "Potential path traversal in file read" }),
  ).toBeVisible();
  const evidence = page.getByRole("region", { name: "Scan evidence" });
  await expect(evidence.getByText("medium confidence", { exact: true })).toBeVisible();
  await expect(
    evidence.getByText(
      "Flask query input contributes to a path passed to the built-in file reader.",
    ),
  ).toBeVisible();
  const sink = finding.evidence.flow.find((step) => step.kind === "sink")!;
  expect(sink.symbol).toBe("builtins.open");
  await page
    .getByRole("button", { name: `sink builtins.open Line ${sink.location.start_line}` })
    .click();
  expect(await page.evaluate(() => window.getSelection()?.toString())).toBe(
    'open(file=path, encoding="utf-8")',
  );
  await evidence.getByText("Suggested fix", { exact: true }).click();
  await expect(evidence.getByText(finding.guidance)).toBeVisible();
  await expect(evidence.getByLabel(/parameterization diff/)).toHaveCount(0);
  await expect(evidence.getByText("Example parameterized query")).toHaveCount(0);
  await expect(evidence.getByRole("button", { name: "Copy example" })).toHaveCount(0);
  await evidence.getByText("Review context", { exact: true }).click();
  await expect(evidence.getByText(finding.rule_id)).toBeVisible();
  await expect(evidence.getByText("heuristic candidate", { exact: true })).toBeVisible();
  expect(finding.evidence.uncertainties.length).toBeGreaterThan(0);
  await Promise.all(
    finding.evidence.uncertainties.map((uncertainty) =>
      expect(evidence.getByText(uncertainty, { exact: true })).toBeVisible(),
    ),
  );
  await expect(evidence.getByRole("link", { name: "CWE-22 reference" })).toHaveAttribute(
    "href",
    "https://cwe.mitre.org/data/definitions/22.html",
  );
  await expect(evidence.getByRole("link", { name: "CWE-89 reference" })).toHaveCount(0);
  await expect(evidence.getByRole("article")).not.toContainText(/SQL|SQLite|parameterized/);
  await evidence.getByText("Coverage and limitations", { exact: true }).click();
  expect(result.coverage.limitations.length).toBeGreaterThan(0);
  await Promise.all(
    result.coverage.limitations.map((limitation) =>
      expect(evidence.getByText(limitation, { exact: true })).toBeVisible(),
    ),
  );
});

test("scan results distinguish skipped paths, negative controls and parse errors", async ({
  page,
}) => {
  await signInToWorkspace(page);
  await page.getByRole("combobox", { name: "Language" }).selectOption("python");
  const editor = page.getByRole("textbox", { name: "Python source code" });
  const scan = page.getByRole("button", { name: "Scan Python", exact: true });
  const clean = page.getByRole("heading", { name: "No supported vulnerability paths found" });
  const limited = page.getByRole("heading", { name: "Some paths need review" });
  const fixture = (name: string) =>
    readFileSync(resolvePath(__dirname, "../../../fixtures/flask-paths", name), "utf8");

  await editor.fill(fixture("fixed_selection.py"));
  await scan.click();
  await expect(limited).toBeVisible();
  await expect(page.getByText("UNSUPPORTED_FLOW", { exact: true })).toBeVisible();
  await expect(clean).toHaveCount(0);

  await editor.fill(fixture("fixed_read.py"));
  await scan.click();
  await expect(clean).toBeVisible();
  await expect(limited).toHaveCount(0);
  await expect(page.getByRole("heading", { name: "Diagnostics" })).toHaveCount(0);

  await editor.fill("def broken(:");
  await scan.click();
  await expect(page.getByRole("heading", { name: "Analysis needs attention" })).toBeVisible();
  await expect(page.getByText("PARSE_ERROR", { exact: true })).toBeVisible();
  await expect(clean).toHaveCount(0);
});

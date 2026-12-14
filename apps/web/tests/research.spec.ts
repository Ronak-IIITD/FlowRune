import { expect, test } from "@playwright/test";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import reports from "../lib/research.json";

test("the model lab matches every frozen test matrix", async ({ page }) => {
  await page.goto("/");
  await page.getByRole("link", { name: "Model lab" }).click();
  const lab = page.getByRole("region", { name: "What did the models miss?" });
  for (const [dataset, rows] of Object.entries(reports)) {
    const original = JSON.parse(
      readFileSync(
        resolve(__dirname, `../../../docs/evaluation/${dataset}-java-cwe89-report.json`),
        "utf8",
      ),
    );
    expect(Object.keys(rows).sort()).toEqual(Object.keys(original.models).sort());
    for (const [model, counts] of Object.entries(rows)) {
      expect(counts).toEqual(original.models[model].metrics.test.confusion_matrix);
    }
  }
  await expect(lab).toContainText("30 missed · 1 false alarm");
  await lab.getByLabel("Classifier").selectOption("svm");
  await expect(lab).toContainText("Undefined");
  await lab.getByLabel("Test set").selectOption("juliet");
  await expect(lab).toContainText("117 missed");
  await lab.getByLabel("Classifier").selectOption("logreg");
  await expect(lab).toContainText("110 missed");
  await lab.getByLabel("Test set").selectOption("megavul");
  await expect(lab.getByLabel("Classifier")).toHaveValue("xgboost");
  await page.getByText("What stays on my machine?").click();
  await expect(page.getByText(/Drafts live in browser memory/)).toBeVisible();
});

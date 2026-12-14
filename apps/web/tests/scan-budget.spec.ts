import { expect, test } from "@playwright/test";
import { ScanBudget } from "../lib/scan-budget";

test("sliding window recovers one request at a time and ignores rejected attempts", () => {
  let now = 0;
  const budget = new ScanBudget(() => now);
  for (let i = 0; i < 30; i++) {
    budget.acquire("a").release!();
    now += 1000;
  }
  expect(budget.acquire("a")).toEqual({ retry: 30 });
  budget.acquire("b").release!();
  now = 59999;
  expect(budget.acquire("a")).toEqual({ retry: 1 });
  now++;
  budget.acquire("a").release!();
  expect(budget.acquire("a")).toEqual({ retry: 1 });
});

test("rotating sessions cannot exceed process limits", () => {
  const budget = new ScanBudget(() => 0);
  const a = budget.acquire("first");
  const b = budget.acquire("second");
  expect(budget.acquire("third")).toEqual({ retry: 1 });
  a.release!();
  b.release!();
  for (let i = 0; i < 118; i++) budget.acquire(String(i)).release!();
  expect(budget.acquire("new")).toEqual({ retry: 60 });
});

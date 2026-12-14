"use client";

import { useState } from "react";
import reports from "@/lib/research.json";

const names = {
  xgboost: "XGBoost",
  rf: "Random forest",
  svm: "Linear SVM",
  logreg: "Logistic regression",
};
type Corpus = keyof typeof reports;
type Model = keyof typeof names;
type Counts = typeof reports.juliet.rf;
const percent = (n: number, d: number) =>
  d ? `${Number(((100 * n) / d).toFixed(1))}%` : "Undefined";

function Measure({
  label,
  numerator,
  total,
  tone,
}: {
  label: string;
  numerator: number;
  total: number;
  tone: string;
}) {
  return (
    <div className="lab-measure">
      <div>
        <span>{label}</span>
        <strong>{percent(numerator, total)}</strong>
      </div>
      <div className="lab-track" aria-hidden="true">
        <i style={{ width: total ? (100 * numerator) / total + "%" : "0%", background: tone }} />
      </div>
      <small>{total ? `${numerator} of ${total}` : "No positive predictions"}</small>
    </div>
  );
}

export default function Research() {
  const [corpus, setCorpus] = useState<Corpus>("megavul");
  const [model, setModel] = useState<Model>("xgboost");
  const rows: Partial<Record<Model, Counts>> = reports[corpus];
  const { tp, tn, fp, fn } = rows[model]!;
  return (
    <section id="research" className="public-frame release-guide" aria-labelledby="lab-title">
      <div>
        <p className="public-kicker">Model lab · Offline research</p>
        <h2 id="lab-title">What did the models miss?</h2>
        <p>
          Compare Java SQL injection experiments across two test sets. Switch datasets to see how
          the same model family performs on different examples.
        </p>
        <p>Live scans use deterministic rules. These models stay offline.</p>
        <a
          className="landing-secondary"
          href={`https://github.com/Ronak-IIITD/FlowRune/blob/v0.1.0/docs/evaluation/${corpus}-java-cwe89-report.json`}
        >
          View full research report ↗
        </a>
      </div>
      <div className="lab-panel">
        <div className="lab-controls">
          <label>
            Test set
            <select
              value={corpus}
              onChange={(e) => {
                const next = e.target.value as Corpus;
                if (!(model in reports[next])) setModel("xgboost");
                setCorpus(next);
              }}
            >
              <option value="megavul">MegaVul</option>
              <option value="juliet">Juliet</option>
            </select>
          </label>
          <label>
            Classifier
            <select value={model} onChange={(e) => setModel(e.target.value as Model)}>
              {(Object.keys(names) as Model[])
                .filter((key) => rows[key])
                .map((key) => (
                  <option key={key} value={key}>
                    {names[key]}
                  </option>
                ))}
            </select>
          </label>
        </div>
        <div aria-live="polite" aria-atomic="true">
          <div className="lab-total">
            {tp + tn + fp + fn} examples · {tp + fn} labeled positive
          </div>
          <Measure label="Recall" numerator={tp} total={tp + fn} tone="var(--accent)" />
          <Measure label="Precision" numerator={tp} total={tp + fp} tone="var(--info)" />
          <Measure label="False positive rate" numerator={fp} total={fp + tn} tone="var(--amber)" />
          <div className="lab-summary">
            {fn} missed · {fp} false {fp === 1 ? "alarm" : "alarms"} · {tn} true negatives
          </div>
          <p>
            {corpus === "juliet"
              ? "Juliet uses synthetic examples. Scores here cannot predict performance on other projects."
              : "MegaVul labels come from automated mining and need independent review. The test set covers few project families."}
          </p>
        </div>
      </div>
    </section>
  );
}

"use client";

import { identify, recognized } from "@/lib/identify";
import { languageNames, languages, type Language } from "@/lib/examples";

export default function LanguageHint({
  code,
  language,
  disabled,
  guess,
  onGuess,
}: {
  code: string;
  language: Language;
  disabled: boolean;
  guess: string | null | undefined;
  onGuess: (name: string | null) => void;
}) {
  const supported = languages.some((key) => languageNames[key] === guess);
  return (
    <div className="language-hint">
      <button
        type="button"
        disabled={disabled || !code.trim()}
        onClick={() => onGuess(identify(code))}
      >
        Identify language
      </button>
      <output>
        {guess === undefined
          ? "Experimental · runs in this browser"
          : !guess
            ? "Uncertain. Check the language manually."
            : !supported
              ? `Looks like ${guess}. Scanning is unavailable for this language.`
              : guess === languageNames[language]
                ? `Looks like ${guess}. Matches your selection.`
                : `Looks like ${guess}. Selected language is ${languageNames[language]}. Each language has its own draft.`}
      </output>
      <details>
        <summary>Language coverage</summary>
        <p>
          Experimental scans and identification ·{" "}
          {languages.map((key) => languageNames[key]).join(", ")}
        </p>
        <p>
          Identification only ·{" "}
          {recognized
            .filter((name) => !languages.some((key) => languageNames[key] === name))
            .join(", ")}
        </p>
        <p>
          This local model uses the first 8,192 UTF-16 code units. Shared syntax can confuse it. It
          never submits code, changes drafts or starts a scan.
        </p>
      </details>
    </div>
  );
}

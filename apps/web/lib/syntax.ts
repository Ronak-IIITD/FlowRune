// Ignore literal contents and comments. Keep preprocessor directives in C/C++.
export function features(source: string) {
  const stripped = source.replace(
    /\/\*[\s\S]*?(?:\*\/|$)|\/\/[^\n]*|#(?!include\b|define\b)[^\n]*|"(?:\\.|[^"\\\n])*"|'(?:\\.|[^'\\\n])*'|`[^`]*`/g,
    " ",
  );
  const tokens = stripped.match(/[$#]?[A-Za-z_]\w*|::|->|=>|:=|\?\?|[!<>{}:;@]/g) ?? [];
  const terms = new Set<string>();
  for (const match of stripped.matchAll(
    /\b(def|fn|func|function|record|type|class|interface|enum)\s+\w+\s*([({=])/g,
  )) {
    terms.add("@" + match[1] + match[2]);
  }
  if (/\bpub\s+struct\b/.test(stripped)) terms.add("@pub struct");
  if (/\btype\s+\w+\s+struct\b/.test(stripped)) terms.add("@type struct");
  if (/\bfor\s+\w+\s+in\b/.test(stripped)) terms.add("@for-in");
  if (/\b(?:let|const|var)\s+\w+\s*:\s*\w+/.test(stripped)) terms.add("@typed");
  for (const [i, token] of tokens.entries()) {
    if (token.length > 40) continue;
    if (/\w/.test(token)) terms.add(token);
    if (i && tokens[i - 1].length <= 40 && /\w/.test(tokens[i - 1] + token))
      terms.add(tokens[i - 1] + " " + token);
  }
  return terms;
}

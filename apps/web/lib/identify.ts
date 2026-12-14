import model from "./language-model.json";
import { features } from "./syntax";

const profiles = model.map(({ name, vector }) => ({
  name,
  terms: new Map(vector as [string, number][]),
  norm: Math.hypot(...vector.map((pair) => Number(pair[1]))),
}));

export const recognized = profiles.map((item) => item.name);

export function identify(source: string): string | null {
  if (source.length > 65536) return null;
  const input = features(source.slice(0, 8192));
  if (input.size < 5) return null;
  const scores = profiles
    .map(({ name, terms, norm }) => {
      let dot = 0;
      let matches = 0;
      let informative = 0;
      let structural = false;
      for (const term of input) {
        const weight = terms.get(term);
        if (weight) {
          const syntax = term.startsWith("@") && weight > 2;
          structural ||= syntax;
          dot += weight * weight * (syntax ? 6 : 1);
          matches++;
          if (weight > 2) informative++;
        }
      }
      return { name, matches, informative, structural, score: dot / norm };
    })
    .sort((a, b) => b.score - a.score);
  const [best, second] = scores;
  if (
    best.matches < 3 ||
    (!best.structural && best.informative < 2) ||
    best.score < second.score * 1.35
  )
    return null;
  return best.name;
}

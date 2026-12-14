import { identify, recognized } from "../lib/identify";

// Separate hand-authored development probes. Never import these in the fitter.
const probes: Record<string, string[]> = {
  Java: [
    "import java.util.Set; class Palette { Set<String> colors; }",
    "public class Day { public static void printDay(){ System.out.println(7); } }",
    "final class Light { private String shade; public String getShade(){return shade;} }",
  ],
  Python: [
    "def area(r):\n    return r*r*3.14",
    "from pathlib import Path\nprint(Path.cwd())",
    "class Cat:\n    def speak(self):\n        print('meow')",
  ],
  JavaScript: [
    "const numbers = [2]; numbers.forEach(x=>console.log(x));",
    "module.exports = function ping(){ return process.version; };",
    "document.addEventListener('click', () => console.log(1));",
  ],
  TypeScript: [
    "type Label = { text: string; active: boolean };",
    "function label(n: number): string { return String(n); }",
    "interface Product { readonly price: number; }",
  ],
  Go: [
    "package util\nfunc square(x int) int { return x*x }",
    'package main\nimport "time"\nfunc main(){ now := time.Now(); println(now) }',
    "func printAll(names []string){for _, name := range names { fmt.Println(name) }}",
  ],
  C: [
    '#include <stdio.h>\nvoid display(int n) { printf("%d", n); }',
    "#include <stdlib.h>\nint *items(size_t count) { return calloc(count, sizeof(int)); }",
    "typedef struct Color { unsigned char red; } Color;",
  ],
  "C++": [
    "#include <string>\nstd::string format(int n){ return std::to_string(n); }",
    "#include <iostream>\nvoid show(){std::cout << 4;}",
    "template<typename T> struct Item { T value; };",
  ],
  Rust: [
    'fn run(){ let mut number = 1; println!("{}", number); }',
    "pub fn zero() -> i32 { 0 }",
    "use std::collections::HashSet; fn make() { let set = HashSet::new(); }",
  ],
  "C#": [
    "using System; namespace Tools { class Printer { public void Show(){Console.WriteLine(1);} } }",
    "public class Board { public int Rows { get; set; } }",
    "using System.Linq; var result = terms.Select(x => x);",
  ],
  PHP: [
    "<?php echo date('Y');",
    "<?php function joinWords($parts){ return implode(' ', $parts); }",
    "<?php foreach ($rows as $row) { echo $row; }",
  ],
};
// Additional short development cases, also used for tuning.
const challenge: Record<string, string[]> = {
  Java: [
    "import java.util.ArrayList; class Items { ArrayList<Integer> data; }",
    "enum Season { WINTER, SPRING }",
  ],
  Python: ["squares = [i*i for i in range(20)]", "async def refresh():\n    await tick()"],
  JavaScript: [
    "const id = setTimeout(() => console.log(3), 10);",
    "export function head(xs){return xs[0];}",
  ],
  TypeScript: [
    "type Token = string | null;",
    "export interface Card { title: string; id: number }",
  ],
  Go: [
    "package demo\nfunc reset() { x := 3; println(x) }",
    "type Record struct { Title string; Code int }",
  ],
  C: [
    '#include <stdio.h>\nint main(void){puts("Hi");}',
    "unsigned long cube(unsigned long x){return x*x*x;}",
  ],
  "C++": [
    "#include <vector>\nvoid clear(std::vector<int>& a){ a.clear(); }",
    "auto twice = [](auto x) { return 2*x; };",
  ],
  Rust: ["fn is_even(x: u32) -> bool {x % 2 == 0}", "pub struct Point { pub x: f32, pub y: f32 }"],
  "C#": [
    "using System; class Hello { static void Main(){ Console.Write(42); } }",
    "public record Item(int Number);",
  ],
  PHP: ["<?php echo strtoupper('done'); ?>", "<?php function squared($x){return $x*$x;}"],
};
function evaluate(data: Record<string, string[]>) {
  const rows = recognized.map((name) => ({ name, results: data[name].map(identify) }));
  const predictions = rows.flatMap((row) => row.results);
  const metrics = rows.map(({ name, results }) => {
    const tp = results.filter((x) => x === name).length;
    const fp = predictions.filter((x) => x === name).length - tp;
    return {
      name,
      results,
      precision: tp + fp ? tp / (tp + fp) : null,
      recall: tp / results.length,
      fpr: fp / (predictions.length - results.length),
      f1: (2 * tp) / (results.length + tp + fp),
    };
  });
  const correct = rows.reduce((n, row) => n + row.results.filter((x) => x === row.name).length, 0);
  const abstained = predictions.filter((x) => x === null).length;
  return {
    correct,
    abstained,
    wrong: predictions.length - correct - abstained,
    macroF1: metrics.reduce((sum, m) => sum + m.f1, 0) / metrics.length,
    metrics,
  };
}
// Written after freezing the model. These are still toy snippets from the same author.
const audit: Record<string, string[]> = {
  Java: [
    "package library; public record Book(String title, int pages) {}",
    "import java.util.Map; class Index { private Map<String,Long> entries; }",
    "public class Count { public static void main(String[] a){ System.out.print(a.length); }}",
  ],
  Python: [
    "import statistics\nprint(statistics.mean([1,3]))",
    "def join_tags(tags):\n    return ','.join(tags)",
    "with open('poem.txt') as stream:\n    lines = stream.readlines()",
  ],
  JavaScript: [
    "const lower = words.map(word => word.toLowerCase());",
    "export default function repeat(s) { return s + s; }",
    "const key = process.env.LANG; console.log(key);",
  ],
  TypeScript: [
    "interface Task { completed: boolean; label: string; }",
    "export type Choice<T> = T | undefined;",
    "const size: number = Math.ceil(2.3);",
  ],
  Go: [
    "package garden\ntype Plant struct { age int }",
    "func smaller(a,b int) int { if a < b { return a }; return b }",
    'package main\nimport "fmt"\nfunc main(){ fmt.Printf("%d",8) }',
  ],
  C: [
    "#include <math.h>\ndouble hypot2(double x){return sqrt(x*x);}",
    "typedef struct { int x; int y; } Cell;",
    'void greet(void){ puts("Hello"); }',
  ],
  "C++": [
    "#include <map>\nstd::map<int, int> counts;",
    "class Circle { public: double radius; };",
    "template<typename U> U twice(U v) { return v+v; }",
  ],
  Rust: [
    'fn greet(who: &str) { println!("Hi {}",who); }',
    "pub struct Line { pub length: usize }",
    "let nums: Vec<i32> = (0..10).collect();",
  ],
  "C#": [
    "using System; class Counter { public int Count { get; private set; } }",
    "namespace Desk; public record Note(string Text);",
    "var lengths = names.Select(s => s.Length).ToList();",
  ],
  PHP: [
    "<?php $n = 10; echo $n * 2;",
    "<?php class Chart { public function draw() { return true; } }",
    "<?php $letters = array('a', 'b'); ?>",
  ],
};
const samples = Object.values(audit).flat();
const times: number[] = [];
for (let round = 0; round < 50; round++) {
  for (const sample of samples) {
    const start = performance.now();
    identify(sample);
    if (round > 0) times.push(performance.now() - start);
  }
}
times.sort((a, b) => a - b);
const runtime = {
  p50ms: times[Math.floor(times.length * 0.5)],
  p95ms: times[Math.floor(times.length * 0.95)],
  rssBytes: process.memoryUsage().rss,
};

const development = evaluate(probes);
const additional = evaluate(challenge);
console.log(JSON.stringify({ development, additional, audit: evaluate(audit), runtime }, null, 2));
if (development.correct !== 30 || additional.wrong || additional.correct < 15)
  throw Error("Review language identification regressions");

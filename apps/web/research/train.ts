// Original MIT examples for language identification only. No user input is collected.
import { readFileSync, writeFileSync } from "node:fs";
import { features } from "../lib/syntax";

const samples = {
  Java: [
    "package demo; import java.util.List; public class Box { private int size; }",
    "public static void main(String[] args) { System.out.println(23); }",
    "class Notes { String greet(String word) throws Exception { return word; } }",
    "import java.time.Instant; final class Clock { private final long start = System.nanoTime(); }",
    "public interface Paint { void draw(); } class Pen implements Paint { @Override public void draw(){} }",
  ],
  Python: [
    "async def fetch_page(client):\n    return await client.get()",
    "numbers = [n for n in range(5) if n > 0]",

    "from math import sqrt\ndef root(n):\n    return sqrt(n)",
    "import sys\nfor item in sys.argv:\n    print(item)",
    "class Bird:\n    def __init__(self):\n        self.color = None",
    "if ready and not done:\n    print(True)\nelse:\n    pass",
    "def welcome():\n    answer = input()\n    print(answer)",
    "def total(items: list) -> int:\n    return sum(x for x in items if x)",
  ],
  JavaScript: [
    "export function sum(values) { return values.reduce(add); }",

    "const values = [1,2]; console.log(values.map(n => n+1));",
    "function show(msg) { console.log(msg); }",
    "export default async function run() { const payload = await fetch(url); return payload; }",
    "const path = require('path'); module.exports = process.argv;",
    "import { Timer } from './timer'; const clock = new Timer(); const elapsed = clock.read();",
    "let count = 0; document.addEventListener('load', () => { count++; });",
  ],
  TypeScript: [
    "export type Id = number | null;",

    "interface Point { x: number; y: number; }",
    "type Key = string | number; const key: Key = 1;",
    "export function add(a: number,b: number): number { return a+b; }",
    "const flag: boolean = true; let title: string = 'ok';",
    "import { format } from './dates'; const date: string = format();",
    "export interface State<T> { readonly data: T; } async function open(): Promise<void> {}",
  ],
  Go: [
    "type Circle struct { Radius float64 }",
    "package geometry\nfunc draw() { println(42) }",

    'package main\nimport "fmt"\nfunc main() { fmt.Println(1) }',
    "func sum(xs []int) int { total := 0; for _, x := range xs { total += x }; return total }",
    "package data\ntype User struct { Name string }",
    "func work() { ch := make(chan int); go send(ch); defer close(ch) }",
    "var limit int\nfunc check(err error) { if err != nil { panic(err) } }",
  ],
  C: [
    '#include <stdio.h>\nint main(void) { printf("hi"); return 0; }',
    "#include <stdlib.h>\nvoid *alloc(size_t n) { return malloc(n); }",
    "typedef struct { unsigned int width; } Shape;",
    "#include <string.h>\nsize_t length(const char *src) { return strlen(src); }",
    "int main(int argc, char **argv) { puts(argv[0]); return 0; }",
  ],
  "C++": [
    "#include <iostream>\nint main(){ std::cout << 42 << std::endl; }",
    "#include <vector>\nstd::vector<int> items;",
    "template<typename T> class Pair { public: T data; };",
    "using namespace std; auto name = string(); cout << name;",
    "#include <string>\nstd::string text = std::to_string(42);",
    "namespace math { constexpr int scale = 3; } std::string title;",
  ],
  Rust: [
    "pub struct Size { pub width: u32, pub height: u32 }",
    "fn valid(value: bool) -> bool { !value }",

    'fn main() { println!("hello"); }',
    "pub fn double(n: i32) -> i32 { n * 2 }",
    "use std::collections::HashMap; let mut data = HashMap::new();",
    "impl Display for Row { fn fmt(&self, f: &mut Formatter) -> Result { Ok(()) } }",
    "let mut v: Vec<u8> = Vec::new(); match value { Some(x) => x, None => 0 };",
  ],
  "C#": [
    "public record Person(string Name);",

    "using System; class App { static void Main(string[] args) { Console.WriteLine(5); } }",
    "namespace App { public class Car { public string Name { get; set; } } }",
    "using System.Collections.Generic; var list = new List<int>();",
    "public async Task<int> ReadAsync() { return await LoadAsync(); }",
    "using System.Linq; foreach (var row in rows) { Console.WriteLine(row); }",
  ],
  PHP: [
    "<?php echo 'welcome'; ?>",
    "<?php function greet($name) { return $name; }",
    "foreach ($items as $item) { echo $item; }",
    "<?php class User { public function name() { return $this->name; } }",
    "<?php namespace Demo; use DateTime; $date = new DateTime();",
  ],
};

const docs = Object.entries(samples).map(([name, rows]) => ({
  name,
  terms: new Set(rows.flatMap((row) => [...features(row)])),
}));
const weights = docs.map(({ name, terms }) => {
  const vector = [...terms].sort().map((term) => {
    const count = docs.filter((doc) => doc.terms.has(term)).length;
    return [term, 1 + Math.log((docs.length + 1) / (count + 1))] as const;
  });
  return { name, vector };
});
const output = JSON.stringify(weights) + "\n";
const target = new URL("../lib/language-model.json", import.meta.url);
if (process.argv.includes("--write")) writeFileSync(target, output);
else if (readFileSync(target, "utf8") !== output)
  throw Error("Language model drift. Rebuild with bun research/train.ts --write");

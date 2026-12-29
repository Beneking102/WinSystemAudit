// Puts a report of the script onto the website.
//
//   node scripts/report.ts <Report.json> <Changes.log>

import { readFileSync, writeFileSync } from "node:fs";

const [report, log] = process.argv.slice(2);
if (!report || !log) throw new Error("usage: node scripts/report.ts <Report.json> <Changes.log>");
const read = (file: string) => readFileSync(file, "utf8").replace(/^\uFEFF/, "");
const { created, administrator, facts, findings } = JSON.parse(read(report));
const home = /[A-Z]:\\Users\\[^\\;]+/g;
const changes = read(log).split(/\r?\n/).filter(Boolean).map((line) => line.replace(home, "%USERPROFILE%"));
writeFileSync(new URL("../src/data/report.json", import.meta.url), `${JSON.stringify({ created, administrator, facts, findings, changes }, null, 1)}\n`);
console.log(`${findings.length} findings, ${changes.length} changes`);

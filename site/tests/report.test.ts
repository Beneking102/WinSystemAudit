import assert from "node:assert/strict";
import { test } from "node:test";
import reportData from "../src/data/report.json" with { type: "json" };
import { byArea, formatSize, type Report } from "../src/lib/report.ts";

const report = reportData as Report;

test("sizes are written like in the script", () => {
  assert.deepEqual([500 * 2 ** 10, 60 * 2 ** 20, 2 ** 30 * 1.25].map(formatSize), ["500 KB", "60 MB", "1.3 GB"]);
});

test("serious findings come first in every area", () => {
  const { findings } = byArea({
    ...report,
    facts: [],
    findings: (["low", "high", "unknown", "medium"] as const).map((level) => ({ id: "x", area: "A", level, title: level, detail: "", advice: "", bytes: 0, change: null })),
  })[0]!;
  assert.deepEqual(findings.map(({ level }) => level), ["high", "medium", "low", "unknown"]);
});

test("the report on the website is complete and belongs to a test machine", () => {
  assert.ok(report.administrator);
  assert.equal(new Set(report.findings.map(({ title }) => title)).size, report.findings.length);
  assert.ok(report.findings.filter(({ change }) => change).length >= 5);
  assert.match(report.facts[0]!.value, /Windows Server/);
  assert.doesNotMatch(JSON.stringify(report), /Users\\\\(?!\.\.\.)/);
});

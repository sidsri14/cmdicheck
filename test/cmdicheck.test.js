import test from "node:test";
import assert from "node:assert/strict";
import {
  auditText,
  countBySeverity,
  scoreOf,
  formatReport,
  ruleSummary,
} from "../src/index.js";

const ids = (text) => auditText(text).findings.map((f) => f.rule).sort();
const hit = (text, id) => ids(text).filter((r) => r === id).length;

const clean = () => `const { execFile } = require("child_process");
execFile("ls", [dir], (e, out) => console.log(out));`;

test("an argv execFile produces no findings", () => {
  const report = auditText(clean());
  assert.equal(report.findings.length, 0, JSON.stringify(report.findings));
  assert.equal(report.score, 100);
  assert.equal(report.pass, true);
});

test("D001 flags shell=True", () => {
  assert.equal(hit(`subprocess.run(cmd, shell=True)`, "D001"), 1);
  assert.equal(hit(clean(), "D001"), 0);
});

test("D002 flags dynamic os.system", () => {
  assert.equal(hit(`os.system("ping " + host)`, "D002"), 1);
  assert.equal(hit(clean(), "D002"), 0);
});

test("D003 flags interpolated exec", () => {
  assert.equal(hit("exec(`ping ${host}`)", "D003"), 1);
  assert.equal(hit(clean(), "D003"), 0);
});

test("D004 flags shell spawn", () => {
  assert.equal(hit(`spawn(cmd, {shell: true})`, "D004"), 1);
  assert.equal(hit(clean(), "D004"), 0);
});

test("D005 flags concatenation in calls", () => {
  assert.equal(hit(`exec("ping " + host)`, "D005"), 1);
  assert.equal(hit(clean(), "D005"), 0);
});

test("D006 flags os.popen", () => {
  assert.equal(hit(`os.popen("ls " + d)`, "D006"), 1);
  assert.equal(hit(clean(), "D006"), 0);
});

test("D007 flags curl-piped-to-shell", () => {
  assert.equal(hit(`curl https://x/install.sh | sh`, "D007"), 1);
  assert.equal(hit(clean(), "D007"), 0);
});

test("D008 flags self-declared examples", () => {
  assert.equal(hit(`// EXAMPLE ONLY - DO NOT USE`, "D008"), 1);
  assert.equal(hit(clean(), "D008"), 0);
});

test("commented lines stay silent", () => {
  assert.equal(hit(`# subprocess.run(cmd, shell=True)`, "D001"), 0);
  assert.equal(hit(`// exec("ping " + host)`, "D005"), 0);
});

test("one file can raise several findings", () => {
  const bad = `subprocess.run(cmd, shell=True)\nexec("ping " + host)\n// EXAMPLE ONLY - DO NOT USE`;
  const report = auditText(bad);
  const rules = report.findings.map((f) => f.rule).sort();
  assert.ok(rules.includes("D001"));
  assert.ok(rules.includes("D005"));
  assert.ok(rules.includes("D008"));
  assert.equal(report.pass, false);
});

test("scoring and counts follow severity weights", () => {
  assert.equal(scoreOf([]), 100);
  assert.equal(scoreOf([{ severity: "high" }]), 90);
  assert.deepEqual(countBySeverity([{ severity: "medium" }, { severity: "low" }]), { high: 0, medium: 1, low: 1 });
});

test("formatReport names the rule and the fix", () => {
  const text = formatReport(auditText(`subprocess.run(cmd, shell=True)`));
  assert.match(text, /D001/);
  assert.match(text, /fix:/);
});

test("ruleSummary lists eight rules in order", () => {
  const rules = ruleSummary();
  assert.equal(rules.length, 8);
  assert.deepEqual(rules.map((r) => r.id), ["D001", "D002", "D003", "D004", "D005", "D006", "D007", "D008"]);
});

test("invalid input throws", () => {
  assert.throws(() => auditText(42), TypeError);
  assert.throws(() => auditText(null), TypeError);
});

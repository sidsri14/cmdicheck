// Audit code text — handlers, scripts, automation glue — for the shapes
// behind OS command injection: shells switched on, system/popen calls,
// template-built commands, concatenated arguments, and curl-piped-to-
// shell installers.
//
// It reads text with line-scoped regexes — no command runs, no shell
// starts, no host is touched. A comment marker or an exempt tag
// suppresses the finding. The README says so plainly: a clean report
// means "no obvious injection shape", not "execution is safe".
//

const WEIGHT = { high: 10, medium: 5, low: 2 };

const linesWith = (text, re) => {
  const hits = [];
  text.split(/\r?\n/).forEach((line, i) => {
    try {
      if (re.test(line)) hits.push(i + 1);
    } catch { /* ignore */ }
  });
  return hits;
};

const textLine = (text, n) => String(text).split(/\r?\n/)[n - 1] || "";
const commentLine = (line) => /^\s*(#|\/\/)/.test(line) || /cmdicheck:ignore|intentional|exempt/i.test(line);

export const RULES = [
  {
    id: "D001",
    severity: "high",
    title: "Subprocess with shell=True",
    test(ctx) {
      const lines = linesWith(ctx.text, /shell\s*=\s*True/);
      const real = lines.filter((n) => !commentLine(textLine(ctx.text, n)));
      return real.length ? `line(s) ${real.slice(0, 6).join(", ")}` : null;
    },
    fix: "Drop shell=True and pass argv lists; a shell re-parses every metacharacter the caller smuggled in.",
  },
  {
    id: "D002",
    severity: "high",
    title: "os.system with dynamic command",
    test(ctx) {
      const lines = linesWith(ctx.text, /os\.system\s*\(/);
      const real = lines.filter((n) => !commentLine(textLine(ctx.text, n)) && /\+|%|format\s*\(|f["']/.test(textLine(ctx.text, n)));
      return real.length ? `line(s) ${real.slice(0, 6).join(", ")}` : null;
    },
    fix: "Replace os.system with subprocess argv calls; os.system always runs through a shell, so any interpolation is execution.",
  },
  {
    id: "D003",
    severity: "high",
    title: "exec with interpolated template",
    test(ctx) {
      const lines = linesWith(ctx.text, /exec\s*\(\s*`[^`]*\$\{/);
      const real = lines.filter((n) => !commentLine(textLine(ctx.text, n)));
      return real.length ? `line(s) ${real.slice(0, 6).join(", ")}` : null;
    },
    fix: "Use execFile with an argv array; exec interpolates the template through a shell before running it.",
  },
  {
    id: "D004",
    severity: "medium",
    title: "spawn with shell option on",
    test(ctx) {
      const lines = linesWith(ctx.text, /spawn\s*\([^)]*shell\s*:\s*true/);
      const real = lines.filter((n) => !commentLine(textLine(ctx.text, n)));
      return real.length ? `line(s) ${real.slice(0, 6).join(", ")}` : null;
    },
    fix: "Spawn without shell:true (or with a fixed allowlisted command); shell:true turns spawn into exec with extra steps.",
  },
  {
    id: "D005",
    severity: "medium",
    title: "Concatenation inside command call",
    test(ctx) {
      const lines = linesWith(ctx.text, /(exec|spawn|system|popen|run)\s*\([^)]*\+/);
      const real = lines.filter((n) => !commentLine(textLine(ctx.text, n)));
      return real.length ? `line(s) ${real.slice(0, 6).join(", ")}` : null;
    },
    fix: "Build argv arrays from validated parts; a + inside a command call is where input becomes syntax.",
  },
  {
    id: "D006",
    severity: "medium",
    title: "os.popen call",
    test(ctx) {
      const lines = linesWith(ctx.text, /os\.popen\s*\(/);
      const real = lines.filter((n) => !commentLine(textLine(ctx.text, n)));
      return real.length ? `line(s) ${real.slice(0, 6).join(", ")}` : null;
    },
    fix: "Replace os.popen with subprocess argv calls; popen returns a shell pipe, not a safe handle.",
  },
  {
    id: "D007",
    severity: "low",
    title: "curl piped to shell",
    test(ctx) {
      const lines = linesWith(ctx.text, /curl[^|]*\|\s*(sh|bash)/);
      const real = lines.filter((n) => !commentLine(textLine(ctx.text, n)));
      return real.length ? `line(s) ${real.slice(0, 6).join(", ")}` : null;
    },
    fix: "Download, verify (checksum/signature), then run; curl|sh executes whatever the wire returned, verified or not.",
  },
  {
    id: "D008",
    severity: "low",
    title: "Example marker suggests fixture, not live execution",
    test(ctx) {
      if (/EXAMPLE ONLY|FOR EXAMPLE|FAKE|TEST ONLY|DO NOT USE|SAMPLE (COMMAND|SHELL)/i.test(ctx.text)) return "file declares itself an example";
      return null;
    },
    fix: "Confirm before ignoring: examples copy-pasted into services keep live-looking holes that tests never exercise.",
  },
];

export function auditText(text, options = {}) {
  if (typeof text !== "string") throw new TypeError("text must be a string");
  const ctx = { text, files: options.files || null };
  void ctx.files;
  const findings = [];
  for (const rule of RULES) {
    let message = null;
    try {
      message = rule.test(ctx);
    } catch {
      message = null;
    }
    if (message) findings.push({ rule: rule.id, severity: rule.severity, title: rule.title, message, fix: rule.fix });
  }
  return {
    schema: "cmdicheck/report/v1",
    lines: text.split(/\r?\n/).length,
    findings,
    counts: countBySeverity(findings),
    score: scoreOf(findings),
    pass: findings.every((f) => f.severity !== "high"),
  };
}

export function countBySeverity(findings) {
  const counts = { high: 0, medium: 0, low: 0 };
  for (const f of findings) counts[f.severity] = (counts[f.severity] ?? 0) + 1;
  return counts;
}

export function scoreOf(findings) {
  const penalty = findings.reduce((sum, f) => sum + (WEIGHT[f.severity] ?? 0), 0);
  return Math.max(0, 100 - penalty);
}

export function formatReport(report) {
  const lines = [
    `cmdicheck ${report.schema} lines=${report.lines}`,
    `score=${report.score} high=${report.counts.high} medium=${report.counts.medium} low=${report.counts.low} pass=${report.pass}`,
  ];
  for (const f of report.findings) {
    lines.push(`${f.severity.toUpperCase()} ${f.rule} ${f.title}`);
    lines.push(`  why: ${f.message}`);
    lines.push(`  fix: ${f.fix}`);
  }
  if (report.findings.length === 0) lines.push("no findings");
  return lines.join("\n");
}

export function ruleSummary() {
  return RULES.map((r) => ({ id: r.id, severity: r.severity, title: r.title }));
}

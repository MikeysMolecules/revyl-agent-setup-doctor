import path from "node:path";
import { scanDirectory, SEVERITY_ORDER } from "./scanner.js";

const VERSION = "1.0.0";

function printHelp() {
  console.log(`revyl-agent-setup-doctor v${VERSION}
Offline preflight scanner for Revyl CI, auth, session-profile, and MCP setup traps.

Usage:
  revyl-agent-setup-doctor [scan] <path> [options]

Options:
  --json                 Output structured JSON report
  --fail-on <severity>   Minimum severity to exit 2 (low|medium|high|critical; default: low)
  -h, --help             Show this help message
  -v, --version          Show version
`);
}

function formatHuman(report) {
  const lines = [];
  lines.push(`revyl-agent-setup-doctor: ${report.ok ? "PASS" : "BLOCKED"}`);
  lines.push(`Target: ${report.target}`);
  lines.push(`Files scanned: ${report.summary.filesScanned} | Findings: ${report.summary.totalFindings} (blocking: ${report.summary.blockingFindings})`);
  if (report.findings.length === 0) {
    lines.push("No Revyl setup traps detected.");
    return lines.join("\n");
  }
  lines.push("");
  for (const f of report.findings) {
    lines.push(`[${f.severity.toUpperCase()}] ${f.ruleId} (${f.file}:${f.line})`);
    lines.push(`  Issue: ${f.message}`);
    lines.push(`  Fix:   ${f.suggestion}`);
  }
  return lines.join("\n");
}

export function runCli(argv = process.argv.slice(2)) {
  let jsonMode = false;
  let failOn = "low";
  let targetArg = null;

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === "-h" || arg === "--help") {
      printHelp();
      return 0;
    }
    if (arg === "-v" || arg === "--version") {
      console.log(VERSION);
      return 0;
    }
    if (arg === "--json") {
      jsonMode = true;
      continue;
    }
    if (arg === "--fail-on") {
      const next = argv[++i];
      if (!next || !SEVERITY_ORDER[next.toLowerCase()]) {
        console.error("Invalid --fail-on value. Expected one of: low, medium, high, critical.");
        return 1;
      }
      failOn = next.toLowerCase();
      continue;
    }
    if (arg === "scan" && !targetArg) {
      continue;
    }
    if (arg.startsWith("-")) {
      console.error(`Unknown option: ${arg}`);
      return 1;
    }
    targetArg = arg;
  }

  const resolvedTarget = path.resolve(targetArg || ".");
  try {
    const report = scanDirectory(resolvedTarget, { failOn });
    if (jsonMode) {
      console.log(JSON.stringify(report, null, 2));
    } else {
      console.log(formatHuman(report));
    }
    return report.exitCode;
  } catch (err) {
    const msg = err instanceof Error ? err.message : "Scan failed";
    if (jsonMode) {
      console.log(JSON.stringify({ ok: false, error: msg }));
    } else {
      console.error(`Error: ${msg}`);
    }
    return 1;
  }
}

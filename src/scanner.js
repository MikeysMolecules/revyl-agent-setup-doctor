import fs from "node:fs";
import path from "node:path";
import { MAX_PAYLOAD_BYTES, assertWithinSizeCap, safeJsonParse, walkFilesSafe } from "./security.js";

export const VALID_SEVERITIES = new Set(["low", "medium", "high", "critical"]);

export const SEVERITY_ORDER = Object.assign(Object.create(null), {
  low: 1,
  medium: 2,
  high: 3,
  critical: 4
});

export function normalizeFailOn(raw = "low") {
  if (typeof raw !== "string") {
    throw new Error("Invalid failOn severity: expected one of low, medium, high, critical");
  }
  const norm = raw.trim().toLowerCase();
  if (!VALID_SEVERITIES.has(norm) || !Object.hasOwn(SEVERITY_ORDER, norm)) {
    throw new Error("Invalid failOn severity: expected one of low, medium, high, critical");
  }
  return norm;
}

const SCANNABLE_EXTENSIONS = new Set([
  ".yml", ".yaml", ".json", ".md", ".mdx", ".txt", ".sh", ".bash", ".zsh",
  ".js", ".mjs", ".cjs", ".ts", ".py", ".toml", ".env", ".example"
]);

const PLACEHOLDER_TOKENS = [
  "your_api_key", "your-api-key", "placeholder", "example", "dummy",
  "xxxx", "redacted", "changeme", "replace_me", "fake_key", "sample"
];

function isRelevantFile(relPath) {
  const lower = relPath.toLowerCase();
  const base = path.basename(lower);
  if (base === "readme" || base.startsWith("readme.")) return true;
  if (base.includes("mcp") && base.endsWith(".json")) return true;
  if (base === "claude_desktop_config.json") return true;
  if (lower.includes(".github/workflows/")) return true;
  if (lower.includes(".revyl/") || base === "revyl.yaml" || base === "revyl.yml") return true;
  const ext = path.extname(lower);
  return SCANNABLE_EXTENSIONS.has(ext);
}

function isWorkflowOrScript(relPath) {
  const lower = relPath.toLowerCase();
  return (
    lower.includes(".github/workflows/") ||
    lower.includes("ci") ||
    lower.endsWith(".sh") ||
    lower.endsWith(".bash") ||
    lower.endsWith(".zsh") ||
    lower.endsWith(".yml") ||
    lower.endsWith(".yaml")
  );
}

function isMcpConfigPath(relPath) {
  const lower = relPath.toLowerCase();
  const base = path.basename(lower);
  return (
    base === "mcp.json" ||
    base === "claude_desktop_config.json" ||
    lower.endsWith(".cursor/mcp.json") ||
    (base.includes("mcp") && base.endsWith(".json"))
  );
}

function isSessionProfileContext(relPath, content) {
  const lower = relPath.toLowerCase();
  if (lower.includes(".revyl/") || lower.includes("session") || lower.includes("profile")) {
    return true;
  }
  return (
    content.includes("before_script") ||
    content.includes("session_profile") ||
    content.includes("session.profiles") ||
    content.includes("profiles:")
  );
}

function isPlaceholderSecret(token) {
  const lower = token.toLowerCase();
  for (const p of PLACEHOLDER_TOKENS) {
    if (lower.includes(p)) return true;
  }
  const body = lower.slice("revyl_sk_".length);
  if (body.length > 0 && new Set(body).size <= 2) return true;
  return false;
}

export function scanContent(relPath, content) {
  assertWithinSizeCap(content, MAX_PAYLOAD_BYTES);
  const findings = [];
  const lines = content.split(/\r?\n/);
  const workflowOrScript = isWorkflowOrScript(relPath);
  const mcpConfig = isMcpConfigPath(relPath);
  const sessionContext = isSessionProfileContext(relPath, content);
  const hasCredentialStatusCheck = content.includes("credential_status");
  const hasRevylApiKeyEnv = content.includes("REVYL_API_KEY");
  const hasPersistCloudEnv = content.includes("persist-cloud-env");

  if (mcpConfig || (relPath.toLowerCase().endsWith(".json") && content.includes("revyl"))) {
    try {
      const parsed = safeJsonParse(content);
      inspectMcpJsonObject(relPath, parsed, findings);
    } catch {
      // Non-JSON or malformed JSON; continue with line checks
    }
  }

  for (let idx = 0; idx < lines.length; idx++) {
    const line = lines[idx];
    const lineNum = idx + 1;

    if (line.includes("app.revyl.com")) {
      findings.push({
        ruleId: "REVYL_DEAD_APP_URL",
        severity: "high",
        file: relPath,
        line: lineNum,
        message: "Dead Revyl dashboard hostname 'app.revyl.com' (NXDOMAIN) detected.",
        suggestion: "Replace 'app.revyl.com' with the live dashboard host 'app.revyl.ai'."
      });
    }

    const keyMatch = /revyl_sk_[A-Za-z0-9_-]{8,128}/.exec(line);
    if (keyMatch && !isPlaceholderSecret(keyMatch[0])) {
      findings.push({
        ruleId: "REVYL_HARDCODED_API_KEY",
        severity: "critical",
        file: relPath,
        line: lineNum,
        message: "Hardcoded Revyl API key literal ('revyl_sk_...[REDACTED]') detected.",
        suggestion: "Remove the literal key, rotate it in https://app.revyl.ai, and inject REVYL_API_KEY via CI secrets."
      });
    }

    if (workflowOrScript && line.includes("revyl auth status") && !hasCredentialStatusCheck) {
      findings.push({
        ruleId: "REVYL_AUTH_STATUS_EXIT_CODE",
        severity: "high",
        file: relPath,
        line: lineNum,
        message: "'revyl auth status' exits 0 even when credentials are rejected or missing.",
        suggestion: "Run 'revyl auth status --json' and explicitly assert credential_status == 'valid' (or authenticated == true)."
      });
    }

    if (
      sessionContext &&
      line.includes("REVYL_API_KEY") &&
      (content.includes("revyl ") || content.includes("revyl\n"))
    ) {
      if (!findings.some((f) => f.ruleId === "REVYL_SESSION_PROFILE_ENV_TRAP" && f.file === relPath)) {
        findings.push({
          ruleId: "REVYL_SESSION_PROFILE_ENV_TRAP",
          severity: "high",
          file: relPath,
          line: lineNum,
          message: "Session profile script references REVYL_API_KEY alongside 'revyl'; the CLI does not forward REVYL_API_KEY into session profile scripts.",
          suggestion: "Use saved credentials (~/.revyl/credentials.json) via 'revyl auth persist-cloud-env' or 'revyl auth login' instead of assuming REVYL_API_KEY is inherited."
        });
      }
    }

    if (line.includes("backend.revyl.ai/api/v1/mcp/")) {
      findings.push({
        ruleId: "REVYL_HOSTED_MCP_ENV_DROP",
        severity: "high",
        file: relPath,
        line: lineNum,
        message: "Hosted Revyl MCP URL has a trailing slash ('.../api/v1/mcp/'), which Revyl docs warn breaks MCP clients.",
        suggestion: "Remove the trailing slash and use 'https://backend.revyl.ai/api/v1/mcp'."
      });
    }

    if (
      !mcpConfig &&
      workflowOrScript &&
      line.includes("revyl mcp serve") &&
      hasRevylApiKeyEnv &&
      !hasPersistCloudEnv
    ) {
      if (!findings.some((f) => f.ruleId === "REVYL_HOSTED_MCP_ENV_DROP" && f.file === relPath && f.line === lineNum)) {
        findings.push({
          ruleId: "REVYL_HOSTED_MCP_ENV_DROP",
          severity: "high",
          file: relPath,
          line: lineNum,
          message: "'revyl mcp serve' launched alongside REVYL_API_KEY without 'revyl auth persist-cloud-env'; hosted agents may start MCP servers without inheriting shell env.",
          suggestion: "Run 'revyl auth persist-cloud-env' before starting 'revyl mcp serve' or pass REVYL_API_KEY explicitly in the MCP server env block."
        });
      }
    }

    if (line.includes("revyl auth login")) {
      if (line.includes("--api-key ") && !line.includes("--api-key=")) {
        findings.push({
          ruleId: "REVYL_INTERACTIVE_LOGIN_OVERRIDE",
          severity: "medium",
          file: relPath,
          line: lineNum,
          message: "'revyl auth login --api-key <value>' ignores a space-separated value and prompts interactively.",
          suggestion: "Use the '=' form: 'revyl auth login --api-key=$REVYL_API_KEY'."
        });
      } else if (workflowOrScript && hasRevylApiKeyEnv) {
        findings.push({
          ruleId: "REVYL_INTERACTIVE_LOGIN_OVERRIDE",
          severity: "medium",
          file: relPath,
          line: lineNum,
          message: "Interactive 'revyl auth login' persists credentials to ~/.revyl/credentials.json and overrides REVYL_API_KEY for later commands.",
          suggestion: "In CI/agent environments, rely solely on REVYL_API_KEY or run 'revyl auth logout' after interactive sessions."
        });
      }
    }

    if (
      workflowOrScript &&
      line.includes("curl") &&
      line.includes("revyl.com/install.sh") &&
      (line.includes("| sh") || line.includes("| bash") || line.includes("|sh") || line.includes("|bash"))
    ) {
      findings.push({
        ruleId: "REVYL_UNPINNED_CURL_SH",
        severity: "medium",
        file: relPath,
        line: lineNum,
        message: "Unpinned 'curl ... revyl.com/install.sh | sh' installer detected in CI/script.",
        suggestion: "Pin a specific Revyl CLI release version (e.g. via npm @revyl/cli@<version> or verified release tarball checksum)."
      });
    }
  }

  return findings;
}

function inspectMcpJsonObject(relPath, parsed, findings) {
  if (!parsed || typeof parsed !== "object") return;
  const servers = parsed.mcpServers || parsed.servers;
  if (!servers || typeof servers !== "object") return;

  for (const [serverName, cfg] of Object.entries(servers)) {
    if (!cfg || typeof cfg !== "object") continue;

    if (typeof cfg.url === "string" && cfg.url.includes("backend.revyl.ai/api/v1/mcp/")) {
      if (!findings.some((f) => f.ruleId === "REVYL_HOSTED_MCP_ENV_DROP" && f.file === relPath)) {
        findings.push({
          ruleId: "REVYL_HOSTED_MCP_ENV_DROP",
          severity: "high",
          file: relPath,
          line: 1,
          message: `MCP server '${serverName}' uses a trailing slash on the hosted Revyl MCP URL.`,
          suggestion: "Set url to 'https://backend.revyl.ai/api/v1/mcp' without a trailing slash."
        });
      }
    }

    if (cfg.headers && typeof cfg.headers === "object") {
      const authHeader = cfg.headers.Authorization || cfg.headers.authorization;
      if (typeof authHeader === "string" && authHeader.includes("${REVYL_API_KEY}")) {
        findings.push({
          ruleId: "REVYL_HOSTED_MCP_ENV_DROP",
          severity: "medium",
          file: relPath,
          line: 1,
          message: `MCP server '${serverName}' uses '${REVYL_API_KEY}' in Authorization header; clients such as Claude Code send unset env templates as literal text.`,
          suggestion: "Ensure REVYL_API_KEY is exported in the host environment before launch or use MCP OAuth for interactive clients."
        });
      }
    }

    const cmd = typeof cfg.command === "string" ? cfg.command : "";
    const args = Array.isArray(cfg.args) ? cfg.args.map(String) : [];
    const joined = `${cmd} ${args.join(" ")}`;
    if (joined.includes("revyl") && joined.includes("mcp") && joined.includes("serve")) {
      const hasEnvKey = Boolean(cfg.env && typeof cfg.env === "object" && "REVYL_API_KEY" in cfg.env);
      if (!hasEnvKey) {
        findings.push({
          ruleId: "REVYL_HOSTED_MCP_ENV_DROP",
          severity: "high",
          file: relPath,
          line: 1,
          message: `MCP server '${serverName}' invokes 'revyl mcp serve' without an explicit env.REVYL_API_KEY block; hosted agents may drop shell env vars.`,
          suggestion: "Add an explicit 'env': { 'REVYL_API_KEY': '...' } forwarding rule or run 'revyl auth persist-cloud-env' in the agent bootstrap."
        });
      }
    }
  }
}

export function scanDirectory(targetPath, options = {}) {
  const failOn = normalizeFailOn(options.failOn === undefined ? "low" : options.failOn);
  const failThreshold = SEVERITY_ORDER[failOn];

  const { files, canonicalRoot, skipped } = walkFilesSafe(targetPath, options);
  const allFindings = [];
  let filesScanned = 0;

  for (const absFile of files) {
    const relPath = absFile === canonicalRoot
      ? path.basename(absFile)
      : path.relative(canonicalRoot, absFile).split(path.sep).join("/");

    if (!isRelevantFile(relPath)) continue;

    let content;
    try {
      content = fs.readFileSync(absFile, "utf8");
    } catch {
      continue;
    }

    filesScanned++;
    const fileFindings = scanContent(relPath, content);
    for (const f of fileFindings) {
      allFindings.push(f);
    }
  }

  const bySeverity = { critical: 0, high: 0, medium: 0, low: 0 };
  const byRule = {};
  let blockingFindings = 0;

  for (const f of allFindings) {
    bySeverity[f.severity] = (bySeverity[f.severity] || 0) + 1;
    byRule[f.ruleId] = (byRule[f.ruleId] || 0) + 1;
    const rank = Object.hasOwn(SEVERITY_ORDER, f.severity) ? SEVERITY_ORDER[f.severity] : 0;
    if (rank >= failThreshold) {
      blockingFindings++;
    }
  }

  const ok = blockingFindings === 0;
  return {
    ok,
    exitCode: ok ? 0 : 2,
    target: canonicalRoot,
    failOn,
    summary: {
      filesScanned,
      totalFindings: allFindings.length,
      blockingFindings,
      bySeverity,
      byRule,
      skipped
    },
    findings: allFindings
  };
}

import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { scanContent, scanDirectory } from "../src/scanner.js";
import { handleMcpRequest } from "../src/mcpServer.js";

test("detects dead app.revyl.com dashboard URL", () => {
  const findings = scanContent("README.md", "Create a free account at [app.revyl.com](https://app.revyl.com).");
  assert.equal(findings.length, 1);
  assert.equal(findings[0].ruleId, "REVYL_DEAD_APP_URL");
  assert.equal(findings[0].severity, "high");
  assert.equal(findings[0].line, 1);
});

test("detects revyl auth status exit code trap when credential_status is not checked", () => {
  const yml = "steps:\n  - run: revyl auth status\n";
  const findings = scanContent(".github/workflows/ci.yml", yml);
  assert.ok(findings.some((f) => f.ruleId === "REVYL_AUTH_STATUS_EXIT_CODE"));

  const safeYml = "steps:\n  - run: revyl auth status --json | jq -e '.credential_status == \"valid\"'\n";
  const safeFindings = scanContent(".github/workflows/ci.yml", safeYml);
  assert.ok(!safeFindings.some((f) => f.ruleId === "REVYL_AUTH_STATUS_EXIT_CODE"));
});

test("detects session profile script relying on REVYL_API_KEY", () => {
  const yaml = "session:\n  before_script: |\n    export REVYL_API_KEY=\$REVYL_API_KEY\n    revyl device info\n";
  const findings = scanContent(".revyl/config.yaml", yaml);
  assert.ok(findings.some((f) => f.ruleId === "REVYL_SESSION_PROFILE_ENV_TRAP"));
});

test("detects MCP revyl mcp serve missing env forwarding and trailing slash URL", () => {
  const mcp = JSON.stringify({
    mcpServers: {
      revyl: { command: "revyl", args: ["mcp", "serve"] },
      hosted: { url: "https://backend.revyl.ai/api/v1/mcp/" }
    }
  });
  const findings = scanContent(".cursor/mcp.json", mcp);
  const envDrops = findings.filter((f) => f.ruleId === "REVYL_HOSTED_MCP_ENV_DROP");
  assert.ok(envDrops.length >= 2);
});

test("detects interactive login override and space-separated --api-key trap", () => {
  const sh = "export REVYL_API_KEY=\$SECRET\nrevyl auth login --api-key \$SECRET\n";
  const findings = scanContent("scripts/ci.sh", sh);
  assert.ok(findings.some((f) => f.ruleId === "REVYL_INTERACTIVE_LOGIN_OVERRIDE"));
});

test("detects unpinned curl | sh and hardcoded revyl_sk_ secret without leaking it", () => {
  const fakeKey = "revyl_sk_" + "AbCdEfGh12345678";
  const yml = `steps:\n  - run: curl -fsSL https://revyl.com/install.sh | sh\n  - env:\n      REVYL_API_KEY: ${fakeKey}\n`;
  const findings = scanContent(".github/workflows/test.yml", yml);
  assert.ok(findings.some((f) => f.ruleId === "REVYL_UNPINNED_CURL_SH"));
  const keyFinding = findings.find((f) => f.ruleId === "REVYL_HARDCODED_API_KEY");
  assert.ok(keyFinding);
  assert.equal(keyFinding.severity, "critical");
  assert.ok(!JSON.stringify(keyFinding).includes(fakeKey));
});

test("clean repository passes with exitCode 0", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "revyl-clean-"));
  try {
    fs.writeFileSync(path.join(dir, "README.md"), "Sign in at https://app.revyl.ai\n");
    fs.writeFileSync(path.join(dir, "mcp.json"), JSON.stringify({
      mcpServers: { "revyl-workspace": { url: "https://backend.revyl.ai/api/v1/mcp" } }
    }));
    const report = scanDirectory(dir);
    assert.equal(report.ok, true);
    assert.equal(report.exitCode, 0);
    assert.equal(report.summary.totalFindings, 0);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("MCP server initialize, tools/list, and audit_revyl_snippet work cleanly", () => {
  const initRes = handleMcpRequest(JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize" }));
  assert.equal(initRes.result.serverInfo.name, "revyl-agent-setup-doctor-mcp");

  const listRes = handleMcpRequest(JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/list" }));
  assert.equal(listRes.result.tools.length, 2);

  const callRes = handleMcpRequest(JSON.stringify({
    jsonrpc: "2.0",
    id: 3,
    method: "tools/call",
    params: {
      name: "audit_revyl_snippet",
      arguments: { filename: "README.md", content: "Visit https://app.revyl.com" }
    }
  }));
  const payload = JSON.parse(callRes.result.content[0].text);
  assert.equal(payload.ok, false);
  assert.equal(payload.findings[0].ruleId, "REVYL_DEAD_APP_URL");
});

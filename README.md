# revyl-agent-setup-doctor

AI coding agents wired to Revyl can silently fail auth, ignore `REVYL_API_KEY` in session scripts or hosted MCP servers, trust a `revyl auth status` command that exits `0` even when credentials are rejected, or send developers to a dead `app.revyl.com` dashboard link. Run `revyl-agent-setup-doctor` from your terminal—or hand it to your AI coding bot over CLI or local MCP—to catch and fix those traps offline before shipping CI workflows or MCP configs.

> Built as a zero-dependency MIT companion tool for the Revyl ecosystem (`@tryrevyl`, founded by `@LandseerEnga` and `@anamhira`). Runs 100% locally with zero network calls and zero runtime dependencies.

## What It Catches

| Rule ID | Severity | Trap Caught |
| --- | --- | --- |
| `REVYL_HARDCODED_API_KEY` | `critical` | Hardcoded `revyl_sk_...` literal secrets in configs, workflows, or scripts (redacted in output). |
| `REVYL_DEAD_APP_URL` | `high` | Dead `https://app.revyl.com` dashboard links (NXDOMAIN) instead of live `https://app.revyl.ai`. |
| `REVYL_AUTH_STATUS_EXIT_CODE` | `high` | CI or agent scripts trusting `revyl auth status` exit code `0` without inspecting `credential_status` from `--json`. |
| `REVYL_SESSION_PROFILE_ENV_TRAP` | `high` | Session profile scripts invoking `revyl` while relying on `REVYL_API_KEY` (the CLI does not pass `REVYL_API_KEY` into session profile scripts). |
| `REVYL_HOSTED_MCP_ENV_DROP` | `high` | MCP configs running `revyl mcp serve` without explicit `REVYL_API_KEY` env forwarding / `persist-cloud-env`, hosted MCP URLs with a trailing slash (`.../api/v1/mcp/`), or unset literal `${REVYL_API_KEY}` headers. |
| `REVYL_INTERACTIVE_LOGIN_OVERRIDE` | `medium` | Interactive `revyl auth login` overriding `REVYL_API_KEY` in CI/agent flows, or space-separated `--api-key <key>` (Revyl requires `--api-key=<key>`). |
| `REVYL_UNPINNED_CURL_SH` | `medium` | Unpinned `curl ... revyl.com/install.sh \| sh` in CI workflows without version pinning. |

## Quick Start (CLI)

Requires Node.js 20+. Zero `npm install` needed.

```bash
# Scan a repository (human-readable report; exits 0 if clean, 2 if findings exist)
node ./bin/revyl-agent-setup-doctor.js scan /path/to/your-repo

# Emit structured JSON for CI or coding agents
node ./bin/revyl-agent-setup-doctor.js scan /path/to/your-repo --json

# Only fail on high or critical findings
node ./bin/revyl-agent-setup-doctor.js scan /path/to/your-repo --fail-on high
```

## Local Read-Only MCP Server

Start the stdio JSON-RPC 2.0 MCP server for Cursor, Claude Code, or any MCP-compatible coding agent:

```bash
node ./bin/revyl-agent-setup-doctor-mcp.js
```

Available read-only tools:
- `scan_revyl_setup`: Scans a directory inside the allowed workspace root for all Revyl CI, auth, session-profile, and MCP traps.
- `audit_revyl_snippet`: Audits a single workflow, MCP config, or README snippet without touching disk.

## Security & Hardening

- Zero runtime dependencies (pure Node 20+ ESM).
- Strictly linear scanning logic (tested against 200 KB adversarial inputs in under 50 ms).
- 2 MB max payload cap, 64-level JSON nesting cap, prototype-pollution protection, and non-leaking `Malformed JSON` errors.
- Canonicalized `realpath` path containment with symlink skipping and null-byte rejection.

## License

MIT

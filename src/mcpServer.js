import readline from "node:readline";
import { MAX_PAYLOAD_BYTES, resolveSafePath, safeJsonParse } from "./security.js";
import { scanContent, scanDirectory, SEVERITY_ORDER } from "./scanner.js";

const SERVER_INFO = {
  name: "revyl-agent-setup-doctor-mcp",
  version: "1.0.0"
};

const TOOLS = [
  {
    name: "scan_revyl_setup",
    description: "Read-only preflight scan of a repository directory inside the allowed workspace root for Revyl CI, auth, session-profile, and MCP traps.",
    inputSchema: {
      type: "object",
      properties: {
        path: { type: "string", description: "Relative or absolute path within the workspace root (default: '.')" },
        failOn: { type: "string", enum: ["low", "medium", "high", "critical"] }
      }
    }
  },
  {
    name: "audit_revyl_snippet",
    description: "Read-only preflight audit of a single config, workflow, or README snippet string.",
    inputSchema: {
      type: "object",
      required: ["filename", "content"],
      properties: {
        filename: { type: "string", description: "Virtual filename (e.g. '.github/workflows/ci.yml' or 'mcp.json')" },
        content: { type: "string", description: "Text content to audit" }
      }
    }
  }
];

function jsonRpcResult(id, result) {
  return { jsonrpc: "2.0", id: id ?? null, result };
}

function jsonRpcError(id, code, message) {
  return { jsonrpc: "2.0", id: id ?? null, error: { code, message } };
}

export function handleMcpRequest(rawLine, options = {}) {
  const workspaceRoot = options.workspaceRoot || process.cwd();
  let msg;
  try {
    msg = safeJsonParse(rawLine, { maxBytes: MAX_PAYLOAD_BYTES });
  } catch (err) {
    return jsonRpcError(null, -32700, err instanceof Error ? err.message : "Malformed JSON");
  }

  if (!msg || typeof msg !== "object" || Array.isArray(msg)) {
    return jsonRpcError(null, -32600, "Invalid Request");
  }
  const id = msg.id !== undefined ? msg.id : null;
  const method = msg.method;
  if (typeof method !== "string") {
    return jsonRpcError(id, -32600, "Invalid Request: method must be a string");
  }

  if (method === "notifications/initialized") {
    return null;
  }
  if (method === "ping") {
    return jsonRpcResult(id, {});
  }
  if (method === "initialize") {
    return jsonRpcResult(id, {
      protocolVersion: "2024-11-05",
      capabilities: { tools: {} },
      serverInfo: SERVER_INFO
    });
  }
  if (method === "tools/list") {
    return jsonRpcResult(id, { tools: TOOLS });
  }
  if (method === "tools/call") {
    const params = msg.params;
    if (!params || typeof params !== "object" || Array.isArray(params)) {
      return jsonRpcError(id, -32602, "Invalid params: expected object");
    }
    const name = params.name;
    const args = params.arguments === undefined ? {} : params.arguments;
    if (typeof name !== "string") {
      return jsonRpcError(id, -32602, "Invalid params: tool name must be a string");
    }
    if (!args || typeof args !== "object" || Array.isArray(args)) {
      return jsonRpcError(id, -32602, "Invalid params: arguments must be an object");
    }

    if (name === "scan_revyl_setup") {
      if (args.path !== undefined && typeof args.path !== "string") {
        return jsonRpcError(id, -32602, "Invalid params: path must be a string");
      }
      if (args.failOn !== undefined) {
        if (typeof args.failOn !== "string" || !SEVERITY_ORDER[args.failOn.toLowerCase()]) {
          return jsonRpcError(id, -32602, "Invalid params: failOn must be low|medium|high|critical");
        }
      }
      try {
        const safeTarget = resolveSafePath(workspaceRoot, args.path || ".");
        const report = scanDirectory(safeTarget, { failOn: args.failOn || "low" });
        return jsonRpcResult(id, {
          content: [{ type: "text", text: JSON.stringify(report, null, 2) }],
          isError: false
        });
      } catch (err) {
        return jsonRpcError(id, -32602, err instanceof Error ? err.message : "Scan failed");
      }
    }

    if (name === "audit_revyl_snippet") {
      if (typeof args.filename !== "string" || args.filename.length === 0 || args.filename.includes("\0")) {
        return jsonRpcError(id, -32602, "Invalid params: filename must be a non-empty string without null bytes");
      }
      if (typeof args.content !== "string") {
        return jsonRpcError(id, -32602, "Invalid params: content must be a string");
      }
      try {
        const findings = scanContent(args.filename, args.content);
        const result = {
          ok: findings.length === 0,
          filename: args.filename,
          totalFindings: findings.length,
          findings
        };
        return jsonRpcResult(id, {
          content: [{ type: "text", text: JSON.stringify(result, null, 2) }],
          isError: false
        });
      } catch (err) {
        return jsonRpcError(id, -32602, err instanceof Error ? err.message : "Audit failed");
      }
    }

    return jsonRpcError(id, -32601, `Unknown tool: ${name}`);
  }

  return jsonRpcError(id, -32601, `Method not found: ${method}`);
}

export function startMcpServer(options = {}) {
  const rl = readline.createInterface({
    input: process.stdin,
    crlfDelay: Infinity
  });

  rl.on("line", (line) => {
    const trimmed = line.trim();
    if (!trimmed) return;
    const response = handleMcpRequest(trimmed, options);
    if (response !== null) {
      process.stdout.write(JSON.stringify(response) + "\n");
    }
  });
}

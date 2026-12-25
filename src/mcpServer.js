import { MAX_PAYLOAD_BYTES, resolveSafePath, safeJsonParse } from "./security.js";
import { normalizeFailOn, scanContent, scanDirectory } from "./scanner.js";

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
      let safeFailOn = "low";
      if (args.failOn !== undefined) {
        try {
          safeFailOn = normalizeFailOn(args.failOn);
        } catch {
          return jsonRpcError(id, -32602, "Invalid params: failOn must be low|medium|high|critical");
        }
      }
      try {
        const safeTarget = resolveSafePath(workspaceRoot, args.path || ".");
        const report = scanDirectory(safeTarget, { failOn: safeFailOn });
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

/**
 * Bounded streaming stdin reader: enforces MAX_PAYLOAD_BYTES BEFORE newline splitting
 * so newline-free oversized streams cannot cause unbounded memory growth (RASD-04).
 */
export function startMcpServer(options = {}) {
  const maxBytes = typeof options.maxBytes === "number" ? options.maxBytes : MAX_PAYLOAD_BYTES;
  const input = options.input || process.stdin;
  const output = options.output || process.stdout;
  let chunks = [];
  let bufferedBytes = 0;
  let discardingOversized = false;

  const emit = (resp) => {
    if (resp !== null) {
      output.write(JSON.stringify(resp) + "\n");
    }
  };

  const processLineBuffer = (buf) => {
    const trimmed = buf.toString("utf8").trim();
    if (!trimmed) return;
    emit(handleMcpRequest(trimmed, options));
  };

  input.on("data", (chunk) => {
    let offset = 0;
    while (offset < chunk.length) {
      const nlIdx = chunk.indexOf(0x0a, offset); // '\n'
      if (discardingOversized) {
        if (nlIdx === -1) {
          return;
        }
        discardingOversized = false;
        offset = nlIdx + 1;
        continue;
      }

      if (nlIdx === -1) {
        const slice = offset === 0 ? chunk : chunk.subarray(offset);
        if (bufferedBytes + slice.length > maxBytes) {
          chunks = [];
          bufferedBytes = 0;
          discardingOversized = true;
          emit(jsonRpcError(null, -32700, `Payload exceeds maximum size of ${maxBytes} bytes`));
          return;
        }
        chunks.push(slice);
        bufferedBytes += slice.length;
        return;
      }

      const part = chunk.subarray(offset, nlIdx);
      if (bufferedBytes + part.length > maxBytes) {
        chunks = [];
        bufferedBytes = 0;
        emit(jsonRpcError(null, -32700, `Payload exceeds maximum size of ${maxBytes} bytes`));
      } else {
        chunks.push(part);
        const fullLine = chunks.length === 1 ? chunks[0] : Buffer.concat(chunks, bufferedBytes + part.length);
        chunks = [];
        bufferedBytes = 0;
        processLineBuffer(fullLine);
      }
      offset = nlIdx + 1;
    }
  });

  input.on("end", () => {
    if (!discardingOversized && bufferedBytes > 0) {
      const fullLine = chunks.length === 1 ? chunks[0] : Buffer.concat(chunks, bufferedBytes);
      chunks = [];
      bufferedBytes = 0;
      processLineBuffer(fullLine);
    }
  });
}

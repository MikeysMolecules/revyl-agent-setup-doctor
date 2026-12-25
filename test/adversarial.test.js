import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { safeJsonParse, resolveSafePath } from "../src/security.js";
import { scanContent, scanDirectory } from "../src/scanner.js";
import { handleMcpRequest } from "../src/mcpServer.js";

test("malformed JSON returns fixed error without leaking canary snippet", () => {
  const canary = "SUPER_SECRET_CANARY_991122";
  assert.throws(
    () => safeJsonParse(`{"key": ${canary} broken`),
    (err) => {
      assert.equal(err.message, "Malformed JSON");
      assert.ok(!err.message.includes(canary));
      return true;
    }
  );
});

test("rejects prototype pollution payloads", () => {
  assert.throws(() => safeJsonParse('{"__proto__":{"polluted":true}}'), /Forbidden object key/);
  assert.throws(() => safeJsonParse('{"constructor":{"prototype":{"x":1}}}'), /Forbidden object key/);
  assert.equal(({}).polluted, undefined);
});

test("rejects 100-level nested JSON payload", () => {
  const nested = "[".repeat(100) + "1" + "]".repeat(100);
  assert.throws(() => safeJsonParse(nested), /nesting depth/);
});

test("rejects 2.5 MB oversized payload", () => {
  const huge = '"' + "a".repeat(2.5 * 1024 * 1024) + '"';
  assert.throws(() => safeJsonParse(huge), /exceeds maximum size/);
});

test("rejects path traversal (.., absolute outside root, null byte, symlink)", () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "revyl-root-"));
  const outside = fs.mkdtempSync(path.join(os.tmpdir(), "revyl-out-"));
  try {
    const outFile = path.join(outside, "secret.txt");
    fs.writeFileSync(outFile, "nope");
    const sym = path.join(root, "escape-link");
    fs.symlinkSync(outFile, sym);

    assert.throws(() => resolveSafePath(root, "../etc/passwd"), /escapes/);
    assert.throws(() => resolveSafePath(root, outFile), /escapes/);
    assert.throws(() => resolveSafePath(root, "foo\0bar"), /null byte/);
    assert.throws(() => resolveSafePath(root, "escape-link"), /Symlink/);

    const report = scanDirectory(root);
    assert.equal(report.summary.skipped.symlinks, 1);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
    fs.rmSync(outside, { recursive: true, force: true });
  }
});

test("200 KB crafted ReDoS input finishes in under 50 ms", () => {
  const crafted = "revyl_sk_" + "a".repeat(100000) + " " + "https://app.revyl.com/".repeat(4000);
  const start = performance.now();
  scanContent("README.md", crafted);
  const elapsed = performance.now() - start;
  assert.ok(elapsed < 50, `Expected <50ms, got ${elapsed.toFixed(2)}ms`);
});

test("MCP rejects invalid param types with -32602", () => {
  const bad1 = handleMcpRequest(JSON.stringify({
    jsonrpc: "2.0", id: 10, method: "tools/call",
    params: { name: "scan_revyl_setup", arguments: { path: 12345 } }
  }));
  assert.equal(bad1.error.code, -32602);

  const bad2 = handleMcpRequest(JSON.stringify({
    jsonrpc: "2.0", id: 11, method: "tools/call",
    params: { name: "audit_revyl_snippet", arguments: { filename: "a.md", content: { evil: true } } }
  }));
  assert.equal(bad2.error.code, -32602);
});

test("persistent MCP stdio process survives malformed crash storm and still answers ping", () => {
  const input = [
    "{broken json",
    '{"jsonrpc":"2.0","id":1,"method":123}',
    '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":"not-an-object"}',
    '{"jsonrpc":"2.0","id":3,"method":"ping"}'
  ].join("\n") + "\n";

  const proc = spawnSync(process.execPath, [path.resolve("bin/revyl-agent-setup-doctor-mcp.js")], {
    input,
    encoding: "utf8"
  });
  assert.equal(proc.status, 0);
  const outLines = proc.stdout.trim().split("\n").map((l) => JSON.parse(l));
  assert.equal(outLines.length, 4);
  assert.equal(outLines[0].error.code, -32700);
  assert.equal(outLines[1].error.code, -32600);
  assert.equal(outLines[2].error.code, -32602);
  assert.deepEqual(outLines[3], { jsonrpc: "2.0", id: 3, result: {} });
});


test("RASD-01: rejects prototype keys (constructor, __proto__, toString, unicode-escaped) in failOn across CLI, library, and MCP", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "revyl-rasd01-"));
  try {
    fs.writeFileSync(path.join(dir, "README.md"), "Sign up at https://app.revyl.com\n");

    for (const bad of ["constructor", "__proto__", "toString", "valueOf", "prototype", ""]) {
      assert.throws(() => scanDirectory(dir, { failOn: bad }), /Invalid failOn severity/);
      const cliProc = spawnSync(process.execPath, [
        path.resolve("bin/revyl-agent-setup-doctor.js"),
        "scan", dir, "--fail-on", bad
      ], { encoding: "utf8" });
      assert.equal(cliProc.status, 1, `CLI must reject --fail-on ${bad}`);
    }

    // Unicode-escaped prototype keys in MCP JSON bypass raw substring check but must fail allowlist
    for (const escaped of ['"con\\u0073tructor"', '"\\u005f_proto__"']) {
      const raw = `{"jsonrpc":"2.0","id":99,"method":"tools/call","params":{"name":"scan_revyl_setup","arguments":{"path":".","failOn":${escaped}}}}`;
      const res = handleMcpRequest(raw, { workspaceRoot: dir });
      assert.equal(res.error.code, -32602);
    }
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("RASD-04: MCP stdio enforces 2 MB buffer cap BEFORE newline splitting and still answers ping", () => {
  const oversizedLine = "a".repeat(2 * 1024 * 1024 + 128) + "\n" + '{"jsonrpc":"2.0","id":42,"method":"ping"}\n';
  const proc = spawnSync(process.execPath, [path.resolve("bin/revyl-agent-setup-doctor-mcp.js")], {
    input: oversizedLine,
    encoding: "utf8"
  });
  assert.equal(proc.status, 0);
  const outLines = proc.stdout.trim().split("\n").map((l) => JSON.parse(l));
  assert.equal(outLines.length, 2);
  assert.equal(outLines[0].error.code, -32700);
  assert.match(outLines[0].error.message, /exceeds maximum size/);
  assert.deepEqual(outLines[1], { jsonrpc: "2.0", id: 42, result: {} });
});

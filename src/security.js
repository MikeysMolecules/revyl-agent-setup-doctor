import fs from "node:fs";
import path from "node:path";

export const MAX_PAYLOAD_BYTES = 2 * 1024 * 1024; // 2 MB
export const MAX_JSON_DEPTH = 64;
export const FORBIDDEN_KEYS = new Set(["__proto__", "constructor", "prototype"]);

export function assertWithinSizeCap(text, maxBytes = MAX_PAYLOAD_BYTES) {
  if (typeof text !== "string") {
    throw new Error("Invalid input type");
  }
  const byteLen = Buffer.byteLength(text, "utf8");
  if (byteLen > maxBytes) {
    throw new Error(`Payload exceeds maximum size of ${maxBytes} bytes`);
  }
}

function assertMaxDepth(root, maxDepth = MAX_JSON_DEPTH) {
  if (root === null || typeof root !== "object") return;
  const stack = [{ value: root, depth: 1 }];
  while (stack.length > 0) {
    const { value, depth } = stack.pop();
    if (depth > maxDepth) {
      throw new Error(`JSON nesting depth exceeds maximum of ${maxDepth}`);
    }
    if (Array.isArray(value)) {
      for (let i = 0; i < value.length; i++) {
        const item = value[i];
        if (item !== null && typeof item === "object") {
          stack.push({ value: item, depth: depth + 1 });
        }
      }
    } else {
      const keys = Object.keys(value);
      for (let i = 0; i < keys.length; i++) {
        const k = keys[i];
        if (FORBIDDEN_KEYS.has(k)) {
          throw new Error("Forbidden object key detected");
        }
        const child = value[k];
        if (child !== null && typeof child === "object") {
          stack.push({ value: child, depth: depth + 1 });
        }
      }
    }
  }
}

function hasForbiddenKeyRaw(raw) {
  return (
    raw.includes('"__proto__"') ||
    raw.includes('"constructor"') ||
    raw.includes('"prototype"')
  );
}

export function safeJsonParse(raw, options = {}) {
  const maxBytes = typeof options.maxBytes === "number" ? options.maxBytes : MAX_PAYLOAD_BYTES;
  const maxDepth = typeof options.maxDepth === "number" ? options.maxDepth : MAX_JSON_DEPTH;
  assertWithinSizeCap(raw, maxBytes);

  let parsed;
  try {
    parsed = JSON.parse(raw, (key, value) => {
      if (FORBIDDEN_KEYS.has(key)) {
        return undefined;
      }
      return value;
    });
  } catch {
    throw new Error("Malformed JSON");
  }

  if (hasForbiddenKeyRaw(raw)) {
    throw new Error("Forbidden object key detected");
  }

  assertMaxDepth(parsed, maxDepth);
  return parsed;
}

export function resolveSafePath(rootDir, targetPath) {
  if (typeof rootDir !== "string" || typeof targetPath !== "string") {
    throw new Error("Path must be a string");
  }
  if (rootDir.includes("\0") || targetPath.includes("\0")) {
    throw new Error("Invalid path: null byte rejected");
  }
  const canonicalRoot = fs.realpathSync(rootDir);
  const candidate = path.isAbsolute(targetPath)
    ? path.resolve(targetPath)
    : path.resolve(canonicalRoot, targetPath);

  if (candidate !== canonicalRoot && !candidate.startsWith(canonicalRoot + path.sep)) {
    throw new Error("Path escapes allowed workspace root");
  }

  const lst = fs.lstatSync(candidate);
  if (lst.isSymbolicLink()) {
    throw new Error("Symlink path rejected");
  }

  const canonicalTarget = fs.realpathSync(candidate);
  if (canonicalTarget !== canonicalRoot && !canonicalTarget.startsWith(canonicalRoot + path.sep)) {
    throw new Error("Canonical path escapes allowed workspace root");
  }

  return canonicalTarget;
}

const SKIP_DIRS = new Set([".git", "node_modules", "_work", "dist", "build", ".next", "vendor"]);

export function walkFilesSafe(rootDir, options = {}) {
  const maxFiles = typeof options.maxFiles === "number" ? options.maxFiles : 2000;
  const maxDepth = typeof options.maxDepth === "number" ? options.maxDepth : 12;
  const canonicalRoot = fs.realpathSync(rootDir);
  const results = [];
  const skipped = { symlinks: 0, oversized: 0, truncated: false };

  const rootStat = fs.lstatSync(canonicalRoot);
  if (rootStat.isSymbolicLink()) {
    throw new Error("Symlink root rejected");
  }
  if (rootStat.isFile()) {
    if (rootStat.size <= MAX_PAYLOAD_BYTES) {
      results.push(canonicalRoot);
    } else {
      skipped.oversized++;
    }
    return { files: results, canonicalRoot, skipped };
  }

  const queue = [{ dir: canonicalRoot, depth: 0 }];
  while (queue.length > 0) {
    const { dir, depth } = queue.shift();
    if (depth > maxDepth) continue;

    let entries;
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
      continue;
    }

    entries.sort((a, b) => a.name.localeCompare(b.name));

    for (const entry of entries) {
      if (results.length >= maxFiles) {
        skipped.truncated = true;
        return { files: results, canonicalRoot, skipped };
      }
      if (entry.name.includes("\0")) continue;
      if (entry.isDirectory() && SKIP_DIRS.has(entry.name)) continue;

      const fullPath = path.join(dir, entry.name);
      let lst;
      try {
        lst = fs.lstatSync(fullPath);
      } catch {
        continue;
      }

      if (lst.isSymbolicLink()) {
        skipped.symlinks++;
        continue;
      }

      let real;
      try {
        real = fs.realpathSync(fullPath);
      } catch {
        continue;
      }

      if (real !== canonicalRoot && !real.startsWith(canonicalRoot + path.sep)) {
        skipped.symlinks++;
        continue;
      }

      if (lst.isDirectory()) {
        queue.push({ dir: real, depth: depth + 1 });
      } else if (lst.isFile()) {
        if (lst.size > MAX_PAYLOAD_BYTES) {
          skipped.oversized++;
          continue;
        }
        results.push(real);
      }
    }
  }

  return { files: results, canonicalRoot, skipped };
}

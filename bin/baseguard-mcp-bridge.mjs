#!/usr/bin/env node
/**
 * Zero-dependency Node.js stdio-to-HTTP JSON-RPC bridge for BaseGuard Remote MCP.
 *
 * Allows Claude Desktop, Cursor, Windsurf, and any stdio MCP client to connect
 * directly to BaseGuard's hosted streamable-http MCP endpoint (19 tools).
 *
 * Environment variables:
 *   BASEGUARD_MCP_URL         (default: https://baseguard.xyz/mcp)
 *   BASEGUARD_MCP_TIMEOUT_MS  (default: 30000)
 */
import { createInterface } from "node:readline";

const MCP_URL = (process.env.BASEGUARD_MCP_URL || "https://baseguard.xyz/mcp").trim();
const parsedTimeout = Number(process.env.BASEGUARD_MCP_TIMEOUT_MS ?? 30_000);
const TIMEOUT_MS = Number.isFinite(parsedTimeout) && parsedTimeout > 0 ? parsedTimeout : 30_000;

const rl = createInterface({
  input: process.stdin,
  crlfDelay: Infinity,
});

function writeJson(obj) {
  process.stdout.write(`${JSON.stringify(obj)}\n`);
}

async function handleLine(line) {
  const trimmed = line.trim();
  if (!trimmed) return;

  let payload;
  try {
    payload = JSON.parse(trimmed);
  } catch {
    writeJson({
      jsonrpc: "2.0",
      id: null,
      error: { code: -32700, message: "Parse error: invalid JSON-RPC payload" },
    });
    return;
  }

  const isNotification =
    payload !== null &&
    typeof payload === "object" &&
    !Array.isArray(payload) &&
    !("id" in payload);
  const reqId =
    payload !== null && typeof payload === "object" && !Array.isArray(payload)
      ? (payload.id ?? null)
      : null;

  try {
    const res = await fetch(MCP_URL, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Accept: "application/json",
        "User-Agent": "baseguard-mcp-bridge/1.6.0",
      },
      body: JSON.stringify(payload),
      signal: AbortSignal.timeout(TIMEOUT_MS),
    });

    if (res.status === 204 || isNotification) {
      return;
    }

    const text = await res.text();
    if (!text.trim()) {
      if (!res.ok) {
        writeJson({
          jsonrpc: "2.0",
          id: reqId,
          error: {
            code: -32603,
            message: `Upstream MCP returned empty HTTP ${res.status} error`,
          },
        });
      }
      return;
    }

    try {
      const json = JSON.parse(text);
      const isValidRpcEnvelope =
        (json !== null && typeof json === "object" && !Array.isArray(json) && json.jsonrpc === "2.0") ||
        (Array.isArray(json) && json.every((item) => item && typeof item === "object" && item.jsonrpc === "2.0"));

      if (isValidRpcEnvelope) {
        writeJson(json);
      } else {
        writeJson({
          jsonrpc: "2.0",
          id: reqId,
          error: {
            code: -32603,
            message: `Upstream MCP returned non-JSON-RPC response (HTTP ${res.status})`,
            data: json,
          },
        });
      }
    } catch {
      writeJson({
        jsonrpc: "2.0",
        id: reqId,
        error: {
          code: -32603,
          message: `Upstream MCP returned non-JSON response (HTTP ${res.status})`,
        },
      });
    }
  } catch (err) {
    if (isNotification) return;
    writeJson({
      jsonrpc: "2.0",
      id: reqId,
      error: {
        code: -32603,
        message: `MCP bridge transport error: ${err instanceof Error ? err.message : String(err)}`,
      },
    });
  }
}

// Serialize stdin line processing so JSON-RPC responses preserve deterministic ordering
let queue = Promise.resolve();
rl.on("line", (line) => {
  queue = queue.then(() => handleLine(line));
});

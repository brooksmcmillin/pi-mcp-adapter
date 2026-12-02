import { appendFileSync, mkdirSync, renameSync, statSync } from "node:fs";
import { dirname } from "node:path";
import type { LoggingMessageNotificationParams } from "@modelcontextprotocol/client";
import { logger } from "./logger.ts";
import { getAgentPath } from "./agent-dir.ts";
import { redactTraceText } from "./mcp-trace.ts";

const MAX_LOG_BYTES = 5 * 1024 * 1024;

/** Adapter stages contain only identifiers, counters, and fixed outcomes, never MCP payloads. */
export function logCatalogDiagnostic(server: string, source: "tool-catalog" | "tool-routing", data: Record<string, unknown>): void {
  try {
    const serverName = redactTraceText(server);
    const line = formatLogLine(serverName, {
      level: "info",
      logger: source,
      data: { pid: process.pid, ...data },
    }, "adapter ");
    // All diagnostic producers enqueue here so receipt is written before its refresh and handoff events.
    setImmediate(() => {
      try {
        appendLogLine(getAgentPath("mcp.log"), serverName, line);
      } catch {
        // Diagnostics must not interrupt runtime work, even if resolving the log path fails.
      }
    });
  } catch {
    // Formatting diagnostics must not interrupt notification dispatch, refreshes or routing.
  }
}

/**
 * Appends a server's `notifications/message` to `path` (`<agent dir>/mcp.log`), in the line format
 * Pi's built-in MCP uses. Several Pi processes share the file, so each message is one synchronous append.
 */
export function appendServerLogMessage(path: string, serverName: string, params: LoggingMessageNotificationParams): void {
  appendLogLine(path, serverName, formatLogLine(serverName, params, ""));
}

function formatLogLine(serverName: string, params: LoggingMessageNotificationParams, provenance: "" | "adapter "): string {
  // Servers control logger and data; neither may start a line that looks like another server's entry.
  // A checked-out project config is another writer's input, so the name gets the same treatment.
  const server = serverName.replace(/[\p{Cc}\u2028\u2029]/gu, " ");
  const source = params.logger ? ` ${params.logger.replace(/[\p{Cc}\u2028\u2029]/gu, " ")}:` : "";
  const text = (typeof params.data === "string" ? params.data : JSON.stringify(params.data)).replace(/\r\n|[\r\n\v\f\u001c-\u001e\u0085\u2028\u2029]/g, "\n    ");
  return `${new Date().toISOString()} ${provenance}[${server}] ${params.level}${source} ${text}\n`;
}

function appendLogLine(path: string, serverName: string, line: string): void {
  try {
    mkdirSync(dirname(path), { recursive: true });
    if ((statSync(path, { throwIfNoEntry: false })?.size ?? 0) > MAX_LOG_BYTES) renameSync(path, `${path}.1`);
    appendFileSync(path, line);
  } catch (error) {
    // A server's log must never fail its connection or tool calls.
    logger.debug(`MCP: could not write ${serverName}'s log message to ${path}: ${error instanceof Error ? error.message : String(error)}`);
  }
}

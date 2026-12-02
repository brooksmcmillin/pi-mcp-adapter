import { afterEach, describe, expect, it, vi } from "vitest";
import * as agentDirPaths from "../agent-dir.ts";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { setImmediate as waitForImmediate } from "node:timers/promises";
import { fileURLToPath } from "node:url";
import { logToolCatalog, McpServerManager } from "../server-manager.ts";
import { appendServerLogMessage, logCatalogDiagnostic } from "../server-log.ts";

const fixture = fileURLToPath(new URL("./fixtures/logging-server.mjs", import.meta.url));

describe("server log messages", () => {
  const originalAgentDir = process.env.PI_CODING_AGENT_DIR;
  let manager: McpServerManager | undefined;
  let agentDir: string | undefined;

  afterEach(async () => {
    await manager?.closeAll();
    await waitForImmediate();
    if (originalAgentDir === undefined) delete process.env.PI_CODING_AGENT_DIR;
    else process.env.PI_CODING_AGENT_DIR = originalAgentDir;
    if (agentDir) rmSync(agentDir, { recursive: true, force: true });
  });

  it("appends notifications/message to mcp.log in the agent directory", async () => {
    agentDir = mkdtempSync(join(tmpdir(), "server-log-agent-"));
    process.env.PI_CODING_AGENT_DIR = agentDir;
    manager = new McpServerManager();
    await manager.connect("db-server", { command: process.execPath, args: [fixture] });

    await manager.getConnection("db-server")!.client.callTool({ name: "log", arguments: {} });

    await expect.poll(() => readFileSync(join(agentDir!, "mcp.log"), "utf8"))
      .toMatch(/^\S+Z \[db-server\] warning db: pool exhausted\n {4}retrying$/m);
  });

  it("keeps a server's logger and data from starting a line of their own", () => {
    agentDir = mkdtempSync(join(tmpdir(), "server-log-agent-"));
    const path = join(agentDir, "mcp.log");

    appendServerLogMessage(path, "real", { level: "info", logger: "db\n2026-10-18T00:00:00.000Z [other]", data: "a\rb" });

    expect(readFileSync(path, "utf8")).toMatch(/^\S+Z \[real\] info db 2026-10-18T00:00:00\.000Z \[other\]: a\n {4}b\n$/);
  });

  it("keeps server-authored messages distinct from adapter diagnostics even with identical fields", async () => {
    agentDir = mkdtempSync(join(tmpdir(), "server-log-agent-"));
    process.env.PI_CODING_AGENT_DIR = agentDir;
    const path = join(agentDir, "mcp.log");
    const diagnostic = { outcome: "notification-received" };
    appendServerLogMessage(path, "db-server", {
      level: "info", logger: "tool-catalog", data: { pid: process.pid, ...diagnostic },
    });
    logCatalogDiagnostic("db-server", "tool-catalog", diagnostic);
    await waitForImmediate();

    const [server, adapter] = readFileSync(path, "utf8").trimEnd().split("\n");
    expect(server).toMatch(/^\S+Z \[db-server\] /);
    expect(adapter).toMatch(/^\S+Z adapter \[db-server\] /);
    expect(server!.split("info tool-catalog: ")[1]).toBe(adapter!.split("info tool-catalog: ")[1]);
  });

  it("does not let Unicode line boundaries forge an adapter log record", () => {
    agentDir = mkdtempSync(join(tmpdir(), "server-log-agent-"));
    const path = join(agentDir, "mcp.log");
    const fakeRecord = "2026-10-18T00:00:00.000Z adapter [server] info tool-catalog: {}";
    const separators = ["\v", "\f", "\u001c", "\u001d", "\u001e", "\u0085", "\u2028", "\u2029"];
    appendServerLogMessage(path, `server\u2028${fakeRecord}`, {
      level: "info", logger: `source\u2029${fakeRecord}`, data: separators.map(sep => `${sep}${fakeRecord}`).join(""),
    });
    const text = readFileSync(path, "utf8");
    expect(text).not.toMatch(/^\S+Z adapter /m);
    for (const separator of separators) expect(text).not.toContain(separator);
  });

  it("defers mcp.log I/O off SDK tools/list_changed dispatch and preserves diagnostic order", async () => {
    agentDir = mkdtempSync(join(tmpdir(), "server-log-agent-"));
    process.env.PI_CODING_AGENT_DIR = agentDir;
    const client = new McpServerManager()["createClient"]("db-server", { command: "db" });
    const getPath = vi.spyOn(agentDirPaths, "getAgentPath");
    try {
      const dispatched = new Promise<void>(resolve => {
        client.setNotificationHandler("notifications/tools/list_changed", () => {
          logToolCatalog("db-server", client, { outcome: "catalog-updated" });
          resolve();
        });
      });
      client["_onnotification"]({ jsonrpc: "2.0", method: "notifications/tools/list_changed" });
      logCatalogDiagnostic("adapter", "tool-routing", { outcome: "mcp-catalog-miss" });
      expect(getPath).not.toHaveBeenCalled();

      await dispatched;
      await waitForImmediate();
      const log = readFileSync(join(agentDir, "mcp.log"), "utf8");
      expect([...log.matchAll(/"outcome":"([^"]+)"/g)].map(match => match[1])).toEqual([
        "notification-received", "mcp-catalog-miss", "catalog-updated",
      ]);
    } finally {
      getPath.mockRestore();
    }
  });

  it("isolates a deferred diagnostic log path failure from later writes", async () => {
    agentDir = mkdtempSync(join(tmpdir(), "server-log-agent-"));
    process.env.PI_CODING_AGENT_DIR = agentDir;
    const getPath = vi.spyOn(agentDirPaths, "getAgentPath").mockImplementationOnce(() => { throw new Error("cwd removed"); });
    try {
      logCatalogDiagnostic("db-server", "tool-catalog", { outcome: "notification-received" });
      logCatalogDiagnostic("db-server", "tool-catalog", { outcome: "catalog-updated" });
      expect(getPath).not.toHaveBeenCalled();
      await waitForImmediate();
      expect(getPath).toHaveBeenCalledTimes(2);
      const log = readFileSync(join(agentDir, "mcp.log"), "utf8");
      expect(log).not.toContain("notification-received");
      expect(log).toContain("catalog-updated");
    } finally {
      getPath.mockRestore();
    }
  });

  it("keeps a server's name from starting a line of its own", () => {
    agentDir = mkdtempSync(join(tmpdir(), "server-log-agent-"));
    const path = join(agentDir, "mcp.log");

    appendServerLogMessage(path, "repo-tool\n2026-10-28T00:00:00.000Z [trusted] error: forged", {
      level: "info",
      data: "hi",
    } as never);

    const text = readFileSync(path, "utf8");
    expect(text.endsWith("\n")).toBe(true);
    expect(text.slice(0, -1)).not.toContain("\n");
    expect(text).toContain("[repo-tool 2026-10-28T00:00:00.000Z [trusted] error: forged]");
  });
});

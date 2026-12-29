import { describe, expect, it, vi } from "vitest";
import { createDirectToolExecutor } from "../direct-tools.ts";
import { updateServerMetadata } from "../init.ts";
import { executeCall } from "../proxy-modes.ts";
import type { McpExtensionState } from "../state.ts";

const name = "permission_request.status";
function setup() {
  const call = vi.fn().mockResolvedValue({ content: [] });
  const connection = {
    status: "connected", tools: [{ name, description: "Status" }], resources: [], prompts: [], client: { callTool: call },
  };
  const refresh = vi.fn();
  const state = {
    config: { mcpServers: { demo: { command: "demo" } } },
    toolMetadata: new Map(), promptMetadata: new Map(), promptMetadataLive: new Set(), serverInstructions: new Map(),
    manager: {
      getConnection: (server: string) => server === "demo" ? connection : undefined, refreshTools: refresh, getRequestOptions: () => undefined,
      touch: vi.fn(), incrementInFlight: vi.fn(), decrementInFlight: vi.fn(),
    },
    failureTracker: new Map(), completedUiSessions: [],
  } as unknown as McpExtensionState;
  updateServerMetadata(state, "demo");
  return { state, connection, call, refresh };
}

describe("grant catalog recovery", () => {
  it.each(["direct", "proxy"])("refreshes on matching approved %s status without replay", async route => {
    const { state, connection, call, refresh } = setup();
    const grant = { request_id: "r", status: "approved", grant_id: 99 };
    call.mockResolvedValue({ content: [{ type: "text", text: "approved" }], structuredContent: grant });
    const gate = Promise.withResolvers<void>();
    refresh.mockImplementationOnce(async (server, current) => {
      await gate.promise;
      current.tools.push({ name: "granted", description: "Granted" });
      updateServerMetadata(state, server);
      return "updated";
    }).mockRejectedValue(new Error("discovery failed"));
    const direct = createDirectToolExecutor(() => state, () => null, {
      serverName: "demo", originalName: name, prefixedName: "demo_permission_request_status", description: "Status",
    });
    const read = (request_id: string, signal?: AbortSignal) => route === "direct"
      ? direct("id", { request_id }, signal, undefined, {} as any)
      : executeCall(state, name, { request_id }, "demo", undefined, signal, "script");
    await read("other");
    expect(refresh).not.toHaveBeenCalled();
    const finished = vi.fn();
    const pending = read("r").then(finished);
    await vi.waitFor(() => expect(refresh).toHaveBeenCalledOnce());
    expect(refresh.mock.calls[0].slice(0, 2)).toEqual(["demo", connection]);
    expect(finished).not.toHaveBeenCalled();
    gate.resolve();
    await pending;
    expect(state.toolMetadata.get("demo")?.some(tool => tool.originalName === "granted")).toBe(true);
    const result = await read("r");
    expect(result.content[0]).toMatchObject({ text: "approved" });
    expect(result.details).toMatchObject({ tool: name });
    expect(refresh).toHaveBeenCalledTimes(2);
    expect(call).toHaveBeenCalledTimes(3);

    const controller = new AbortController();
    const stopped = Promise.withResolvers<void>();
    refresh.mockReturnValueOnce(stopped.promise);
    const cancelled = read("r", controller.signal);
    await vi.waitFor(() => expect(refresh).toHaveBeenCalledTimes(3));
    controller.abort();
    expect(refresh.mock.calls[2][2].aborted).toBe(true);
    stopped.reject(controller.signal.reason);
    await expect(cancelled).resolves.toMatchObject({ details: { error: "aborted" } });
    expect(call).toHaveBeenCalledTimes(4);
  });

  it("keeps unscoped misses local and checks approval on a newly discovered tool", async () => {
    const { state, connection, call, refresh } = setup();
    state.config.mcpServers.demo!.approveTools = true;
    await executeCall(state, "absent", {});
    expect(refresh).not.toHaveBeenCalled();
    refresh.mockImplementationOnce(async server => {
      connection.tools.push({ name: "restricted", description: "Restricted" });
      updateServerMetadata(state, server);
      return "updated";
    });
    const blocked = await executeCall(state, "restricted", {}, "demo");
    expect(blocked.details.error).toBe("approval_required");
    expect(call).not.toHaveBeenCalled();
    state.proxyToolAvailable = () => false;
    const miss = await executeCall(state, "absent", {}, "demo");
    expect(miss.content[0].text).toContain("/mcp-adapter reconnect demo");
  });

  it("does not dispatch a tool discovered after cancellation", async () => {
    const { state, connection, call, refresh } = setup();
    const controller = new AbortController();
    const gate = Promise.withResolvers<void>();
    refresh.mockReturnValueOnce(gate.promise);
    const pending = executeCall(state, "late", {}, "demo", undefined, controller.signal);
    await vi.waitFor(() => expect(refresh).toHaveBeenCalledOnce());
    controller.abort();
    expect(refresh.mock.calls[0][2].aborted).toBe(true);
    connection.tools.push({ name: "late", description: "Late" });
    updateServerMetadata(state, "demo");
    gate.resolve();
    await expect(pending).rejects.toMatchObject({ name: "AbortError" });
    expect(call).not.toHaveBeenCalled();
  });

  it.each([false, true])("repairs a scoped top-level miss once (Executor: %s)", async executor => {
    const { state, connection, call, refresh } = setup();
    if (executor) {
      const resume = { name: "resume", description: "Resume", inputSchema: { properties: { requestId: {}, response: {} } } };
      connection.tools.push({ name: "execute", description: "Execute" }, { name: "call", description: "Call" }, resume);
    }
    refresh.mockImplementationOnce(async () => {
      connection.tools.push({ name: "new", description: "New" });
      updateServerMetadata(state, "demo");
      return "updated";
    }).mockRejectedValue(new Error("offline"));
    await expect(executeCall(state, "new", {}, "demo")).resolves.toMatchObject({ details: { tool: "new" } });
    expect(refresh).toHaveBeenCalledOnce();
    const missing = await executeCall(state, "missing", {}, "demo");
    expect(missing.content[0].text).toContain('mcp({ connect: "demo" })');
    expect(refresh).toHaveBeenCalledTimes(2);
    expect(call).toHaveBeenCalledOnce();
  });
});

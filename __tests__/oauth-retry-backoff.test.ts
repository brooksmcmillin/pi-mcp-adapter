import { expect, it, vi } from "vitest";
import { lazyConnect } from "../init.ts";
import { beginOAuthRegistrationReplacement, captureOrdinaryOAuthWriteAuthority } from "../mcp-auth.ts";
import { executeCall } from "../proxy-modes.ts";

it.each(["proxy", "direct lazy connect"])("does not start backoff for a reserved OAuth route (%s)", async path => {
  const definition = { url: "https://example.test/mcp", auth: "oauth" };
  const callTool = vi.fn().mockResolvedValue({ content: [{ type: "text", text: "ok" }] });
  const connected = { status: "connected", client: { callTool }, tools: [{ name: "search" }], resources: [] };
  let current: typeof connected | undefined;
  const connect = vi.fn(async () => {
    try {
      captureOrdinaryOAuthWriteAuthority("demo", {})();
    } catch (cause) {
      throw new Error("Connection attempt declined", { cause });
    }
    current = connected;
    return connected;
  });
  const state = {
    config: { settings: {}, mcpServers: { demo: definition } },
    manager: { connect, getConnection: () => current, getRequestOptions() {}, touch() {}, incrementInFlight() {}, decrementInFlight() {} },
    toolMetadata: new Map([["demo", [{ name: "demo_search", originalName: "search" }]]]),
    failureTracker: new Map(), completedUiSessions: [],
  } as any;
  const attempt = () => executeCall(state, "demo_search", {}, "demo");
  const release = beginOAuthRegistrationReplacement("demo", {});
  try {
    if (path === "proxy") await expect(attempt()).resolves.toMatchObject({ details: { error: "connect_failed" } });
    else await expect(lazyConnect(state, "demo")).resolves.toBe(false);
    expect(state.failureTracker.has("demo")).toBe(false);
    expect(connect).toHaveBeenCalledTimes(1);
    expect(callTool).not.toHaveBeenCalled();
  } finally {
    release();
  }
  if (path === "proxy") {
    expect((await attempt()).content[0].text).toContain("ok");
    expect(callTool).toHaveBeenCalledTimes(1);
  } else await expect(lazyConnect(state, "demo")).resolves.toBe(true);
  expect(connect).toHaveBeenCalledTimes(2);
});

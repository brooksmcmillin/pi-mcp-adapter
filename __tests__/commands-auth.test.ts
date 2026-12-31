import { afterEach, describe, expect, it, vi } from "vitest";
import type { ExtensionContext } from "@earendil-works/pi-coding-agent";
import { getOsc8LinkAtColumn, Text, type OverlayHandle } from "@earendil-works/pi-tui";
import type { openMcpPanel } from "../commands.ts";
import type { createMcpPanel } from "../mcp-panel.ts";

const mocks = vi.hoisted(() => ({
  authenticate: vi.fn(),
  createMcpPanel: vi.fn(),
  removeAuth: vi.fn(),
}));

type PanelState = Parameters<typeof openMcpPanel>[0];
type PanelApi = Parameters<typeof openMcpPanel>[1];
type PanelContext = Parameters<typeof openMcpPanel>[2];
type CustomArgs = Parameters<ExtensionContext["ui"]["custom"]>;

vi.mock("../mcp-auth-flow.ts", () => ({
  authenticate: mocks.authenticate,
  removeAuth: mocks.removeAuth,
}));

vi.mock("../mcp-panel.ts", () => ({
  createMcpPanel: mocks.createMcpPanel,
}));

vi.mock("../init.ts", () => ({
  getFailureAgeSeconds: vi.fn(() => null),
  lazyConnect: vi.fn(),
  markKeepAliveAfterConnect: vi.fn(),
  recordFailure: vi.fn(),
  updateMetadataCache: vi.fn(),
  updateStatusBar: vi.fn(),
}));

describe("authenticateServer", () => {
  const originalStore = process.env.PI_MCP_ADAPTER_TEST_AUTH_STORE;

  afterEach(() => {
    if (originalStore === undefined) delete process.env.PI_MCP_ADAPTER_TEST_AUTH_STORE;
    else process.env.PI_MCP_ADAPTER_TEST_AUTH_STORE = originalStore;
  });

  it("does not open an empty auth panel for disabled-only OAuth config", async () => {
    const ui = { notify: vi.fn(), custom: vi.fn() };
    const { openMcpAuthPanel } = await import("../commands.ts");

    await openMcpAuthPanel({
      programmaticConfig: false,
      config: { mcpServers: { disabled: { url: "https://example.test/mcp", auth: "oauth", disabled: true } } },
    } as any, { getFlag: vi.fn() } as any, { hasUI: true, mode: "tui", ui } as any);

    expect(ui.notify).toHaveBeenCalledWith("No OAuth-capable MCP servers are configured.", "warning");
    expect(ui.custom).not.toHaveBeenCalled();
  });

  it.each([
    ["openMcpPanel", "success"],
    ["openMcpAuthPanel", "success"],
    ["openMcpAuthPanel", "failure"],
    ["openMcpAuthPanel", "retry cancelled"],
  ] as const)("%s restores the hidden picker after OAuth %s", async (command, outcome) => {
    let finishAuthentication!: () => void;
    let markAuthenticationStarted!: () => void;
    const authenticationStarted = new Promise<void>((resolve) => { markAuthenticationStarted = resolve; });
    const hidden = vi.fn();
    const focus = vi.fn();
    const routeAtReservation = {};
    const getConnection = vi.fn(() => undefined as object | undefined);
    const close = vi.fn(async (_name: string) => { getConnection.mockReturnValue(undefined); });
    const deferKeepAliveUntilConnected = vi.fn();
    mocks.authenticate.mockImplementationOnce(async (_name, _url, _definition, options) => {
      expect(hidden).toHaveBeenCalledWith(true);
      markAuthenticationStarted();
      await new Promise<void>((resolve) => { finishAuthentication = resolve; });
      if (outcome === "retry cancelled") {
        options.onRegistrationRetryStart();
        throw new Error("authentication cancelled");
      }
      if (outcome === "failure") throw new Error("authentication failed");
      return "authenticated";
    });
    mocks.createMcpPanel.mockImplementationOnce((...args: Parameters<typeof createMcpPanel>) => {
      const callbacks = args[3];
      const done = args[5];
      return {
        render: () => [],
        invalidate: () => {},
        handleInput: () => {
          void callbacks.authenticate("sentry").then(() => done({ cancelled: true, changes: new Map() }));
        },
      };
    });
    const ui = {
      notify: vi.fn(),
      setStatus: vi.fn(),
      custom: vi.fn((factory: CustomArgs[0], options: NonNullable<CustomArgs[1]>) => {
        const panel = factory({ requestRender: vi.fn() }, undefined, undefined, vi.fn());
        options.onHandle?.({ setHidden: hidden, focus } as OverlayHandle);
        panel.handleInput("\r");
      }),
    };
    const commands = await import("../commands.ts");
    const state = {
      programmaticConfig: false,
      config: { mcpServers: { sentry: { url: "https://mcp.sentry.dev/mcp", auth: "oauth" } } },
      authStorageOptions: {},
      manager: { getConnection, retireOAuthRoute: (name: string) => close(name) },
      lifecycle: { deferKeepAliveUntilConnected },
      failureTracker: new Map(),
      failureMessages: new Map(),
    } as PanelState;
    const pi = { getFlag: vi.fn() } as PanelApi;
    const ctx = { hasUI: true, mode: "tui", cwd: "/tmp", ui } as PanelContext;

    const panel = command === "openMcpPanel"
      ? commands.openMcpPanel(state, pi, ctx)
      : commands.openMcpAuthPanel(state, pi, ctx);

    await authenticationStarted;
    getConnection.mockReturnValue(routeAtReservation);
    finishAuthentication();
    await panel;

    expect(close.mock.calls).toEqual(outcome === "retry cancelled" ? [["sentry"]] : []);
    expect(deferKeepAliveUntilConnected.mock.calls).toEqual(close.mock.calls);
    expect(hidden.mock.calls).toEqual([[true], [false]]);
    expect(focus).toHaveBeenCalledOnce();
  });

  it("interpolates the server URL before OAuth authentication", async () => {
    const originalUrl = process.env.MCP_AUTH_URL;
    process.env.MCP_AUTH_URL = "https://mcp.sentry.dev/mcp";
    mocks.authenticate.mockResolvedValueOnce("authenticated");
    const ui = { notify: vi.fn(), setStatus: vi.fn() };
    const openBrowser = vi.fn(async () => undefined);
    const { authenticateServer } = await import("../commands.ts");

    try {
      const definition = { url: "${MCP_AUTH_URL}", auth: "oauth" as const };
      const result = await authenticateServer("sentry", {
        mcpServers: { sentry: definition },
      }, { hasUI: true, mode: "tui", ui } as any, openBrowser);

      expect(result.ok).toBe(true);
      expect(mocks.authenticate).toHaveBeenCalledWith(
        "sentry",
        "https://mcp.sentry.dev/mcp",
        definition,
        {
          onAuthorizationUrl: expect.any(Function),
          onDeviceAuthorization: expect.any(Function),
          openAuthorizationUrl: openBrowser,
          onAuthorizationInput: expect.any(Function),
        },
      );
    } finally {
      if (originalUrl === undefined) delete process.env.MCP_AUTH_URL;
      else process.env.MCP_AUTH_URL = originalUrl;
    }
  });

  it("fails OAuth authentication before requests when URL variables are missing", async () => {
    const originalUrl = process.env.MCP_AUTH_URL;
    delete process.env.MCP_AUTH_URL;
    mocks.authenticate.mockClear();
    const ui = { notify: vi.fn(), setStatus: vi.fn() };
    const { authenticateServer } = await import("../commands.ts");

    try {
      const result = await authenticateServer("sentry", {
        mcpServers: { sentry: { url: "https://${MCP_AUTH_URL}/mcp", auth: "oauth" } },
      }, { hasUI: true, mode: "tui", ui } as any, vi.fn());

      expect(result.ok).toBe(false);
      expect(result.message).toBe("Missing environment variable in MCP server URL: MCP_AUTH_URL");
      expect(mocks.authenticate).not.toHaveBeenCalled();
      expect(ui.notify).toHaveBeenCalledWith(
        'Failed to authenticate "sentry": Missing environment variable in MCP server URL: MCP_AUTH_URL',
        "error",
      );
    } finally {
      if (originalUrl === undefined) delete process.env.MCP_AUTH_URL;
      else process.env.MCP_AUTH_URL = originalUrl;
    }
  });

  it("keeps credentials when removal fails after disconnect", async () => {
    const events: string[] = [];
    let connected = true;
    mocks.removeAuth.mockImplementationOnce(async () => {
      events.push("remove");
      expect(connected).toBe(false);
      throw new Error("simulated secure credential store unavailable");
    });
    const ui = { notify: vi.fn() };
    const { logoutServer } = await import("../commands.ts");

    const close = vi.fn(async () => {
      events.push("close");
      connected = false;
    });
    const result = await logoutServer("sentry", {
      config: { mcpServers: { sentry: { url: "https://mcp.sentry.dev/mcp", auth: "oauth" } } },
      authStorageOptions: {},
      manager: { close },
    } as any, { hasUI: true, mode: "tui", ui } as any);

    expect(result).toEqual({ ok: false, message: "simulated secure credential store unavailable" });
    expect(events).toEqual(["close", "remove"]);
    expect(connected).toBe(false);
    expect(ui.notify).toHaveBeenCalledWith(
      'Failed to clear OAuth credentials for "sentry": simulated secure credential store unavailable',
      "error",
    );
  });

  it("does not remove credentials when close fails", async () => {
    const events: string[] = [];
    mocks.removeAuth.mockImplementationOnce(async () => {
      events.push("remove");
    });
    const ui = { notify: vi.fn() };
    const { logoutServer } = await import("../commands.ts");

    const close = vi.fn(async () => {
      events.push("close");
      throw new Error("close failed");
    });
    const result = await logoutServer("sentry", {
      config: { mcpServers: { sentry: { url: "https://mcp.sentry.dev/mcp", auth: "oauth" } } },
      authStorageOptions: {},
      manager: { close },
    } as any, { hasUI: true, mode: "tui", ui } as any);

    expect(result).toEqual({ ok: false, message: "close failed" });
    expect(events).toEqual(["close"]);
    expect(ui.notify).toHaveBeenCalledWith(
      'Failed to close OAuth server "sentry"; credentials were not cleared: close failed',
      "error",
    );
  });

  it("offers the retry instruction only on the eligible prompt", async () => {
    const first = "https://auth.example.com/authorize?state=old";
    const replacement = "https://auth.example.com/authorize?state=new";
    const callback = "http://localhost:3118/callback?code=code&state=new";
    const { signal } = new AbortController();
    const ui = {
      notify: vi.fn(), setStatus: vi.fn(),
      input: vi.fn<(title: string) => Promise<string>>()
        .mockResolvedValueOnce("retry").mockResolvedValueOnce(callback),
    };
    mocks.authenticate.mockImplementationOnce(async (_name, _url, _definition, options) => {
      expect(await options.onAuthorizationInput(first, signal, true)).toBe("retry");
      expect(await options.onAuthorizationInput(replacement, signal)).toBe(callback);
      return "authenticated";
    });
    const { authenticateServer } = await import("../commands.ts");
    const result = await authenticateServer("sentry", {
      mcpServers: { sentry: { url: "https://mcp.sentry.dev/mcp", auth: "oauth" } },
    }, { hasUI: true, ui } as any, async () => {});
    expect(result.ok).toBe(true);
    expect(ui.input.mock.calls[0]?.[0]).toContain('type "retry"');
    expect(ui.input.mock.calls[1]?.[0]).toContain(replacement);
    expect(ui.input.mock.calls[1]?.[0]).not.toContain('type "retry"');
  });

  it.each([24, 48, 80])("keeps the full OAuth URL clickable at width %i without a confirmation", async (width) => {
    const authorizationUrl = `https://auth.example.com/authorize?resource=https%3A%2F%2Fmcp.sentry.dev%2Fmcp&state=${"a".repeat(100)}`;
    const callbackUrl = "http://localhost:3118/callback?code=code&state=state";
    const inputController = new AbortController();
    mocks.authenticate.mockImplementationOnce(async (_name, _url, _definition, options) => {
      await options.onAuthorizationUrl(authorizationUrl);
      const input = await options.onAuthorizationInput(authorizationUrl, inputController.signal);
      expect(input).toBe(callbackUrl);
      return "authenticated";
    });
    const ui = {
      notify: vi.fn(),
      setStatus: vi.fn(),
      confirm: vi.fn(async () => true),
      input: vi.fn(async (_title: string) => callbackUrl),
    };
    const { authenticateServer } = await import("../commands.ts");
    const openBrowser = vi.fn(async () => undefined);

    const result = await authenticateServer("sentry", {
      mcpServers: {
        sentry: { url: "https://mcp.sentry.dev/mcp", auth: "oauth" },
      },
    }, { hasUI: true, mode: "tui", ui } as any, openBrowser);

    expect(result.ok).toBe(true);
    expect(mocks.authenticate).toHaveBeenCalledWith(
      "sentry",
      "https://mcp.sentry.dev/mcp",
      { url: "https://mcp.sentry.dev/mcp", auth: "oauth" },
      {
        onAuthorizationUrl: expect.any(Function),
        onDeviceAuthorization: expect.any(Function),
        openAuthorizationUrl: openBrowser,
        onAuthorizationInput: expect.any(Function),
      },
    );
    expect(ui.notify).not.toHaveBeenCalledWith(expect.stringContaining(authorizationUrl), "info");
    expect(ui.confirm).not.toHaveBeenCalled();
    expect(ui.input).toHaveBeenCalledWith(
      expect.stringContaining(
        `\u001B]8;;${authorizationUrl}\u001B\\Open authorization page\u001B]8;;\u001B\\\n` +
          `\u001B]8;;${authorizationUrl}\u001B\\${authorizationUrl}\u001B]8;;\u001B\\`,
      ),
      undefined,
      { signal: inputController.signal },
    );
    const urlLine = ui.input.mock.calls[0][0].split("\n")[3];
    const rows = new Text(urlLine, 1, 0).render(width);
    expect(rows.length).toBeGreaterThan(1);
    for (const row of rows) {
      expect(getOsc8LinkAtColumn(row, 1)).toBe(authorizationUrl);
    }
  });

  it.each([
    ["https://trebby.lan/broker/activate", "https://trebby.lan/broker/activate?user_code=ABCD-2345"],
    ["https://trebby.lan/broker/activate?source=pi&user_code=old", "https://trebby.lan/broker/activate?source=pi&user_code=ABCD-2345"],
  ])("renders a clickable prefilled pairing link for %s and cancels without a callback URL", async (uri, activationUrl) => {
    const controller = new AbortController();
    const cancel = vi.fn();
    mocks.authenticate.mockImplementationOnce(async (_name, _url, _definition, options) => {
      options.onDeviceAuthorization({ verificationUri: uri, userCode: "ABCD-2345" }, controller.signal, cancel);
      await Promise.resolve();
      expect(cancel).toHaveBeenCalledOnce();
      return "authenticated";
    });
    const ui = { notify: vi.fn(), setStatus: vi.fn(), input: vi.fn(async () => undefined) };
    const { authenticateServer } = await import("../commands.ts");
    await authenticateServer("broker", {
      mcpServers: { broker: { url: "https://trebby.lan/broker/mcp", oauth: { grantType: "device_code" } } },
    }, { hasUI: true, mode: "tui", ui } as any, vi.fn());
    const prompt = ui.input.mock.calls[0]![0] as string;
    expect(prompt).toContain(
      `\u001B]8;;${activationUrl}\u001B\\${activationUrl}\u001B]8;;\u001B\\`,
    );
    expect(prompt).toContain("Code: ABCD-2345");
    expect(prompt).not.toMatch(/device_code|synthetic-device|access_token|localhost/);
    expect(ui.input).toHaveBeenCalledWith(prompt, undefined, { signal: controller.signal });
  });

  it.each(["cancel", "success", "newer route", "no route", "ordinary failure"])("retires only the route present at retry reservation: %s", async scenario => {
    const initialRoute = { status: "connected" };
    const currentRoute = vi.fn((): typeof initialRoute | undefined => initialRoute);
    const routeAtReservation = scenario === "no route" ? undefined : { status: "connected" };
    const close = vi.fn(async () => {});
    const deferKeepAliveUntilConnected = vi.fn();
    const reserved = Promise.withResolvers<void>();
    const finishConsent = Promise.withResolvers<void>();
    mocks.authenticate.mockImplementationOnce(async (_name, _url, _definition, options) => {
      currentRoute.mockReturnValue(routeAtReservation);
      if (scenario !== "ordinary failure") options.onRegistrationRetryStart();
      reserved.resolve();
      await finishConsent.promise;
      if (scenario === "newer route") currentRoute.mockReturnValue({ status: "connected" });
      if (scenario === "success") return "authenticated";
      throw new Error("Canceled");
    });
    const ui = { notify: vi.fn(), setStatus: vi.fn() };
    const { authenticateServer } = await import("../commands.ts");
    const pending = authenticateServer("broker", { mcpServers: { broker: { url: "https://broker.example.test/mcp" } } },
      { hasUI: true, mode: "tui", ui } as any, vi.fn(), undefined, undefined, undefined,
      { routes: { manager: { getConnection: currentRoute, retireOAuthRoute: close }, lifecycle: { deferKeepAliveUntilConnected } } as any });
    await Promise.race([reserved.promise, pending.then(() => { throw new Error("Consent did not start"); })]);
    try {
      expect(deferKeepAliveUntilConnected.mock.calls).toEqual(scenario === "ordinary failure" ? [] : [["broker"]]);
      expect(close).not.toHaveBeenCalled();
    } finally {
      finishConsent.resolve();
    }
    const result = await pending;
    expect(result.ok).toBe(scenario === "success");
    const { isAutomaticRouteRecoverySuppressed } = await import("../session-recovery.ts");
    expect(isAutomaticRouteRecoverySuppressed(initialRoute as never)).toBe(false);
    if (routeAtReservation) {
      expect(isAutomaticRouteRecoverySuppressed(routeAtReservation as never)).toBe(scenario !== "ordinary failure");
    }
    if (scenario === "success") expect(result.registrationRetry?.route).toBe(routeAtReservation);
    else expect(result.registrationRetry).toBeUndefined();
    expect(close.mock.calls).toEqual(scenario === "cancel" ? [["broker", routeAtReservation]] : []);
    expect(deferKeepAliveUntilConnected.mock.calls).toEqual(scenario === "ordinary failure" ? [] : [["broker"]]);
  });

  it.each([false, true])("retires only the captured route on failed cutover (successor: %s)", async successor => {
    const old = { status: "connected" };
    const current = { status: "connected" };
    let published: typeof current | undefined = successor ? current : old;
    const close = vi.fn(async () => { published = undefined; });
    const reconnect = vi.fn(async () => { throw new Error("failed handshake"); });
    const connect = vi.fn(async () => { throw new Error("failed candidate lookup"); });
    const ui = { notify: vi.fn() };
    const { reconnectServer } = await import("../commands.ts");
    expect(await reconnectServer({
      config: { mcpServers: { broker: { url: "https://broker.example.test/mcp" } } },
      manager: { getConnection: () => published, connect, reconnect, retireOAuthRoute: close },
    } as any, { hasUI: true, ui } as any, "broker", { route: old as any })).toBe(false);
    expect(reconnect).toHaveBeenCalledTimes(successor ? 0 : 1);
    expect(connect).toHaveBeenCalledTimes(successor ? 1 : 0);
    expect(published).toBe(successor ? current : undefined);
  });

  it("does not cancel pairing when completion dismisses its prompt", async () => {
    const controller = new AbortController();
    const cancel = vi.fn();
    const ui = { notify: vi.fn(), setStatus: vi.fn(), input: vi.fn(() => new Promise<void>(resolve => {
      controller.signal.addEventListener("abort", () => resolve(), { once: true });
    })) };
    mocks.authenticate.mockImplementationOnce(async (_name, _url, _definition, options) => {
      options.onDeviceAuthorization({ verificationUri: "https://trebby.lan/broker/activate", userCode: "ABCD-2345" }, controller.signal, cancel);
      controller.abort();
      await Promise.resolve();
      expect(cancel).not.toHaveBeenCalled();
      return "authenticated";
    });
    const { authenticateServer } = await import("../commands.ts");
    await authenticateServer("broker", { mcpServers: { broker: { url: "https://trebby.lan/broker/mcp" } } }, { hasUI: true, mode: "tui", ui } as any, vi.fn());
  });

  it("passes session-scoped storage through manual authentication", async () => {
    mocks.authenticate.mockResolvedValueOnce("authenticated");
    const ui = { notify: vi.fn(), setStatus: vi.fn(), input: vi.fn() };
    const { authenticateServer } = await import("../commands.ts");

    const result = await authenticateServer("sentry", {
      mcpServers: {
        sentry: { url: "https://mcp.sentry.dev/mcp", auth: "oauth" },
      },
      settings: { oauthPersistence: "session" },
    }, { hasUI: true, mode: "tui", ui } as any, vi.fn());

    expect(result.ok).toBe(true);
    expect(mocks.authenticate).toHaveBeenCalledWith(
      "sentry",
      "https://mcp.sentry.dev/mcp",
      { url: "https://mcp.sentry.dev/mcp", auth: "oauth" },
      expect.objectContaining({
        authStorageOptions: expect.objectContaining({
          persistence: "session",
          sessionId: expect.any(String),
          sessionEntries: expect.any(Map),
        }),
      }),
    );
  });

  it("does not open paste input when authorization was already cancelled", async () => {
    const inputController = new AbortController();
    inputController.abort();
    mocks.authenticate.mockImplementationOnce(async (_name, _url, _definition, options) => {
      expect(await options.onAuthorizationInput("https://auth.example.com/authorize", inputController.signal)).toBeUndefined();
      return "cancelled";
    });
    const ui = { notify: vi.fn(), setStatus: vi.fn(), confirm: vi.fn(), input: vi.fn() };
    const { authenticateServer } = await import("../commands.ts");

    await authenticateServer("sentry", {
      mcpServers: { sentry: { url: "https://mcp.sentry.dev/mcp", auth: "oauth" } },
    }, { hasUI: true, mode: "tui", ui } as any, vi.fn());

    expect(ui.input).not.toHaveBeenCalled();
    expect(ui.confirm).not.toHaveBeenCalled();
  });

  it("blocks bearer token set because the extension UI has no masked secret input", async () => {
    process.env.PI_MCP_ADAPTER_TEST_AUTH_STORE = "memory";
    const ui = { notify: vi.fn(), input: vi.fn() };
    const { manageBearerToken } = await import("../commands.ts");

    const result = await manageBearerToken("set", "remote", {
      config: { mcpServers: { remote: { url: "https://example.test/mcp", auth: "bearer", bearerTokenStore: true } } },
    } as any, { hasUI: true, mode: "tui", ui } as any);

    expect(result.ok).toBe(false);
    expect(result.message).toContain("no masked secret input primitive");
    expect(ui.input).not.toHaveBeenCalled();
    expect(ui.notify).toHaveBeenCalledWith(expect.stringContaining("no masked secret input primitive"), "error");
  });

  it("redacts unresolvable server URLs from token command errors", async () => {
    process.env.PI_MCP_ADAPTER_TEST_AUTH_STORE = "memory";
    delete process.env.PI_MCP_TEST_UNSET_SECRET;
    const ui = { notify: vi.fn() };
    const { manageBearerToken } = await import("../commands.ts");

    const result = await manageBearerToken("status", "remote", {
      config: { mcpServers: { remote: { url: "https://user:${PI_MCP_TEST_UNSET_SECRET}@example.test/mcp", auth: "bearer", bearerTokenStore: true } } },
    } as any, { hasUI: true, mode: "tui", ui } as any);

    expect(result.ok).toBe(false);
    expect(result.message).toContain("invalid or unresolvable URL");
    expect(result.message).not.toContain("example.test");
  });

  it("reports stored bearer token status without exposing the token", async () => {
    process.env.PI_MCP_ADAPTER_TEST_AUTH_STORE = "memory";
    const { resetTestBearerTokenStore, saveBearerTokenForUrl } = await import("../mcp-bearer-store.ts");
    resetTestBearerTokenStore();
    saveBearerTokenForUrl("remote", "secret-token", "https://example.test/mcp");
    const ui = { notify: vi.fn() };
    const { manageBearerToken } = await import("../commands.ts");

    const result = await manageBearerToken("status", "remote", {
      config: { mcpServers: { remote: { url: "https://example.test/mcp", auth: "bearer", bearerTokenStore: true } } },
    } as any, { hasUI: true, mode: "tui", ui } as any);

    expect(result).toEqual({ ok: true, message: 'Bearer token is stored for "remote".' });
    expect(result.message).not.toContain("secret-token");
    expect(ui.notify).toHaveBeenCalledWith('Bearer token is stored for "remote".', "info");
  });

  it("removes stored bearer tokens without exposing the token", async () => {
    process.env.PI_MCP_ADAPTER_TEST_AUTH_STORE = "memory";
    const { getBearerTokenForUrl, resetTestBearerTokenStore, saveBearerTokenForUrl } = await import("../mcp-bearer-store.ts");
    resetTestBearerTokenStore();
    saveBearerTokenForUrl("remote", "secret-token", "https://example.test/mcp");
    const ui = { notify: vi.fn() };
    const { manageBearerToken } = await import("../commands.ts");

    const result = await manageBearerToken("remove", "remote", {
      config: { mcpServers: { remote: { url: "https://example.test/mcp", auth: "bearer", bearerTokenStore: true } } },
    } as any, { hasUI: true, mode: "tui", ui } as any);

    expect(result).toEqual({ ok: true, message: 'Bearer token removed for "remote".' });
    expect(getBearerTokenForUrl("remote", "https://example.test/mcp")).toBeUndefined();
    expect(result.message).not.toContain("secret-token");
  });
});

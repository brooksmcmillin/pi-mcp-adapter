import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { logger } from "../logger.ts";
import { readFileSync } from "node:fs";
import { SdkErrorCode, SdkHttpError } from "@modelcontextprotocol/client";
import { suppressAutomaticRouteRecovery, withSessionRecovery } from "../session-recovery.ts";
import { authenticate, createOAuthRuntime, shutdownOAuth } from "../mcp-auth-flow.ts";
import * as callbacks from "../mcp-callback-server.ts";
import * as auth from "../mcp-auth.ts";
import { beginOAuthRegistrationReplacement, beginOAuthRevocation, getAuthStorageOptions, resetTestAuthSecretStore, saveAuthEntry } from "../mcp-auth.ts";

type OAuthProviderLike = {
  tokens?: () => Promise<unknown>;
};

type TransportOptions = {
  requestInit?: { headers?: Record<string, string> };
  authProvider?: OAuthProviderLike;
};

type HttpTransportMock = {
  url: URL;
  options: TransportOptions;
  close: () => Promise<void>;
};

const mocks = vi.hoisted(() => ({
  clients: [] as any[],
  httpTransports: [] as HttpTransportMock[],
  connectImplementations: [] as Array<() => Promise<void>>,
  taskAttachImplementations: [] as Array<() => Promise<unknown>>,
}));

vi.mock("@modelcontextprotocol/client", async (importOriginal) => ({
  ...(await importOriginal<Record<string, unknown>>()),
  Client: vi.fn().mockImplementation((info: unknown, options: unknown) => {
    const client: any = {
      info,
      options,
      onclose: undefined,
      setRequestHandler: vi.fn(),
      setNotificationHandler: vi.fn(),
      connect: vi.fn(() => mocks.connectImplementations.shift()?.() ?? Promise.resolve()),
      listTools: vi.fn(async () => ({ tools: [] })),
      listResources: vi.fn(async () => ({ resources: [] })),
      close: vi.fn(async () => undefined),
    };
    mocks.clients.push(client);
    return client;
  }),
  StreamableHTTPClientTransport: vi.fn().mockImplementation((url: URL, options: TransportOptions) => {
    const transport = { url, options, close: vi.fn(async () => undefined) };
    mocks.httpTransports.push(transport);
    return transport;
  }),
  SSEClientTransport: vi.fn(),
}));

vi.mock("@modelcontextprotocol/client/stdio", () => ({
  StdioClientTransport: vi.fn(),
}));

vi.mock("../npx-resolver.ts", () => ({
  resolveNpxBinary: vi.fn(async () => null),
}));

vi.mock("../mcp-tasks.ts", async (importOriginal) => ({
  ...(await importOriginal<Record<string, unknown>>()),
  attachTaskSession: vi.fn(() =>
    mocks.taskAttachImplementations.shift()?.() ?? Promise.resolve(undefined)),
}));

describe("McpServerManager.reconnect", () => {
  const originalAuthStore = process.env.PI_MCP_ADAPTER_TEST_AUTH_STORE;

  beforeEach(() => {
    process.env.PI_MCP_ADAPTER_TEST_AUTH_STORE = "memory";
    resetTestAuthSecretStore();
    mocks.clients.length = 0;
    mocks.httpTransports.length = 0;
    mocks.connectImplementations.length = 0;
    mocks.taskAttachImplementations.length = 0;
  });

  afterEach(() => {
    if (originalAuthStore === undefined) delete process.env.PI_MCP_ADAPTER_TEST_AUTH_STORE;
    else process.env.PI_MCP_ADAPTER_TEST_AUTH_STORE = originalAuthStore;
    resetTestAuthSecretStore();
  });

  function deferred<T = void>() {
    let resolve!: (value: T | PromiseLike<T>) => void;
    let reject!: (reason?: unknown) => void;
    const promise = new Promise<T>((res, rej) => {
      resolve = res;
      reject = rej;
    });
    return { promise, resolve, reject };
  }

  // Each HTTP connection uses one client and one Streamable HTTP transport.
  const def = { url: "https://example.test/mcp" };

  it("reconnects explicit OAuth servers with an owned auth provider", async () => {
    const { McpServerManager } = await import("../server-manager.ts");
    const manager = new McpServerManager();
    const oauthDef = { ...def, auth: "oauth" as const };

    const stale = await manager.connect("explicit", oauthDef);
    const fresh = await manager.reconnect("explicit", oauthDef, stale);

    expect(fresh.status).toBe("connected");
    expect(mocks.httpTransports.at(-1)!.options.authProvider).toBeDefined();
  });

  it("reconnects after device pairing without another grant or callback listener", async () => {
    const fixture = JSON.parse(readFileSync(new URL("./fixtures/broker-device-flow.json", import.meta.url), "utf8"));
    const origin = "https://trebby.lan";
    const issuer = `${origin}/broker`;
    const storage = getAuthStorageOptions(undefined, process.cwd(), "session");
    const runtime = createOAuthRuntime();
    const listener = vi.spyOn(callbacks, "ensureCallbackServer");
    const fetch = vi.fn(async (input: string | URL | Request, init?: RequestInit) => {
      const path = new URL(input instanceof Request ? input.url : String(input)).pathname;
      let payload: unknown;
      if (path === "/broker/mcp") return new Response("", { status: 401 });
      if (path.includes("oauth-authorization-server")) payload = {
        issuer, authorization_endpoint: `${issuer}/authorize`, token_endpoint: `${issuer}/token`,
        device_authorization_endpoint: `${issuer}/device_authorization`,
        response_types_supported: ["code"], grant_types_supported: [fixture.grant_type, "refresh_token"],
        token_endpoint_auth_methods_supported: ["none"],
      };
      else if (path === "/broker/device_authorization") payload = { ...fixture.device_authorization, interval: 1 };
      else if (path === "/broker/token") {
        expect(new URLSearchParams(String(init?.body)).get("grant_type")).toBe(fixture.grant_type);
        payload = fixture.success;
      } else throw new Error("Unexpected synthetic device endpoint");
      return new Response(JSON.stringify(payload), { headers: { "content-type": "application/json" } });
    });
    vi.stubGlobal("fetch", fetch);
    const { McpServerManager } = await import("../server-manager.ts");
    const manager = new McpServerManager();
    manager.setAuthStorageOptions(storage);
    const deviceDef = {
      url: fixture.resource as string, auth: "oauth" as const,
      oauth: { grantType: "device_code" as const, clientId: "device-reconnect-client", authServerMetadataUrl: `${origin}/.well-known/oauth-authorization-server/broker` },
    };
    try {
      await authenticate("device-reconnect", fixture.resource, deviceDef, { runtime, authStorageOptions: storage, onDeviceAuthorization: () => {} });
      const pairingRequests = fetch.mock.calls.length;
      const stale = await manager.connect("device-reconnect", deviceDef);
      const fresh = await manager.reconnect("device-reconnect", deviceDef, stale);
      expect(fresh.status).toBe("connected");
      const provider = mocks.httpTransports.at(-1)!.options.authProvider;
      expect(await provider?.tokens?.()).toMatchObject({ access_token: fixture.success.access_token, refresh_token: fixture.success.refresh_token });
      expect(fetch).toHaveBeenCalledTimes(pairingRequests);
      expect(listener).not.toHaveBeenCalled();
    } finally {
      await manager.closeAll();
      await shutdownOAuth(runtime);
      listener.mockRestore();
      vi.unstubAllGlobals();
    }
  });

  it("reconnects implicit OAuth servers with stored tokens", async () => {
    const { McpServerManager } = await import("../server-manager.ts");
    saveAuthEntry("stored", { tokens: { accessToken: "stored-token" } }, def.url);
    const manager = new McpServerManager();

    const stale = await manager.connect("stored", def);
    const fresh = await manager.reconnect("stored", def, stale);
    const authProvider = mocks.httpTransports.at(-1)!.options.authProvider;

    expect(fresh.status).toBe("connected");
    expect(await authProvider?.tokens?.()).toMatchObject({ access_token: "stored-token" });
  });

  it("keeps implicit OAuth reconnect and cache invalidation in the session scope", async () => {
    const { McpServerManager } = await import("../server-manager.ts");
    const options = getAuthStorageOptions(undefined, process.cwd(), "session");
    const name = "session-reconnect";
    saveAuthEntry(name, { tokens: { accessToken: "session-token" } }, def.url, options);
    const manager = new McpServerManager();
    manager.setAuthStorageOptions(options);
    const invalidate = vi.spyOn(auth, "invalidateAuthEntryCache");
    const releasePersistent = beginOAuthRevocation(name);
    let releaseSession: (() => void) | undefined;
    try {
      const stale = await manager.connect(name, def);
      const fresh = await manager.reconnect(name, def, stale);
      const provider = mocks.httpTransports.at(-1)!.options.authProvider;
      expect(fresh.status).toBe("connected");
      expect(await provider?.tokens?.()).toMatchObject({ access_token: "session-token" });
      expect(invalidate).toHaveBeenCalledTimes(2);
      for (const call of invalidate.mock.calls) expect(call).toEqual([name, options]);
      releaseSession = beginOAuthRevocation(name, options);
      await expect(provider!.tokens!()).rejects.toThrow("OAuth flow is no longer active");
    } finally {
      releaseSession?.();
      releasePersistent();
      invalidate.mockRestore();
      await manager.closeAll();
    }
  });

  it("escalates an anonymous reconnect to implicit OAuth after a 401", async () => {
    const { McpServerManager } = await import("../server-manager.ts");
    const manager = new McpServerManager();
    const stale = await manager.connect("challenged", def);
    mocks.connectImplementations.push(
      () => Promise.reject(new Error("Error POSTing to endpoint (HTTP 401): Unauthorized")),
    );

    const fresh = await manager.reconnect("challenged", def, stale);

    expect(fresh.status).toBe("connected");
    expect(mocks.httpTransports.at(-2)!.options.authProvider).toBeUndefined();
    expect(mocks.httpTransports.at(-1)!.options.authProvider).toBeDefined();
  });

  it("publishes a valid needs-auth result from an OAuth reconnect", async () => {
    const { McpServerManager } = await import("../server-manager.ts");
    const manager = new McpServerManager();
    const oauthDef = { ...def, auth: "oauth" as const };
    const stale = await manager.connect("expired", oauthDef);
    mocks.connectImplementations.push(
      () => Promise.reject(new Error("Error POSTing to endpoint (HTTP 401): Unauthorized")),
    );

    const needsAuth = await manager.reconnect("expired", oauthDef, stale);

    expect(needsAuth.status).toBe("needs-auth");
    expect(needsAuth.credentialsInvalidated).toBe(true);
    expect(manager.getConnection("expired")).toBe(needsAuth);
    expect(stale.status).toBe("closed");
  });

  it.each(["connect-first", "reconnect-first"] as const)(
    "shares one OAuth attempt when connect and reconnect overlap on needs-auth (%s)",
    async order => {
      const { McpServerManager } = await import("../server-manager.ts");
      const manager = new McpServerManager();
      const oauthDef = { ...def, auth: "oauth" as const };
      mocks.connectImplementations.push(
        () => Promise.reject(new Error("Error POSTing to endpoint (HTTP 401): Unauthorized")),
      );
      const needsAuth = await manager.connect(`overlap-${order}`, oauthDef);
      expect(needsAuth.status).toBe("needs-auth");

      const candidateStart = deferred();
      mocks.connectImplementations.push(() => candidateStart.promise);
      const first = order === "connect-first"
        ? manager.connect(`overlap-${order}`, oauthDef)
        : manager.reconnect(`overlap-${order}`, oauthDef, needsAuth);
      await vi.waitFor(() => expect(mocks.clients).toHaveLength(2));
      const second = order === "connect-first"
        ? manager.reconnect(`overlap-${order}`, oauthDef, needsAuth)
        : manager.connect(`overlap-${order}`, oauthDef);

      await Promise.resolve();
      expect(mocks.clients).toHaveLength(2);
      candidateStart.resolve();
      const [firstResult, secondResult] = await Promise.all([first, second]);

      expect(secondResult).toBe(firstResult);
      expect(firstResult.status).toBe("connected");
      expect(manager.getConnection(`overlap-${order}`)).toBe(firstResult);
    },
  );

  it("is single-flight: concurrent reconnects for the same server share one underlying reconnect", async () => {
    const { McpServerManager } = await import("../server-manager.ts");
    const manager = new McpServerManager();

    const stale = await manager.connect("remote", def);
    mocks.clients.length = 0;
    mocks.httpTransports.length = 0;

    const [c1, c2] = await Promise.all([
      manager.reconnect("remote", def, stale),
      manager.reconnect("remote", def, stale),
    ]);

    expect(c1).toBe(c2);
    // Exactly one new connection was established, not one per caller.
    expect(mocks.clients.length).toBe(1);
    expect(manager.getConnection("remote")).toBe(c1);
  });

  it("rejects both callers when OAuth replacement supersedes a shared unpublished connect", async () => {
    const { McpServerManager } = await import("../server-manager.ts");
    const manager = new McpServerManager();
    const oauthDef = { ...def, auth: "oauth" as const };
    const attached = deferred();
    const releaseAttachment = deferred();
    mocks.taskAttachImplementations.push(async () => {
      attached.resolve();
      await releaseAttachment.promise;
    });
    const original = manager.connect("shared-attachment", oauthDef);
    await attached.promise;
    const joined = manager.connect("shared-attachment", oauthDef);
    await Promise.resolve();
    beginOAuthRegistrationReplacement("shared-attachment", {})();
    releaseAttachment.resolve();
    const results = await Promise.allSettled([original, joined]);
    expect(results.map(result => result.status)).toEqual(["rejected", "rejected"]);
    expect(manager.getConnection("shared-attachment")).toBeUndefined();
    expect(mocks.clients).toHaveLength(1);
    expect(mocks.clients[0].close).toHaveBeenCalledTimes(1);
  });

  it.each(["proxy", "lazy"] as const)("does not start backoff for a superseded handshake (%s)", async path => {
    const { McpServerManager } = await import("../server-manager.ts");
    const { executeCall } = await import("../proxy-modes.ts");
    const { lazyConnect } = await import("../init.ts");
    const manager = new McpServerManager();
    const oauthDef = { ...def, auth: "oauth" as const };
    const state = {
      config: { settings: {}, mcpServers: { demo: oauthDef } },
      manager,
      toolMetadata: new Map([["demo", [{ name: "demo_search", originalName: "search" }]]]),
      failureTracker: new Map(), completedUiSessions: [],
      owner: { isActive: () => true },
    } as any;
    const attempt = () => path === "proxy" ? executeCall(state, "demo_search", {}, "demo") : lazyConnect(state, "demo");
    const attached = deferred();
    const finishAttachment = deferred();
    mocks.taskAttachImplementations.push(async () => {
      attached.resolve();
      await finishAttachment.promise;
    });
    const first = attempt();
    await attached.promise;
    const release = beginOAuthRegistrationReplacement("demo", {});
    try {
      await expect(manager.connect("demo", oauthDef)).rejects.toThrow(/OAuth registration retry/);
      expect(manager.getConnection("demo")).toBeUndefined();
    } finally {
      release();
      finishAttachment.resolve();
      await first;
    }
    expect(state.failureTracker.has("demo")).toBe(false);
    expect(manager.getConnection("demo")).toBeUndefined();
    expect(mocks.clients[0].close).toHaveBeenCalledTimes(1);

    const callTool = vi.fn().mockResolvedValue({ content: [{ type: "text", text: "ok" }] });
    mocks.connectImplementations.push(async () => {
      const client = mocks.clients.at(-1);
      client.listTools.mockResolvedValue({ tools: [{ name: "search", inputSchema: { type: "object" } }] });
      client.callTool = callTool;
    });
    try {
      const result = await attempt();
      if (path === "proxy") {
        expect(result).toMatchObject({ content: [{ type: "text", text: "ok" }] });
        expect(callTool).toHaveBeenCalledTimes(1);
      } else expect(result).toBe(true);
      expect(manager.getConnection("demo")?.status).toBe("connected");
    } finally {
      await manager.close("demo");
    }
  });

  it.each(["logout", "registration replacement"])("does not publish a reconnect superseded by %s during task attachment", async (reason) => {
    const { McpServerManager } = await import("../server-manager.ts");
    const manager = new McpServerManager();
    const oauthDef = { ...def, auth: "oauth" as const };
    const stale = await manager.connect("attachment-race", oauthDef);
    const attachmentStarted = deferred();
    const finishAttachment = deferred();
    mocks.taskAttachImplementations.push(async () => {
      attachmentStarted.resolve();
      await finishAttachment.promise;
      return undefined;
    });

    const reconnecting = manager.reconnect("attachment-race", oauthDef, stale);
    await attachmentStarted.promise;
    const release = reason === "logout" ? beginOAuthRevocation("attachment-race")
      : beginOAuthRegistrationReplacement("attachment-race", {});
    release();
    const replacement = await manager.reconnect("attachment-race", oauthDef, stale);
    const delayedCandidate = mocks.clients[1];

    finishAttachment.resolve();
    await expect(reconnecting).rejects.toThrow("closed while reconnecting");

    expect(manager.getConnection("attachment-race")).toBe(replacement);
    expect(replacement.client).not.toBe(delayedCandidate);
    expect(delayedCandidate.close).toHaveBeenCalledTimes(1);
  });

  it("does not abort a pending successor when retiring a displaced OAuth route", async () => {
    const { McpServerManager } = await import("../server-manager.ts");
    const manager = new McpServerManager();
    const oauthDef = { ...def, auth: "oauth" as const };
    const name = "oauth-retirement-successor";
    const stale = await manager.connect(name, oauthDef);
    const attached = deferred();
    const finishAttach = deferred();
    mocks.taskAttachImplementations.push(async () => {
      attached.resolve();
      await finishAttach.promise;
    });
    const reconnecting = manager.reconnect(name, oauthDef, stale);
    await attached.promise;
    const retiring = manager.retireOAuthRoute(name, stale);
    finishAttach.resolve();
    const fresh = await reconnecting;
    await retiring;
    expect(manager.getConnection(name)).toBe(fresh);
    expect(mocks.clients[0].close).toHaveBeenCalledTimes(1);
    expect(mocks.clients[1].close).not.toHaveBeenCalled();
  });

  it("retires a canceled OAuth route without replaying a tool whose session failure arrives late", async () => {
    const { McpServerManager } = await import("../server-manager.ts");
    const manager = new McpServerManager();
    const oauthDef = { ...def, auth: "oauth" as const };
    const name = "rollback-attachment";
    const route = await manager.connect(name, oauthDef);
    Object.assign(route.transport, { sessionId: "old-session" });
    const toolResponse = deferred<string>();
    const tool = vi.fn().mockImplementationOnce(() => toolResponse.promise).mockResolvedValue("ok");
    const deps = { manager, config: { mcpServers: { [name]: oauthDef } } };
    const call = withSessionRecovery(deps, name, tool);
    expect(tool).toHaveBeenCalledTimes(1);

    const attached = deferred();
    const finishAttach = deferred();
    mocks.taskAttachImplementations.push(async () => {
      attached.resolve();
      await finishAttach.promise;
    });
    const pending = manager.reconnect(name, oauthDef, route);
    const rejected = expect(pending).rejects.toThrow("OAuth registration retry superseded this sign-in");
    await attached.promise;
    beginOAuthRegistrationReplacement(name, {})();
    suppressAutomaticRouteRecovery(route);
    const retiring = manager.retireOAuthRoute(name, route);
    expect(manager.getConnection(name)).toBe(route);

    const expired = new SdkHttpError(SdkErrorCode.ClientHttpNotImplemented, "Session not found", { status: 404 });
    toolResponse.reject(expired);
    try {
      await expect(call).rejects.toBe(expired);
      expect(tool).toHaveBeenCalledTimes(1);
      expect(mocks.clients).toHaveLength(2);
      expect(mocks.clients[0].close).not.toHaveBeenCalled();
    } finally {
      finishAttach.resolve();
      await rejected;
      await retiring;
    }
    expect(mocks.clients[1].close).toHaveBeenCalledTimes(1);
    expect(manager.getConnection(name)).toBeUndefined();
    expect(mocks.clients).toHaveLength(2);
    expect((await manager.connect(name, oauthDef)).status).toBe("connected");
    await expect(withSessionRecovery(deps, name, tool)).resolves.toBe("ok");
    expect(tool).toHaveBeenCalledTimes(2);
    expect(mocks.clients).toHaveLength(3);
  });

  it.each([
    { command: "fake-server", caFile: "/tmp/ca.pem" },
    { socket: "/tmp/mcp.sock", caFile: "/tmp/ca.pem" },
  ])("rejects caFile on a non-HTTP reconnect before replacement startup (%j)", async invalidDefinition => {
    const { McpServerManager } = await import("../server-manager.ts");
    const manager = new McpServerManager();
    const stale = await manager.connect("invalid-ca-reconnect", def);
    const clientsBeforeReconnect = mocks.clients.length;

    await expect(manager.reconnect("invalid-ca-reconnect", invalidDefinition, stale))
      .rejects.toThrow("caFile is only supported for HTTPS HTTP servers");

    expect(mocks.clients).toHaveLength(clientsBeforeReconnect);
    expect(manager.getConnection("invalid-ca-reconnect")).toBe(stale);
    expect(stale.status).toBe("connected");
  });

  it("identity guard: never tears down a connection it did not prove stale", async () => {
    const { McpServerManager } = await import("../server-manager.ts");
    const manager = new McpServerManager();

    const stale = await manager.connect("remote", def);
    await manager.close("remote");
    const fresh = await manager.connect("remote", def);

    mocks.clients.length = 0;
    mocks.httpTransports.length = 0;

    // A caller that captured `stale` before the close/reconnect cycle above
    // (e.g. a concurrent tool call that lost the race) asks to reconnect
    // from that now-superseded connection.
    const result = await manager.reconnect("remote", def, stale);

    expect(result).toBe(fresh);
    expect(fresh.client.close).not.toHaveBeenCalled();
    expect(mocks.clients.length).toBe(0); // no new connection attempted
    expect(manager.getConnection("remote")).toBe(fresh);
  });

  it("retires each remote connection once without letting stale or failing publications escape", async () => {
    const { McpServerManager } = await import("../server-manager.ts");
    const manager = new McpServerManager();
    const changes: Array<[string, string]> = [];
    manager.setMetadataListChangedListener((name, reason) => changes.push([name, reason]));

    const stale = await manager.connect("remote", def);
    const staleOnClose = stale.client.onclose!;
    await manager.close("remote");
    const fresh = await manager.connect("remote", def);

    staleOnClose();
    expect(fresh.status).toBe("connected");
    expect(changes).toEqual([]);

    fresh.client.onclose!();
    fresh.client.onclose!();
    expect(fresh.status).toBe("closed");
    expect(changes).toEqual([["remote", "remote-close"]]);

  });

  it("rejects a candidate that closes during discovery before map installation", async () => {
    const { McpServerManager } = await import("../server-manager.ts");
    const manager = new McpServerManager();
    const changes: Array<[string, string]> = [];
    manager.setMetadataListChangedListener((name, reason) => changes.push([name, reason]));
    let finishDiscovery!: () => void;
    const discovery = new Promise<void>((resolve) => { finishDiscovery = resolve; });

    const connecting = manager.connect("candidate", def);
    const client = mocks.clients.at(-1)!;
    client.listTools.mockImplementation(async () => {
      await discovery;
      return { tools: [{ name: "stale" }] };
    });
    await vi.waitFor(() => expect(client.listTools).toHaveBeenCalled());

    client.onclose!();
    finishDiscovery();

    await expect(connecting).rejects.toThrow("closed during metadata discovery");
    expect(manager.getConnection("candidate")).toBeUndefined();
    expect(changes).toEqual([]);
  });

  it("keeps a shared reconnect alive when one caller aborts waiting", async () => {
    const { McpServerManager } = await import("../server-manager.ts");
    const manager = new McpServerManager();

    const stale = await manager.connect("remote", def);
    const staleClose = vi.spyOn(stale.client, "close");
    const reason = new Error("stop waiting");
    const controller = new AbortController();

    const first = manager.reconnect("remote", def, stale, controller.signal);
    controller.abort(reason);
    await expect(first).rejects.toBe(reason);

    const second = manager.reconnect("remote", def, stale);
    await expect(second).rejects.toBe(reason);
    expect(manager.getConnection("remote")).toBe(stale);
    expect(staleClose).not.toHaveBeenCalled();

    const fresh = await manager.reconnect("remote", def, stale);
    expect(fresh).not.toBe(stale);
    expect(manager.getConnection("remote")).toBe(fresh);
  });

  it("keeps the old route live until a replacement is ready, then publishes before cleanup", async () => {
    const { McpServerManager } = await import("../server-manager.ts");
    const manager = new McpServerManager();

    const stale = await manager.connect("remote", def);
    const staleClose = vi.spyOn(stale.client, "close");
    const candidateStart = deferred();
    mocks.connectImplementations.push(() => candidateStart.promise);

    const reconnecting = manager.reconnect("remote", def, stale);
    await Promise.resolve();

    expect(manager.getConnection("remote")).toBe(stale);
    expect(staleClose).not.toHaveBeenCalled();

    candidateStart.resolve();
    const fresh = await reconnecting;

    expect(manager.getConnection("remote")).toBe(fresh);
    expect(fresh).not.toBe(stale);
    expect(staleClose).toHaveBeenCalledTimes(1);
  });

  it("aborts and awaits replacement startup during shutdown", async () => {
    const { McpServerManager } = await import("../server-manager.ts");
    const manager = new McpServerManager();

    const stale = await manager.connect("remote", def);
    const candidateStart = deferred();
    mocks.connectImplementations.push(() => candidateStart.promise);

    const reconnecting = manager.reconnect("remote", def, stale);
    await vi.waitFor(() => expect(mocks.clients).toHaveLength(2));
    let reconnectSettled = false;
    void reconnecting.then(
      () => { reconnectSettled = true; },
      () => { reconnectSettled = true; },
    );

    await manager.closeAll();
    await Promise.resolve();
    const settledBeforeCandidateRelease = reconnectSettled;

    // Release the deliberately non-cooperative mock so the RED implementation
    // cannot leave work behind after the assertion is recorded.
    candidateStart.resolve();
    await expect(reconnecting).rejects.toThrow("closed while reconnecting");

    expect(settledBeforeCandidateRelease).toBe(true);
    expect(mocks.httpTransports[1].close).toHaveBeenCalledTimes(1);
    expect(manager.getConnection("remote")).toBeUndefined();
  });

  it("does not return a published replacement disposed by a concurrent close", async () => {
    const { McpServerManager } = await import("../server-manager.ts");
    const manager = new McpServerManager();

    const stale = await manager.connect("remote", def);
    const staleCleanup = deferred();
    stale.client.close.mockImplementation(() => staleCleanup.promise);

    const reconnecting = manager.reconnect("remote", def, stale);
    await vi.waitFor(() => expect(stale.client.close).toHaveBeenCalledTimes(1));
    const fresh = manager.getConnection("remote")!;
    expect(fresh).not.toBe(stale);

    const reconnectResult = expect(reconnecting).rejects.toThrow("closed while reconnecting");
    const closing = manager.close("remote");
    staleCleanup.resolve();

    await closing;
    await reconnectResult;
    expect(fresh.client.close).toHaveBeenCalledTimes(1);
    expect(manager.getConnection("remote")).toBeUndefined();
  });

  it("keeps a published replacement successful while reporting stale cleanup failure", async () => {
    const { McpServerManager } = await import("../server-manager.ts");
    const manager = new McpServerManager();
    const debug = vi.spyOn(logger, "debug").mockImplementation(() => undefined);

    const stale = await manager.connect("remote", def);
    const cleanupFailure = new Error("stale cleanup failed");
    stale.client.close.mockRejectedValueOnce(cleanupFailure);

    const fresh = await manager.reconnect("remote", def, stale);

    expect(manager.getConnection("remote")).toBe(fresh);
    expect(fresh.status).toBe("connected");
    expect(debug).toHaveBeenCalledWith(expect.stringContaining("stale cleanup failed"));
    debug.mockRestore();
  });

  it("retains the old route when replacement startup fails", async () => {
    const { McpServerManager } = await import("../server-manager.ts");
    const manager = new McpServerManager();

    const stale = await manager.connect("remote", def);
    const staleClose = vi.spyOn(stale.client, "close");
    const failure = new Error("replacement failed");
    mocks.connectImplementations.push(() => Promise.reject(failure));

    await expect(manager.reconnect("remote", def, stale)).rejects.toThrow("replacement failed");

    expect(manager.getConnection("remote")).toBe(stale);
    expect(stale.status).toBe("connected");
    expect(staleClose).not.toHaveBeenCalled();
  });

  it("does not close a different configured server while swapping one route", async () => {
    const { McpServerManager } = await import("../server-manager.ts");
    const manager = new McpServerManager();

    const stale = await manager.connect("repo", def);
    const other = await manager.connect("nais", { url: "https://nais.example.test/mcp" });
    const otherClose = vi.spyOn(other.client, "close");

    const fresh = await manager.reconnect("repo", def, stale);

    expect(manager.getConnection("repo")).toBe(fresh);
    expect(manager.getConnection("nais")).toBe(other);
    expect(otherClose).not.toHaveBeenCalled();
  });

  it("carries in-flight work from the stale connection to the fresh connection", async () => {
    const { McpServerManager } = await import("../server-manager.ts");
    const manager = new McpServerManager();

    const stale = await manager.connect("remote", def);
    stale.inFlight = 2;

    const fresh = await manager.reconnect("remote", def, stale);

    expect(fresh).not.toBe(stale);
    expect(fresh.inFlight).toBe(2);
    expect(manager.getConnection("remote")).toBe(fresh);
  });

  it("hands work over before disposing a replaced connection, and never on an explicit close", async () => {
    const { McpServerManager } = await import("../server-manager.ts");
    const manager = new McpServerManager();
    const stale = await manager.connect("remote", def);
    const staleClose = vi.spyOn(stale.client, "close");
    const called = deferred();
    const handedOver = deferred();
    const listener = vi.fn(async () => {
      called.resolve();
      await handedOver.promise;
    });
    manager.setConnectionReplacedListener(listener);

    const reconnecting = manager.reconnect("remote", def, stale);
    await called.promise;
    const fresh = manager.getConnection("remote");
    expect(fresh).not.toBe(stale);
    expect(listener).toHaveBeenCalledWith("remote", fresh);
    expect(staleClose).not.toHaveBeenCalled();

    handedOver.resolve();
    expect(await reconnecting).toBe(fresh);
    expect(staleClose).toHaveBeenCalledTimes(1);

    await manager.close("remote");
    expect(listener).toHaveBeenCalledTimes(1);
  });

  it("identity guard: a stale connection's late onclose does not clobber the fresh connection's status", async () => {
    const { McpServerManager } = await import("../server-manager.ts");
    const manager = new McpServerManager();

    const stale = await manager.connect("remote", def);
    const staleClient = mocks.clients[0];

    mocks.clients.length = 0;
    mocks.httpTransports.length = 0;

    const fresh = await manager.reconnect("remote", def, stale);
    const freshClient = mocks.clients[0];

    expect(fresh).not.toBe(stale);
    expect(manager.getConnection("remote")).toBe(fresh);

    // Late close event from the old (already-replaced) client/transport.
    staleClient.onclose?.();
    expect(fresh.status).toBe("connected");
    expect(manager.getConnection("remote")).toBe(fresh);

    // A close on the current connection's own client still works normally.
    freshClient.onclose?.();
    expect(fresh.status).toBe("closed");
  });
});

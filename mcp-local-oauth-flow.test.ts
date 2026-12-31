import assert from "node:assert"
import { createHash } from "node:crypto"
import { spawn } from "node:child_process"
import { once } from "node:events"
import { mkdtemp, rm } from "node:fs/promises"
import { createServer } from "node:http"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { after, before, describe, it } from "node:test"

import {
  authenticate,
  completeAuth,
  completeAuthFromInput,
  createOAuthRuntime,
  getValidToken,
  hasPendingAuth,
  initializeOAuth,
  shutdownOAuth,
  startAuth,
} from "./mcp-auth-flow.ts"
import {
  clearAllCredentials,
  getAuthForUrl,
  getTestAuthSecretStoreEntries,
  invalidateAuthEntryCache,
  resetTestAuthSecretStore,
  updateClientInfo,
  updateTokens,
} from "./mcp-auth.ts"
import { waitForCallback } from "./mcp-callback-server.ts"
import { McpOAuthProvider } from "./mcp-oauth-provider.ts"

describe("local OAuth authorization-code flow", () => {
  const serverName = "local-oauth-integration"
  let origin = ""
  let serverUrl = ""
  let authorizationRequest: URL | undefined
  let tokenRequest: URLSearchParams | undefined
  const registrationRedirectUris: string[][] = []
  const refreshTokenRequests: URLSearchParams[] = []
  const authorizationCodeRequests: URLSearchParams[] = []
  const mcpMethods: string[] = []
  let holdTokenResponse: ((params: URLSearchParams) => Promise<void>) | undefined
  let afterTokenResponse: ((params: URLSearchParams) => void) | undefined
  let duringRegistration: (() => Promise<void>) | undefined
  let duringDiscovery: (() => Promise<void>) | undefined
  let registrationSecret: string | undefined
  let supportsCimd = false
  const authServer = createServer(async (request, response) => {
    const requestUrl = new URL(request.url ?? "/", origin || "http://127.0.0.1")

    if (request.method === "POST" && requestUrl.pathname === "/mcp") {
      let body = ""
      for await (const chunk of request) body += chunk
      mcpMethods.push((JSON.parse(body) as { method: string }).method)
      response.writeHead(401, {
        "WWW-Authenticate": `Bearer resource_metadata="${origin}/.well-known/oauth-protected-resource"`,
      })
      response.end()
      return
    }

    if (request.method === "GET" && requestUrl.pathname === "/.well-known/oauth-protected-resource") {
      await duringDiscovery?.()
      response.writeHead(200, { "Content-Type": "application/json" })
      response.end(JSON.stringify({
        resource: serverUrl,
        authorization_servers: [origin],
        scopes_supported: ["mcp:read"],
      }))
      return
    }

    if (request.method === "GET" && [
      "/.well-known/oauth-authorization-server",
      "/.well-known/openid-configuration",
    ].includes(requestUrl.pathname)) {
      response.writeHead(200, { "Content-Type": "application/json" })
      response.end(JSON.stringify({
        issuer: origin,
        authorization_endpoint: `${origin}/authorize`,
        token_endpoint: `${origin}/token`,
        registration_endpoint: `${origin}/register`,
        response_types_supported: ["code"],
        code_challenge_methods_supported: ["S256"],
        token_endpoint_auth_methods_supported: ["none"],
        authorization_response_iss_parameter_supported: true,
        client_id_metadata_document_supported: supportsCimd,
      }))
      return
    }

    if (request.method === "POST" && requestUrl.pathname === "/register") {
      let body = ""
      for await (const chunk of request) body += chunk
      const metadata = JSON.parse(body) as { redirect_uris?: string[] }
      const redirectUris = metadata.redirect_uris ?? []
      registrationRedirectUris.push(redirectUris)
      await duringRegistration?.()
      response.writeHead(201, { "Content-Type": "application/json" })
      response.end(JSON.stringify({
        client_id: "new-dynamic-client",
        ...(registrationSecret ? { client_secret: registrationSecret } : {}),
        redirect_uris: redirectUris,
      }))
      return
    }

    if (request.method === "GET" && requestUrl.pathname === "/authorize") {
      const redirectUri = requestUrl.searchParams.get("redirect_uri") ?? ""
      if (requestUrl.searchParams.get("client_id") !== "new-dynamic-client"
        || !registrationRedirectUris.some(uris => uris.includes(redirectUri))) {
        response.writeHead(400, { "Content-Type": "application/json" })
        response.end(JSON.stringify({ error: "invalid_client", error_description: "unknown client_id" }))
        return
      }
      const callback = new URL(redirectUri)
      callback.searchParams.set("code", "consented-code")
      callback.searchParams.set("state", requestUrl.searchParams.get("state")!)
      callback.searchParams.set("iss", origin)
      response.writeHead(302, { Location: callback.href })
      response.end()
      return
    }

    if (request.method === "POST" && requestUrl.pathname === "/token") {
      let body = ""
      for await (const chunk of request) body += chunk
      const params = new URLSearchParams(body)
      tokenRequest = params
      await holdTokenResponse?.(params)
      if (params.get("grant_type") === "refresh_token"
        && params.get("refresh_token") === "revoked-refresh") {
        refreshTokenRequests.push(params)
        response.writeHead(400, { "Content-Type": "application/json" })
        response.end(JSON.stringify({ error: "invalid_grant" }))
        return
      }
      if (params.get("grant_type") === "authorization_code") {
        authorizationCodeRequests.push(params)
        const rejected = params.get("code")
        if (rejected === "invalid_grant" || rejected === "invalid_client") {
          response.writeHead(400, { "Content-Type": "application/json" })
          response.end(JSON.stringify({ error: rejected }))
          return
        }
      }
      response.writeHead(200, { "Content-Type": "application/json" })
      response.end(JSON.stringify({
        access_token: params.get("refresh_token") === "held-refresh" || ["old-code", "retired-replacement-code"].includes(params.get("code") ?? "")
          ? "displaced-token" : "example-access-token",
        refresh_token: "example-refresh-token",
        token_type: "Bearer",
        expires_in: 900,
        scope: "mcp:read",
      }))
      afterTokenResponse?.(params)
      return
    }

    response.writeHead(404)
    response.end()
  })

  before(async () => {
    process.env.PI_MCP_ADAPTER_TEST_AUTH_STORE = "memory"
    process.env.PI_MCP_ADAPTER_DISABLE_AUTH_CACHE = "1"
    resetTestAuthSecretStore()
    await new Promise<void>((resolve, reject) => {
      authServer.once("error", reject)
      authServer.listen(0, "127.0.0.1", resolve)
    })
    const address = authServer.address()
    if (!address || typeof address === "string") throw new Error("OAuth test server did not bind a TCP port")
    origin = `http://127.0.0.1:${address.port}`
    serverUrl = `${origin}/mcp`
    await initializeOAuth()
  })

  after(async () => {
    await shutdownOAuth()
    clearAllCredentials(serverName)
    resetTestAuthSecretStore()
    await new Promise<void>(resolve => authServer.close(() => resolve()))
  })

  it("authorizes with S256 PKCE, handles a dynamic loopback callback, and stores tokens securely", async () => {
    const { authorizationUrl } = await startAuth(serverName, serverUrl, {
      url: serverUrl,
      auth: "oauth",
      oauth: {
        clientId: "pi-dev-client",
        scope: "mcp:read",
        redirectUri: "http://127.0.0.1:{port}/callback",
      },
    })
    authorizationRequest = new URL(authorizationUrl)

    assert.strictEqual(authorizationRequest.pathname, "/authorize")
    assert.strictEqual(authorizationRequest.searchParams.get("client_id"), "pi-dev-client")
    assert.strictEqual(authorizationRequest.searchParams.get("code_challenge_method"), "S256")
    assert.strictEqual(authorizationRequest.searchParams.get("resource"), serverUrl)
    assert.strictEqual(authorizationRequest.searchParams.get("scope"), "mcp:read")

    const state = authorizationRequest.searchParams.get("state")
    const redirectUri = authorizationRequest.searchParams.get("redirect_uri")
    const codeChallenge = authorizationRequest.searchParams.get("code_challenge")
    assert.ok(state)
    assert.match(redirectUri ?? "", /^http:\/\/127\.0\.0\.1:\d+\/callback$/)
    assert.ok(codeChallenge)

    const callbackResultPromise = waitForCallback(state)
    const callbackUrl = new URL(redirectUri!)
    callbackUrl.searchParams.set("code", "example-authorization-code")
    callbackUrl.searchParams.set("state", state)
    callbackUrl.searchParams.set("iss", origin)
    const callbackResponse = await fetch(callbackUrl)
    assert.strictEqual(callbackResponse.status, 200)

    const callbackResult = await callbackResultPromise
    assert.deepStrictEqual(callbackResult, {
      code: "example-authorization-code",
      iss: origin,
    })
    assert.strictEqual(await completeAuth(serverName, callbackResult), "authenticated")

    assert.strictEqual(tokenRequest?.get("grant_type"), "authorization_code")
    assert.strictEqual(tokenRequest?.get("code"), "example-authorization-code")
    assert.strictEqual(tokenRequest?.get("client_id"), "pi-dev-client")
    assert.strictEqual(tokenRequest?.get("redirect_uri"), redirectUri)
    assert.strictEqual(tokenRequest?.get("resource"), serverUrl)
    const codeVerifier = tokenRequest?.get("code_verifier")
    assert.ok(codeVerifier)
    assert.strictEqual(
      createHash("sha256").update(codeVerifier).digest("base64url"),
      codeChallenge,
    )

    const stored = await getAuthForUrl(serverName, serverUrl)
    assert.strictEqual(stored?.tokens?.accessToken, "example-access-token")
    assert.strictEqual(stored?.tokens?.refreshToken, "example-refresh-token")
    assert.strictEqual(stored?.tokens?.scope, "mcp:read")
    assert.strictEqual(stored?.clientInfo?.clientId, "pi-dev-client")
    assert.strictEqual(stored?.codeVerifier, undefined)
    assert.strictEqual(stored?.oauthState, undefined)

    const secureStorePayload = getTestAuthSecretStoreEntries().map(([, value]) => value).join("")
    assert.ok(secureStorePayload.includes("example-access-token"))
    assert.ok(secureStorePayload.includes("example-refresh-token"))
    assert.ok(!secureStorePayload.includes(codeVerifier))
    assert.ok(!secureStorePayload.includes(state))
  })

  it("opens the authorization URL and completes from the watched loopback callback", async () => {
    const watchedServerName = `${serverName}-watched`
    let openedAuthorizationUrl: string | undefined

    try {
      const status = await authenticate(watchedServerName, serverUrl, {
        url: serverUrl,
        auth: "oauth",
        oauth: { redirectUri: "http://127.0.0.1:{port}/callback", scope: "mcp:read" },
      }, {
        openAuthorizationUrl: async (authorizationUrl) => {
          openedAuthorizationUrl = authorizationUrl
          const authorizationRequest = new URL(authorizationUrl)
          const callbackUrl = new URL(authorizationRequest.searchParams.get("redirect_uri")!)
          callbackUrl.searchParams.set("code", "watched-authorization-code")
          callbackUrl.searchParams.set("state", authorizationRequest.searchParams.get("state")!)
          callbackUrl.searchParams.set("iss", origin)
          const response = await fetch(callbackUrl)
          assert.strictEqual(response.status, 200)
        },
      })

      assert.strictEqual(status, "authenticated")
      assert.ok(openedAuthorizationUrl)
      assert.strictEqual(tokenRequest?.get("code"), "watched-authorization-code")
    } finally {
      clearAllCredentials(watchedServerName)
    }
  })

  describe("browser-only unknown client recovery", () => {
    const redirectUri = "https://callback.example.test/mcp"
    const definition = { url: "", auth: "oauth" as const, oauth: { redirectUri } }

    async function seedLostClient(name: string) {
      await updateClientInfo(name, { clientId: "lost-registration", issuer: origin, redirectUris: [redirectUri] }, serverUrl)
      await updateTokens(name, { accessToken: "previous-bearer", refreshToken: "revoked-refresh", issuer: origin }, serverUrl)
    }

    for (const clientMetadataUrl of [undefined, "https://client.example.test/oauth.json"]) it(`reaches consent through fresh DCR (configured CIMD: ${Boolean(clientMetadataUrl)})`, async () => {
      const name = `${serverName}-lost-${Boolean(clientMetadataUrl)}`
      const unrelated = `${name}-other`
      // Older persisted pairs may lack the issuer until first use.
      await updateClientInfo(name, { clientId: "lost-registration", redirectUris: [redirectUri] }, serverUrl)
      await updateTokens(name, { accessToken: "previous-bearer", refreshToken: "revoked-refresh" }, serverUrl)
      await seedLostClient(unrelated)
      const before = await getAuthForUrl(unrelated, serverUrl)
      const registrationCount = registrationRedirectUris.length
      const codeCount = authorizationCodeRequests.length
      const discoveryCount = mcpMethods.length
      const transport = new McpOAuthProvider(name, `${serverUrl}?old=1`, { redirectUri }, { onRedirect: () => {} })
      const attempts: URL[] = []

      const fallbackDefinition = { ...definition, url: serverUrl, oauth: { redirectUri, ...(clientMetadataUrl ? { clientMetadataUrl } : {}) } }
      assert.strictEqual(await authenticate(name, serverUrl, fallbackDefinition, {
        onAuthorizationUrl: () => {},
        onAuthorizationInput: async (url, _signal, canRetryRegistration) => {
          const attempt = new URL(url)
          attempts.push(attempt)
          const response = await fetch(url, { redirect: "manual" })
          if (attempts.length === 1) {
            assert.strictEqual(canRetryRegistration, true)
            assert.strictEqual(attempt.searchParams.get("client_id"), "lost-registration")
            assert.strictEqual(response.status, 400)
            assert.deepStrictEqual(await response.json(), { error: "invalid_client", error_description: "unknown client_id" })
            assert.strictEqual(response.headers.get("location"), null)
            return "retry"
          }
          assert.strictEqual(canRetryRegistration, undefined)
          await assert.rejects(authenticate(name, serverUrl, { ...definition, url: serverUrl }), /Interactive OAuth is in progress/)
          await assert.rejects(transport.saveClientInformation({ client_id: "late-transport-registration" }), /superseded/)
          assert.strictEqual((await getAuthForUrl(name, serverUrl))?.tokens?.accessToken, "previous-bearer")
          assert.strictEqual((await getAuthForUrl(name, serverUrl))?.clientInfo?.clientId, "lost-registration")
          assert.strictEqual(response.status, 302)
          return response.headers.get("location")!
        },
      }), "authenticated")

      assert.strictEqual(attempts.length, 2)
      assert.notStrictEqual(attempts[0]!.searchParams.get("state"), attempts[1]!.searchParams.get("state"))
      assert.notStrictEqual(attempts[0]!.searchParams.get("code_challenge"), attempts[1]!.searchParams.get("code_challenge"))
      assert.strictEqual(registrationRedirectUris.length, registrationCount + 1)
      assert.deepStrictEqual(mcpMethods.slice(discoveryCount), ["initialize", "initialize"])
      await assert.rejects(transport.saveClientInformation({ client_id: "late-transport-registration" }), /superseded/)
      assert.strictEqual(authorizationCodeRequests.length, codeCount + 1)
      assert.strictEqual(tokenRequest?.get("client_id"), "new-dynamic-client")
      assert.strictEqual(tokenRequest?.get("code"), "consented-code")
      assert.strictEqual(attempts[1]!.searchParams.get("code_challenge_method"), "S256")
      assert.strictEqual(createHash("sha256").update(tokenRequest!.get("code_verifier")!).digest("base64url"),
        attempts[1]!.searchParams.get("code_challenge"))
      assert.strictEqual((await getAuthForUrl(name, serverUrl))?.clientInfo?.clientId, "new-dynamic-client")
      assert.strictEqual((await getAuthForUrl(name, serverUrl))?.tokens?.accessToken, "example-access-token")
      assert.deepStrictEqual(await getAuthForUrl(unrelated, serverUrl), before)
    })

    for (const [label, answer, expected] of [
      ["repeated retry", () => "retry", /Paste the full OAuth callback URL/],
      ["unrelated error", (state: string) => `${redirectUri}?error=access_denied&state=${state}`, /access_denied/],
      ["unsafe redirect", (state: string) => `https://other.example.test/mcp?code=x&state=${state}`, /does not match/],
      ["invalid state", () => `${redirectUri}?code=x&state=stale`, /state mismatch/],
    ] as const) {
      it(`rejects ${label} without replacing credentials or exchanging a code`, async () => {
        const name = `${serverName}-${label}`
        await seedLostClient(name)
        const registrations = registrationRedirectUris.length
        const exchanges = authorizationCodeRequests.length
        let attempts = 0
        await assert.rejects(authenticate(name, serverUrl, { ...definition, url: serverUrl }, {
          onAuthorizationUrl: () => {},
          onAuthorizationInput: async (url, _signal, canRetryRegistration) => {
            attempts++
            assert.strictEqual(canRetryRegistration, attempts === 1 ? true : undefined)
            return answer(new URL(url).searchParams.get("state")!)
          },
        }), expected)
        assert.strictEqual(attempts, label === "repeated retry" ? 2 : 1)
        assert.strictEqual(registrationRedirectUris.length, registrations + attempts - 1)
        assert.strictEqual(authorizationCodeRequests.length, exchanges)
        assert.strictEqual((await getAuthForUrl(name, serverUrl))?.clientInfo?.clientId, "lost-registration")
        assert.strictEqual((await getAuthForUrl(name, serverUrl))?.tokens?.accessToken, "previous-bearer")
      })
    }

    for (const rejection of ["invalid_grant", "invalid_client"]) {
      it(`does not replay a code rejected with ${rejection} on retry`, async () => {
        const name = `${serverName}-${rejection}-code`
        await seedLostClient(name)
        const registrations = registrationRedirectUris.length
        const exchanges = authorizationCodeRequests.length
        await assert.rejects(authenticate(name, serverUrl, { ...definition, url: serverUrl }, {
          onAuthorizationUrl: () => {},
          onAuthorizationInput: async (url, _signal, canRetryRegistration) => {
            if (canRetryRegistration) return "retry"
            const callback = new URL(redirectUri)
            callback.searchParams.set("state", new URL(url).searchParams.get("state")!)
            callback.searchParams.set("code", rejection)
            callback.searchParams.set("iss", origin)
            return callback.href
          },
        }), /OAuth rejected the new registration or code/)
        assert.strictEqual(registrationRedirectUris.length, registrations + 1)
        assert.strictEqual(authorizationCodeRequests.length, exchanges + 1)
        assert.strictEqual((await getAuthForUrl(name, serverUrl))?.clientInfo?.clientId, "lost-registration")
        assert.strictEqual((await getAuthForUrl(name, serverUrl))?.tokens?.accessToken, "previous-bearer")
      })
    }

    async function allocateLoopbackUri(): Promise<string> {
      const callbackPort = createServer()
      await new Promise<void>(resolve => callbackPort.listen(0, "127.0.0.1", resolve))
      const address = callbackPort.address()
      assert.ok(address && typeof address !== "string")
      await new Promise<void>((resolve, reject) => callbackPort.close(error => error ? reject(error) : resolve()))
      return `http://127.0.0.1:${address.port}/callback`
    }

    it("takes over a background loopback wait and rejects the first tab after retry", async () => {
      const loopbackUri = await allocateLoopbackUri()
      const name = `${serverName}-loopback`
      const localDefinition = { ...definition, url: serverUrl, oauth: { redirectUri: loopbackUri } }
      await seedLostClient(name)
      await updateClientInfo(name, { clientId: "lost-registration", issuer: origin, redirectUris: [loopbackUri] }, serverUrl)
      const runtime = createOAuthRuntime()
      const staleStarted = Promise.withResolvers<void>()
      const releaseStale = Promise.withResolvers<void>()
      duringRegistration = async () => {
        duringRegistration = undefined
        staleStarted.resolve()
        await releaseStale.promise
      }
      const olderRuntime = createOAuthRuntime()
      const staleStart = startAuth(name, `${serverUrl}?previous=1`, localDefinition, {
        runtime: olderRuntime, authStorageOptions: { baseDir: "/unused-fixture-store-alias" },
      }).catch(error => error)
      await staleStarted.promise
      const waiting = Promise.withResolvers<string>()
      const background = authenticate(name, serverUrl, localDefinition, {
        runtime, onAuthorizationUrl: () => {}, openAuthorizationUrl: async url => {
          waiting.resolve(url)
          await new Promise(() => {}) // Browser handoff has not returned when Pi takes over.
        },
      }).catch(error => error)
      const oldLink = await waiting.promise
      assert.strictEqual((await fetch(oldLink, { redirect: "manual" })).status, 400)
      const exchanges = authorizationCodeRequests.length
      let firstState: string | null = null
      let replacementCallback: string | undefined
      let proxyStart: Promise<unknown> | undefined
      let proxyComplete: Promise<unknown> | undefined
      duringRegistration = async () => {
        duringRegistration = undefined
        proxyStart = startAuth(name, `${serverUrl}?changed=1`, localDefinition, { runtime }).catch(error => error)
        await proxyStart
      }
      holdTokenResponse = async params => {
        if (params.get("code") !== "consented-code" || !replacementCallback) return
        holdTokenResponse = undefined
        proxyComplete = completeAuthFromInput(name, replacementCallback, { runtime }).catch(error => error)
        await proxyComplete
      }
      try {
        assert.strictEqual(await authenticate(name, serverUrl, localDefinition, {
        runtime,
        onAuthorizationUrl: () => {},
        openAuthorizationUrl: async url => {
          const response = await fetch(url, { redirect: "manual" })
          if (response.status === 400) return
          assert.strictEqual(response.status, 302)
          assert.ok(firstState)
          for (const state of [new URL(oldLink).searchParams.get("state")!, firstState]) {
            const oldTab = new URL(loopbackUri)
            oldTab.searchParams.set("state", state)
            oldTab.searchParams.set("code", "first-tab-code")
            assert.strictEqual((await fetch(oldTab)).status, 400)
          }
          await assert.rejects(completeAuthFromInput(name, "first-tab-code", { runtime }), /retry in the Pi prompt/)
          await assert.rejects(completeAuthFromInput(name, response.headers.get("location")!, { runtime }), /retry in the Pi prompt/)
          assert.strictEqual(authorizationCodeRequests.length, exchanges)
          replacementCallback = response.headers.get("location")!
          assert.strictEqual((await fetch(replacementCallback)).status, 200)
        },
        onAuthorizationInput: async (url, signal, canRetryRegistration) => {
          if (canRetryRegistration) {
            firstState = new URL(url).searchParams.get("state")
            return "retry"
          }
          if (signal.aborted) return undefined
          return new Promise(resolve => signal.addEventListener("abort", () => resolve(undefined), { once: true }))
        },
        }), "authenticated")
      } finally {
        releaseStale.resolve()
        duringRegistration = undefined
        holdTokenResponse = undefined
      }
      assert.match(String(await staleStart), /OAuth registration retry superseded this sign-in/)
      assert.strictEqual(getAuthForUrl(name, serverUrl)?.tokens?.accessToken, "example-access-token")
      assert.match(String(await proxyStart), /registration retry is already in progress/)
      assert.match(String(await proxyComplete), /retry in the Pi prompt/)
      assert.strictEqual((await background).name, "AbortError")
      assert.strictEqual(authorizationCodeRequests.length, exchanges + 1)
      assert.strictEqual(tokenRequest?.get("code"), "consented-code")
    })

    it("does not retry once proxy completion claims the original exchange", async () => {
      const name = `${serverName}-claimed`
      const runtime = createOAuthRuntime()
      await seedLostClient(name)
      const started = Promise.withResolvers<void>()
      const release = Promise.withResolvers<void>()
      const registrations = registrationRedirectUris.length
      const exchanges = authorizationCodeRequests.length
      let proxy: Promise<unknown> | undefined
      holdTokenResponse = async params => {
        if (params.get("grant_type") === "authorization_code" && params.get("code") === "proxy-code") {
          started.resolve()
          await release.promise
        }
      }
      try {
        await assert.rejects(authenticate(name, serverUrl, { ...definition, url: serverUrl }, {
          runtime, onAuthorizationUrl: () => {},
          onAuthorizationInput: async (url, _signal, canRetryRegistration) => {
            assert.ok(canRetryRegistration)
            const state = new URL(url).searchParams.get("state")
            proxy = completeAuthFromInput(name, `${redirectUri}?code=proxy-code&state=${state}&iss=${encodeURIComponent(origin)}`, { runtime })
            await Promise.race([started.promise, proxy.then(() => { throw new Error("Proxy completed before the hold") })])
            return "retry"
          },
        }), /already completing/)
      } finally {
        release.resolve()
        holdTokenResponse = undefined
      }
      assert.strictEqual(await proxy, "authenticated")
      assert.strictEqual(registrationRedirectUris.length, registrations)
      assert.strictEqual(authorizationCodeRequests.length, exchanges + 1)
    })

    it("takes over a background watcher still discovering the OAuth server", async () => {
      const name = `${serverName}-early-takeover`
      const runtime = createOAuthRuntime()
      const loopbackUri = await allocateLoopbackUri()
      const config = { ...definition, url: serverUrl, oauth: { redirectUri: loopbackUri } }
      const discovered = Promise.withResolvers<void>()
      const release = Promise.withResolvers<void>()
      await seedLostClient(name)
      await updateClientInfo(name, { clientId: "lost-registration", issuer: origin, redirectUris: [loopbackUri] }, serverUrl)
      duringDiscovery = async () => {
        duringDiscovery = undefined
        discovered.resolve()
        await release.promise
      }
      const background = authenticate(name, serverUrl, config, { runtime }).catch(error => error)
      await discovered.promise
      const interactive = authenticate(name, serverUrl, config, {
        runtime, onAuthorizationUrl: () => {},
        onAuthorizationInput: async (url, _signal, canRetryRegistration) => {
          const result = await fetch(url, { redirect: "manual" })
          if (canRetryRegistration) {
            assert.strictEqual(result.status, 400)
            return "retry"
          }
          return result.headers.get("location")!
        },
      })
      release.resolve()
      assert.strictEqual(await interactive, "authenticated")
      assert.strictEqual((await background).name, "AbortError")
    })

    it("rejects a proxy-pasted callback for the wrong destination", async () => {
      const name = `${serverName}-proxy-unsafe`
      await seedLostClient(name)
      const { authorizationUrl } = await startAuth(name, serverUrl, { ...definition, url: serverUrl })
      const expectedState = new URL(authorizationUrl).searchParams.get("state")
      const exchanges = authorizationCodeRequests.length
      await assert.rejects(completeAuthFromInput(name, `https://elsewhere.example.test/mcp?code=x&state=${expectedState}`), /does not match/)
      await assert.rejects(completeAuthFromInput(name, `/mcp?code=x&state=${expectedState}`), /Paste the full/)
      assert.strictEqual(authorizationCodeRequests.length, exchanges)
      assert.strictEqual(await completeAuthFromInput(name, `?code=x&state=${expectedState}&iss=${encodeURIComponent(origin)}`), "authenticated")
    })

    it("preserves new consent when an old refresh returns after the same client ID gets a new secret", async () => {
      const name = `${serverName}-old-refresh`
      await updateClientInfo(name, {
        clientId: "new-dynamic-client", clientSecret: "old-fixture-secret", issuer: origin, redirectUris: [redirectUri],
      }, serverUrl)
      registrationSecret = "replacement-fixture-secret"
      await updateTokens(name, { accessToken: "previous-bearer", refreshToken: "held-refresh", expiresAt: 1, issuer: origin }, serverUrl)
      const refreshing = Promise.withResolvers<void>()
      const release = Promise.withResolvers<void>()
      holdTokenResponse = async params => {
        if (params.get("refresh_token") === "held-refresh") {
          refreshing.resolve()
          await release.promise
        }
      }
      const refresh = getValidToken(name, serverUrl, { definition })
      try {
        await refreshing.promise
        // Retain the old client but make the interactive leg reach /authorize instead of refreshing it.
        await updateTokens(name, { accessToken: "previous-bearer", issuer: origin }, serverUrl)
        assert.strictEqual(await authenticate(name, serverUrl, { ...definition, url: serverUrl }, {
          onAuthorizationUrl: () => {},
          onAuthorizationInput: async (url, _signal, canRetryRegistration) => {
            if (canRetryRegistration) return "retry"
            return (await fetch(url, { redirect: "manual" })).headers.get("location")!
          },
        }), "authenticated")
      } finally {
        release.resolve()
        await refresh
        holdTokenResponse = undefined
        registrationSecret = undefined
      }
      const saved = await getAuthForUrl(name, serverUrl)
      assert.strictEqual(saved?.clientInfo?.clientId, "new-dynamic-client")
      assert.strictEqual(saved?.clientInfo?.clientSecret, "replacement-fixture-secret")
      assert.strictEqual(saved?.tokens?.accessToken, "example-access-token")
    })

    for (const boundary of ["preparation", "dispatch"] as const) it(`rejects a stale refresh at ${boundary}`, async () => {
      const name = `${serverName}-selected-refresh-${boundary}`
      await updateClientInfo(name, { clientId: "new-dynamic-client", issuer: origin, redirectUris: [redirectUri] }, serverUrl)
      await updateTokens(name, { accessToken: "previous-bearer", refreshToken: "revoked-refresh", issuer: origin }, serverUrl)
      const provider = new McpOAuthProvider(name, serverUrl, { redirectUri }, { onRedirect: () => {} })
      const selected = await provider.tokens()
      assert.strictEqual(selected?.refresh_token, "revoked-refresh")
      const headers = new Headers()
      const body = new URLSearchParams({ grant_type: "refresh_token", refresh_token: selected.refresh_token })
      const tokenUrl = new URL(`${origin}/token`)
      const prepare = async () => provider.addClientAuthentication(headers, body, tokenUrl)
      if (boundary === "dispatch") await prepare()
      assert.strictEqual(await authenticate(name, serverUrl, { ...definition, url: serverUrl }, {
        onAuthorizationUrl: () => {},
        onAuthorizationInput: async (url, _signal, canRetryRegistration) => canRetryRegistration
          ? "retry" : (await fetch(url, { redirect: "manual" })).headers.get("location")!,
      }), "authenticated")
      await assert.rejects(async () => {
        if (boundary === "preparation") await prepare()
        else await provider.getAuthFetch()(tokenUrl, { method: "POST", headers, body })
      }, /OAuth registration retry superseded this sign-in/)
      assert.strictEqual(getAuthForUrl(name, serverUrl)?.tokens?.accessToken, "example-access-token")
    })

    it("does not let a stale pinned provider overwrite the replacement client with an issuer stub", async () => {
      const name = `${serverName}-stale-pinned`
      await seedLostClient(name)
      const pinned = new McpOAuthProvider(name, serverUrl, { clientId: "pinned-before-retry", redirectUri }, { onRedirect: () => {} })
      await pinned.saveDiscoveryState({ authorizationServerUrl: origin })
      assert.strictEqual(await authenticate(name, serverUrl, { ...definition, url: serverUrl }, {
        onAuthorizationUrl: () => {},
        onAuthorizationInput: async (url, _signal, canRetryRegistration) => canRetryRegistration
          ? "retry" : (await fetch(url, { redirect: "manual" })).headers.get("location")!,
      }), "authenticated")
      const saved = getAuthForUrl(name, serverUrl)
      await assert.rejects(pinned.clientInformation(), /OAuth registration retry superseded this sign-in/)
      assert.strictEqual(saved?.clientInfo?.clientId, "new-dynamic-client")
      assert.deepStrictEqual(getAuthForUrl(name, serverUrl), saved)
    })

    for (const newer of ["replacement", "ordinary refresh"] as const) it(`does not let a retired prompt displace a newer ${newer}`, async () => {
      const name = `${serverName}-retired-retry-${newer}`
      await seedLostClient(name)
      const config = { ...definition, url: serverUrl }
      const older = createOAuthRuntime()
      const shown = Promise.withResolvers<void>()
      const input = Promise.withResolvers<string>()
      const oldAttempt = authenticate(name, serverUrl, config, {
        runtime: older,
        onAuthorizationUrl: () => {},
        onAuthorizationInput: async (_url, _signal, canRetryRegistration) => {
          assert.strictEqual(canRetryRegistration, true)
          shown.resolve()
          return input.promise
        },
      }).catch(error => error)
      try {
        await shown.promise
        if (newer === "replacement") {
          assert.strictEqual(await authenticate(name, serverUrl, config, {
            onAuthorizationUrl: () => {},
            onAuthorizationInput: async (url, _signal, canRetryRegistration) => canRetryRegistration
              ? "retry" : (await fetch(url, { redirect: "manual" })).headers.get("location")!,
          }), "authenticated")
        } else {
          await updateTokens(name, { accessToken: "refreshed-by-other-runtime", issuer: origin }, serverUrl)
        }
        const registrations = registrationRedirectUris.length
        const current = new McpOAuthProvider(name, serverUrl, { redirectUri }, { onRedirect: () => {} })
        input.resolve("retry")
        assert.match(String(await oldAttempt), newer === "replacement"
          ? /OAuth registration retry superseded this sign-in/ : /Saved OAuth credentials changed/)
        assert.strictEqual(registrationRedirectUris.length, registrations)
        assert.doesNotThrow(() => current.assertGrantDispatch({ body: new URLSearchParams({ grant_type: "refresh_token" }) }))
      } finally {
        input.resolve("retry")
        await shutdownOAuth(older)
        await oldAttempt
      }
    })

    it("keeps the replacement when another runtime's old consent returns late", async () => {
      const name = `${serverName}-old-code`
      await seedLostClient(name)
      const oldRuntime = createOAuthRuntime()
      const started = Promise.withResolvers<void>()
      const release = Promise.withResolvers<void>()
      holdTokenResponse = async params => {
        if (params.get("code") === "old-code") {
          started.resolve()
          await release.promise
        }
      }
      const config = { ...definition, url: serverUrl }
      const oldFlow = await startAuth(name, serverUrl, config, { runtime: oldRuntime })
      const state = new URL(oldFlow.authorizationUrl).searchParams.get("state")
      const oldExchange = completeAuthFromInput(name, `${redirectUri}?code=old-code&state=${state}&iss=${encodeURIComponent(origin)}`, { runtime: oldRuntime }).catch(error => error)
      try {
        await started.promise
        assert.strictEqual(await authenticate(name, serverUrl, config, {
          onAuthorizationUrl: () => {},
          onAuthorizationInput: async (url, _signal, canRetryRegistration) => {
            if (canRetryRegistration) return "retry"
            return (await fetch(url, { redirect: "manual" })).headers.get("location")!
          },
        }), "authenticated")
      } finally {
        release.resolve()
        holdTokenResponse = undefined
      }
      assert.match(String(await oldExchange), /OAuth registration retry superseded this sign-in/)
      assert.strictEqual(authorizationCodeRequests.find(params => params.get("code") === "old-code")?.get("client_id"), "lost-registration")
      assert.strictEqual(getAuthForUrl(name, serverUrl)?.clientInfo?.clientId, "new-dynamic-client")
      assert.strictEqual(getAuthForUrl(name, serverUrl)?.tokens?.accessToken, "example-access-token")
    })

    for (const boundary of ["before dispatch", "after dispatch"] as const) it(`keeps updated credentials ${boundary} of the retry grant`, async () => {
      const name = `${serverName}-retry-${boundary.replace(" ", "-")}`
      await seedLostClient(name)
      const cacheSetting = process.env.PI_MCP_ADAPTER_DISABLE_AUTH_CACHE
      delete process.env.PI_MCP_ADAPTER_DISABLE_AUTH_CACHE
      const exchanges = authorizationCodeRequests.length
      const update = () => updateTokens(name, { accessToken: "previous-bearer", refreshToken: "rotated-refresh", issuer: origin }, serverUrl)
      holdTokenResponse = async params => {
        if (boundary === "after dispatch" && params.get("code") === "consented-code") await update()
      }
      try {
        await assert.rejects(authenticate(name, serverUrl, { ...definition, url: serverUrl }, {
          onAuthorizationUrl: () => {},
          onAuthorizationInput: async (url, _signal, canRetryRegistration) => {
            if (canRetryRegistration) return "retry"
            const callback = (await fetch(url, { redirect: "manual" })).headers.get("location")!
            if (boundary === "before dispatch") await update()
            return callback
          },
        }), /Saved OAuth credentials changed/)
        assert.strictEqual(authorizationCodeRequests.length - exchanges, boundary === "before dispatch" ? 0 : 1)
        const current = await getAuthForUrl(name, serverUrl)
        assert.strictEqual(current?.clientInfo?.clientId, "lost-registration")
        assert.strictEqual(current?.tokens?.accessToken, "previous-bearer")
        assert.strictEqual(current?.tokens?.refreshToken, "rotated-refresh")
      } finally {
        holdTokenResponse = undefined
        if (cacheSetting !== undefined) process.env.PI_MCP_ADAPTER_DISABLE_AUTH_CACHE = cacheSetting
      }
    })

    for (const stop of ["caller abort", "runtime shutdown"] as const) it(`preserves the old pair after ${stop} during replacement`, async () => {
      const name = `${serverName}-cancelled-retry-${stop}`
      const runtime = createOAuthRuntime()
      const recoveryRuntime = stop === "runtime shutdown" ? createOAuthRuntime() : runtime
      const controller = new AbortController()
      const reason = new Error("Cancelled replacement consent")
      const loopbackUri = await allocateLoopbackUri()
      const config = { ...definition, url: serverUrl, oauth: { redirectUri: loopbackUri } }
      let cancelledCallback: string | undefined
      const releaseOldResponse = Promise.withResolvers<void>()
      const oldResponseEnded = Promise.withResolvers<void>()
      await seedLostClient(name)
      await updateClientInfo(name, { clientId: "lost-registration", issuer: origin, redirectUris: [loopbackUri] }, serverUrl)
      afterTokenResponse = params => {
        if (params.get("code") === "retired-replacement-code") oldResponseEnded.resolve()
      }
      holdTokenResponse = async params => {
        if (params.get("code") !== "retired-replacement-code") return
        if (stop === "caller abort") controller.abort(reason)
        else {
          void shutdownOAuth(runtime)
          await releaseOldResponse.promise
        }
      }
      try {
        await assert.rejects(authenticate(name, serverUrl, config, {
          runtime, signal: controller.signal,
          onAuthorizationUrl: () => {},
          onAuthorizationInput: async (url, _signal, canRetryRegistration) => {
            if (canRetryRegistration) return "retry"
            const callback = new URL((await fetch(url, { redirect: "manual" })).headers.get("location")!)
            callback.searchParams.set("code", "retired-replacement-code")
            cancelledCallback = callback.href
            return cancelledCallback
          },
        }), stop === "caller abort" ? reason : /OAuth runtime stopped/)
        assert.strictEqual(hasPendingAuth(name, undefined, runtime), false)
        assert.strictEqual(getAuthForUrl(name, serverUrl)?.clientInfo?.clientId, "lost-registration")
        assert.strictEqual(getAuthForUrl(name, serverUrl)?.tokens?.accessToken, "previous-bearer")
        assert.ok(cancelledCallback)
        const stale = await fetch(cancelledCallback).catch(() => undefined)
        assert.ok(!stale || stale.status === 400)
        holdTokenResponse = undefined
        assert.strictEqual(await authenticate(name, serverUrl, config, {
          runtime: recoveryRuntime, onAuthorizationUrl: () => {},
          onAuthorizationInput: async (url, _signal, canRetryRegistration) => canRetryRegistration
            ? "retry" : (await fetch(url, { redirect: "manual" })).headers.get("location")!,
        }), "authenticated")
        if (stop === "runtime shutdown") {
          const committed = getAuthForUrl(name, serverUrl)
          releaseOldResponse.resolve()
          await oldResponseEnded.promise
          assert.deepStrictEqual(getAuthForUrl(name, serverUrl), committed)
        }
      } finally {
        releaseOldResponse.resolve()
        holdTokenResponse = undefined
        afterTokenResponse = undefined
        await shutdownOAuth(runtime)
        if (recoveryRuntime !== runtime) await shutdownOAuth(recoveryRuntime)
      }
    })

    it("does not offer retry after first-leg registration reissues the saved client ID", async () => {
      const name = `${serverName}-new-registration-same-id`
      await updateClientInfo(name, {
        clientId: "new-dynamic-client", issuer: origin, redirectUris: [redirectUri],
      }, serverUrl)
      const registrations = registrationRedirectUris.length
      await assert.rejects(authenticate(name, serverUrl, { ...definition, url: serverUrl }, {
        onAuthorizationUrl: () => {},
        onAuthorizationInput: async (url, _signal, canRetryRegistration) => {
          assert.strictEqual(new URL(url).searchParams.get("client_id"), "new-dynamic-client")
          assert.strictEqual(canRetryRegistration, undefined)
          return "retry"
        },
      }), /Paste the full OAuth callback URL/)
      assert.strictEqual(registrationRedirectUris.length, registrations + 1)
    })

    for (const order of ["same URL", "changed URL", "unchanged slot", "client issuer", "token issuer", "ordinary startup", "client credentials startup", "client credentials grant"] as const) it(`protects a credential slot across processes (${order})`, async () => {
      const name = `${serverName}-external-dcr`
      const directory = await mkdtemp(join(tmpdir(), "pi-mcp-retry-"))
      const storage = { credentialStore: "encrypted-file" as const }
      const variables = {
        PI_CODING_AGENT_DIR: directory,
        MCP_OAUTH_DIR: directory,
        PI_MCP_ADAPTER_OAUTH_FILE_KEY: Buffer.alloc(32, 7).toString("base64"),
        PI_MCP_ADAPTER_TEST_AUTH_STORE: "",
      }
      const previous = Object.entries(variables).map(([key, value]) => {
        const original = process.env[key]
        process.env[key] = value
        return [key, original] as const
      })
      try {
        const backfill = order === "client issuer" || order === "token issuer"
        const startup = order.endsWith("startup")
        const delayedGrant = order === "client credentials grant"
        const issuer = backfill ? {} : { issuer: origin }
        updateClientInfo(name, { clientId: "lost-registration", ...issuer, redirectUris: [redirectUri] }, serverUrl, storage)
        if (!startup) updateTokens(name, { accessToken: "previous-bearer", ...issuer }, serverUrl, storage)
        const oldUrl = order === "same URL" || backfill || startup || delayedGrant ? serverUrl : `${serverUrl}?previous=1`
        let notifyRegistration!: () => void
        let release!: () => void
        const started = new Promise<void>(resolve => { notifyRegistration = resolve })
        const held = new Promise<void>(resolve => { release = resolve })
        duringRegistration = () => {
          duringRegistration = undefined
          notifyRegistration()
          return held
        }
        const child = spawn(process.execPath, ["--import", "tsx", "--input-type=module", "--eval", `
          import { McpOAuthProvider } from ${JSON.stringify(new URL("./mcp-oauth-provider.ts", import.meta.url).href)};
          import { startAuth } from ${JSON.stringify(new URL("./mcp-auth-flow.ts", import.meta.url).href)};
          const [name, url, endpoint, mode, redirectUri] = process.argv.slice(1);
          const stale = new McpOAuthProvider(name, url, {}, { onRedirect() {} }, { credentialStore: "encrypted-file" });
          const backfill = mode.endsWith("issuer");
          await stale.clientInformation();
          const response = await fetch(endpoint, { method: "POST", body: JSON.stringify({ redirect_uris: ["https://old.example.test/cb"] }) });
          if (response.status !== 201) throw new Error("Expected DCR response");
          const info = await response.json();
          if (mode.endsWith("startup") || mode.endsWith("grant")) {
            try {
              await startAuth(name, url, { auth: "oauth", oauth: {
                redirectUri, ...(mode.startsWith("client credentials") ? { grantType: "client_credentials" } : {}),
              } }, { authStorageOptions: { credentialStore: "encrypted-file" } });
              if (mode.endsWith("grant")) process.exitCode = 2;
            } catch (error) {
              if (!mode.endsWith("grant") || !error.message.includes("OAuth client changed during token exchange")) throw error;
            }
          } else try {
            if (!backfill) await stale.saveClientInformation(info);
            else {
              await stale.saveDiscoveryState({ authorizationServerUrl: new URL(url).origin });
              if (mode === "client issuer") await stale.clientInformation();
              else await stale.tokens();
            }
            if (mode !== "unchanged slot") process.exitCode = 2;
          } catch (error) {
            if (mode === "unchanged slot" || !error.message.includes("Saved OAuth credentials changed")) throw error;
          }
        `, name, oldUrl, `${origin}/register`, order, redirectUri], {
          env: { ...process.env, PI_MCP_ADAPTER_DISABLE_AUTH_CACHE: backfill || startup || delayedGrant ? "0" : process.env.PI_MCP_ADAPTER_DISABLE_AUTH_CACHE },
          stdio: ["ignore", "ignore", "inherit"], timeout: 20_000,
        })
        const exited = once(child, "close")
        let releaseGrant: (() => void) | undefined
        try {
          assert.strictEqual(await Promise.race([started, exited]), undefined)
          if (order === "unchanged slot") {
            release()
            assert.deepStrictEqual(await exited, [0, null])
            invalidateAuthEntryCache(name, storage)
            assert.strictEqual(getAuthForUrl(name, oldUrl, storage)?.clientInfo?.clientId, "new-dynamic-client")
            assert.strictEqual(getAuthForUrl(name, serverUrl, storage), undefined)
            return
          }
          if (delayedGrant) {
            const heldGrant = new Promise<void>(resolve => { releaseGrant = resolve })
            const dispatched = new Promise<URLSearchParams>(resolve => {
              holdTokenResponse = params => { resolve(params); return heldGrant }
            })
            release()
            const grant = await Promise.race([dispatched, exited])
            assert.ok(grant instanceof URLSearchParams)
            assert.strictEqual(grant.get("grant_type"), "client_credentials")
            assert.strictEqual(grant.get("client_id"), "lost-registration")
          }
          if (startup || delayedGrant) {
            updateClientInfo(name, { clientId: "new-dynamic-client", issuer: origin, redirectUris: [redirectUri] }, serverUrl, storage)
            updateTokens(name, { accessToken: "replacement-bearer", issuer: origin }, serverUrl, storage)
          } else assert.strictEqual(await authenticate(name, serverUrl, { ...definition, url: serverUrl }, {
            authStorageOptions: storage,
            onAuthorizationUrl() {},
            onAuthorizationInput: async (url, _signal, canRetryRegistration) => canRetryRegistration ? "retry"
              : (await fetch(url, { redirect: "manual" })).headers.get("location")!,
          }), "authenticated")
          const replacement = getAuthForUrl(name, serverUrl, storage)
          assert.strictEqual(replacement?.clientInfo?.clientId, "new-dynamic-client")
          assert.ok(replacement?.tokens?.accessToken)
          let beforeGrant: ReturnType<typeof getAuthForUrl>
          if (order === "client credentials startup") {
            holdTokenResponse = async () => {
              invalidateAuthEntryCache(name, storage)
              beforeGrant = getAuthForUrl(name, serverUrl, storage)
            }
          }
          releaseGrant?.()
          release()
          assert.deepStrictEqual(await exited, [0, null])
          invalidateAuthEntryCache(name, storage)
          const persisted = getAuthForUrl(name, serverUrl, storage)
          if (order === "client credentials startup") {
            assert.deepStrictEqual(beforeGrant, replacement)
            assert.deepStrictEqual(persisted?.clientInfo, replacement?.clientInfo)
            assert.strictEqual(persisted?.tokens?.accessToken, "example-access-token")
          } else {
            assert.deepStrictEqual(persisted, replacement)
          }
        } finally {
          holdTokenResponse = undefined
          duringRegistration = undefined
          releaseGrant?.()
          release()
          await exited
        }
      } finally {
        invalidateAuthEntryCache(name, storage)
        for (const [key, value] of previous) {
          if (value === undefined) delete process.env[key]
          else process.env[key] = value
        }
        await rm(directory, { recursive: true, force: true })
      }
    })

    it("does not offer registration retry for a flow using a metadata-document client ID", async () => {
      const name = `${serverName}-cimd`
      const clientMetadataUrl = "https://client.example.test/oauth.json"
      const registrations = registrationRedirectUris.length
      supportsCimd = true
      try {
        await assert.rejects(authenticate(name, serverUrl, {
          ...definition, url: serverUrl, oauth: { redirectUri, clientMetadataUrl },
        }, {
          onAuthorizationUrl: () => {},
          onAuthorizationInput: async (url, _signal, canRetryRegistration) => {
            assert.strictEqual(new URL(url).searchParams.get("client_id"), clientMetadataUrl)
            assert.strictEqual(canRetryRegistration, undefined)
            return "retry"
          },
        }), /Paste the full OAuth callback URL/)
        assert.strictEqual(registrationRedirectUris.length, registrations)
      } finally {
        supportsCimd = false
      }
    })

    it("does not offer registration retry for a pinned client", async () => {
      const name = `${serverName}-pinned`
      await seedLostClient(name)
      const count = registrationRedirectUris.length
      await assert.rejects(authenticate(name, serverUrl, {
        ...definition, url: serverUrl, oauth: { redirectUri, clientId: "pinned-client" },
      }, {
        onAuthorizationUrl: () => {},
        onAuthorizationInput: async (url, _signal, canRetryRegistration) => {
          assert.strictEqual(canRetryRegistration, undefined)
          assert.strictEqual(new URL(url).searchParams.get("client_id"), "pinned-client")
          return "retry"
        },
      }), /Paste the full OAuth callback URL/)
      assert.strictEqual(registrationRedirectUris.length, count)
      assert.strictEqual((await getAuthForUrl(name, serverUrl))?.clientInfo?.clientId, "pinned-client")
    })
  })

  it("re-registers a stale dynamic client after a refresh invalid_grant", async () => {
    const refreshServerName = "local-oauth-redirect-refresh"
    const staleRedirectUri = "http://127.0.0.1:1/callback"
    await updateClientInfo(refreshServerName, {
      clientId: "stale-dynamic-client",
      redirectUris: [staleRedirectUri],
    }, serverUrl)
    await updateTokens(refreshServerName, {
      accessToken: "expired-access-token",
      refreshToken: "revoked-refresh",
      expiresAt: Date.now() / 1000 - 60,
    }, serverUrl)

    const registrationCount = registrationRedirectUris.length
    refreshTokenRequests.length = 0
    const { authorizationUrl } = await startAuth(refreshServerName, serverUrl, {
      url: serverUrl,
      auth: "oauth",
      oauth: { redirectUri: "http://127.0.0.1:{port}/callback" },
    })
    const fallbackAuthorizationRequest = new URL(authorizationUrl)

    assert.strictEqual(refreshTokenRequests.length, 1)
    assert.strictEqual(registrationRedirectUris.length, registrationCount + 1)
    const registeredRedirectUri = registrationRedirectUris[registrationRedirectUris.length - 1]?.[0]
    assert.ok(registeredRedirectUri)
    assert.notStrictEqual(registeredRedirectUri, staleRedirectUri)
    assert.strictEqual(fallbackAuthorizationRequest.searchParams.get("client_id"), "new-dynamic-client")
    assert.strictEqual(
      fallbackAuthorizationRequest.searchParams.get("redirect_uri"),
      registeredRedirectUri,
    )

    const stored = await getAuthForUrl(refreshServerName, serverUrl)
    assert.strictEqual(stored?.clientInfo?.clientId, "new-dynamic-client")
    clearAllCredentials(refreshServerName)
  })
})

import type { ElicitRequestFormParams, ElicitResult } from "@modelcontextprotocol/client";
import { setTimeout as delay } from "node:timers/promises";
import type { ElicitationHandlerOptions, ElicitationUIContext } from "./elicitation-handler.ts";
import { abortable, throwIfAborted } from "./abort.ts";
import { combineAbortSignals } from "./runtime-owner.ts";

import type { McpServerManager } from "./server-manager.ts";

// Status reads outside the native phone waiter include task-continuation polls.
// Keep discovery outside session recovery: a failed refresh must never replay a call.
export async function refreshApprovedGrant(
  manager: McpServerManager, server: string, args: unknown, result: unknown, signal?: AbortSignal,
): Promise<void> {
  if (!record(args) || typeof args.request_id !== "string" || !args.request_id || !record(result) || result.isError) return;
  const grant = result.structuredContent;
  if (!record(grant) || grant.request_id !== args.request_id || grant.status !== "approved"
    || !Number.isSafeInteger(grant.grant_id) || Number(grant.grant_id) <= 0) return;
  const connection = manager.getConnection(server);
  if (connection?.status !== "connected") return;
  try {
    await manager.refreshTools(server, connection, signal);
  } catch {
    // The manager logs discovery failures. Preserve the broker's actual decision.
    throwIfAborted(signal);
  }
}

export type ApprovalPreference = "totp" | "push" | "ask";
export type ApprovalMethod = "totp" | "passkey";

export function validateApprovalPreference(value: unknown): asserts value is ApprovalPreference {
  if (value !== "totp" && value !== "push" && value !== "ask") {
    throw new Error("settings.approvalPreference must be totp, push, or ask");
  }
}

export async function selectApprovalMethod(
  ui: ElicitationUIContext,
  methods: ApprovalMethod[],
  preference: ApprovalPreference = "totp",
  signal?: AbortSignal,
): Promise<ApprovalMethod | undefined> {
  const preferred = preference === "push" ? "passkey" : preference;
  if (preferred !== "ask" && methods.includes(preferred)) return preferred;
  if (methods.length === 1) return methods[0];
  if (methods.length === 0) return undefined;
  const choices = [
    ...(methods.includes("totp") ? ["Use TOTP"] : []),
    ...(methods.includes("passkey") ? ["Use Push"] : []),
    "Cancel",
  ];
  const selected = await abortable(ui.select("Permission approval method", choices, signal ? { signal } : undefined), signal);
  return selected === "Use TOTP" ? "totp" : selected === "Use Push" ? "passkey" : undefined;
}

export const PERMISSION_REQUEST_META = "com.brooksmcmillin/permission-request";

interface PermissionRequest {
  request_id: string;
  deadline: number;
  methods: ApprovalMethod[];
  nativePush: boolean;
  approval_url?: string;
}

function record(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

export function permissionRequest(params: ElicitRequestFormParams): PermissionRequest | undefined {
  const raw = params._meta?.[PERMISSION_REQUEST_META];
  if (raw === undefined) return undefined;
  if (!record(raw) || typeof raw.request_id !== "string" || !raw.request_id
    || typeof raw.deadline !== "number" || !Number.isFinite(raw.deadline)
    || !Array.isArray(raw.methods) || raw.methods.length === 0) {
    throw new Error("Invalid request-bound approval metadata; nothing approved");
  }
  // Native iPhone and web passkey approval both wait for the broker's decision.
  const methods = raw.methods.map(method => method === "iphone" ? "passkey" : method);
  if (methods.some(method => method !== "totp" && method !== "passkey")) {
    throw new Error("Invalid request-bound approval metadata; nothing approved");
  }
  let approval_url: string | undefined;
  if (raw.approval_url !== undefined) {
    const url = new URL(String(raw.approval_url));
    if (url.protocol !== "https:" || url.username || url.password) {
      throw new Error("Approval page must be an HTTPS URL without credentials");
    }
    approval_url = url.href;
  }
  return { request_id: raw.request_id, deadline: raw.deadline, methods: [...new Set<ApprovalMethod>(methods)], nativePush: raw.methods.includes("iphone"), ...(approval_url ? { approval_url } : {}) };
}

export async function handlePermissionApproval(
  options: ElicitationHandlerOptions,
  params: ElicitRequestFormParams,
  request: PermissionRequest,
  form: (signal: AbortSignal, switchToPush?: () => Promise<ElicitResult>) => Promise<ElicitResult>,
  signal?: AbortSignal,
): Promise<ElicitResult> {
  if (!options.approvalClient) throw new Error("Request-bound approval requires a connected MCP client");
  const client = options.approvalClient;
  const deadline = new AbortController();
  const waitSignal = combineAbortSignals(signal, deadline.signal) ?? deadline.signal;
  const timer = setTimeout(() => deadline.abort(new Error("Broker approval deadline expired")),
    Math.max(0, Math.min(request.deadline * 1000 - Date.now(), 2 ** 31 - 1)));
  let resolved = false;
  let submitted = false;
  const submitForm = async (switchToPush?: () => Promise<ElicitResult>) => {
    const result = await form(waitSignal, switchToPush);
    submitted = result.action !== "cancel";
    return result;
  };
  const readState = async (name: string, callSignal: AbortSignal) => {
    const result = await client.callTool({ name, arguments: { request_id: request.request_id } },
      { signal: callSignal, timeout: 5000 });
    throwIfAborted(callSignal);
    const state = result.structuredContent;
    if (result.isError || !record(state) || state.request_id !== request.request_id || typeof state.status !== "string"
      || !["pending", "approved", "denied", "expired", "cancelled", "stale"].includes(state.status)) {
      throw new Error("Broker approval outcome is unconfirmed; no operation was retried");
    }
    if (state.status === "approved" && (typeof state.grant_id !== "number" || state.grant_id <= 0)) {
      throw new Error("Broker returned approval without a grant");
    }
    return state;
  };
  const waitForPhone = async (): Promise<ElicitResult> => {
    const finished = new AbortController();
    const active = combineAbortSignals(waitSignal, finished.signal) ?? finished.signal;
    const poll = async (): Promise<ElicitResult> => {
      let deliveryWarning = false;
      while (true) {
        throwIfAborted(active);
        const state = await readState("permission_request.status", active);
        if (state.status !== "pending") {
          resolved = true;
          if (state.status === "approved") {
            options.ui.notify("iPhone approval confirmed by broker. No operation was replayed.", "info");
            try { await options.onApprovalConfirmed?.(); }
            catch { options.ui.notify("Approved; tool refresh failed. Refresh the tool list explicitly.", "warning"); }
            return { action: "accept", content: {} };
          }
          options.ui.notify(`Permission request ${state.status}. Nothing approved; no automatic retry.`, "warning");
          return { action: state.status === "denied" ? "decline" : "cancel" };
        }
        if (!deliveryWarning && Array.isArray(state.delivery) && state.delivery.some(item => record(item) && item.status === "failed")) {
          deliveryWarning = true;
          options.ui.notify("Push delivery failed. The request is still pending; open the approval page or explicitly use TOTP if offered.", "warning");
        }
        await delay(1000, undefined, { signal: active });
      }
    };
    const interaction = async (): Promise<ElicitResult | "totp"> => {
      while (true) {
        const choices = [
          ...(request.methods.includes("totp") ? ["Use TOTP"] : []),
          ...(request.approval_url && options.allowUrl ? ["Open approval page"] : []),
          "Cancel",
        ];
        const choice = await abortable(options.ui.select(
          `Waiting for iPhone approval\nServer: ${options.serverName}\nRequest: ${request.request_id}${request.approval_url ? `\nPage: ${request.approval_url}` : ""}\n\n${params.message}`,
          choices, { signal: active }), active);
        if (choice === "Use TOTP" && request.methods.includes("totp")) return "totp";
        if (choice !== "Open approval page") return { action: "cancel" };
        await abortable(options.openUrl(request.approval_url!), active);
      }
    };
    let result: ElicitResult | "totp";
    try { result = await Promise.race([poll(), interaction()]); }
    finally { finished.abort(); }
    return result === "totp" ? submitForm(waitForPhone) : result;
  };
  try {
    throwIfAborted(waitSignal);
    if (request.deadline * 1000 <= Date.now()) throw new Error("Broker approval deadline expired");
    // Native notifications are already dispatched. Don't strand an approval behind a TOTP form.
    const preference = options.approvalPreference ?? (request.nativePush ? "push" : "totp");
    const method = await selectApprovalMethod(options.ui, request.methods, preference, waitSignal);
    if (!method) return { action: "cancel" };
    return method === "passkey" ? await waitForPhone()
      : await submitForm(request.methods.includes("passkey") ? waitForPhone : undefined);
  } catch (error) {
    options.ui.notify(deadline.signal.aborted ? "Broker approval deadline expired; no automatic retry."
      : `Approval stopped: ${error instanceof Error ? error.message : String(error)}. Outcome must be checked before retrying.`, "warning");
    return { action: "cancel" };
  } finally {
    clearTimeout(timer);
    // A local close/cancel is not proof of a broker-side cancellation. Reconcile
    // the same identity once, never replay create or the privileged operation.
    if (!resolved && !submitted) {
      try {
        const state = await readState("permission_request.cancel", AbortSignal.timeout(5000));
        if (state.status === "pending") {
          options.ui.notify("Cancellation unconfirmed. Check request status before creating another request.", "warning");
        } else {
          options.ui.notify(state.status === "approved"
            ? "Approval won the cancellation race. No operation was replayed."
            : `Permission request ${state.status}. No operation was replayed.`, "warning");
        }
      } catch {
        options.ui.notify("Cancellation unconfirmed. Check request status before creating another request.", "warning");
      }
    }
  }
}

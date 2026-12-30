// Payment steps of the widget, free of DOM code so that they can be tested.

import { INTENT_OFFSET_UNIT, xnoToRaw } from "../units";

const RETRY_CODES = new Set(["NOT_CONFIRMED", "RPC_ERROR"]);

export interface ZapIntentReply {
  claimToken: string;
  recipientAddress: string;
  amountRaw: string;
  /** Unix time by which the payment must be made. */
  expiresAt: number;
}

export interface FlowDeps {
  fetch: typeof fetch;
  sleep: (ms: number) => Promise<void>;
}

const browserDeps: FlowDeps = {
  fetch: (input, init) => fetch(input, init),
  sleep: (ms) => new Promise((resolve) => setTimeout(resolve, ms)),
};

function sameAddress(a: string, b: string): boolean {
  return a.replace(/^xrb_/, "nano_") === b.replace(/^xrb_/, "nano_");
}

async function postJson(
  deps: FlowDeps,
  url: string,
  body: unknown
): Promise<{ status: number; data: Record<string, unknown> }> {
  const res = await deps.fetch(url, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
  const data = (await res.json().catch(() => ({}))) as Record<string, unknown>;
  return { status: res.status, data };
}

/** True when a raw amount is the requested one plus at most the part that identifies the intent. */
export function isRequestedAmount(amountRaw: string, requestedXno: string): boolean {
  if (!/^\d{1,39}$/.test(amountRaw)) return false;
  try {
    const offset = BigInt(amountRaw) - xnoToRaw(requestedXno);
    return offset >= 0n && offset < INTENT_OFFSET_UNIT;
  } catch {
    return false;
  }
}

/** Asks the server for a unique amount and the token that claims a payment of it. */
export async function requestIntent(
  endpoint: string,
  amountXno: string,
  expectedAddress: string,
  deps: FlowDeps = browserDeps
): Promise<ZapIntentReply> {
  const { status, data } = await postJson(deps, `${endpoint}/api/zaps/intent`, { amountXno });
  if (status !== 200) {
    throw new Error(typeof data.error === "string" ? data.error : `HTTP ${status}`);
  }
  const reply = data as unknown as ZapIntentReply;
  if (
    typeof reply.claimToken !== "string" ||
    typeof reply.recipientAddress !== "string" ||
    typeof reply.amountRaw !== "string" ||
    typeof reply.expiresAt !== "number"
  ) {
    throw new Error("Unexpected reply from the zap server");
  }
  if (!sameAddress(reply.recipientAddress, expectedAddress)) {
    throw new Error("The zap server uses a different Nano address than this page. Not paying.");
  }
  if (!isRequestedAmount(reply.amountRaw, amountXno)) {
    throw new Error("The zap server asks for a different amount than this page. Not paying.");
  }
  return {
    claimToken: reply.claimToken,
    recipientAddress: reply.recipientAddress,
    amountRaw: reply.amountRaw,
    expiresAt: reply.expiresAt,
  };
}

/** WebNano web wallet payment link. */
export function webNanoPayUrl(webnanoUrl: string, intent: ZapIntentReply): string {
  const query = new URLSearchParams({
    action: "pay",
    to: intent.recipientAddress,
    amountRaw: intent.amountRaw,
  });
  return `${webnanoUrl}/?${query.toString()}`;
}

export interface ClaimResult {
  ok: boolean;
  error?: string;
  code?: string;
}

/**
 * Claims a payment, waiting for the block to be confirmed. Safe to repeat: the server answers
 * the same token and hash with the stored zap, so a lost reply does not look like a failure.
 */
export async function claimZap(
  endpoint: string,
  payload: { txHash: string; claimToken: string; senderName?: string; memo?: string },
  onWaiting: () => void = () => {},
  deps: FlowDeps = browserDeps,
  maxAttempts = 20
): Promise<ClaimResult> {
  let error = "Network error";
  let code: string | undefined;
  for (let attempt = 1; attempt <= maxAttempts; attempt++) {
    let retry = true;
    try {
      const { status, data } = await postJson(deps, `${endpoint}/api/zaps/submit`, payload);
      if (status === 200) return { ok: true };
      error = typeof data.error === "string" ? data.error : `HTTP ${status}`;
      code = typeof data.code === "string" ? data.code : undefined;
      retry = status === 429 || status >= 500 || RETRY_CODES.has(String(data.code));
    } catch {
      error = "Network error";
      code = undefined;
    }
    if (!retry) break;
    if (attempt < maxAttempts) {
      onWaiting();
      await deps.sleep(Math.min(5000, 1000 * attempt));
    }
  }
  return { ok: false, error, code };
}

/** Claims with the first intent whose amount matches the payment. */
export async function claimWithAny<T extends { claimToken: string }>(
  intents: T[],
  claim: (intent: T) => Promise<ClaimResult>
): Promise<ClaimResult & { intent?: T }> {
  let first: ClaimResult | undefined;
  for (const intent of intents) {
    const result = await claim(intent);
    if (result.ok) return { ...result, intent };
    first ??= result;
    // Any other error is about the payment itself, so another token would not help.
    if (result.code !== "AMOUNT_MISMATCH" && result.code !== "INVALID_CLAIM") return result;
  }
  return first ?? { ok: false, error: "No open payment to claim" };
}

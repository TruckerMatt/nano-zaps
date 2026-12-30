// Payment steps of the widget, free of DOM code so that they can be tested.

const RETRY_CODES = new Set(["NOT_CONFIRMED", "RPC_ERROR"]);

export interface ZapIntentReply {
  claimToken: string;
  recipientAddress: string;
  amountRaw: string;
  amountXno: string;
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
    !/^\d{1,39}$/.test(reply.amountRaw)
  ) {
    throw new Error("Unexpected reply from the zap server");
  }
  if (!sameAddress(reply.recipientAddress, expectedAddress)) {
    throw new Error("The zap server uses a different Nano address than this page. Not paying.");
  }
  return reply;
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

/** Claims a payment, waiting for the block to be confirmed. */
export async function claimZap(
  endpoint: string,
  payload: { txHash: string; claimToken: string; senderName?: string; memo?: string },
  onWaiting: () => void = () => {},
  deps: FlowDeps = browserDeps,
  maxAttempts = 20
): Promise<{ ok: boolean; error?: string }> {
  let error = "Network error";
  for (let attempt = 1; attempt <= maxAttempts; attempt++) {
    let retry = true;
    try {
      const { status, data } = await postJson(deps, `${endpoint}/api/zaps/submit`, payload);
      if (status === 200) return { ok: true };
      error = typeof data.error === "string" ? data.error : `HTTP ${status}`;
      retry = status === 429 || RETRY_CODES.has(String(data.code));
    } catch {
      error = "Network error";
    }
    if (!retry) break;
    if (attempt < maxAttempts) {
      onWaiting();
      await deps.sleep(Math.min(5000, 1000 * attempt));
    }
  }
  return { ok: false, error };
}

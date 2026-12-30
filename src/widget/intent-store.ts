// Remembers intents for this browser tab, so that closing the widget does not lose a tip.
import type { ZapIntentReply } from "./zap-flow";

const STORAGE_KEY = "nano-zaps:intents:v1";
const MAX_STORED = 10;
/** The server accepts a claim for up to this long after the payment. */
const CLAIM_GRACE_SEC = 3600;
/** Do not offer an intent for payment when it is about to expire. */
const MIN_TIME_TO_PAY_SEC = 300;

export interface StoredIntent extends ZapIntentReply {
  endpoint: string;
  /** The amount the button asked for. */
  requestedXno: string;
  /** Set once the wallet has paid but the claim has not succeeded yet. */
  txHash?: string;
}

export type IntentStorage = Pick<Storage, "getItem" | "setItem">;

export class IntentMemory {
  /** Newest first. */
  private intents: StoredIntent[] = [];

  /** `storage` may be null, or throw, when the browser blocks it. */
  constructor(
    private readonly storage: IntentStorage | null,
    private readonly nowSeconds: () => number = () => Math.floor(Date.now() / 1000)
  ) {
    try {
      const saved: unknown = JSON.parse(storage?.getItem(STORAGE_KEY) ?? "[]");
      if (Array.isArray(saved)) this.intents = saved.filter(isStoredIntent);
    } catch {
      // Unreadable: start empty.
    }
  }

  /** Every intent that can still claim a payment to this address. */
  claimable(endpoint: string, address: string): StoredIntent[] {
    return this.intents.filter(
      (i) =>
        i.endpoint === endpoint &&
        i.recipientAddress === address &&
        this.nowSeconds() < i.expiresAt + CLAIM_GRACE_SEC
    );
  }

  /** An unpaid intent for the same amount that leaves enough time to pay. */
  payable(endpoint: string, address: string, requestedXno: string): StoredIntent | undefined {
    return this.claimable(endpoint, address).find(
      (i) =>
        i.requestedXno === requestedXno &&
        !i.txHash &&
        this.nowSeconds() < i.expiresAt - MIN_TIME_TO_PAY_SEC
    );
  }

  /** Adds an intent, or replaces the stored copy of it. */
  put(intent: StoredIntent): void {
    this.save([intent, ...this.without(intent.claimToken)]);
  }

  remove(claimToken: string): void {
    this.save(this.without(claimToken));
  }

  private without(claimToken: string): StoredIntent[] {
    return this.intents.filter((i) => i.claimToken !== claimToken);
  }

  private save(intents: StoredIntent[]): void {
    const now = this.nowSeconds();
    this.intents = intents.filter((i) => now < i.expiresAt + CLAIM_GRACE_SEC).slice(0, MAX_STORED);
    try {
      this.storage?.setItem(STORAGE_KEY, JSON.stringify(this.intents));
    } catch {
      // Storage full or blocked: remembered until the page is closed.
    }
  }
}

function isStoredIntent(value: unknown): value is StoredIntent {
  const i = value as StoredIntent | null;
  return (
    typeof i === "object" &&
    i !== null &&
    [i.endpoint, i.requestedXno, i.claimToken, i.recipientAddress, i.amountRaw, i.amountXno].every(
      (v) => typeof v === "string"
    ) &&
    typeof i.expiresAt === "number" &&
    (i.txHash === undefined || typeof i.txHash === "string")
  );
}

import { createHmac, randomBytes, timingSafeEqual } from "node:crypto";
import { HEX_64_RE, UINT_RE } from "./types";

/** Tip amounts are whole multiples of this; the part below it identifies the intent. */
export const INTENT_OFFSET_UNIT = 10n ** 15n;
export const INTENT_TTL_SEC = 3600;
const MAX_BASE_RAW = 133_248_297n * 10n ** 30n;
const MAX_TOKEN_LEN = 512;

/** A server-issued promise that a payment of exactly `amountRaw` belongs to the token holder. */
export interface ZapIntent {
  id: string;
  recipientAddress: string;
  amountRaw: string;
  issuedAt: number;
  expiresAt: number;
}

/** True when an amount carries an intent offset, so it belongs to whoever holds that intent. */
export function hasIntentOffset(amountRaw: bigint): boolean {
  return amountRaw % INTENT_OFFSET_UNIT !== 0n;
}

function randomOffset(): bigint {
  // 64 random bits modulo 10^15 - 1; the bias is below one part in 18,000.
  return (randomBytes(8).readBigUInt64BE() % (INTENT_OFFSET_UNIT - 1n)) + 1n;
}

/**
 * Issues and checks stateless claim tokens. The caller never picks the final
 * amount, so seeing a payment on the public ledger does not help to claim it.
 */
export class ZapIntentIssuer {
  private readonly key: Buffer;
  private readonly recipientAddress: string;
  private readonly nowSeconds: () => number;

  constructor(options: { keyHex: string; recipientAddress: string; nowSeconds: () => number }) {
    if (!HEX_64_RE.test(options.keyHex)) throw new Error("Intent key must be 64-character hex");
    this.key = Buffer.from(options.keyHex, "hex");
    this.recipientAddress = options.recipientAddress;
    this.nowSeconds = options.nowSeconds;
  }

  private mac(payload: string): Buffer {
    return createHmac("sha256", this.key).update(`nano-zaps:intent:v1:${payload}`).digest();
  }

  public issue(baseRaw: bigint): { intent: ZapIntent; claimToken: string } {
    if (baseRaw <= 0n || baseRaw > MAX_BASE_RAW) {
      throw new Error("Amount is out of range");
    }
    if (hasIntentOffset(baseRaw)) {
      throw new Error("Amount must have at most 15 decimal places");
    }
    const issuedAt = this.nowSeconds();
    const intent: ZapIntent = {
      id: randomBytes(16).toString("hex"),
      recipientAddress: this.recipientAddress,
      amountRaw: (baseRaw + randomOffset()).toString(),
      issuedAt,
      expiresAt: issuedAt + INTENT_TTL_SEC,
    };
    const payload = Buffer.from(JSON.stringify(intent), "utf8").toString("base64url");
    return { intent, claimToken: `${payload}.${this.mac(payload).toString("base64url")}` };
  }

  /**
   * Returns the intent for a token this server issued, or null. Expiry is not
   * checked here: what counts is when the payment was made, not when it is claimed.
   */
  public verify(token: unknown): ZapIntent | null {
    if (typeof token !== "string" || token.length > MAX_TOKEN_LEN) return null;
    const parts = token.split(".");
    if (parts.length !== 2) return null;
    const given = Buffer.from(parts[1], "base64url");
    const expected = this.mac(parts[0]);
    if (given.length !== expected.length || !timingSafeEqual(given, expected)) return null;
    let intent: ZapIntent;
    try {
      intent = JSON.parse(Buffer.from(parts[0], "base64url").toString("utf8")) as ZapIntent;
    } catch {
      return null;
    }
    if (!UINT_RE.test(intent.amountRaw) || intent.recipientAddress !== this.recipientAddress) {
      return null;
    }
    return intent;
  }
}

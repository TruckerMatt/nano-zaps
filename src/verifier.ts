import {
  bytesToHex,
  computeStateBlockHash,
  nanoAddressToPublicKey,
  publicKeyToNanoAddress,
} from "./blake2b";
import { hasIntentOffset, type ZapIntent } from "./intent";
import { tools } from "./nano-web";
import {
  parseAndValidateZapReceipt,
  parseAndValidateZapRequest,
  sanitizeDisplayText,
  serializeZapRequest,
} from "./nostr";
import type { ZapReplayStore } from "./store";
import {
  DEFAULT_MAX_BLOCK_AGE_SEC,
  HEX_128_RE,
  HEX_64_RE,
  isValidNanoAddress,
  normalizeNanoAddress,
  rawToXno,
  UINT_RE,
  type NostrEvent,
  type VerifiedZapRecord,
  type ZapErrorCode,
} from "./types";

const MAX_RPC_RESPONSE_BYTES = 1024 * 1024;
/** Allowed difference between this machine's clock and the node's block timestamps. */
const CLOCK_SKEW_SEC = 60;
const MAX_REQUEST_SKEW_SEC = 300;
const RETRIABLE_RPC_RE =
  /rate.?limit|too many|disabled|not allowed|not supported|unavailable|timeout|timed out|overloaded|connection error/i;

export class ZapVerificationError extends Error {
  public readonly code: ZapErrorCode;
  constructor(code: ZapErrorCode, message: string) {
    super(message);
    this.code = code;
  }
}

async function readJsonWithLimit(res: Response, maxBytes: number): Promise<unknown> {
  const cl = Number(res.headers.get("content-length") ?? "0");
  if (Number.isFinite(cl) && cl > maxBytes) {
    await res.body?.cancel().catch(() => {});
    throw new Error("RPC response exceeded size limit");
  }
  if (!res.body) {
    const text = await res.text();
    if (Buffer.byteLength(text, "utf8") > maxBytes) {
      throw new Error("RPC response exceeded size limit");
    }
    return JSON.parse(text);
  }
  const reader = res.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > maxBytes) {
      await reader.cancel().catch(() => {});
      throw new Error("RPC response exceeded size limit");
    }
    chunks.push(value);
  }
  const buf = new Uint8Array(total);
  let offset = 0;
  for (const c of chunks) {
    buf.set(c, offset);
    offset += c.byteLength;
  }
  return JSON.parse(new TextDecoder().decode(buf));
}

interface StateBlockContents {
  account: string;
  previous: string;
  representative: string;
  balance: string;
  link: string;
  link_as_account?: unknown;
  signature?: unknown;
}

/** Returns a node's block contents only if they hash to the block that was asked for. */
function readHashedStateBlock(
  value: unknown,
  expectedHash: string,
  what: "Block" | "Previous block"
): StateBlockContents {
  const c = value as (StateBlockContents & { type?: unknown }) | undefined;
  if (c && typeof c === "object" && what === "Previous block" && c.type !== "state") {
    throw new ZapVerificationError(
      "HASH_MISMATCH",
      "The payer's previous block is not a state block, so the amount cannot be verified"
    );
  }
  if (
    !c ||
    typeof c !== "object" ||
    c.type !== "state" ||
    typeof c.account !== "string" ||
    !isValidNanoAddress(c.account) ||
    typeof c.previous !== "string" ||
    !HEX_64_RE.test(c.previous) ||
    typeof c.representative !== "string" ||
    typeof c.balance !== "string" ||
    !UINT_RE.test(c.balance) ||
    typeof c.link !== "string" ||
    !HEX_64_RE.test(c.link)
  ) {
    throw new ZapVerificationError("HASH_MISMATCH", `${what}: malformed state block contents in block_info`);
  }
  if (computeStateBlockHash(c) !== expectedHash.toUpperCase()) {
    throw new ZapVerificationError("HASH_MISMATCH", `${what} contents do not match the block hash`);
  }
  return c;
}

/** True when the block is signed by the account it spends from. */
function hasValidSignature(c: StateBlockContents): boolean {
  if (typeof c.signature !== "string" || !HEX_128_RE.test(c.signature)) return false;
  try {
    return tools.verifyBlock(bytesToHex(nanoAddressToPublicKey(c.account)!), {
      account: c.account,
      previous: c.previous,
      representative: c.representative,
      balance: c.balance,
      link: c.link,
      signature: c.signature,
    } as Parameters<typeof tools.verifyBlock>[1]);
  } catch {
    return false;
  }
}

export interface NanoZapVerifierOptions {
  rpcUrl: string;
  store: ZapReplayStore;
  /** @deprecated The previous block is always checked; this has no effect. */
  verifyPreviousBalance?: boolean;
  fetchImpl?: typeof fetch;
  nowSeconds?: () => number;
  rpcTimeoutMs?: number;
}

export interface ClaimZapParams {
  txHash: string;
  expectedRecipient: string;
  expectedRecipientPubkey?: string;
  allowedReceiptSigners?: string[];
  minAmountRaw?: bigint;
  /** Defaults to 3600. */
  maxBlockAgeSec?: number;
  /** Refuse blocks first seen before this unix time. */
  minBlockTimestamp?: number;
  /** Verified intent; its unique amount ties the payment to the caller. */
  intent?: ZapIntent;
  senderName?: string;
  memo?: string;
  targetEventId?: string;
  zapRequest?: unknown;
  receipt?: unknown;
  onBuildReceipt?: (verified: {
    txHash: string;
    recipientAddress: string;
    amountRaw: string;
    senderPubkey?: string;
    targetEventId?: string;
    memo?: string;
    zapRequest?: NostrEvent;
  }) => NostrEvent;
}

export class NanoZapVerifier {
  private readonly rpcUrls: string[];
  public readonly store: ZapReplayStore;
  private readonly fetchImpl: typeof fetch;
  private readonly nowSeconds: () => number;
  private readonly rpcTimeoutMs: number;

  constructor(options: NanoZapVerifierOptions) {
    this.rpcUrls = options.rpcUrl
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean);
    if (this.rpcUrls.length === 0) {
      throw new Error("At least one Nano RPC URL is required");
    }
    this.store = options.store;
    this.fetchImpl = options.fetchImpl ?? ((input, init) => fetch(input, init));
    this.nowSeconds = options.nowSeconds ?? (() => Math.floor(Date.now() / 1000));
    const timeout = options.rpcTimeoutMs ?? 8000;
    if (!Number.isFinite(timeout) || timeout <= 0) {
      throw new Error("rpcTimeoutMs must be a positive finite number");
    }
    this.rpcTimeoutMs = timeout;
  }

  private async postRpc(body: Record<string, unknown>): Promise<Record<string, unknown>> {
    let lastError = "RPC request failed";
    for (let i = 0; i < this.rpcUrls.length; i++) {
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), this.rpcTimeoutMs);
      try {
        const res = await this.fetchImpl(this.rpcUrls[i], {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(body),
          redirect: "error",
          signal: controller.signal,
        });
        if (!res.ok) {
          await res.body?.cancel().catch(() => {});
          lastError = `RPC HTTP ${res.status}`;
          continue;
        }
        const parsed = await readJsonWithLimit(res, MAX_RPC_RESPONSE_BYTES);
        if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
          lastError = "RPC returned non-object JSON";
          continue;
        }
        const record = parsed as Record<string, unknown>;
        if (
          typeof record.error === "string" &&
          i < this.rpcUrls.length - 1 &&
          RETRIABLE_RPC_RE.test(record.error)
        ) {
          lastError = record.error;
          continue;
        }
        return record;
      } catch (err) {
        lastError = err instanceof Error ? err.message : "RPC network error";
      } finally {
        clearTimeout(timer);
      }
    }
    throw new ZapVerificationError("RPC_ERROR", lastError);
  }

  public async verifyOnChainSend(params: {
    txHash: string;
    expectedRecipient: string;
    expectedAmountRaw?: bigint;
    minAmountRaw?: bigint;
    maxBlockAgeSec?: number;
    /** Refuse blocks first seen before this unix time. */
    minBlockTimestamp?: number;
  }): Promise<{
    txHash: string;
    recipientAddress: string;
    amountRaw: bigint;
    amountXno: string;
    blockTimestamp?: number;
  }> {
    if (!HEX_64_RE.test(params.txHash)) {
      throw new ZapVerificationError("INVALID_PARAMS", "txHash must be a 64-character hex string");
    }
    if (!isValidNanoAddress(params.expectedRecipient)) {
      throw new ZapVerificationError("INVALID_PARAMS", "Invalid expectedRecipient Nano address");
    }
    const txHash = params.txHash.toUpperCase();
    const expectedRecipient = normalizeNanoAddress(params.expectedRecipient);

    const info = await this.postRpc({
      action: "block_info",
      json_block: "true",
      hash: txHash,
    });
    if (typeof info.error === "string") {
      throw new ZapVerificationError("NOT_CONFIRMED", `Block lookup failed: ${info.error}`);
    }
    if (info.confirmed !== "true" && info.confirmed !== true) {
      throw new ZapVerificationError("NOT_CONFIRMED", "Nano send block is not yet confirmed");
    }
    if (info.subtype !== "send") {
      throw new ZapVerificationError("WRONG_SUBTYPE", `Expected send block, got "${String(info.subtype)}"`);
    }
    const contents = readHashedStateBlock(info.contents, txHash, "Block");
    if (!hasValidSignature(contents)) {
      throw new ZapVerificationError("HASH_MISMATCH", "Block is not signed by the sending account");
    }

    const recipientFromLink = normalizeNanoAddress(publicKeyToNanoAddress(contents.link));
    if (
      typeof contents.link_as_account === "string" &&
      (!isValidNanoAddress(contents.link_as_account) ||
        normalizeNanoAddress(contents.link_as_account) !== recipientFromLink)
    ) {
      throw new ZapVerificationError("WRONG_RECIPIENT", "link_as_account mismatches state block link");
    }
    if (recipientFromLink !== expectedRecipient) {
      throw new ZapVerificationError(
        "WRONG_RECIPIENT",
        `Block pays ${recipientFromLink}, expected ${expectedRecipient}`
      );
    }

    // The amount is the drop in balance from the previous block, never the node's own figure.
    const prevInfo = await this.postRpc({
      action: "block_info",
      json_block: "true",
      hash: contents.previous.toUpperCase(),
    });
    if (typeof prevInfo.error === "string") {
      throw new ZapVerificationError("RPC_ERROR", `Previous block lookup failed: ${prevInfo.error}`);
    }
    const previous = readHashedStateBlock(prevInfo.contents, contents.previous, "Previous block");
    if (normalizeNanoAddress(previous.account) !== normalizeNanoAddress(contents.account)) {
      throw new ZapVerificationError("HASH_MISMATCH", "Previous block belongs to another account");
    }
    const amountRaw = BigInt(previous.balance) - BigInt(contents.balance);
    if (amountRaw <= 0n) {
      throw new ZapVerificationError("WRONG_SUBTYPE", "Block does not send any funds");
    }
    if (info.amount !== undefined && info.amount !== amountRaw.toString()) {
      throw new ZapVerificationError(
        "AMOUNT_MISMATCH",
        "RPC-reported amount does not match state block balance delta"
      );
    }

    if (params.expectedAmountRaw !== undefined && amountRaw !== params.expectedAmountRaw) {
      throw new ZapVerificationError(
        "AMOUNT_MISMATCH",
        `Expected ${rawToXno(params.expectedAmountRaw)} XNO, block sent ${rawToXno(amountRaw)} XNO`
      );
    }
    if (params.minAmountRaw !== undefined && amountRaw < params.minAmountRaw) {
      throw new ZapVerificationError(
        "AMOUNT_MISMATCH",
        `Zap amount ${rawToXno(amountRaw)} XNO is below minimum ${rawToXno(params.minAmountRaw)} XNO`
      );
    }

    let blockTimestamp: number | undefined;
    if (typeof info.local_timestamp === "string" && UINT_RE.test(info.local_timestamp)) {
      const ts = Number(info.local_timestamp);
      if (Number.isSafeInteger(ts) && ts > 0) blockTimestamp = ts;
    } else if (
      typeof info.local_timestamp === "number" &&
      Number.isSafeInteger(info.local_timestamp) &&
      info.local_timestamp > 0
    ) {
      blockTimestamp = info.local_timestamp;
    }

    if (params.maxBlockAgeSec !== undefined) {
      if (!Number.isFinite(params.maxBlockAgeSec) || params.maxBlockAgeSec <= 0) {
        throw new ZapVerificationError("INVALID_PARAMS", "maxBlockAgeSec must be a positive number");
      }
      if (blockTimestamp === undefined) {
        throw new ZapVerificationError(
          "BLOCK_TOO_OLD",
          "Block timestamp unavailable; cannot enforce maxBlockAgeSec"
        );
      }
      const now = this.nowSeconds();
      if (now - blockTimestamp > params.maxBlockAgeSec) {
        throw new ZapVerificationError("BLOCK_TOO_OLD", "Confirmed block is older than maxBlockAgeSec");
      }
    }

    if (
      params.minBlockTimestamp !== undefined &&
      (blockTimestamp === undefined || blockTimestamp < params.minBlockTimestamp)
    ) {
      throw new ZapVerificationError("BLOCK_TOO_OLD", "Block is older than this server can check for replays");
    }

    return {
      txHash,
      recipientAddress: recipientFromLink,
      amountRaw,
      amountXno: rawToXno(amountRaw),
      ...(blockTimestamp !== undefined ? { blockTimestamp } : {}),
    };
  }

  /**
   * Verifies a payment and claims it once. A name, message, target or Nostr identity
   * is kept only with proof that it comes from the payer: an `intent` whose claim
   * token the caller has already checked (see ZapIntentIssuer), or a receipt from an
   * allowed signer. Without proof the zap is recorded as anonymous, and the payer can
   * still claim it later.
   *
   * `repeated` is true when the same intent had already claimed this block. The stored zap is
   * returned then, so a client whose reply was lost can ask again; do not alert a second time.
   */
  public claimZap(params: ClaimZapParams): Promise<{ zap: VerifiedZapRecord; repeated: boolean }> {
    if (!HEX_64_RE.test(params.txHash)) {
      return Promise.reject(
        new ZapVerificationError("INVALID_PARAMS", "txHash must be a 64-character hex string")
      );
    }
    if (params.expectedRecipientPubkey !== undefined && !HEX_64_RE.test(params.expectedRecipientPubkey)) {
      return Promise.reject(
        new ZapVerificationError("INVALID_PARAMS", "expectedRecipientPubkey must be 64-character hex")
      );
    }
    if (params.targetEventId !== undefined && !HEX_64_RE.test(params.targetEventId)) {
      return Promise.reject(
        new ZapVerificationError("INVALID_PARAMS", "targetEventId must be 64-character hex")
      );
    }
    const txKey = params.txHash.toUpperCase();
    const normExpectedRecipient = normalizeNanoAddress(params.expectedRecipient);

    return this.store.withHashLock(txKey, async () => {
      const intent = params.intent;
      // Text sent alongside a payment is only trusted from the holder of its intent.
      const senderName = intent ? sanitizeDisplayText(params.senderName, 64) : undefined;
      const stored = this.store.get(txKey);
      if (intent && stored?.intentId === intent.id) return { zap: stored, repeated: true };
      const claimable = !this.store.has(txKey) || stored?.anonymous === true;
      if (!claimable) {
        throw new ZapVerificationError(
          "REPLAY_DETECTED",
          "This Nano block hash has already been claimed as a zap"
        );
      }

      let expectedAmountRaw: bigint | undefined;
      let senderPubkey: string | undefined;
      let targetEventId: string | undefined = intent ? params.targetEventId?.toLowerCase() : undefined;
      let displayMemo = intent ? sanitizeDisplayText(params.memo) : undefined;
      let usedRequest: { eventId: string; expiresAt: number } | undefined;
      let signedMemo: string | undefined;
      let signedTargetEventId: string | undefined;
      let validatedReq: NostrEvent | undefined;
      let validatedReceipt: NostrEvent | undefined;
      let recipientPubkey = params.expectedRecipientPubkey?.toLowerCase();
      const trustedReceiptSigners = new Set(
        (params.allowedReceiptSigners ?? []).map((s) => s.toLowerCase())
      );

      if (params.receipt !== undefined) {
        // Fail closed: never accept arbitrary self-signed receipts without an explicit allowlist.
        if (trustedReceiptSigners.size === 0) {
          throw new ZapVerificationError(
            "INVALID_EVENT",
            "Untrusted zap receipt rejected (no allowedReceiptSigners configured)"
          );
        }
        let parsed;
        try {
          parsed = parseAndValidateZapReceipt(params.receipt);
        } catch (err) {
          throw new ZapVerificationError(
            "INVALID_EVENT",
            err instanceof Error ? err.message : "Invalid zap receipt"
          );
        }
        if (!trustedReceiptSigners.has(parsed.signerPubkey)) {
          throw new ZapVerificationError(
            "INVALID_EVENT",
            "Zap receipt signer is not in trusted allowedReceiptSigners"
          );
        }
        if (parsed.txHash !== txKey) {
          throw new ZapVerificationError("HASH_MISMATCH", "Receipt tx tag does not match txHash");
        }
        if (parsed.recipientAddress !== normExpectedRecipient) {
          throw new ZapVerificationError("WRONG_RECIPIENT", "Receipt nano tag does not match recipient");
        }
        if (recipientPubkey && parsed.recipientPubkey !== recipientPubkey) {
          throw new ZapVerificationError("WRONG_RECIPIENT", "Receipt p tag does not match recipient pubkey");
        }
        expectedAmountRaw = BigInt(parsed.amountRaw);
        senderPubkey = parsed.senderPubkey;
        targetEventId = parsed.targetEventId ?? targetEventId;
        displayMemo = parsed.memo;
        signedTargetEventId = parsed.targetEventId;
        recipientPubkey = parsed.recipientPubkey;
        validatedReceipt = params.receipt as NostrEvent;
      }

      if (params.zapRequest !== undefined) {
        if (!intent && !validatedReceipt) {
          throw new ZapVerificationError(
            "CLAIM_REQUIRED",
            "A zap request needs a claimToken: get one from POST /api/zaps/intent before paying"
          );
        }
        let req;
        try {
          req = parseAndValidateZapRequest(params.zapRequest);
          // Keep only the signed fields, and refuse what a receipt could not carry.
          validatedReq = JSON.parse(serializeZapRequest(params.zapRequest as NostrEvent)) as NostrEvent;
        } catch (err) {
          throw new ZapVerificationError(
            "INVALID_EVENT",
            err instanceof Error ? err.message : "Invalid kind:9736 zap request"
          );
        }
        if (recipientPubkey && req.recipientPubkey !== recipientPubkey) {
          throw new ZapVerificationError("WRONG_RECIPIENT", "Zap request 'p' tag mismatch");
        }
        if (req.recipientAddress !== normExpectedRecipient) {
          throw new ZapVerificationError("WRONG_RECIPIENT", "Zap request 'nano' tag mismatch");
        }
        if (expectedAmountRaw !== undefined && BigInt(req.amountRaw) !== expectedAmountRaw) {
          throw new ZapVerificationError("AMOUNT_MISMATCH", "Zap request amount mismatches receipt");
        }
        if (validatedReceipt && req.senderPubkey !== senderPubkey) {
          throw new ZapVerificationError("INVALID_EVENT", "Zap request sender mismatches receipt");
        }
        if (validatedReceipt && req.targetEventId !== signedTargetEventId) {
          throw new ZapVerificationError("INVALID_EVENT", "Zap request target event mismatches receipt");
        }
        if (!validatedReceipt && targetEventId && req.targetEventId && req.targetEventId !== targetEventId) {
          throw new ZapVerificationError("INVALID_EVENT", "Zap request target event mismatch");
        }
        expectedAmountRaw = BigInt(req.amountRaw);
        senderPubkey = req.senderPubkey;
        recipientPubkey = req.recipientPubkey;
        signedTargetEventId = req.targetEventId;
        signedMemo = req.memo;
        targetEventId = req.targetEventId ?? targetEventId;
        // Next to a trusted receipt the request is only cross-checked: the receipt's text stands.
        if (!validatedReceipt) displayMemo = req.memo ?? displayMemo;
        if (intent) {
          const now = this.nowSeconds();
          if (req.createdAt < intent.issuedAt - MAX_REQUEST_SKEW_SEC || req.createdAt > now + MAX_REQUEST_SKEW_SEC) {
            throw new ZapVerificationError("INVALID_EVENT", "Zap request was not made for this payment");
          }
          if (this.store.hasUsedRequest(req.eventId)) {
            throw new ZapVerificationError("REPLAY_DETECTED", "This zap request has already been used");
          }
          const maxAge = params.maxBlockAgeSec ?? DEFAULT_MAX_BLOCK_AGE_SEC;
          usedRequest = {
            eventId: req.eventId,
            expiresAt: intent.expiresAt + maxAge + 2 * MAX_REQUEST_SKEW_SEC,
          };
        }
      }

      if (intent) {
        if (normalizeNanoAddress(intent.recipientAddress) !== normExpectedRecipient) {
          throw new ZapVerificationError("INVALID_CLAIM", "Claim token is for another recipient");
        }
        if (expectedAmountRaw !== undefined && expectedAmountRaw !== BigInt(intent.amountRaw)) {
          throw new ZapVerificationError(
            "AMOUNT_MISMATCH",
            "Zap request or receipt amount must equal the amount of the claim token"
          );
        }
        expectedAmountRaw = BigInt(intent.amountRaw);
      }

      const verified = await this.verifyOnChainSend({
        txHash: txKey,
        expectedRecipient: normExpectedRecipient,
        expectedAmountRaw,
        minAmountRaw: params.minAmountRaw,
        maxBlockAgeSec: params.maxBlockAgeSec ?? DEFAULT_MAX_BLOCK_AGE_SEC,
        minBlockTimestamp: Math.max(params.minBlockTimestamp ?? 0, this.store.minBlockTimestamp),
      });

      if (intent) {
        // The payment must come after the intent, or a seen payment could be matched to a new one.
        const paidAt = verified.blockTimestamp!;
        if (paidAt < intent.issuedAt - CLOCK_SKEW_SEC || paidAt > intent.expiresAt + CLOCK_SKEW_SEC) {
          throw new ZapVerificationError("INVALID_CLAIM", "Payment was not made while the claim token was valid");
        }
      }
      const proven = Boolean(intent || (validatedReceipt && (senderPubkey || displayMemo)));
      if (!proven && this.store.has(txKey)) {
        throw new ZapVerificationError(
          "REPLAY_DETECTED",
          "This Nano block hash has already been claimed as a zap"
        );
      }
      if (!proven && !validatedReceipt && hasIntentOffset(verified.amountRaw)) {
        // Its payer holds a claim token; do not let someone else use up the alert.
        throw new ZapVerificationError(
          "CLAIM_REQUIRED",
          "This payment belongs to a zap intent and can only be claimed with its claimToken"
        );
      }

      if (!validatedReceipt && params.onBuildReceipt) {
        validatedReceipt = params.onBuildReceipt({
          txHash: verified.txHash,
          recipientAddress: verified.recipientAddress,
          amountRaw: verified.amountRaw.toString(),
          senderPubkey,
          // Strictly use only cryptographically signed zapRequest values in signed receipts.
          targetEventId: validatedReq ? signedTargetEventId : undefined,
          memo: validatedReq ? signedMemo : undefined,
          zapRequest: validatedReq,
        });
        // Never store or publish a receipt that this library would refuse to read back.
        parseAndValidateZapReceipt(validatedReceipt);
      }

      const record: VerifiedZapRecord = {
        txHash: verified.txHash,
        recipientAddress: verified.recipientAddress,
        ...(recipientPubkey ? { recipientPubkey } : {}),
        ...(senderPubkey ? { senderPubkey } : {}),
        ...(senderName ? { senderName } : {}),
        ...(targetEventId ? { targetEventId } : {}),
        amountRaw: verified.amountRaw.toString(),
        amountXno: verified.amountXno,
        ...(displayMemo ? { memo: displayMemo } : {}),
        verifiedAt: this.nowSeconds(),
        ...(verified.blockTimestamp !== undefined ? { blockTimestamp: verified.blockTimestamp } : {}),
        ...(validatedReceipt ? { receipt: validatedReceipt } : {}),
        ...(intent ? { intentId: intent.id } : {}),
        ...(proven ? {} : { anonymous: true }),
      };

      if (usedRequest && this.store.hasUsedRequest(usedRequest.eventId)) {
        throw new ZapVerificationError("REPLAY_DETECTED", "This zap request has already been used");
      }
      this.store.record(record, usedRequest);
      return { zap: record, repeated: false };
    });
  }

  /** Like claimZap, but refuses every block that is already claimed. */
  public async verifyAndClaimZap(params: ClaimZapParams): Promise<VerifiedZapRecord> {
    const { zap, repeated } = await this.claimZap(params);
    if (repeated) {
      throw new ZapVerificationError(
        "REPLAY_DETECTED",
        "This Nano block hash has already been claimed as a zap"
      );
    }
    return zap;
  }
}

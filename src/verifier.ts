import { computeStateBlockHash, publicKeyToNanoAddress } from "./blake2b";
import {
  parseAndValidateZapReceipt,
  parseAndValidateZapRequest,
  sanitizeDisplayText,
} from "./nostr";
import type { ZapReplayStore } from "./store";
import {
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
const ZERO_HASH = "0".repeat(64);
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

export interface NanoZapVerifierOptions {
  rpcUrl: string;
  store: ZapReplayStore;
  verifyPreviousBalance?: boolean;
  fetchImpl?: typeof fetch;
  nowSeconds?: () => number;
  rpcTimeoutMs?: number;
}

export class NanoZapVerifier {
  private readonly rpcUrls: string[];
  public readonly store: ZapReplayStore;
  private readonly verifyPreviousBalance: boolean;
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
    this.verifyPreviousBalance = options.verifyPreviousBalance === true;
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
    const contents = info.contents as
      | {
          type?: unknown;
          account?: unknown;
          previous?: unknown;
          representative?: unknown;
          balance?: unknown;
          link?: unknown;
          link_as_account?: unknown;
        }
      | undefined;
    if (
      !contents ||
      typeof contents !== "object" ||
      contents.type !== "state" ||
      typeof contents.account !== "string" ||
      typeof contents.previous !== "string" ||
      !HEX_64_RE.test(contents.previous) ||
      typeof contents.representative !== "string" ||
      typeof contents.balance !== "string" ||
      !UINT_RE.test(contents.balance) ||
      typeof contents.link !== "string" ||
      !HEX_64_RE.test(contents.link)
    ) {
      throw new ZapVerificationError("HASH_MISMATCH", "Malformed state block contents in block_info");
    }

    // Recompute canonical 176-byte BLAKE2b state block hash to defeat spoofed RPC responses.
    const computedHash = computeStateBlockHash({
      account: contents.account,
      previous: contents.previous,
      representative: contents.representative,
      balance: contents.balance,
      link: contents.link,
    });
    if (!computedHash || computedHash !== txHash) {
      throw new ZapVerificationError("HASH_MISMATCH", "Block contents hash does not match txHash");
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

    if (typeof info.amount !== "string" || !UINT_RE.test(info.amount) || BigInt(info.amount) <= 0n) {
      throw new ZapVerificationError("AMOUNT_MISMATCH", "Invalid or zero block amount");
    }
    const amountRaw = BigInt(info.amount);

    // Optional defense-in-depth: cryptographically verify send delta against previous block balance.
    if (this.verifyPreviousBalance && contents.previous.toUpperCase() !== ZERO_HASH) {
      const prevInfo = await this.postRpc({
        action: "block_info",
        json_block: "true",
        hash: contents.previous.toUpperCase(),
      });
      const prevContents = prevInfo.contents as
        | {
            type?: unknown;
            account?: unknown;
            previous?: unknown;
            representative?: unknown;
            balance?: unknown;
            link?: unknown;
          }
        | undefined;
      if (
        !prevContents ||
        prevContents.type !== "state" ||
        typeof prevContents.account !== "string" ||
        !isValidNanoAddress(prevContents.account) ||
        normalizeNanoAddress(prevContents.account) !== normalizeNanoAddress(contents.account) ||
        typeof prevContents.previous !== "string" ||
        typeof prevContents.representative !== "string" ||
        typeof prevContents.balance !== "string" ||
        !UINT_RE.test(prevContents.balance) ||
        typeof prevContents.link !== "string"
      ) {
        throw new ZapVerificationError("HASH_MISMATCH", "Unable to verify previous state block");
      }
      const prevHash = computeStateBlockHash({
        account: prevContents.account,
        previous: prevContents.previous,
        representative: prevContents.representative,
        balance: prevContents.balance,
        link: prevContents.link,
      });
      if (prevHash !== contents.previous.toUpperCase()) {
        throw new ZapVerificationError("HASH_MISMATCH", "Previous block contents hash mismatch");
      }
      const delta = BigInt(prevContents.balance) - BigInt(contents.balance);
      if (delta !== amountRaw) {
        throw new ZapVerificationError("AMOUNT_MISMATCH", "RPC-reported amount does not match state block balance delta");
      }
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

    return {
      txHash,
      recipientAddress: recipientFromLink,
      amountRaw,
      amountXno: rawToXno(amountRaw),
      ...(blockTimestamp !== undefined ? { blockTimestamp } : {}),
    };
  }

  public verifyAndClaimZap(params: {
    txHash: string;
    expectedRecipient: string;
    expectedRecipientPubkey?: string;
    allowedReceiptSigners?: string[];
    minAmountRaw?: bigint;
    maxBlockAgeSec?: number;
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
  }): Promise<VerifiedZapRecord> {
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
      if (this.store.has(txKey)) {
        throw new ZapVerificationError(
          "REPLAY_DETECTED",
          "This Nano block hash has already been claimed as a zap"
        );
      }

      let expectedAmountRaw: bigint | undefined;
      let senderPubkey: string | undefined;
      let targetEventId: string | undefined = params.targetEventId?.toLowerCase();
      let displayMemo = sanitizeDisplayText(params.memo);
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
        let req;
        try {
          req = parseAndValidateZapRequest(params.zapRequest);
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
        if (senderPubkey && req.senderPubkey !== senderPubkey) {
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
        displayMemo = req.memo ?? displayMemo;
        validatedReq = params.zapRequest as NostrEvent;
      }

      const verified = await this.verifyOnChainSend({
        txHash: txKey,
        expectedRecipient: normExpectedRecipient,
        expectedAmountRaw,
        minAmountRaw: params.minAmountRaw,
        maxBlockAgeSec: params.maxBlockAgeSec,
      });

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
      }

      const record: VerifiedZapRecord = {
        txHash: verified.txHash,
        recipientAddress: verified.recipientAddress,
        ...(recipientPubkey ? { recipientPubkey } : {}),
        ...(senderPubkey ? { senderPubkey } : {}),
        ...(sanitizeDisplayText(params.senderName, 64)
          ? { senderName: sanitizeDisplayText(params.senderName, 64) }
          : {}),
        ...(targetEventId ? { targetEventId } : {}),
        amountRaw: verified.amountRaw.toString(),
        amountXno: verified.amountXno,
        ...(displayMemo ? { memo: displayMemo } : {}),
        verifiedAt: this.nowSeconds(),
        ...(verified.blockTimestamp !== undefined ? { blockTimestamp: verified.blockTimestamp } : {}),
        ...(validatedReceipt ? { receipt: validatedReceipt } : {}),
      };

      this.store.record(record);
      return record;
    });
  }
}

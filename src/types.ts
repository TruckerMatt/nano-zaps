import { tools } from "./nano-web";

export const RAW_PER_XNO = 10n ** 30n;
const XNO_DECIMAL_RE = /^\d{1,12}(?:\.\d{1,30})?$/;
export const HEX_64_RE = /^[0-9a-fA-F]{64}$/;
export const HEX_128_RE = /^[0-9a-fA-F]{128}$/;
export const UINT_RE = /^\d{1,40}$/;

/** Zaps are refused when their block is older than this, unless configured otherwise. */
export const DEFAULT_MAX_BLOCK_AGE_SEC = 3600;

export const KIND_PROFILE = 0;
export const KIND_NANO_ZAP_REQUEST = 9736;
export const KIND_NANO_ZAP_RECEIPT = 9737;

export function xnoToRaw(xno: string): bigint {
  const trimmed = xno.trim();
  if (!XNO_DECIMAL_RE.test(trimmed)) {
    throw new Error(`Invalid XNO decimal amount: "${xno}"`);
  }
  const [whole, frac = ""] = trimmed.split(".");
  return BigInt(whole) * RAW_PER_XNO + BigInt(frac.padEnd(30, "0"));
}

export function rawToXno(raw: bigint | string): string {
  const val = typeof raw === "bigint" ? raw : BigInt(raw);
  if (val < 0n) return `-${rawToXno(-val)}`;
  const whole = val / RAW_PER_XNO;
  const frac = (val % RAW_PER_XNO).toString().padStart(30, "0").replace(/0+$/, "");
  return frac.length > 0 ? `${whole}.${frac}` : whole.toString();
}

export function isValidNanoAddress(address: string): boolean {
  return typeof address === "string" && tools.validateAddress(address);
}

export function normalizeNanoAddress(address: string): string {
  if (address.startsWith("xrb_")) {
    return `nano_${address.slice(4)}`;
  }
  return address;
}

export interface UnsignedNostrEvent {
  pubkey: string;
  created_at: number;
  kind: number;
  tags: string[][];
  content: string;
}

export interface NostrEvent extends UnsignedNostrEvent {
  id: string;
  sig: string;
}

export interface ParsedZapReceipt {
  eventId: string;
  signerPubkey: string;
  recipientPubkey: string;
  recipientAddress: string;
  txHash: string;
  amountRaw: string;
  amountXno: string;
  senderPubkey?: string;
  targetEventId?: string;
  memo?: string;
  createdAt: number;
}

export interface VerifiedZapRecord {
  txHash: string;
  recipientAddress: string;
  recipientPubkey?: string;
  senderPubkey?: string;
  senderName?: string;
  targetEventId?: string;
  amountRaw: string;
  amountXno: string;
  memo?: string;
  verifiedAt: number;
  blockTimestamp?: number;
  receipt?: NostrEvent;
  /** True when nobody proved to be the payer: no name, message or Nostr identity is kept. */
  anonymous?: boolean;
}

export interface SerializedZapState {
  version: 1;
  claimedHashes?: string[];
  /** Unix time each entry of claimedHashes was claimed (absent in 0.1.0 files). */
  claimedAt?: number[];
  zaps: VerifiedZapRecord[];
  usedRequests?: Array<[string, number]>;
  intentKey?: string;
  minBlockTimestamp?: number;
}

export type ZapErrorCode =
  | "INVALID_PARAMS"
  | "INVALID_EVENT"
  | "CLAIM_REQUIRED"
  | "INVALID_CLAIM"
  | "REPLAY_DETECTED"
  | "NOT_CONFIRMED"
  | "WRONG_SUBTYPE"
  | "WRONG_RECIPIENT"
  | "AMOUNT_MISMATCH"
  | "HASH_MISMATCH"
  | "BLOCK_TOO_OLD"
  | "RPC_ERROR";

export interface NanoZapServerOptions {
  /** Creator's Nano receiving address. */
  recipientAddress: string;
  /** Optional creator's Nostr hex pubkey (64-hex). */
  recipientPubkey?: string;
  /** Creator display name shown in overlay & widget config. */
  creatorName?: string;
  /** Comma-separated Nano RPC URL(s). */
  rpcUrl: string;
  /** Optional 64-hex Nostr private key used to sign kind:9737 zap receipts. */
  verifierPrivKey?: string;
  /** Optional trusted receipt signer pubkeys (defaults to [verifierPubkey, recipientPubkey]). */
  allowedReceiptSigners?: string[];
  /** Optional admin Bearer API key for POST /api/zaps/test-alert (min 16 chars). */
  adminApiKey?: string;
  /** Optional Nostr relay ws:// or wss:// URLs to publish signed receipts. */
  nostrRelays?: string[];
  /** Minimum accepted zap amount in XNO (default: "0.0001"). */
  minZapXno?: string;
  /** Maximum accepted block age in seconds (default: 3600). */
  maxBlockAgeSec?: number;
  /** Path to atomic 0600 JSON replay-protection state file. */
  stateFile?: string;
  /** Bind host (default: 127.0.0.1). */
  host?: string;
  /** Bind port (default: 4050; 0 for ephemeral). */
  port?: number;
  /**
   * Take the client IP from the last X-Forwarded-For entry. Turn on only behind a
   * reverse proxy that sets this header, otherwise clients can choose their own IP.
   */
  trustProxy?: boolean;
  /** Explicit CORS origin for embeddable creator widgets. */
  corsOrigin?: string;
  /** Custom fetch implementation for testing. */
  fetchImpl?: typeof fetch;
  /** Custom clock (unix seconds) for testing. */
  nowSeconds?: () => number;
}

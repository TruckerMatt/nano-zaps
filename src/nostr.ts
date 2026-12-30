import { createHash } from "node:crypto";
import { schnorr } from "@noble/curves/secp256k1";
import {
  HEX_128_RE,
  HEX_64_RE,
  isValidNanoAddress,
  KIND_NANO_ZAP_RECEIPT,
  KIND_NANO_ZAP_REQUEST,
  KIND_PROFILE,
  normalizeNanoAddress,
  rawToXno,
  UINT_RE,
  type NostrEvent,
  type ParsedZapReceipt,
  type UnsignedNostrEvent,
} from "./types";

const MAX_EVENT_CONTENT_LEN = 4096;
const MAX_MEMO_LEN = 280;
const MAX_TAGS = 64;
const MAX_TAG_ITEMS = 16;
const MAX_TAG_ITEM_LEN = 2048;

// Strip ASCII C0/DEL, C1 controls, bidi overrides/isolates, zero-width & line/para separators.
const UNSAFE_DISPLAY_CHARS_RE =
  /[\x00-\x1f\x7f-\x9f\u061c\u200b-\u200f\u2028-\u202e\u2066-\u2069\ufeff]/g;

function bytesToLowerHex(bytes: Uint8Array): string {
  let out = "";
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i].toString(16).padStart(2, "0");
  }
  return out;
}

function hexToBytes(hex: string): Uint8Array {
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = Number.parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export function generateNostrKeyPair(): { privateKeyHex: string; publicKeyHex: string } {
  const privBytes = schnorr.utils.randomPrivateKey();
  const pubBytes = schnorr.getPublicKey(privBytes);
  return {
    privateKeyHex: bytesToLowerHex(privBytes),
    publicKeyHex: bytesToLowerHex(pubBytes),
  };
}

export function getPublicKeyHex(privHex: string): string {
  if (!HEX_64_RE.test(privHex)) {
    throw new Error("Nostr private key must be a 64-character hex string");
  }
  return bytesToLowerHex(schnorr.getPublicKey(hexToBytes(privHex.toLowerCase())));
}

export function isValidNostrEventShape(value: unknown): value is NostrEvent {
  if (!value || typeof value !== "object" || Array.isArray(value)) return false;
  const e = value as Partial<NostrEvent>;
  if (
    typeof e.id !== "string" ||
    !HEX_64_RE.test(e.id) ||
    typeof e.pubkey !== "string" ||
    !HEX_64_RE.test(e.pubkey) ||
    typeof e.sig !== "string" ||
    !HEX_128_RE.test(e.sig) ||
    typeof e.created_at !== "number" ||
    !Number.isSafeInteger(e.created_at) ||
    e.created_at <= 0 ||
    typeof e.kind !== "number" ||
    !Number.isInteger(e.kind) ||
    e.kind < 0 ||
    typeof e.content !== "string" ||
    e.content.length > MAX_EVENT_CONTENT_LEN ||
    !Array.isArray(e.tags) ||
    e.tags.length > MAX_TAGS
  ) {
    return false;
  }
  for (const tag of e.tags) {
    if (!Array.isArray(tag) || tag.length === 0 || tag.length > MAX_TAG_ITEMS) return false;
    if (!tag.every((item) => typeof item === "string" && item.length <= MAX_TAG_ITEM_LEN)) return false;
  }
  return true;
}

export function computeEventId(event: UnsignedNostrEvent): string {
  const serialized = JSON.stringify([
    0,
    event.pubkey.toLowerCase(),
    event.created_at,
    event.kind,
    event.tags,
    event.content,
  ]);
  return createHash("sha256").update(serialized, "utf8").digest("hex").toLowerCase();
}

export function signNostrEvent(unsigned: UnsignedNostrEvent, privHex: string): NostrEvent {
  if (!HEX_64_RE.test(privHex)) {
    throw new Error("Nostr private key must be a 64-character hex string");
  }
  const pubkey = getPublicKeyHex(privHex);
  if (unsigned.pubkey.toLowerCase() !== pubkey) {
    throw new Error("Event pubkey does not match signing private key");
  }
  const normalized: UnsignedNostrEvent = {
    pubkey,
    created_at: unsigned.created_at,
    kind: unsigned.kind,
    tags: unsigned.tags,
    content: unsigned.content,
  };
  const id = computeEventId(normalized);
  const sig = bytesToLowerHex(schnorr.sign(hexToBytes(id), hexToBytes(privHex.toLowerCase())));
  return { ...normalized, id, sig };
}

export function verifyNostrEvent(event: unknown): event is NostrEvent {
  if (!isValidNostrEventShape(event)) return false;
  const expectedId = computeEventId({
    pubkey: event.pubkey,
    created_at: event.created_at,
    kind: event.kind,
    tags: event.tags,
    content: event.content,
  });
  if (expectedId !== event.id.toLowerCase()) return false;
  try {
    return schnorr.verify(
      hexToBytes(event.sig.toLowerCase()),
      hexToBytes(expectedId),
      hexToBytes(event.pubkey.toLowerCase())
    );
  } catch {
    return false;
  }
}

export function sanitizeDisplayText(
  text: string | undefined,
  maxLen = MAX_MEMO_LEN
): string | undefined {
  if (typeof text !== "string") return undefined;
  const cleaned = text.replace(UNSAFE_DISPLAY_CHARS_RE, " ").trim().slice(0, maxLen);
  return cleaned.length > 0 ? cleaned : undefined;
}

function getUniqueTagValue(
  tags: string[][],
  name: string
): { present: boolean; value?: string; conflict: boolean } {
  let found: string | undefined;
  let present = false;
  for (const tag of tags) {
    if (tag[0] !== name) continue;
    if (tag.length < 2 || typeof tag[1] !== "string") {
      return { present: true, conflict: true };
    }
    const val = tag[1];
    if (!present) {
      present = true;
      found = val;
    } else if (found !== val) {
      return { present: true, value: found, conflict: true };
    }
  }
  return { present, value: found, conflict: false };
}

export function extractNanoAddressFromProfile(event: unknown): string {
  if (!verifyNostrEvent(event)) {
    throw new Error("Invalid Nostr profile event signature");
  }
  if (event.kind !== KIND_PROFILE) {
    throw new Error(`Expected kind:${KIND_PROFILE} profile event, got kind:${event.kind}`);
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(event.content);
  } catch {
    throw new Error("Profile event content is not valid JSON");
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new Error("Profile event content must be a JSON object");
  }
  const nanoAddr = (parsed as { nano_address?: unknown }).nano_address;
  if (typeof nanoAddr !== "string" || !isValidNanoAddress(nanoAddr)) {
    throw new Error("Profile event is missing a valid 'nano_address' field");
  }
  return normalizeNanoAddress(nanoAddr);
}

export function buildZapRequest(params: {
  senderPrivHex: string;
  recipientPubkey: string;
  recipientAddress: string;
  amountRaw: string;
  targetEventId?: string;
  memo?: string;
  relays?: string[];
  createdAt?: number;
}): NostrEvent {
  if (!HEX_64_RE.test(params.recipientPubkey)) {
    throw new Error("recipientPubkey must be 64-character hex");
  }
  if (!isValidNanoAddress(params.recipientAddress)) {
    throw new Error("Invalid recipientAddress");
  }
  if (!UINT_RE.test(params.amountRaw) || BigInt(params.amountRaw) <= 0n) {
    throw new Error("amountRaw must be a positive integer string");
  }
  if (params.targetEventId !== undefined && !HEX_64_RE.test(params.targetEventId)) {
    throw new Error("targetEventId must be 64-character hex");
  }
  const pubkey = getPublicKeyHex(params.senderPrivHex);
  const tags: string[][] = [
    ["p", params.recipientPubkey.toLowerCase()],
    ["nano", normalizeNanoAddress(params.recipientAddress)],
    ["amount", params.amountRaw],
  ];
  if (params.targetEventId) {
    tags.push(["e", params.targetEventId.toLowerCase()]);
  }
  if (params.relays && params.relays.length > 0) {
    tags.push(["relays", ...params.relays.slice(0, 8)]);
  }
  const content = sanitizeDisplayText(params.memo) ?? "";
  return signNostrEvent(
    {
      pubkey,
      created_at: params.createdAt ?? Math.floor(Date.now() / 1000),
      kind: KIND_NANO_ZAP_REQUEST,
      tags,
      content,
    },
    params.senderPrivHex
  );
}

export interface ParsedZapRequest {
  eventId: string;
  senderPubkey: string;
  recipientPubkey: string;
  recipientAddress: string;
  amountRaw: string;
  targetEventId?: string;
  memo?: string;
  createdAt: number;
}

export function parseAndValidateZapRequest(event: unknown): ParsedZapRequest {
  if (!verifyNostrEvent(event)) {
    throw new Error("Invalid Nostr zap request signature or event id");
  }
  if (event.kind !== KIND_NANO_ZAP_REQUEST) {
    throw new Error(`Expected kind:${KIND_NANO_ZAP_REQUEST} zap request, got kind:${event.kind}`);
  }
  const pTag = getUniqueTagValue(event.tags, "p");
  const nanoTag = getUniqueTagValue(event.tags, "nano");
  const amountTag = getUniqueTagValue(event.tags, "amount");
  const eTag = getUniqueTagValue(event.tags, "e");

  if (pTag.conflict || nanoTag.conflict || amountTag.conflict || eTag.conflict) {
    throw new Error("Conflicting or malformed duplicate tags in zap request");
  }
  if (!pTag.value || !HEX_64_RE.test(pTag.value)) {
    throw new Error("Zap request missing valid 'p' recipient pubkey tag");
  }
  if (!nanoTag.value || !isValidNanoAddress(nanoTag.value)) {
    throw new Error("Zap request missing valid 'nano' address tag");
  }
  if (!amountTag.value || !UINT_RE.test(amountTag.value) || BigInt(amountTag.value) <= 0n) {
    throw new Error("Zap request missing valid positive 'amount' raw tag");
  }
  if (eTag.present && (!eTag.value || !HEX_64_RE.test(eTag.value))) {
    throw new Error("Zap request has invalid 'e' target event tag");
  }

  return {
    eventId: event.id.toLowerCase(),
    senderPubkey: event.pubkey.toLowerCase(),
    recipientPubkey: pTag.value.toLowerCase(),
    recipientAddress: normalizeNanoAddress(nanoTag.value),
    amountRaw: amountTag.value,
    ...(eTag.value ? { targetEventId: eTag.value.toLowerCase() } : {}),
    ...(sanitizeDisplayText(event.content) ? { memo: sanitizeDisplayText(event.content) } : {}),
    createdAt: event.created_at,
  };
}

/**
 * The request exactly as a receipt embeds it: only the signed NIP-01 fields, and
 * short enough for the receipt's `description` tag to stay valid.
 */
export function serializeZapRequest(event: NostrEvent): string {
  const { id, pubkey, created_at, kind, tags, content, sig } = event;
  const json = JSON.stringify({ id, pubkey, created_at, kind, tags, content, sig });
  if (json.length > MAX_TAG_ITEM_LEN) {
    throw new Error(`Zap request is too long to embed (${json.length} > ${MAX_TAG_ITEM_LEN} characters)`);
  }
  return json;
}

export function buildZapReceipt(params: {
  signerPrivHex: string;
  recipientPubkey: string;
  recipientAddress: string;
  txHash: string;
  amountRaw: string;
  senderPubkey?: string;
  targetEventId?: string;
  memo?: string;
  zapRequest?: NostrEvent;
  createdAt?: number;
}): NostrEvent {
  if (!HEX_64_RE.test(params.recipientPubkey)) {
    throw new Error("recipientPubkey must be 64-character hex");
  }
  if (!isValidNanoAddress(params.recipientAddress)) {
    throw new Error("Invalid recipientAddress");
  }
  if (!HEX_64_RE.test(params.txHash)) {
    throw new Error("txHash must be 64-character hex");
  }
  if (!UINT_RE.test(params.amountRaw) || BigInt(params.amountRaw) <= 0n) {
    throw new Error("amountRaw must be a positive integer string");
  }
  if (params.senderPubkey !== undefined && !HEX_64_RE.test(params.senderPubkey)) {
    throw new Error("senderPubkey must be 64-character hex");
  }
  if (params.targetEventId !== undefined && !HEX_64_RE.test(params.targetEventId)) {
    throw new Error("targetEventId must be 64-character hex");
  }

  const pubkey = getPublicKeyHex(params.signerPrivHex);
  const normAddr = normalizeNanoAddress(params.recipientAddress);
  const tags: string[][] = [
    ["p", params.recipientPubkey.toLowerCase()],
    ["nano", normAddr],
    ["tx", params.txHash.toUpperCase()],
    ["amount", params.amountRaw],
    ["xno", rawToXno(params.amountRaw)],
  ];
  if (params.zapRequest) {
    const reqE = getUniqueTagValue(params.zapRequest.tags, "e");
    if (params.targetEventId !== undefined && reqE.value?.toLowerCase() !== params.targetEventId.toLowerCase()) {
      throw new Error("Receipt targetEventId must match embedded zapRequest 'e' tag");
    }
    if (params.senderPubkey !== undefined && params.senderPubkey.toLowerCase() !== params.zapRequest.pubkey.toLowerCase()) {
      throw new Error("Receipt senderPubkey must match embedded zapRequest pubkey");
    }
  }

  const effectiveSender = params.senderPubkey ?? params.zapRequest?.pubkey;
  if (effectiveSender) {
    tags.push(["P", effectiveSender.toLowerCase()]);
  }
  if (params.targetEventId) {
    tags.push(["e", params.targetEventId.toLowerCase()]);
  }
  if (params.zapRequest) {
    tags.push(["description", serializeZapRequest(params.zapRequest)]);
  }
  const content = sanitizeDisplayText(params.memo ?? params.zapRequest?.content) ?? "";
  return signNostrEvent(
    {
      pubkey,
      created_at: params.createdAt ?? Math.floor(Date.now() / 1000),
      kind: KIND_NANO_ZAP_RECEIPT,
      tags,
      content,
    },
    params.signerPrivHex
  );
}

export function parseAndValidateZapReceipt(event: unknown): ParsedZapReceipt {
  if (!verifyNostrEvent(event)) {
    throw new Error("Invalid Nostr zap receipt signature or event id");
  }
  if (event.kind !== KIND_NANO_ZAP_RECEIPT) {
    throw new Error(`Expected kind:${KIND_NANO_ZAP_RECEIPT} zap receipt, got kind:${event.kind}`);
  }

  const pTag = getUniqueTagValue(event.tags, "p");
  const nanoTag = getUniqueTagValue(event.tags, "nano");
  const txTag = getUniqueTagValue(event.tags, "tx");
  const amountTag = getUniqueTagValue(event.tags, "amount");
  const xnoTag = getUniqueTagValue(event.tags, "xno");
  const senderTag = getUniqueTagValue(event.tags, "P");
  const eTag = getUniqueTagValue(event.tags, "e");
  const descTag = getUniqueTagValue(event.tags, "description");

  if (
    pTag.conflict ||
    nanoTag.conflict ||
    txTag.conflict ||
    amountTag.conflict ||
    xnoTag.conflict ||
    senderTag.conflict ||
    eTag.conflict ||
    descTag.conflict
  ) {
    throw new Error("Conflicting or malformed duplicate tags in zap receipt");
  }
  if (!pTag.value || !HEX_64_RE.test(pTag.value)) {
    throw new Error("Zap receipt missing valid 'p' recipient pubkey tag");
  }
  if (!nanoTag.value || !isValidNanoAddress(nanoTag.value)) {
    throw new Error("Zap receipt missing valid 'nano' address tag");
  }
  if (!txTag.value || !HEX_64_RE.test(txTag.value)) {
    throw new Error("Zap receipt missing valid 'tx' 64-hex block hash tag");
  }
  if (!amountTag.value || !UINT_RE.test(amountTag.value) || BigInt(amountTag.value) <= 0n) {
    throw new Error("Zap receipt missing valid positive 'amount' raw tag");
  }

  const recipientPubkey = pTag.value.toLowerCase();
  const recipientAddress = normalizeNanoAddress(nanoTag.value);
  const txHash = txTag.value.toUpperCase();
  const amountRaw = amountTag.value;
  const amountXno = rawToXno(amountRaw);

  if (xnoTag.present && xnoTag.value !== amountXno) {
    throw new Error(
      `Zap receipt 'xno' tag (${xnoTag.value}) does not match 'amount' (${amountXno})`
    );
  }
  if (senderTag.present && (!senderTag.value || !HEX_64_RE.test(senderTag.value))) {
    throw new Error("Zap receipt has invalid 'P' sender pubkey tag");
  }
  if (eTag.present && (!eTag.value || !HEX_64_RE.test(eTag.value))) {
    throw new Error("Zap receipt has invalid 'e' target event tag");
  }

  let resolvedSenderPubkey = senderTag.value?.toLowerCase();
  let resolvedTargetEventId = eTag.value?.toLowerCase();

  if (descTag.present) {
    if (!descTag.value) {
      throw new Error("Zap receipt 'description' tag must not be empty");
    }
    let reqObj: unknown;
    try {
      reqObj = JSON.parse(descTag.value);
    } catch {
      throw new Error("Zap receipt 'description' tag is not valid JSON");
    }
    const req = parseAndValidateZapRequest(reqObj);
    if (req.recipientPubkey !== recipientPubkey) {
      throw new Error("Embedded zap request 'p' tag does not match receipt");
    }
    if (req.recipientAddress !== recipientAddress) {
      throw new Error("Embedded zap request 'nano' tag does not match receipt");
    }
    if (req.amountRaw !== amountRaw) {
      throw new Error("Embedded zap request 'amount' tag does not match receipt");
    }
    if (req.targetEventId !== undefined && resolvedTargetEventId !== req.targetEventId) {
      throw new Error("Embedded zap request 'e' tag does not match receipt");
    }
    if (resolvedTargetEventId !== undefined && req.targetEventId !== resolvedTargetEventId) {
      throw new Error("Receipt 'e' tag does not match embedded zap request");
    }
    if (resolvedSenderPubkey && resolvedSenderPubkey !== req.senderPubkey) {
      throw new Error("Embedded zap request pubkey does not match receipt 'P' tag");
    }
    resolvedSenderPubkey = req.senderPubkey;
  }

  return {
    eventId: event.id.toLowerCase(),
    signerPubkey: event.pubkey.toLowerCase(),
    recipientPubkey,
    recipientAddress,
    txHash,
    amountRaw,
    amountXno,
    ...(resolvedSenderPubkey ? { senderPubkey: resolvedSenderPubkey } : {}),
    ...(resolvedTargetEventId ? { targetEventId: resolvedTargetEventId } : {}),
    ...(sanitizeDisplayText(event.content) ? { memo: sanitizeDisplayText(event.content) } : {}),
    createdAt: event.created_at,
  };
}

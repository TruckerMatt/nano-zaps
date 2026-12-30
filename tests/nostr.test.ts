import { describe, expect, it } from "vitest";
import {
  buildZapReceipt,
  buildZapRequest,
  extractNanoAddressFromProfile,
  generateNostrKeyPair,
  parseAndValidateZapReceipt,
  sanitizeDisplayText,
  signNostrEvent,
  verifyNostrEvent,
} from "../src/nostr";
import { KIND_PROFILE, xnoToRaw } from "../src/types";

const CREATOR_ADDR = "nano_1b5ggqf3bue5urkm3k6xh9a5iwz6jsqi5d8kd3br5h1gomrmbjofn4a7e11d";
const XRB_ADDR = `xrb_${CREATOR_ADDR.slice(5)}`;
const TX_HASH = "a".repeat(64);
const TARGET_EVENT = "b".repeat(64);

describe("Nostr BIP-340 Schnorr & Nano Zap Protocol", () => {
  it("extracts and normalizes nano_address from verified kind:0 profile events", () => {
    const creator = generateNostrKeyPair();
    const profile = signNostrEvent(
      {
        pubkey: creator.publicKeyHex,
        created_at: 1_750_000_000,
        kind: KIND_PROFILE,
        tags: [],
        content: JSON.stringify({ name: "TruckerMatt", nano_address: XRB_ADDR }),
      },
      creator.privateKeyHex
    );

    expect(verifyNostrEvent(profile)).toBe(true);
    expect(extractNanoAddressFromProfile(profile)).toBe(CREATOR_ADDR);

    // Tampered content breaks signature
    expect(() =>
      extractNanoAddressFromProfile({ ...profile, content: JSON.stringify({ nano_address: CREATOR_ADDR }) })
    ).toThrow(/signature/i);
  });

  it("signs, verifies, and cross-checks kind:9736 zap requests and kind:9737 zap receipts", () => {
    const sender = generateNostrKeyPair();
    const creator = generateNostrKeyPair();
    const verifier = generateNostrKeyPair();
    const amtRaw = xnoToRaw("0.01").toString();

    const zapReq = buildZapRequest({
      senderPrivHex: sender.privateKeyHex,
      recipientPubkey: creator.publicKeyHex,
      recipientAddress: CREATOR_ADDR,
      amountRaw: amtRaw,
      targetEventId: TARGET_EVENT,
      memo: "Great livestream!",
      createdAt: 1_750_000_000,
    });
    expect(verifyNostrEvent(zapReq)).toBe(true);

    const receipt = buildZapReceipt({
      signerPrivHex: verifier.privateKeyHex,
      recipientPubkey: creator.publicKeyHex,
      recipientAddress: CREATOR_ADDR,
      txHash: TX_HASH,
      amountRaw: amtRaw,
      targetEventId: TARGET_EVENT,
      zapRequest: zapReq,
      createdAt: 1_750_000_005,
    });

    const parsed = parseAndValidateZapReceipt(receipt);
    expect(parsed.signerPubkey).toBe(verifier.publicKeyHex);
    expect(parsed.recipientPubkey).toBe(creator.publicKeyHex);
    expect(parsed.senderPubkey).toBe(sender.publicKeyHex);
    expect(parsed.txHash).toBe(TX_HASH.toUpperCase());
    expect(parsed.amountXno).toBe("0.01");
    expect(parsed.targetEventId).toBe(TARGET_EVENT);
    expect(parsed.memo).toBe("Great livestream!");

    // Reject conflicting duplicate tags
    const dupTagReceipt = signNostrEvent(
      {
        pubkey: verifier.publicKeyHex,
        created_at: 1_750_000_005,
        kind: 9737,
        tags: [...receipt.tags, ["amount", xnoToRaw("0.02").toString()]],
        content: receipt.content,
      },
      verifier.privateKeyHex
    );
    expect(() => parseAndValidateZapReceipt(dupTagReceipt)).toThrow(/duplicate/i);

    // Reject mismatched xno tag
    const badXnoReceipt = signNostrEvent(
      {
        pubkey: verifier.publicKeyHex,
        created_at: 1_750_000_005,
        kind: 9737,
        tags: receipt.tags.map((t) => (t[0] === "xno" ? ["xno", "999"] : t)),
        content: receipt.content,
      },
      verifier.privateKeyHex
    );
    expect(() => parseAndValidateZapReceipt(badXnoReceipt)).toThrow(/xno/i);

    // Reject mismatched embedded zapRequest amount
    const wrongAmtReq = buildZapRequest({
      senderPrivHex: sender.privateKeyHex,
      recipientPubkey: creator.publicKeyHex,
      recipientAddress: CREATOR_ADDR,
      amountRaw: xnoToRaw("0.02").toString(),
      createdAt: 1_750_000_000,
    });
    const mismatchedReceipt = buildZapReceipt({
      signerPrivHex: verifier.privateKeyHex,
      recipientPubkey: creator.publicKeyHex,
      recipientAddress: CREATOR_ADDR,
      txHash: TX_HASH,
      amountRaw: amtRaw,
      zapRequest: wrongAmtReq,
      createdAt: 1_750_000_005,
    });
    expect(() => parseAndValidateZapReceipt(mismatchedReceipt)).toThrow(/amount/i);

    // Reject empty description tag & malformed tag without value
    const emptyDescReceipt = signNostrEvent(
      {
        pubkey: verifier.publicKeyHex,
        created_at: 1_750_000_005,
        kind: 9737,
        tags: [...receipt.tags.filter((t) => t[0] !== "description"), ["description", ""]],
        content: receipt.content,
      },
      verifier.privateKeyHex
    );
    expect(() => parseAndValidateZapReceipt(emptyDescReceipt)).toThrow(/empty/i);

    // Reject bidi override, zero-width, and C1 control characters in display text
    expect(sanitizeDisplayText("Alice\u202e\u200b\u0085Bob")).toBe("Alice   Bob");
  });
});

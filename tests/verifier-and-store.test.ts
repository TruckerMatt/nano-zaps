import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { nanoAddressToPublicKey, bytesToHex } from "../src/blake2b";
import {
  buildZapReceipt,
  buildZapRequest,
  generateNostrKeyPair,
  signNostrEvent,
} from "../src/nostr";
import { ZapReplayStore } from "../src/store";
import { xnoToRaw } from "../src/types";
import { NanoZapVerifier } from "../src/verifier";
import { CREATOR_ADDR, OTHER_ADDR, TestLedger } from "./helpers";

const tempDirs: string[] = [];

afterEach(() => {
  while (tempDirs.length > 0) {
    rmSync(tempDirs.pop()!, { recursive: true, force: true });
  }
});

describe("NanoZapVerifier & ZapReplayStore", () => {
  it("verifies real state block hash, rejects spoofing/wrong subtype/unconfirmed/wrong recipient, and blocks concurrent replays", async () => {
    const dir = mkdtempSync(join(tmpdir(), "nano-zaps-store-"));
    tempDirs.push(dir);
    const stateFile = join(dir, "zaps.zaps-state.json");

    const nowSec = 1_750_000_000;
    const ledger = new TestLedger();
    const valid = ledger.send(CREATOR_ADDR, xnoToRaw("0.025"), nowSec - 10);
    const wrongRecipient = ledger.send(OTHER_ADDR, xnoToRaw("0.025"), nowSec - 10);

    let rpcMode: "ok" | "unconfirmed" | "receive" | "spoofed" = "ok";
    const mockFetch: typeof fetch = async (_url, init) => {
      const body = JSON.parse(String(init?.body ?? "{}")) as { hash?: string };
      const target = body.hash === wrongRecipient.hash ? wrongRecipient : valid;
      if (rpcMode === "unconfirmed") {
        return Response.json({ confirmed: "false", subtype: "send", amount: target.amountRaw.toString(), contents: target.signed });
      }
      if (rpcMode === "receive") {
        return Response.json({ confirmed: "true", subtype: "receive", amount: target.amountRaw.toString(), contents: target.signed });
      }
      if (rpcMode === "spoofed") {
        return Response.json({
          confirmed: "true",
          subtype: "send",
          amount: target.amountRaw.toString(),
          contents: { ...target.signed, link: bytesToHex(nanoAddressToPublicKey(OTHER_ADDR)!) },
        });
      }
      return ledger.fetch(_url, init);
    };

    const store = new ZapReplayStore({ stateFile });
    const verifier = new NanoZapVerifier({
      rpcUrl: "https://mock-rpc.local",
      store,
      fetchImpl: mockFetch,
      nowSeconds: () => nowSec,
    });

    // Reject unconfirmed, wrong subtype, spoofed RPC contents, and wrong recipient
    rpcMode = "unconfirmed";
    await expect(
      verifier.verifyOnChainSend({ txHash: valid.hash, expectedRecipient: CREATOR_ADDR })
    ).rejects.toMatchObject({ code: "NOT_CONFIRMED" });

    rpcMode = "receive";
    await expect(
      verifier.verifyOnChainSend({ txHash: valid.hash, expectedRecipient: CREATOR_ADDR })
    ).rejects.toMatchObject({ code: "WRONG_SUBTYPE" });

    rpcMode = "spoofed";
    await expect(
      verifier.verifyOnChainSend({ txHash: valid.hash, expectedRecipient: CREATOR_ADDR })
    ).rejects.toMatchObject({ code: "HASH_MISMATCH" });

    rpcMode = "ok";
    await expect(
      verifier.verifyOnChainSend({ txHash: wrongRecipient.hash, expectedRecipient: CREATOR_ADDR })
    ).rejects.toMatchObject({ code: "WRONG_RECIPIENT" });

    // Reject block older than maxBlockAgeSec
    await expect(
      verifier.verifyOnChainSend({
        txHash: valid.hash,
        expectedRecipient: CREATOR_ADDR,
        maxBlockAgeSec: 5,
      })
    ).rejects.toMatchObject({ code: "BLOCK_TOO_OLD" });

    // Concurrent replay storm on the same txHash -> EXACTLY 1 succeeds, 3 fail with REPLAY_DETECTED!
    const sender = generateNostrKeyPair();
    const creator = generateNostrKeyPair();
    const signer = generateNostrKeyPair();
    const zapReq = buildZapRequest({
      senderPrivHex: sender.privateKeyHex,
      recipientPubkey: creator.publicKeyHex,
      recipientAddress: CREATOR_ADDR,
      amountRaw: valid.amountRaw.toString(),
      memo: "First!",
      createdAt: nowSec,
    });
    const receipt = buildZapReceipt({
      signerPrivHex: signer.privateKeyHex,
      recipientPubkey: creator.publicKeyHex,
      recipientAddress: CREATOR_ADDR,
      txHash: valid.hash,
      amountRaw: valid.amountRaw.toString(),
      zapRequest: zapReq,
      createdAt: nowSec,
    });

    const attempts = await Promise.allSettled([
      verifier.verifyAndClaimZap({
        txHash: valid.hash,
        expectedRecipient: CREATOR_ADDR,
        allowedReceiptSigners: [signer.publicKeyHex],
        receipt,
      }),
      verifier.verifyAndClaimZap({
        txHash: valid.hash,
        expectedRecipient: CREATOR_ADDR,
        allowedReceiptSigners: [signer.publicKeyHex],
        receipt,
      }),
      verifier.verifyAndClaimZap({
        txHash: valid.hash,
        expectedRecipient: CREATOR_ADDR,
        allowedReceiptSigners: [signer.publicKeyHex],
        receipt,
      }),
      verifier.verifyAndClaimZap({
        txHash: valid.hash,
        expectedRecipient: CREATOR_ADDR,
        allowedReceiptSigners: [signer.publicKeyHex],
        receipt,
      }),
    ]);
    const ok = attempts.filter((r) => r.status === "fulfilled");
    const err = attempts.filter((r) => r.status === "rejected");
    expect(ok.length).toBe(1);
    expect(err.length).toBe(3);

    // Persisted replay protection survives reload!
    const reloaded = new ZapReplayStore({ stateFile });
    expect(reloaded.has(valid.hash)).toBe(true);
    expect(reloaded.list(0).length).toBe(1);

    // Missing local_timestamp fails closed when maxBlockAgeSec is set
    const noTsVerifier = new NanoZapVerifier({
      rpcUrl: "https://mock-rpc.local",
      store: new ZapReplayStore(),
      fetchImpl: async (url, init) =>
        Response.json({
          ...((await (await ledger.fetch(url, init)).json()) as object),
          local_timestamp: "0",
        }),
      nowSeconds: () => nowSec,
    });
    await expect(
      noTsVerifier.verifyOnChainSend({
        txHash: valid.hash,
        expectedRecipient: CREATOR_ADDR,
        maxBlockAgeSec: 60,
      })
    ).rejects.toMatchObject({ code: "BLOCK_TOO_OLD" });

    // A zap request counts only together with an intent for the same payment
    const intent = {
      id: "1".repeat(32),
      recipientAddress: CREATOR_ADDR,
      amountRaw: valid.amountRaw.toString(),
      issuedAt: nowSec - 20,
      expiresAt: nowSec + 3600,
    };

    // Duplicate conflicting tag on zapRequest rejected by verifyAndClaimZap
    const dupReq = signNostrEvent(
      {
        pubkey: sender.publicKeyHex,
        created_at: nowSec,
        kind: 9736,
        tags: [...zapReq.tags, ["amount", xnoToRaw("999").toString()]],
        content: "bad",
      },
      sender.privateKeyHex
    );
    await expect(
      noTsVerifier.verifyAndClaimZap({
        txHash: valid.hash,
        expectedRecipient: CREATOR_ADDR,
        intent,
        zapRequest: dupReq,
      })
    ).rejects.toMatchObject({ code: "INVALID_EVENT" });

    // Claimed hash index persists beyond 500 UI history records (zero dust-eviction replay!)
    const histStore = new ZapReplayStore({ stateFile });
    const firstHash = "f".repeat(64);
    histStore.record({
      txHash: firstHash,
      recipientAddress: CREATOR_ADDR,
      amountRaw: xnoToRaw("1").toString(),
      amountXno: "1",
      verifiedAt: nowSec,
    });
    for (let i = 0; i < 505; i++) {
      histStore.record({
        txHash: (i + 1).toString(16).padStart(64, "0"),
        recipientAddress: CREATOR_ADDR,
        amountRaw: xnoToRaw("0.0001").toString(),
        amountXno: "0.0001",
        verifiedAt: nowSec + i,
      });
    }
    expect(histStore.has(firstHash)).toBe(true);
    expect(histStore.list(200).length).toBe(200);
    const reloadedHist = new ZapReplayStore({ stateFile });
    expect(reloadedHist.has(firstHash)).toBe(true);

    // Omitted allowedReceiptSigners fails closed when a receipt is supplied
    await expect(
      noTsVerifier.verifyAndClaimZap({
        txHash: valid.hash,
        expectedRecipient: CREATOR_ADDR,
        receipt,
      })
    ).rejects.toMatchObject({ code: "INVALID_EVENT" });

    // Unauthenticated memo/targetEventId do NOT leak into server-signed kind:9737 receipt when zapRequest omits them
    const blankReq = buildZapRequest({
      senderPrivHex: sender.privateKeyHex,
      recipientPubkey: creator.publicKeyHex,
      recipientAddress: CREATOR_ADDR,
      amountRaw: valid.amountRaw.toString(),
      createdAt: nowSec,
    });
    const okVerifier = new NanoZapVerifier({
      rpcUrl: "https://mock-rpc.local",
      store: new ZapReplayStore(),
      fetchImpl: mockFetch,
      nowSeconds: () => nowSec,
    });
    const claimed = await okVerifier.verifyAndClaimZap({
      txHash: valid.hash,
      expectedRecipient: CREATOR_ADDR,
      intent,
      zapRequest: blankReq,
      memo: "Phishing text",
      targetEventId: "c".repeat(64),
      onBuildReceipt: (v) =>
        buildZapReceipt({
          signerPrivHex: signer.privateKeyHex,
          recipientPubkey: creator.publicKeyHex,
          recipientAddress: v.recipientAddress,
          txHash: v.txHash,
          amountRaw: v.amountRaw,
          senderPubkey: v.senderPubkey,
          targetEventId: v.targetEventId,
          memo: v.memo,
          zapRequest: v.zapRequest,
        }),
    });
    expect(claimed.receipt?.content).toBe("");
    expect(claimed.receipt?.tags.some((t) => t[0] === "e")).toBe(false);
  });
});

import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { computeStateBlockHash, nanoAddressToPublicKey, bytesToHex } from "../src/blake2b";
import { block, wallet } from "../src/nano-web";
import {
  buildZapReceipt,
  buildZapRequest,
  generateNostrKeyPair,
  signNostrEvent,
} from "../src/nostr";
import { ZapReplayStore } from "../src/store";
import { xnoToRaw } from "../src/types";
import { NanoZapVerifier } from "../src/verifier";

const SENDER_SEED = "0000000000000000000000000000000000000000000000000000000000000055";
const CREATOR_ADDR = "nano_1b5ggqf3bue5urkm3k6xh9a5iwz6jsqi5d8kd3br5h1gomrmbjofn4a7e11d";
const OTHER_ADDR = "nano_3t6k35gi95xu6tergt6p69ck76ogmitsa8mnijtpxm9fkcm736xtoncuohr3";
const tempDirs: string[] = [];

afterEach(() => {
  while (tempDirs.length > 0) {
    rmSync(tempDirs.pop()!, { recursive: true, force: true });
  }
});

function makeSignedSend(to: string, amountXno: string) {
  const acct = wallet.legacyAccounts(SENDER_SEED, 0, 0)[0];
  const signed = block.send(
    {
      walletBalanceRaw: xnoToRaw("1.0").toString(),
      fromAddress: acct.address,
      toAddress: to,
      representativeAddress: acct.address,
      frontier: "1".repeat(64),
      amountRaw: xnoToRaw(amountXno).toString(),
      work: "0123456789abcdef",
    },
    acct.privateKey
  );
  const hash = computeStateBlockHash(signed)!;
  return { hash, signed, amountRaw: xnoToRaw(amountXno) };
}

describe("NanoZapVerifier & ZapReplayStore", () => {
  it("verifies real state block hash, rejects spoofing/wrong subtype/unconfirmed/wrong recipient, and blocks concurrent replays", async () => {
    const dir = mkdtempSync(join(tmpdir(), "nano-zaps-store-"));
    tempDirs.push(dir);
    const stateFile = join(dir, "zaps.zaps-state.json");

    const nowSec = 1_750_000_000;
    const valid = makeSignedSend(CREATOR_ADDR, "0.025");
    const wrongRecipient = makeSignedSend(OTHER_ADDR, "0.025");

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
      return Response.json({
        confirmed: "true",
        subtype: "send",
        amount: target.amountRaw.toString(),
        local_timestamp: (nowSec - 10).toString(),
        contents: target.signed,
      });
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
      fetchImpl: async () =>
        Response.json({
          confirmed: "true",
          subtype: "send",
          amount: valid.amountRaw.toString(),
          local_timestamp: "0",
          contents: valid.signed,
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

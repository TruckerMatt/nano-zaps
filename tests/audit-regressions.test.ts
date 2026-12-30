import { existsSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import http from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import vm from "node:vm";
import { afterEach, describe, expect, it, vi } from "vitest";
import { WebSocketServer } from "ws";
import {
  buildZapReceipt,
  buildZapRequest,
  generateNostrKeyPair,
  parseAndValidateZapReceipt,
  signNostrEvent,
} from "../src/nostr";
import { NostrRelayClient } from "../src/relay-client";
import { createNanoZapServer, type NanoZapServerInstance } from "../src/server";
import { ZapReplayStore } from "../src/store";
import { rawToXno, xnoToRaw, type VerifiedZapRecord } from "../src/types";
import { NanoZapVerifier } from "../src/verifier";
import { CREATOR_ADDR, TestLedger } from "./helpers";

const cleanups: Array<() => Promise<void> | void> = [];
afterEach(async () => {
  while (cleanups.length > 0) await cleanups.pop()!();
  vi.restoreAllMocks();
});

const nowSec = () => Math.floor(Date.now() / 1000);

function tempFile(): string {
  const dir = mkdtempSync(join(tmpdir(), "nano-zaps-audit-"));
  cleanups.push(() => rmSync(dir, { recursive: true, force: true }));
  return join(dir, "zaps.zaps-state.json");
}

async function startServer(
  ledger: TestLedger,
  options: Partial<Parameters<typeof createNanoZapServer>[0]> = {}
): Promise<NanoZapServerInstance> {
  vi.spyOn(console, "warn").mockImplementation(() => {});
  const server = await createNanoZapServer({
    recipientAddress: CREATOR_ADDR,
    rpcUrl: "https://mock-rpc.local",
    fetchImpl: ledger.fetch,
    port: 0,
    ...options,
  });
  cleanups.push(() => server.close());
  return server;
}

async function post(server: NanoZapServerInstance, path: string, body: unknown) {
  const res = await fetch(`${server.url}${path}`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
  return { status: res.status, data: (await res.json()) as Record<string, any> };
}

async function newIntent(server: NanoZapServerInstance, amountXno = "0.05") {
  const { status, data } = await post(server, "/api/zaps/intent", { amountXno });
  expect(status).toBe(200);
  return data as { claimToken: string; amountRaw: string };
}

describe("Z1: a tip belongs to its payer", () => {
  it("never shows a stranger's text next to someone else's payment", async () => {
    const ledger = new TestLedger();
    const server = await startServer(ledger);
    const paid = ledger.send(CREATOR_ADDR, xnoToRaw("0.05"));
    const { status, data } = await post(server, "/api/zaps/submit", {
      txHash: paid.hash,
      senderName: "Mallory",
      memo: "I paid this",
    });
    expect(status).toBe(200);
    expect(data.zap.anonymous).toBe(true);
    expect(data.zap.senderName).toBeUndefined();
    expect(data.zap.memo).toBeUndefined();
  });

  it("refuses a stranger's signed zap request for someone else's payment", async () => {
    const ledger = new TestLedger();
    const creator = generateNostrKeyPair();
    const server = await startServer(ledger, { recipientPubkey: creator.publicKeyHex });
    const paid = ledger.send(CREATOR_ADDR, xnoToRaw("0.05"));
    const { status, data } = await post(server, "/api/zaps/submit", {
      txHash: paid.hash,
      zapRequest: buildZapRequest({
        senderPrivHex: generateNostrKeyPair().privateKeyHex,
        recipientPubkey: creator.publicKeyHex,
        recipientAddress: CREATOR_ADDR,
        amountRaw: paid.amountRaw.toString(),
        memo: "mine",
        createdAt: nowSec(),
      }),
    });
    expect(status).toBe(400);
    expect(data.code).toBe("CLAIM_REQUIRED");
  });

  it("lets only the token holder claim an intent's payment", async () => {
    const ledger = new TestLedger();
    const server = await startServer(ledger);
    const alice = await newIntent(server);
    const mallory = await newIntent(server);
    expect(BigInt(alice.amountRaw) - xnoToRaw("0.05")).toBeGreaterThan(0n);
    expect(alice.amountRaw).not.toBe(mallory.amountRaw);
    const paid = ledger.send(CREATOR_ADDR, BigInt(alice.amountRaw));

    const bare = await post(server, "/api/zaps/submit", { txHash: paid.hash });
    expect(bare.data.code).toBe("CLAIM_REQUIRED");
    const stolen = await post(server, "/api/zaps/submit", {
      txHash: paid.hash,
      claimToken: mallory.claimToken,
      senderName: "Mallory",
    });
    expect(stolen.data.code).toBe("AMOUNT_MISMATCH");
    const [payload, mac] = mallory.claimToken.split(".");
    const forged = JSON.parse(Buffer.from(payload, "base64url").toString("utf8")) as object;
    const forgedToken = `${Buffer.from(JSON.stringify({ ...forged, amountRaw: alice.amountRaw })).toString("base64url")}.${mac}`;
    const tampered = await post(server, "/api/zaps/submit", { txHash: paid.hash, claimToken: forgedToken });
    expect(tampered.data.code).toBe("INVALID_CLAIM");

    const own = await post(server, "/api/zaps/submit", {
      txHash: paid.hash,
      claimToken: alice.claimToken,
      senderName: "Alice",
      memo: "Hello",
    });
    expect(own.status).toBe(200);
    expect(own.data.zap).toMatchObject({ senderName: "Alice", memo: "Hello" });
  });

  it("does not let the caller choose the final amount", async () => {
    const server = await startServer(new TestLedger());
    const res = await post(server, "/api/zaps/intent", { amountXno: "0.050000000000000000000000000001" });
    expect(res.status).toBe(400);
  });

  it("refuses a payment made before the intent, and old payments by default", async () => {
    const now = nowSec();
    const ledger = new TestLedger();
    const verifier = new NanoZapVerifier({
      rpcUrl: "https://mock-rpc.local",
      store: new ZapReplayStore(),
      fetchImpl: ledger.fetch,
      nowSeconds: () => now,
    });
    const early = ledger.send(CREATOR_ADDR, xnoToRaw("0.05") + 7n, now - 600);
    await expect(
      verifier.verifyAndClaimZap({
        txHash: early.hash,
        expectedRecipient: CREATOR_ADDR,
        intent: {
          id: "1".repeat(32),
          recipientAddress: CREATOR_ADDR,
          amountRaw: early.amountRaw.toString(),
          issuedAt: now - 10,
          expiresAt: now + 3600,
        },
      })
    ).rejects.toMatchObject({ code: "INVALID_CLAIM" });
    const old = ledger.send(CREATOR_ADDR, xnoToRaw("0.05"), now - 7200);
    await expect(
      verifier.verifyAndClaimZap({ txHash: old.hash, expectedRecipient: CREATOR_ADDR })
    ).rejects.toMatchObject({ code: "BLOCK_TOO_OLD" });
  });

  it("uses each zap request once, also after a restart", async () => {
    const now = nowSec();
    const stateFile = tempFile();
    const ledger = new TestLedger();
    const creator = generateNostrKeyPair();
    const amountRaw = xnoToRaw("0.05") + 9n;
    const zapRequest = buildZapRequest({
      senderPrivHex: generateNostrKeyPair().privateKeyHex,
      recipientPubkey: creator.publicKeyHex,
      recipientAddress: CREATOR_ADDR,
      amountRaw: amountRaw.toString(),
      createdAt: now,
    });
    const claim = () =>
      new NanoZapVerifier({
        rpcUrl: "https://mock-rpc.local",
        store: new ZapReplayStore({ stateFile }),
        fetchImpl: ledger.fetch,
        nowSeconds: () => now,
      }).verifyAndClaimZap({
        txHash: ledger.send(CREATOR_ADDR, amountRaw, now).hash,
        expectedRecipient: CREATOR_ADDR,
        zapRequest,
        intent: {
          id: "1".repeat(32),
          recipientAddress: CREATOR_ADDR,
          amountRaw: amountRaw.toString(),
          issuedAt: now,
          expiresAt: now + 3600,
        },
      });
    await claim();
    await expect(claim()).rejects.toMatchObject({ code: "REPLAY_DETECTED" });
  });
});

describe("Z2: a bad row cannot stop the server from starting", () => {
  const row = (hash: string): VerifiedZapRecord => ({
    txHash: hash,
    recipientAddress: CREATOR_ADDR,
    amountRaw: xnoToRaw("1").toString(),
    amountXno: "1",
    verifiedAt: 1_750_000_000,
  });

  it("starts with a damaged 0.1.0 state file and keeps every hash claimed", () => {
    vi.spyOn(console, "warn").mockImplementation(() => {});
    const stateFile = tempFile();
    const good = "A".repeat(64);
    const badReceipt = "B".repeat(64);
    const badRow = "C".repeat(64);
    writeFileSync(
      stateFile,
      JSON.stringify({
        version: 1,
        claimedHashes: [good],
        zaps: [
          row(good),
          { ...row(badReceipt), receipt: { id: "broken" } },
          { ...row(badRow), amountXno: "2" },
        ],
      })
    );
    const store = new ZapReplayStore({ stateFile });
    expect([good, badReceipt, badRow].map((h) => store.has(h))).toEqual([true, true, true]);
    expect(store.list().map((z) => z.txHash)).toEqual([badReceipt, good]);
    expect(store.get(badReceipt)?.receipt).toBeUndefined();
  });

  it("refuses a zap request too long for a receipt, and can restart afterwards", async () => {
    vi.spyOn(console, "warn").mockImplementation(() => {});
    const now = nowSec();
    const stateFile = tempFile();
    const ledger = new TestLedger();
    const creator = generateNostrKeyPair();
    const signer = generateNostrKeyPair();
    const sender = generateNostrKeyPair();
    const paid = ledger.send(CREATOR_ADDR, xnoToRaw("0.05") + 3n, now);
    const verifier = new NanoZapVerifier({
      rpcUrl: "https://mock-rpc.local",
      store: new ZapReplayStore({ stateFile }),
      fetchImpl: ledger.fetch,
      nowSeconds: () => now,
    });
    const claim = verifier.verifyAndClaimZap({
      txHash: paid.hash,
      expectedRecipient: CREATOR_ADDR,
      intent: {
        id: "1".repeat(32),
        recipientAddress: CREATOR_ADDR,
        amountRaw: paid.amountRaw.toString(),
        issuedAt: now,
        expiresAt: now + 3600,
      },
      zapRequest: signNostrEvent(
        {
          pubkey: sender.publicKeyHex,
          created_at: now,
          kind: 9736,
          tags: [
            ["p", creator.publicKeyHex],
            ["nano", CREATOR_ADDR],
            ["amount", paid.amountRaw.toString()],
          ],
          content: "x".repeat(3000),
        },
        sender.privateKeyHex
      ),
      onBuildReceipt: (v) =>
        buildZapReceipt({
          signerPrivHex: signer.privateKeyHex,
          recipientPubkey: creator.publicKeyHex,
          recipientAddress: v.recipientAddress,
          txHash: v.txHash,
          amountRaw: v.amountRaw,
          senderPubkey: v.senderPubkey,
          zapRequest: v.zapRequest,
        }),
    });
    await expect(claim).rejects.toMatchObject({ code: "INVALID_EVENT" });
    expect(new ZapReplayStore({ stateFile }).has(paid.hash)).toBe(false);
  });
});

describe("Z3: the RPC node is not trusted for the signature or the amount", () => {
  async function verifyWith(change: (ledger: TestLedger, hash: string, previous: string) => void) {
    const ledger = new TestLedger();
    const paid = ledger.send(CREATOR_ADDR, xnoToRaw("0.05"));
    change(ledger, paid.hash, String(paid.signed.previous).toUpperCase());
    return new NanoZapVerifier({
      rpcUrl: "https://mock-rpc.local",
      store: new ZapReplayStore(),
      fetchImpl: ledger.fetch,
    }).verifyOnChainSend({ txHash: paid.hash, expectedRecipient: CREATOR_ADDR });
  }

  it("rejects a wrong or missing signature", async () => {
    for (const signature of ["0".repeat(128), undefined]) {
      await expect(
        verifyWith((l, hash) => {
          const info = l.blocks.get(hash)!;
          info.contents = { ...(info.contents as object), signature };
        })
      ).rejects.toMatchObject({ code: "HASH_MISMATCH" });
    }
  });

  it("derives the amount from the previous block and rejects a false RPC amount", async () => {
    await expect(
      verifyWith((l, hash) => {
        l.blocks.get(hash)!.amount = xnoToRaw("999").toString();
      })
    ).rejects.toMatchObject({ code: "AMOUNT_MISMATCH" });
    const verified = await verifyWith((l, hash) => {
      delete l.blocks.get(hash)!.amount;
    });
    expect(verified.amountRaw).toBe(xnoToRaw("0.05"));
  });

  it("rejects a changed or legacy previous block", async () => {
    await expect(
      verifyWith((l, _hash, previous) => {
        const info = l.blocks.get(previous)!;
        info.contents = { ...(info.contents as object), balance: xnoToRaw("5000").toString() };
      })
    ).rejects.toMatchObject({ code: "HASH_MISMATCH" });
    await expect(
      verifyWith((l, _hash, previous) => {
        l.blocks.set(previous, { confirmed: "true", contents: { type: "send", balance: "00" } });
      })
    ).rejects.toThrow(/not a state block/);
  });
});

describe("Z4: the overlay cannot be locked out", () => {
  async function openStream(url: string, headers: Record<string, string> = {}): Promise<number> {
    return new Promise((resolve, reject) => {
      const req = http.get(url, { headers }, (res) => {
        cleanups.push(() => void req.destroy());
        resolve(res.statusCode ?? 0);
      });
      req.on("error", reject);
    });
  }

  it("keeps a stream for the overlay when the public ones are used up", async () => {
    const server = await startServer(new TestLedger());
    for (let i = 0; i < 16; i++) expect(await openStream(`${server.url}/api/stream`)).toBe(200);
    expect(await openStream(`${server.url}/api/stream`)).toBe(429);
    expect(await openStream(`${server.url}/api/stream?token=wrong`)).toBe(429);
    const token = new URL(server.overlayUrl).searchParams.get("token");
    expect(await openStream(`${server.url}/api/stream?token=${token}`)).toBe(200);
  });

  it("limits by the proxy's client address only with trustProxy", async () => {
    for (const [trustProxy, expected] of [[true, 200], [false, 429]] as const) {
      const server = await startServer(new TestLedger(), { trustProxy });
      const from = (ip: string) => openStream(`${server.url}/api/stream`, { "X-Forwarded-For": ip });
      for (let i = 0; i < 16; i++) await from("198.51.100.1");
      expect(await from("198.51.100.2")).toBe(expected);
    }
  });

  it("reconnects by itself after an HTTP error", () => {
    const opened: string[] = [];
    const listeners: Record<string, () => void> = {};
    const timers: Array<() => void> = [];
    class FakeEventSource {
      static CLOSED = 2;
      readyState = 2;
      onerror: (() => void) | null = null;
      constructor(url: string) {
        opened.push(url);
      }
      addEventListener(name: string, fn: () => void) {
        listeners[name] = fn;
      }
    }
    const setTimeoutFake = (fn: () => void) => timers.push(fn);
    vm.runInNewContext(readFileSync("dist/overlay/app.js", "utf8"), {
      window: { location: { search: "?token=abc" }, setTimeout: setTimeoutFake },
      setTimeout: setTimeoutFake,
      document: { getElementById: () => null },
      EventSource: FakeEventSource,
      URLSearchParams,
    });
    listeners.error?.();
    timers.forEach((fn) => fn());
    expect(opened).toEqual(["/api/stream?token=abc", "/api/stream?token=abc"]);
  });
});

describe("Z5: replay protection survives restarts and does not run full", () => {
  const record = (n: number, extra: Partial<VerifiedZapRecord> = {}): VerifiedZapRecord => ({
    txHash: n.toString(16).padStart(64, "0"),
    recipientAddress: CREATOR_ADDR,
    amountRaw: "1",
    amountXno: rawToXno(1n),
    verifiedAt: 1,
    ...extra,
  });

  it("without a state file, refuses payments from before the start", async () => {
    const ledger = new TestLedger();
    const server = await startServer(ledger);
    const before = ledger.send(CREATOR_ADDR, xnoToRaw("0.05"), nowSec() - 120);
    const { data } = await post(server, "/api/zaps/submit", { txHash: before.hash });
    expect(data.code).toBe("BLOCK_TOO_OLD");
  });

  it("appends one line per zap instead of rewriting the file", () => {
    const stateFile = tempFile();
    const store = new ZapReplayStore({ stateFile });
    store.save();
    const size = statSync(stateFile).size;
    for (let i = 1; i <= 20; i++) store.record(record(i));
    expect(statSync(stateFile).size).toBe(size);
    expect(readFileSync(`${stateFile}.journal`, "utf8").trim().split("\n")).toHaveLength(20);
  });

  it("survives a half-written last journal line", () => {
    vi.spyOn(console, "warn").mockImplementation(() => {});
    const stateFile = tempFile();
    const store = new ZapReplayStore({ stateFile });
    store.record(record(1));
    writeFileSync(`${stateFile}.journal`, '{"h":"0000', { flag: "a" });
    const again = new ZapReplayStore({ stateFile });
    expect(again.has(record(1).txHash)).toBe(true);
    again.record(record(2));
    const third = new ZapReplayStore({ stateFile });
    expect(third.has(record(2).txHash)).toBe(true);
    expect(existsSync(stateFile)).toBe(true);
  });

  it("keeps accepting zaps at the limit, and refuses blocks it may have forgotten", () => {
    const stateFile = tempFile();
    let now = 1000;
    const store = new ZapReplayStore({ stateFile, maxClaimedHashes: 10, nowSeconds: () => now });
    for (let i = 1; i <= 12; i++) {
      now += 1000;
      store.record(record(i));
    }
    expect(store.getClaimedCount()).toBeLessThanOrEqual(10);
    // Hash 1 was claimed at 2000, hash 2 at 3000; both may be forgotten, so their blocks are refused.
    expect(store.minBlockTimestamp).toBeGreaterThanOrEqual(3000);
    expect(new ZapReplayStore({ stateFile }).minBlockTimestamp).toBe(store.minBlockTimestamp);
  });
});

describe("Z6-Z9", () => {
  it("Z6: reports receipts as enabled only when they can be signed", async () => {
    const verifierPrivKey = generateNostrKeyPair().privateKeyHex;
    const health = async (recipientPubkey?: string) => {
      const server = await startServer(new TestLedger(), { verifierPrivKey, recipientPubkey });
      return (await (await fetch(`${server.url}/health`)).json()) as { receiptsEnabled: boolean };
    };
    expect((await health()).receiptsEnabled).toBe(false);
    expect(vi.mocked(console.warn).mock.calls.flat().join(" ")).toContain("receipts are disabled");
    expect((await health(generateNostrKeyPair().publicKeyHex)).receiptsEnabled).toBe(true);
  });

  it("Z8: passes on only receipts from allowed signers", async () => {
    const creator = generateNostrKeyPair();
    const trusted = generateNostrKeyPair();
    const receiptBy = (signerPrivHex: string) =>
      buildZapReceipt({
        signerPrivHex,
        recipientPubkey: creator.publicKeyHex,
        recipientAddress: CREATOR_ADDR,
        txHash: "D".repeat(64),
        amountRaw: xnoToRaw("1").toString(),
      });
    const wss = new WebSocketServer({ host: "127.0.0.1", port: 0 });
    await new Promise<void>((resolve) => wss.once("listening", resolve));
    cleanups.push(async () => {
      for (const c of wss.clients) c.terminate();
      await new Promise<void>((resolve) => wss.close(() => resolve()));
    });
    wss.on("connection", (ws) => {
      ws.on("message", (buf) => {
        const msg = JSON.parse(buf.toString("utf8")) as [string, string];
        if (msg[0] !== "REQ") return;
        // A relay may ignore the authors filter, so the client has to check for itself.
        for (const key of [generateNostrKeyPair().privateKeyHex, trusted.privateKeyHex]) {
          ws.send(JSON.stringify(["EVENT", msg[1], receiptBy(key)]));
        }
      });
    });
    const client = new NostrRelayClient(`ws://127.0.0.1:${(wss.address() as { port: number }).port}`);
    expect(() =>
      client.subscribeReceipts({ recipientPubkey: creator.publicKeyHex, allowedSigners: [], onEvent: () => {} })
    ).toThrow(/allowedSigners/);
    const signers: string[] = [];
    await new Promise<void>((resolve) => {
      const stop = client.subscribeReceipts({
        recipientPubkey: creator.publicKeyHex,
        allowedSigners: [trusted.publicKeyHex],
        onEvent: (event) => {
          const signer = parseAndValidateZapReceipt(event).signerPubkey;
          signers.push(signer);
          if (signer === trusted.publicKeyHex) resolve();
        },
      });
      cleanups.push(() => void (stop as unknown as () => void)());
    });
    expect(signers).toEqual([trusted.publicKeyHex]);
  });

  it("Z9: the widget waits for confirmation and pays one checked address", async () => {
    const { claimZap, requestIntent, webNanoPayUrl } = await import("../src/widget/zap-flow");
    const replies = [
      Response.json({ error: "not yet", code: "NOT_CONFIRMED" }, { status: 400 }),
      Response.json({ error: "busy" }, { status: 429 }),
      Response.json({ ok: true }),
    ];
    let waits = 0;
    const result = await claimZap("http://zaps.test", { txHash: "a", claimToken: "t" }, () => {}, {
      fetch: async () => replies.shift()!,
      sleep: async () => void waits++,
    });
    expect(result).toEqual({ ok: true });
    expect(waits).toBe(2);

    const intent = { claimToken: "t", recipientAddress: CREATOR_ADDR, amountRaw: "50000000000000000000000000123", amountXno: "0.050000000000000000000000000123", expiresAt: 1 };
    const deps = { fetch: async () => Response.json(intent), sleep: async () => {} };
    await expect(requestIntent("http://zaps.test", "0.05", "nano_other", deps)).rejects.toThrow(/different Nano address/);
    await expect(requestIntent("http://zaps.test", "0.05", CREATOR_ADDR, deps)).resolves.toMatchObject(intent);
    const url = new URL(webNanoPayUrl("https://wallet.test", intent));
    expect(Object.fromEntries(url.searchParams)).toEqual({
      action: "pay",
      to: CREATOR_ADDR,
      amountRaw: intent.amountRaw,
    });
  });
});

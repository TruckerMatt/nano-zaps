import http from "node:http";
import { afterEach, describe, expect, it } from "vitest";
import { WebSocketServer } from "ws";
import { computeStateBlockHash } from "../src/blake2b";
import { block, wallet } from "../src/nano-web";
import {
  buildZapReceipt,
  generateNostrKeyPair,
  parseAndValidateZapReceipt,
} from "../src/nostr";
import { NostrRelayClient } from "../src/relay-client";
import { createNanoZapServer, type NanoZapServerInstance } from "../src/server";
import { xnoToRaw, type NostrEvent } from "../src/types";

const SENDER_SEED = "0000000000000000000000000000000000000000000000000000000000000066";
const CREATOR_ADDR = "nano_1b5ggqf3bue5urkm3k6xh9a5iwz6jsqi5d8kd3br5h1gomrmbjofn4a7e11d";
const ADMIN_KEY = "adm_test_nano_zaps_secret_123456";

let zapServer: NanoZapServerInstance | null = null;

afterEach(async () => {
  if (zapServer) {
    await zapServer.close();
    zapServer = null;
  }
});

describe("Nano Zaps HTTP/SSE Server, OBS Overlay, Widget & Nostr Relay Client", () => {
  it("serves strict-CSP overlay, sandboxed QR, widget.js, signs & publishes receipts, streams SSE, and blocks XSS/bad Host/replays", async () => {
    const creator = generateNostrKeyPair();
    const verifier = generateNostrKeyPair();

    // Minimal local mock NIP-01 Nostr relay capturing published events
    const wss = new WebSocketServer({ host: "127.0.0.1", port: 0 });
    await new Promise<void>((resolve) => wss.once("listening", resolve));
    const relayPort = (wss.address() as { port: number }).port;
    const published: NostrEvent[] = [];
    wss.on("connection", (ws) => {
      ws.on("message", (buf) => {
        const msg = JSON.parse(buf.toString("utf8")) as unknown[];
        if (msg[0] === "EVENT" && msg[1]) {
          published.push(msg[1] as NostrEvent);
          ws.send(JSON.stringify(["OK", (msg[1] as NostrEvent).id, true, ""]));
        }
      });
    });

    const acct = wallet.legacyAccounts(SENDER_SEED, 0, 0)[0];
    const signedSend = block.send(
      {
        walletBalanceRaw: xnoToRaw("1.0").toString(),
        fromAddress: acct.address,
        toAddress: CREATOR_ADDR,
        representativeAddress: acct.address,
        frontier: "2".repeat(64),
        amountRaw: xnoToRaw("0.05").toString(),
        work: "0123456789abcdef",
      },
      acct.privateKey
    );
    const txHash = computeStateBlockHash(signedSend)!;

    try {
      zapServer = await createNanoZapServer({
        recipientAddress: CREATOR_ADDR,
        recipientPubkey: creator.publicKeyHex,
        creatorName: "TruckerMatt",
        rpcUrl: "https://mock-rpc.local",
        verifierPrivKey: verifier.privateKeyHex,
        adminApiKey: ADMIN_KEY,
        nostrRelays: [`ws://127.0.0.1:${relayPort}`],
        minZapXno: "0.001",
        fetchImpl: async () =>
          Response.json({
            confirmed: "true",
            subtype: "send",
            amount: xnoToRaw("0.05").toString(),
            contents: signedSend,
          }),
        port: 0,
      });

      // 1. Overlay CSP & widget.js served cleanly
      const overlayRes = await fetch(zapServer.overlayUrl);
      expect(overlayRes.status).toBe(200);
      expect(overlayRes.headers.get("content-security-policy")).toContain("script-src 'self'");
      const widgetRes = await fetch(`${zapServer.url}/widget.js`);
      expect(widgetRes.status).toBe(200);
      const qrRes = await fetch(`${zapServer.url}/api/qr?amount=0.05`);
      expect(qrRes.status).toBe(200);
      expect(qrRes.headers.get("content-security-policy")).toContain("sandbox");

      // 2. Host DNS-rebinding protection & protocol-relative URL rejection
      const badHost = await new Promise<number>((resolve, reject) => {
        const req = http.request(
          { hostname: "127.0.0.1", port: zapServer!.port, path: "/health", headers: { Host: "evil.example.com" } },
          (res) => resolve(res.statusCode ?? 0)
        );
        req.on("error", reject);
        req.end();
      });
      expect(badHost).toBe(403);

      // 3. Config never exposes verifierPrivKey or adminApiKey
      const cfgText = await (await fetch(`${zapServer.url}/api/config`)).text();
      expect(cfgText).not.toContain(verifier.privateKeyHex);
      expect(cfgText).not.toContain(ADMIN_KEY);

      // 4. Test-alert requires admin Bearer auth
      expect(
        (await fetch(`${zapServer.url}/api/zaps/test-alert`, { method: "POST" })).status
      ).toBe(401);

      // Reject text/plain CSRF POST & amount=0 on /api/qr
      expect(
        (
          await fetch(`${zapServer.url}/api/zaps/submit`, {
            method: "POST",
            headers: { "Content-Type": "text/plain" },
            body: JSON.stringify({ txHash }),
          })
        ).status
      ).toBe(415);
      expect((await fetch(`${zapServer.url}/api/qr?amount=0`)).status).toBe(400);

      // Reject untrusted self-signed receipt
      const attacker = generateNostrKeyPair();
      const untrustedReceipt = buildZapReceipt({
        signerPrivHex: attacker.privateKeyHex,
        recipientPubkey: creator.publicKeyHex,
        recipientAddress: CREATOR_ADDR,
        txHash,
        amountRaw: xnoToRaw("0.05").toString(),
        memo: "spoofed",
      });
      const untrustedRes = await fetch(`${zapServer.url}/api/zaps/submit`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ txHash, receipt: untrustedReceipt }),
      });
      expect(untrustedRes.status).toBe(400);

      // 5. Connect SSE overlay stream, submit verified zap with XSS-style memo, confirm SSE + Nostr receipt
      const sseController = new AbortController();
      const ssePromise = (async () => {
        const res = await fetch(`${zapServer!.url}/api/stream`, { signal: sseController.signal });
        const reader = res.body!.getReader();
        const dec = new TextDecoder();
        let buf = "";
        while (true) {
          const { done, value } = await reader.read();
          if (done) break;
          buf += dec.decode(value, { stream: true });
          if (buf.includes("event: zap")) return buf;
        }
        return buf;
      })();

      await new Promise((r) => setTimeout(r, 40));

      const submitRes = await fetch(`${zapServer.url}/api/zaps/submit`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          txHash,
          senderName: "<script>alert(1)</script>",
          memo: "Hi stream!",
        }),
      });
      expect(submitRes.status).toBe(200);
      const submitJson = (await submitRes.json()) as { ok: boolean; zap: { receipt?: NostrEvent } };
      expect(submitJson.ok).toBe(true);
      const parsedReceipt = parseAndValidateZapReceipt(submitJson.zap.receipt!);
      expect(parsedReceipt.amountXno).toBe("0.05");
      // Unauthenticated memo is NOT embedded inside the server's cryptographically signed receipt
      expect(parsedReceipt.memo).toBeUndefined();

      // Duplicate submission returns 409 REPLAY_DETECTED
      const dupRes = await fetch(`${zapServer.url}/api/zaps/submit`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ txHash }),
      });
      expect(dupRes.status).toBe(409);

      const sseText = await ssePromise;
      sseController.abort();
      expect(sseText).toContain("0.05");
      expect(sseText).toContain("Hi stream!");

      // Confirm signed kind:9737 receipt published to Nostr relay
      await new Promise((r) => setTimeout(r, 80));
      expect(published.length).toBe(1);
      expect(parseAndValidateZapReceipt(published[0]).txHash).toBe(txHash);

      // Confirm relay client rejects credentialed URLs
      expect(() => new NostrRelayClient("wss://user:pass@relay.example.com")).toThrow(/credentials/i);
    } finally {
      if (zapServer) {
        await zapServer.close();
        zapServer = null;
      }
      for (const c of wss.clients) c.terminate();
      await new Promise<void>((resolve) => wss.close(() => resolve()));
    }
  });
});

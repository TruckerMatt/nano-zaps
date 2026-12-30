import { randomBytes } from "node:crypto";
import WebSocket from "ws";
import { parseAndValidateZapReceipt, verifyNostrEvent } from "./nostr";
import { HEX_64_RE, KIND_NANO_ZAP_RECEIPT, type NostrEvent } from "./types";

const MAX_RELAY_PAYLOAD_BYTES = 64 * 1024;

export function assertValidNostrRelayUrl(rawUrl: string): string {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new Error("Invalid Nostr relay URL");
  }
  if (parsed.protocol !== "wss:" && parsed.protocol !== "ws:") {
    throw new Error("Nostr relay URL must use wss:// or ws://");
  }
  if (parsed.username || parsed.password) {
    throw new Error("Nostr relay URL must not contain embedded credentials");
  }
  if (parsed.hash) {
    throw new Error("Nostr relay URL must not contain a fragment");
  }
  return parsed.toString();
}

export class NostrRelayClient {
  public readonly url: string;
  private readonly timeoutMs: number;
  private readonly sockets = new Set<WebSocket>();
  private closed = false;

  constructor(relayUrl: string, options: { timeoutMs?: number } = {}) {
    this.url = assertValidNostrRelayUrl(relayUrl);
    const timeout = options.timeoutMs ?? 8000;
    if (!Number.isFinite(timeout) || timeout <= 0) {
      throw new Error("timeoutMs must be a positive finite number");
    }
    this.timeoutMs = timeout;
  }

  public publishEvent(event: NostrEvent): Promise<{ ok: boolean; message?: string }> {
    if (this.closed) return Promise.reject(new Error("NostrRelayClient is closed"));
    if (!verifyNostrEvent(event)) {
      return Promise.reject(new Error("Refusing to publish invalid Nostr event"));
    }

    return new Promise((resolve, reject) => {
      const ws = new WebSocket(this.url, { maxPayload: MAX_RELAY_PAYLOAD_BYTES });
      this.sockets.add(ws);
      let settled = false;

      const finish = (err: Error | null, res?: { ok: boolean; message?: string }) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        this.sockets.delete(ws);
        try {
          if (err) ws.terminate();
          else ws.close();
        } catch {
          // Ignore
        }
        if (err) reject(err);
        else resolve(res ?? { ok: false });
      };

      const timer = setTimeout(() => {
        finish(new Error(`Timed out publishing to Nostr relay ${this.url}`));
      }, this.timeoutMs);
      timer.unref?.();

      ws.on("open", () => {
        try {
          ws.send(JSON.stringify(["EVENT", event]));
        } catch (err) {
          finish(err instanceof Error ? err : new Error("Failed to send EVENT"));
        }
      });

      ws.on("message", (data, isBinary) => {
        if (isBinary) return;
        try {
          const msg = JSON.parse(typeof data === "string" ? data : data.toString("utf8")) as unknown;
          if (
            Array.isArray(msg) &&
            msg[0] === "OK" &&
            typeof msg[1] === "string" &&
            msg[1].toLowerCase() === event.id.toLowerCase()
          ) {
            finish(null, {
              ok: msg[2] === true,
              message: typeof msg[3] === "string" ? msg[3] : undefined,
            });
          }
        } catch {
          // Ignore non-JSON frame
        }
      });

      ws.on("error", (err) => finish(err instanceof Error ? err : new Error("Relay socket error")));
      ws.on("close", () => finish(new Error("Relay socket closed before OK")));
    });
  }

  /**
   * Anyone can publish a correctly signed receipt for any payment, real or not. Only
   * receipts from `allowedSigners` (verifiers you trust) reach `onEvent`. Check the
   * payment on-chain with NanoZapVerifier before relying on one.
   */
  public subscribeReceipts(params: {
    recipientPubkey: string;
    /** Trusted verifier pubkeys (64-hex). Required; at least one. */
    allowedSigners: string[];
    since?: number;
    onEvent: (event: NostrEvent) => void;
    onError?: (err: Error) => void;
  }): () => void {
    if (this.closed) throw new Error("NostrRelayClient is closed");
    if (!HEX_64_RE.test(params.recipientPubkey)) {
      throw new Error("recipientPubkey must be 64-character hex");
    }
    if (
      !Array.isArray(params.allowedSigners) ||
      params.allowedSigners.length === 0 ||
      !params.allowedSigners.every((k) => HEX_64_RE.test(k))
    ) {
      throw new Error("allowedSigners must list at least one 64-character hex pubkey");
    }
    const allowedSigners = new Set(params.allowedSigners.map((k) => k.toLowerCase()));
    const targetPubkey = params.recipientPubkey.toLowerCase();
    const subId = `nz_${randomBytes(8).toString("hex")}`;
    const ws = new WebSocket(this.url, { maxPayload: MAX_RELAY_PAYLOAD_BYTES });
    this.sockets.add(ws);

    ws.on("open", () => {
      try {
        const filter: Record<string, unknown> = {
          kinds: [KIND_NANO_ZAP_RECEIPT],
          "#p": [targetPubkey],
          authors: Array.from(allowedSigners),
        };
        if (params.since !== undefined) filter.since = params.since;
        ws.send(JSON.stringify(["REQ", subId, filter]));
      } catch (err) {
        params.onError?.(err instanceof Error ? err : new Error("Failed to send REQ"));
      }
    });

    ws.on("message", (data, isBinary) => {
      if (isBinary) return;
      let msg: unknown;
      try {
        msg = JSON.parse(typeof data === "string" ? data : data.toString("utf8"));
      } catch {
        return;
      }
      if (!Array.isArray(msg) || msg[0] !== "EVENT" || msg[1] !== subId) return;
      try {
        const parsed = parseAndValidateZapReceipt(msg[2]);
        if (parsed.recipientPubkey !== targetPubkey) return;
        if (!allowedSigners.has(parsed.signerPubkey)) return;
      } catch {
        return;
      }
      try {
        params.onEvent(msg[2] as NostrEvent);
      } catch (err) {
        params.onError?.(err instanceof Error ? err : new Error("Receipt handler error"));
      }
    });

    ws.on("error", (err) => {
      params.onError?.(err instanceof Error ? err : new Error("Relay subscription error"));
    });
    ws.on("close", () => {
      this.sockets.delete(ws);
    });

    return () => {
      try {
        if (ws.readyState === WebSocket.OPEN) {
          ws.send(JSON.stringify(["CLOSE", subId]));
        }
        ws.close();
      } catch {
        // Ignore
      }
      this.sockets.delete(ws);
    };
  }

  public close(): void {
    this.closed = true;
    for (const ws of this.sockets) {
      try {
        ws.terminate();
      } catch {
        // Ignore
      }
    }
    this.sockets.clear();
  }
}

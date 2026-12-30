import { createHash, createHmac, timingSafeEqual } from "node:crypto";
import { existsSync, readFileSync } from "node:fs";
import http, { type IncomingMessage, type ServerResponse } from "node:http";
import type { AddressInfo } from "node:net";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { renderSVG } from "uqr";
import { buildZapReceipt, getPublicKeyHex, sanitizeDisplayText } from "./nostr";
import { ZapIntentIssuer, type ZapIntent } from "./intent";
import { NostrRelayClient } from "./relay-client";
import { acquireStateLock, type StateLock } from "./state-lock";
import { ZapReplayStore } from "./store";
import {
  HEX_64_RE,
  isValidNanoAddress,
  normalizeNanoAddress,
  rawToXno,
  UINT_RE,
  xnoToRaw,
  type NanoZapServerOptions,
  type NostrEvent,
  type VerifiedZapRecord,
} from "./types";
import { NanoZapVerifier, ZapVerificationError } from "./verifier";

const MAX_BODY_BYTES = 64 * 1024;
const MAX_SSE_CLIENTS = 64;
const MAX_SSE_PER_IP = 16;
/** Streams opened with the overlay token have their own slots, outside the public limits. */
const MAX_OVERLAY_STREAMS = 8;
const MAX_SSE_BUFFERED_BYTES = 64 * 1024;
const MAX_CONCURRENT_SUBMITS = 16;
const SUBMIT_RATE_MAX = 15;
const INTENT_RATE_MAX = 30;
const SUBMIT_RATE_WINDOW_MS = 10_000;
const OVERLAY_CSP =
  "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; object-src 'none'; form-action 'self'; frame-ancestors 'none'; base-uri 'self'";

export interface NanoZapServerInstance {
  readonly host: string;
  readonly port: number;
  readonly url: string;
  /** Overlay page address, including the token that reserves its stream. */
  readonly overlayUrl: string;
  readonly store: ZapReplayStore;
  readonly verifier: NanoZapVerifier;
  broadcastAlert(zap: Partial<VerifiedZapRecord>): void;
  close(): Promise<void>;
}

function sha256(s: string): Buffer {
  return createHash("sha256").update(s).digest();
}

function bearerMatches(authHeader: string | undefined, expectedHash: Buffer): boolean {
  if (!authHeader) return false;
  const m = /^Bearer\s+(.+)$/i.exec(authHeader.trim());
  if (!m) return false;
  const candidate = m[1].trim();
  if (!candidate) return false;
  return timingSafeEqual(sha256(candidate), expectedHash);
}

/** Client address for rate limits; behind a trusted proxy, the address that proxy saw. */
function clientIp(req: IncomingMessage, trustProxy: boolean): string {
  if (trustProxy) {
    const header = req.headers["x-forwarded-for"];
    const last = (Array.isArray(header) ? header.join(",") : header)?.split(",").pop()?.trim();
    if (last) return last.slice(0, 64);
  }
  return req.socket.remoteAddress ?? "unknown";
}

function formatHostForUrl(host: string): string {
  return host.includes(":") && !host.startsWith("[") ? `[${host}]` : host;
}

function isLoopbackHostname(hostname: string): boolean {
  const h = hostname.toLowerCase();
  return h === "localhost" || h === "127.0.0.1" || h === "[::1]" || h === "::1";
}

function isJsonContentType(header: string | undefined): boolean {
  if (typeof header !== "string") return false;
  const mediaType = header.split(";")[0].trim().toLowerCase();
  return mediaType === "application/json";
}

function setSecurityHeaders(res: ServerResponse): void {
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("Referrer-Policy", "no-referrer");
}

function sendJson(res: ServerResponse, status: number, body: unknown): void {
  setSecurityHeaders(res);
  res.setHeader("X-Frame-Options", "DENY");
  res.writeHead(status, {
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store",
  });
  res.end(JSON.stringify(body));
}

function readJsonBody(
  req: IncomingMessage,
  maxBytes = MAX_BODY_BYTES
): Promise<{ ok: true; data: unknown } | { ok: false; status: number; error: string }> {
  return new Promise((resolve) => {
    const contentLen = Number(req.headers["content-length"] ?? "0");
    if (Number.isFinite(contentLen) && contentLen > maxBytes) {
      resolve({ ok: false, status: 413, error: "Payload too large" });
      return;
    }
    const chunks: Buffer[] = [];
    let total = 0;
    let settled = false;
    req.on("data", (chunk: Buffer) => {
      if (settled) return;
      total += chunk.length;
      if (total > maxBytes) {
        settled = true;
        req.pause();
        resolve({ ok: false, status: 413, error: "Payload too large" });
        return;
      }
      chunks.push(chunk);
    });
    req.on("end", () => {
      if (settled) return;
      settled = true;
      const text = Buffer.concat(chunks).toString("utf8");
      if (!text.trim()) {
        resolve({ ok: true, data: {} });
        return;
      }
      try {
        resolve({ ok: true, data: JSON.parse(text) });
      } catch {
        resolve({ ok: false, status: 400, error: "Invalid JSON body" });
      }
    });
    req.on("error", () => {
      if (settled) return;
      settled = true;
      resolve({ ok: false, status: 400, error: "Request stream error" });
    });
    req.on("close", () => {
      if (settled) return;
      settled = true;
      resolve({ ok: false, status: 400, error: "Request closed prematurely" });
    });
  });
}

function loadAssetCached(cache: Map<string, Buffer | null>, subdir: string, filename: string): Buffer | null {
  const key = `${subdir}/${filename}`;
  if (cache.has(key)) return cache.get(key) ?? null;
  const __dirname = dirname(fileURLToPath(import.meta.url));
  const candidates = [
    join(__dirname, subdir, filename),
    join(__dirname, "..", "dist", subdir, filename),
    join(__dirname, "..", "src", subdir, filename),
  ];
  for (const p of candidates) {
    if (existsSync(p)) {
      const buf = readFileSync(p);
      cache.set(key, buf);
      return buf;
    }
  }
  cache.set(key, null);
  return null;
}

export async function createNanoZapServer(
  options: NanoZapServerOptions
): Promise<NanoZapServerInstance> {
  // Two servers with one state file would not see each other's claims.
  const lock = options.stateFile
    ? await acquireStateLock(options.stateFile, {
        onLost: (err) => {
          console.error(`[nano-zaps] ${err.message}. This server can no longer record claims: stop it.`);
          options.onStateLockLost?.();
        },
      })
    : undefined;
  try {
    const server = await startServer(options, lock);
    return {
      ...server,
      close: async () => {
        try {
          await server.close();
        } finally {
          lock?.release();
        }
      },
    };
  } catch (err) {
    lock?.release();
    throw err;
  }
}

async function startServer(
  options: NanoZapServerOptions,
  lock: StateLock | undefined
): Promise<NanoZapServerInstance> {
  if (!isValidNanoAddress(options.recipientAddress)) {
    throw new Error(`Invalid recipientAddress: ${options.recipientAddress}`);
  }
  const recipientAddress = normalizeNanoAddress(options.recipientAddress);

  let recipientPubkey: string | undefined;
  if (options.recipientPubkey) {
    if (!HEX_64_RE.test(options.recipientPubkey)) {
      throw new Error("recipientPubkey must be a 64-character hex string");
    }
    recipientPubkey = options.recipientPubkey.toLowerCase();
  }

  let verifierPrivKey: string | undefined;
  let verifierPubkey: string | undefined;
  if (options.verifierPrivKey) {
    if (!HEX_64_RE.test(options.verifierPrivKey)) {
      throw new Error("verifierPrivKey must be a 64-character hex string");
    }
    verifierPrivKey = options.verifierPrivKey.toLowerCase();
    verifierPubkey = getPublicKeyHex(verifierPrivKey);
  }

  const allowedReceiptSigners =
    options.allowedReceiptSigners && options.allowedReceiptSigners.length > 0
      ? options.allowedReceiptSigners.map((k) => {
          if (!HEX_64_RE.test(k)) throw new Error("allowedReceiptSigners entries must be 64-hex");
          return k.toLowerCase();
        })
      : [verifierPubkey, recipientPubkey].filter((k): k is string => Boolean(k));

  let adminKeyHash: Buffer | undefined;
  if (options.adminApiKey !== undefined) {
    if (options.adminApiKey.trim().length < 16) {
      throw new Error("adminApiKey must be at least 16 characters");
    }
    adminKeyHash = sha256(options.adminApiKey.trim());
  }

  const minZapRaw = xnoToRaw(options.minZapXno ?? "0.0001");
  if (minZapRaw <= 0n) {
    throw new Error("minZapXno must be greater than zero");
  }

  const host = options.host ?? "127.0.0.1";
  const port = options.port ?? 4050;
  const boundToLoopback = isLoopbackHostname(host);
  const urlHost = formatHostForUrl(host);
  const creatorName = sanitizeDisplayText(options.creatorName, 64) ?? "Creator";

  const nowSeconds = options.nowSeconds ?? (() => Math.floor(Date.now() / 1000));
  const trustProxy = options.trustProxy === true;
  // Receipts name the creator's Nostr key, so both keys are needed to sign one.
  const receiptsEnabled = Boolean(verifierPrivKey && recipientPubkey);
  if (verifierPrivKey && !recipientPubkey) {
    console.warn(
      "[nano-zaps] A verifier key is set but no recipient pubkey (--pubkey): receipts are disabled."
    );
  }
  let minBlockTimestamp: number | undefined;
  if (!options.stateFile) {
    // Nothing remembers claims from before this start, so refuse payments from before it.
    minBlockTimestamp = nowSeconds();
    console.warn(
      "[nano-zaps] No state file: zap history and claim tokens are lost on restart, and payments made before this start are refused."
    );
  }

  const store = new ZapReplayStore({
    stateFile: options.stateFile,
    nowSeconds,
    beforeWrite: lock?.assertHeld,
  });
  const intents = new ZapIntentIssuer({
    keyHex: store.intentKeyHex,
    recipientAddress,
    nowSeconds,
  });
  const overlayToken = createHmac("sha256", store.intentKeyHex)
    .update("nano-zaps:overlay:v1")
    .digest("base64url")
    .slice(0, 32);
  const verifier = new NanoZapVerifier({
    rpcUrl: options.rpcUrl,
    store,
    fetchImpl: options.fetchImpl,
    nowSeconds: options.nowSeconds,
  });

  const relayClients = (options.nostrRelays ?? []).map((u) => new NostrRelayClient(u));
  const assetCache = new Map<string, Buffer | null>();
  const sseClients = new Map<ServerResponse, string>();
  const sseByIp = new Map<string, number>();
  const overlayStreams = new Set<ServerResponse>();
  const submitRateByIp = new Map<string, { start: number; count: number }>();
  const intentRateByIp = new Map<string, { start: number; count: number }>();
  let inFlightSubmits = 0;
  let actualPort = port;

  const dropSse = (client: ServerResponse) => {
    const ip = sseClients.get(client);
    if (ip === undefined) return;
    sseClients.delete(client);
    if (!overlayStreams.delete(client)) {
      const next = (sseByIp.get(ip) ?? 1) - 1;
      if (next <= 0) sseByIp.delete(ip);
      else sseByIp.set(ip, next);
    }
    try {
      client.end();
    } catch {
      // Ignore
    }
  };

  const keepaliveTimer = setInterval(() => {
    for (const client of Array.from(sseClients.keys())) {
      if (client.writableLength > MAX_SSE_BUFFERED_BYTES) {
        dropSse(client);
        continue;
      }
      try {
        client.write(": keepalive\n\n");
      } catch {
        dropSse(client);
      }
    }
  }, 25_000);
  keepaliveTimer.unref?.();

  const broadcastAlert = (zap: Partial<VerifiedZapRecord>) => {
    const safePayload = JSON.stringify({
      txHash: zap.txHash,
      amountXno: zap.amountXno,
      senderName: zap.senderName,
      senderPubkey: zap.senderPubkey,
      memo: zap.memo,
      verifiedAt: zap.verifiedAt,
    });
    const frame = `event: zap\ndata: ${safePayload}\n\n`;
    for (const client of Array.from(sseClients.keys())) {
      if (client.writableLength > MAX_SSE_BUFFERED_BYTES) {
        dropSse(client);
        continue;
      }
      try {
        client.write(frame);
      } catch {
        dropSse(client);
      }
    }
  };

  const checkRate = (
    submitRateByIp: Map<string, { start: number; count: number }>,
    ip: string,
    max: number
  ): boolean => {
    const now = Date.now();
    if (submitRateByIp.size > 1024) {
      for (const [k, v] of submitRateByIp.entries()) {
        if (now - v.start >= SUBMIT_RATE_WINDOW_MS) submitRateByIp.delete(k);
      }
      if (submitRateByIp.size > 4096) submitRateByIp.clear();
    }
    const rec = submitRateByIp.get(ip);
    if (!rec || now - rec.start >= SUBMIT_RATE_WINDOW_MS) {
      submitRateByIp.set(ip, { start: now, count: 1 });
      return true;
    }
    rec.count++;
    return rec.count <= max;
  };

  const handleHttp = async (req: IncomingMessage, res: ServerResponse): Promise<void> => {
    setSecurityHeaders(res);

    if (boundToLoopback) {
      if (typeof req.headers.host !== "string" || !req.headers.host.trim()) {
        sendJson(res, 403, { error: "Missing Host header" });
        return;
      }
      try {
        const reqHostName = new URL(`http://${req.headers.host}`).hostname;
        if (!isLoopbackHostname(reqHostName)) {
          sendJson(res, 403, { error: "Invalid Host header (DNS rebinding protection)" });
          return;
        }
      } catch {
        sendJson(res, 403, { error: "Invalid Host header" });
        return;
      }
    }

    if (options.corsOrigin) {
      res.setHeader("Access-Control-Allow-Origin", options.corsOrigin);
      if (options.corsOrigin !== "*") res.setHeader("Vary", "Origin");
      res.setHeader("Access-Control-Allow-Headers", "Content-Type, Authorization");
      res.setHeader("Access-Control-Allow-Methods", "GET, POST, OPTIONS");
    }

    const method = (req.method ?? "GET").toUpperCase();
    const rawUrl = req.url ?? "/";
    if (!rawUrl.startsWith("/") || rawUrl.startsWith("//")) {
      sendJson(res, 400, { error: "Invalid request URL" });
      return;
    }
    let url: URL;
    try {
      url = new URL(rawUrl, `http://${urlHost}:${actualPort}`);
    } catch {
      sendJson(res, 400, { error: "Invalid request URL" });
      return;
    }

    if (method === "OPTIONS") {
      res.writeHead(204);
      res.end();
      return;
    }

    if (method === "GET" && url.pathname === "/health") {
      sendJson(res, 200, {
        ok: true,
        service: "nano-zaps",
        recipientAddress,
        receiptsEnabled,
        relaysConfigured: relayClients.length,
        sseClients: sseClients.size,
      });
      return;
    }

    // OBS Overlay & Embeddable Widget Assets
    if (method === "GET" && (url.pathname === "/overlay" || url.pathname === "/")) {
      const buf = loadAssetCached(assetCache, "overlay", "index.html");
      if (!buf) {
        sendJson(res, 404, { error: "Overlay HTML not built" });
        return;
      }
      res.setHeader("Content-Security-Policy", OVERLAY_CSP);
      res.writeHead(200, { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store" });
      res.end(buf);
      return;
    }

    if (method === "GET" && url.pathname === "/overlay-assets/app.js") {
      const buf = loadAssetCached(assetCache, "overlay", "app.js");
      if (!buf) {
        sendJson(res, 404, { error: "Overlay script not built" });
        return;
      }
      res.writeHead(200, { "Content-Type": "application/javascript; charset=utf-8", "Cache-Control": "no-cache" });
      res.end(buf);
      return;
    }

    if (method === "GET" && url.pathname === "/overlay-assets/styles.css") {
      const buf = loadAssetCached(assetCache, "overlay", "styles.css");
      if (!buf) {
        sendJson(res, 404, { error: "Overlay styles not built" });
        return;
      }
      res.writeHead(200, { "Content-Type": "text/css; charset=utf-8", "Cache-Control": "no-cache" });
      res.end(buf);
      return;
    }

    if (method === "GET" && url.pathname === "/widget.js") {
      const buf = loadAssetCached(assetCache, "widget", "embed.js");
      if (!buf) {
        sendJson(res, 404, { error: "Widget script not built" });
        return;
      }
      res.writeHead(200, { "Content-Type": "application/javascript; charset=utf-8", "Cache-Control": "public, max-age=300" });
      res.end(buf);
      return;
    }

    if (method === "GET" && url.pathname === "/api/config") {
      sendJson(res, 200, {
        creatorName,
        recipientAddress,
        ...(recipientPubkey ? { recipientPubkey } : {}),
        ...(verifierPubkey ? { verifierPubkey } : {}),
        minZapRaw: minZapRaw.toString(),
        minZapXno: rawToXno(minZapRaw),
      });
      return;
    }

    if (method === "GET" && url.pathname === "/api/zaps") {
      const limitParam = url.searchParams.get("limit");
      const limit = limitParam && /^\d+$/.test(limitParam) ? Number(limitParam) : 50;
      sendJson(res, 200, { zaps: store.list(limit) });
      return;
    }

    if (method === "GET" && url.pathname === "/api/qr") {
      const amtParam = url.searchParams.get("amount");
      const rawParam = url.searchParams.get("amountRaw");
      let nanoUri = `nano:${encodeURIComponent(recipientAddress)}`;
      if (amtParam !== null || rawParam !== null) {
        try {
          if (rawParam !== null && !UINT_RE.test(rawParam)) throw new Error("not an integer");
          const rawAmt = rawParam !== null ? BigInt(rawParam) : xnoToRaw(amtParam!);
          if (rawAmt <= 0n) {
            sendJson(res, 400, { error: "amount must be greater than zero" });
            return;
          }
          nanoUri += `?amount=${encodeURIComponent(rawAmt.toString())}`;
        } catch {
          sendJson(res, 400, { error: "Invalid amount parameter" });
          return;
        }
      }
      const svg = renderSVG(nanoUri, {
        ecc: "M",
        border: 2,
        pixelSize: 6,
        whiteColor: "#ffffff",
        blackColor: "#0a0e14",
      });
      res.setHeader("Content-Security-Policy", "sandbox; default-src 'none'");
      res.writeHead(200, {
        "Content-Type": "image/svg+xml; charset=utf-8",
        "Cache-Control": "public, max-age=300",
      });
      res.end(svg);
      return;
    }

    if (method === "GET" && url.pathname === "/api/stream") {
      const ip = clientIp(req, trustProxy);
      const token = url.searchParams.get("token");
      const isOverlay = token !== null && timingSafeEqual(sha256(token), sha256(overlayToken));
      const ipCount = sseByIp.get(ip) ?? 0;
      if (isOverlay) {
        // A reconnecting overlay must never be shut out by its own stale streams.
        const [oldest] = overlayStreams;
        if (overlayStreams.size >= MAX_OVERLAY_STREAMS && oldest) dropSse(oldest);
      } else if (sseClients.size - overlayStreams.size >= MAX_SSE_CLIENTS || ipCount >= MAX_SSE_PER_IP) {
        sendJson(res, 429, { error: "Too many active overlay streams" });
        return;
      }
      res.writeHead(200, {
        "Content-Type": "text/event-stream; charset=utf-8",
        "Cache-Control": "no-store",
        Connection: "keep-alive",
      });
      res.write(": connected\n\n");
      sseClients.set(res, ip);
      if (isOverlay) overlayStreams.add(res);
      else sseByIp.set(ip, ipCount + 1);
      req.on("close", () => dropSse(res));
      res.on("close", () => dropSse(res));
      res.on("error", () => dropSse(res));
      return;
    }

    if (method === "POST" && url.pathname === "/api/zaps/intent") {
      if (!isJsonContentType(req.headers["content-type"])) {
        sendJson(res, 415, { error: "Content-Type must be application/json" });
        return;
      }
      if (!checkRate(intentRateByIp, clientIp(req, trustProxy), INTENT_RATE_MAX)) {
        sendJson(res, 429, { error: "Too many zap intents; retry shortly" });
        return;
      }
      const parsed = await readJsonBody(req, 1024);
      if (!parsed.ok) {
        if (parsed.status === 413) res.setHeader("Connection", "close");
        sendJson(res, parsed.status, { error: parsed.error });
        return;
      }
      const amountXno = (parsed.data as { amountXno?: unknown } | null)?.amountXno;
      try {
        if (typeof amountXno !== "string") throw new Error("amountXno must be a decimal string");
        const baseRaw = xnoToRaw(amountXno);
        if (baseRaw < minZapRaw) throw new Error(`Minimum zap is ${rawToXno(minZapRaw)} XNO`);
        const { intent, claimToken } = intents.issue(baseRaw);
        sendJson(res, 200, {
          intentId: intent.id,
          claimToken,
          recipientAddress,
          amountRaw: intent.amountRaw,
          amountXno: rawToXno(intent.amountRaw),
          nanoUri: `nano:${recipientAddress}?amount=${intent.amountRaw}`,
          expiresAt: intent.expiresAt,
        });
      } catch (err) {
        sendJson(res, 400, {
          error: err instanceof Error ? err.message : "Invalid amount",
          code: "INVALID_PARAMS",
        });
      }
      return;
    }

    if (method === "POST" && url.pathname === "/api/zaps/submit") {
      if (!isJsonContentType(req.headers["content-type"])) {
        sendJson(res, 415, { error: "Content-Type must be application/json" });
        return;
      }
      const ip = clientIp(req, trustProxy);
      if (!checkRate(submitRateByIp, ip, SUBMIT_RATE_MAX) || inFlightSubmits >= MAX_CONCURRENT_SUBMITS) {
        sendJson(res, 429, { error: "Too many zap verification requests; retry shortly" });
        return;
      }
      const parsed = await readJsonBody(req);
      if (!parsed.ok) {
        if (parsed.status === 413) res.setHeader("Connection", "close");
        sendJson(res, parsed.status, { error: parsed.error });
        return;
      }
      const body =
        parsed.data && typeof parsed.data === "object" && !Array.isArray(parsed.data)
          ? (parsed.data as {
              txHash?: unknown;
              claimToken?: unknown;
              senderName?: unknown;
              memo?: unknown;
              targetEventId?: unknown;
              zapRequest?: unknown;
              receipt?: unknown;
            })
          : null;
      if (!body || typeof body.txHash !== "string") {
        sendJson(res, 400, { error: "txHash (64-hex string) is required" });
        return;
      }
      let intent: ZapIntent | undefined;
      if (body.claimToken !== undefined) {
        intent = intents.verify(body.claimToken) ?? undefined;
        if (!intent) {
          sendJson(res, 400, { error: "Invalid claimToken", code: "INVALID_CLAIM" });
          return;
        }
      }

      inFlightSubmits++;
      try {
        const { zap: record, repeated } = await verifier.claimZap({
          txHash: body.txHash,
          expectedRecipient: recipientAddress,
          expectedRecipientPubkey: recipientPubkey,
          allowedReceiptSigners,
          minAmountRaw: minZapRaw,
          maxBlockAgeSec: options.maxBlockAgeSec,
          minBlockTimestamp,
          intent,
          senderName: typeof body.senderName === "string" ? body.senderName : undefined,
          memo: typeof body.memo === "string" ? body.memo : undefined,
          targetEventId: typeof body.targetEventId === "string" ? body.targetEventId : undefined,
          zapRequest: body.zapRequest,
          receipt: body.receipt,
          onBuildReceipt:
            receiptsEnabled
              ? (v): NostrEvent =>
                  buildZapReceipt({
                    signerPrivHex: verifierPrivKey!,
                    recipientPubkey: recipientPubkey!,
                    recipientAddress: v.recipientAddress,
                    txHash: v.txHash,
                    amountRaw: v.amountRaw,
                    senderPubkey: v.senderPubkey,
                    targetEventId: v.targetEventId,
                    memo: v.memo,
                    zapRequest: v.zapRequest,
                  })
              : undefined,
        });

        if (repeated) {
          sendJson(res, 200, { ok: true, repeated: true, zap: record });
          return;
        }

        broadcastAlert(record);

        if (record.receipt && relayClients.length > 0) {
          for (const rc of relayClients) {
            void rc
              .publishEvent(record.receipt)
              .then((res) => {
                if (!res.ok) {
                  console.warn(`[nano-zaps] Relay ${rc.url} rejected receipt: ${res.message ?? "unknown"}`);
                }
              })
              .catch((err) => {
                console.warn(
                  `[nano-zaps] Failed publishing receipt to ${rc.url}: ${err instanceof Error ? err.message : String(err)}`
                );
              });
          }
        }

        sendJson(res, 200, { ok: true, zap: record });
      } catch (err) {
        if (err instanceof ZapVerificationError) {
          const status =
            err.code === "REPLAY_DETECTED"
              ? 409
              : err.code === "RPC_ERROR"
                ? 502
                : 400;
          sendJson(res, status, { error: err.message, code: err.code });
          return;
        }
        sendJson(res, 500, { error: "Internal server error" });
      } finally {
        inFlightSubmits--;
      }
      return;
    }

    if (method === "POST" && url.pathname === "/api/zaps/test-alert") {
      if (!adminKeyHash) {
        sendJson(res, 404, { error: "Admin test-alert endpoint disabled (no adminApiKey set)" });
        return;
      }
      const auth =
        typeof req.headers.authorization === "string" ? req.headers.authorization : undefined;
      if (!bearerMatches(auth, adminKeyHash)) {
        sendJson(res, 401, { error: "Unauthorized" });
        return;
      }
      if (!isJsonContentType(req.headers["content-type"])) {
        sendJson(res, 415, { error: "Content-Type must be application/json" });
        return;
      }
      const parsed = await readJsonBody(req);
      if (!parsed.ok) {
        if (parsed.status === 413) res.setHeader("Connection", "close");
        sendJson(res, parsed.status, { error: parsed.error });
        return;
      }
      const b =
        parsed.data && typeof parsed.data === "object" && !Array.isArray(parsed.data)
          ? (parsed.data as { senderName?: unknown; amountXno?: unknown; memo?: unknown })
          : {};
      let amountXno = "0.01";
      if (b.amountXno !== undefined) {
        if (typeof b.amountXno !== "string") {
          sendJson(res, 400, { error: "amountXno must be a decimal string" });
          return;
        }
        try {
          const rawAmt = xnoToRaw(b.amountXno);
          if (rawAmt <= 0n) throw new Error("non-positive");
          amountXno = rawToXno(rawAmt);
        } catch {
          sendJson(res, 400, { error: "Invalid amountXno" });
          return;
        }
      }
      const testZap: Partial<VerifiedZapRecord> = {
        txHash: "TEST",
        senderName:
          typeof b.senderName === "string" ? sanitizeDisplayText(b.senderName, 64) ?? "Tester" : "Tester",
        amountXno,
        memo:
          typeof b.memo === "string" ? sanitizeDisplayText(b.memo, 280) : "Test Nano Zap alert!",
        verifiedAt: Math.floor(Date.now() / 1000),
      };
      broadcastAlert(testZap);
      sendJson(res, 200, { ok: true, alert: testZap });
      return;
    }

    sendJson(res, 404, { error: "Not found" });
  };

  const server = http.createServer((req, res) => {
    void handleHttp(req, res).catch(() => {
      if (!res.headersSent) {
        sendJson(res, 500, { error: "Internal server error" });
      }
    });
  });
  server.headersTimeout = 15_000;
  server.requestTimeout = 30_000;

  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(port, host, () => {
      server.removeListener("error", reject);
      resolve();
    });
  });

  actualPort = (server.address() as AddressInfo).port;
  const displayHost = host === "0.0.0.0" ? "127.0.0.1" : host === "::" ? "::1" : host;
  const baseUrl = `http://${formatHostForUrl(displayHost)}:${actualPort}`;

  return {
    host,
    port: actualPort,
    url: baseUrl,
    overlayUrl: `${baseUrl}/overlay?token=${overlayToken}`,
    store,
    verifier,
    broadcastAlert,
    close: async () => {
      clearInterval(keepaliveTimer);
      for (const client of Array.from(sseClients.keys())) {
        dropSse(client);
      }
      for (const rc of relayClients) {
        rc.close();
      }
      server.closeIdleConnections?.();
      server.closeAllConnections?.();
      await new Promise<void>((resolve) => server.close(() => resolve()));
    },
  };
}

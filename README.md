# `nano-zaps` (Nostr × Nano Bridge)

Open NIP draft, real BIP-340 Schnorr zap request/receipt library, replay-proof on-chain Nano verifier, transparent **OBS livestream alert overlay**, and zero-dependency **embeddable creator widget** supporting **WebNano** 1-click tips.

See [NIP-NANO-ZAPS.md](./NIP-NANO-ZAPS.md) for the protocol specification (`kind: 9736` / `kind: 9737`).

## Features

- **Real BIP-340 Schnorr Cryptography (`@noble/curves/secp256k1`):**
  - Generate keys, sign & verify `kind: 0` profiles, `kind: 9736` zap requests, and `kind: 9737` zap receipts
  - Strict conflicting-duplicate tag rejection and embedded zap-request cross-verification
- **Replay-Proof On-Chain Verifier (`NanoZapVerifier`):**
  - Queries `block_info` across multi-RPC failover with `redirect: "error"` and 1 MiB response caps
  - Recomputes the canonical 176-byte BLAKE2b state block hash and checks the sender's Ed25519 signature
  - Derives the amount from the hash-verified previous block, never from the node's `amount` field. If the previous block is a legacy (pre-state) block, the zap is refused
  - Enforces `confirmed === "true"`, `subtype === "send"`, exact recipient link match, min/exact amount, and a maximum block age (1 hour by default when claiming)
  - Serializes per-`txHash` claims in a `0600` `ZapReplayStore` (snapshot plus append-only journal)
  - Still trusted from the RPC node: that the block is confirmed, and when it was first seen. Use a node you trust
- **Tips Bound to Their Payer (`/api/zaps/intent`):**
  - The server issues a unique amount and a secret claim token. Only the token holder can attach a name, message or Nostr identity
- **OBS Livestream Alert Overlay (`/overlay`):**
  - Transparent Browser Source background, live SSE alert queue (`/api/stream`), automatic reconnect, and a stream reserved by the token in its URL
  - Strict CSP (`script-src 'self'`) and **zero `innerHTML`** (100% XSS-safe for streamer scenes)
- **Embeddable Creator Widget (`/widget.js`):**
  - Zero-dependency drop-in modal with 1-click `window.nano.send()` (WebNano extension), WebNano Web fallback, and sandboxed QR SVG (`/api/qr`)
- **NIP-01 Relay Client (`NostrRelayClient`):**
  - Publishes verified `kind: 9737` receipts and subscribes to incoming receipts from verifiers listed in `allowedSigners`

## Quickstart (CLI)

```bash
npm install
npm run build

# 1. Generate a verifier Nostr keypair (optional, for signing kind:9737 receipts)
node dist/cli.js keygen

# 2. Generate profile metadata JSON for your Nostr kind:0 profile
node dist/cli.js profile-meta --nano nano_... --name "YourName"

# 3. Start the verifier, OBS overlay & widget server
NOSTR_VERIFIER_PRIVKEY="<optional-64-hex>" \
NANO_ZAPS_ADMIN_KEY="<optional-min-16-char-key>" \
node dist/cli.js serve \
  --nano nano_1b5ggqf3bue5urkm3k6xh9a5iwz6jsqi5d8kd3br5h1gomrmbjofn4a7e11d \
  --pubkey <your-64-hex-nostr-pubkey> \
  --name "TruckerMatt" \
  --state-file ./zaps.zaps-state.json \
  --port 4050
```

Receipts are signed only when both `NOSTR_VERIFIER_PRIVKEY` and `--pubkey` are set; `/health` shows `receiptsEnabled`.

- **OBS Browser Source URL:** the address printed at startup, `http://127.0.0.1:4050/overlay?token=...` (recommended size: `600×240`). The token keeps a stream free for the overlay. Without it the overlay shares the public limits (64 streams, 16 per address).
- **Trigger a test alert:**
  ```bash
  curl -X POST http://127.0.0.1:4050/api/zaps/test-alert \
    -H "Authorization: Bearer $NANO_ZAPS_ADMIN_KEY" \
    -H "Content-Type: application/json" \
    -d '{"senderName":"Alice","amountXno":"0.01","memo":"Awesome stream!"}'
  ```

## Claiming a Zap

1. `POST /api/zaps/intent` with `{"amountXno":"0.05"}` returns `amountRaw` (the requested amount plus a random part below 10^15 raw), `claimToken`, `nanoUri` and `expiresAt` (1 hour). Amounts may have at most 15 decimal places.
2. Pay exactly `amountRaw`. A wallet that rounds the amount breaks the link to the token.
3. `POST /api/zaps/submit` with `{"txHash":"...","claimToken":"...","senderName":"...","memo":"..."}`. While the block is unconfirmed the reply has code `NOT_CONFIRMED`; try again. Repeating a successful claim with the same token and hash returns the stored zap with `"repeated": true` and shows no second alert.

A payment without a claim token is shown anonymously, and any name or message sent with it is dropped. A payment whose amount has a random part is refused without its token (`CLAIM_REQUIRED`). Keep the token secret: whoever holds it can claim the payment.

The widget keeps its tokens in `sessionStorage`, so it can be closed and opened again, or the page reloaded, before a tip is claimed. Each opening asks for a new amount; the stored tokens are used only to claim. Closing the browser tab loses them. Scripts on the embedding page can read them.

The overlay leaves the random part out of the amounts it shows; the API returns exact amounts.

## State File

Claims are kept in `./nano-zaps.zaps-state.json` unless `--state-file` says otherwise, with new claims appended to `<file>.journal`. Keep both files together and private: they also hold the key that signs claim tokens. A damaged history row is skipped with a warning and its hash stays claimed.

Only one server can use a state file: it holds `<file>.lock` while it runs, and a second one refuses to start. Give each server its own `--state-file`. After a crash the next start takes the lock over, at once if the old process is gone, otherwise within 15 seconds. A running server's lock can still be taken over when containers share both the folder and a hostname, or when machines' clocks differ by more than 15 seconds, so run only one server per state file. A server that loses its lock logs it once and `nano-zaps serve` exits with code 1. `ZapReplayStore` used directly from code does not lock; use `acquireStateLock` for that.

With `--state-file none` claims are lost on restart, so payments made before the start are refused. After 500,000 claims the oldest tenth is forgotten, and blocks from that period are refused.

## Embed on Any Blog or Podcast Site

Start the server with `--cors https://your-blog.example` (one origin, or `*` for any site), otherwise browsers block the widget. `data-nano-address` must be the address the server was started with; the widget refuses to pay if they differ.

The server accepts requests only for its own host name. Behind a reverse proxy, have the proxy send `Host: 127.0.0.1:4050` (the address the server listens on), and add `--trust-proxy` so that limits apply per visitor. Use `--trust-proxy` only if the proxy sets `X-Forwarded-For` itself; otherwise visitors can choose their own address.

```html
<button
  data-nano-zap
  data-zap-endpoint="https://your-zaps-host.example"
  data-nano-address="nano_1b5ggqf3bue5urkm3k6xh9a5iwz6jsqi5d8kd3br5h1gomrmbjofn4a7e11d"
  data-zap-amount="0.01"
  data-zap-name="TruckerMatt"
>
  Zap 0.01 XNO
</button>
<script src="https://your-zaps-host.example/widget.js" defer></script>
```

## Development

```bash
npm run typecheck
npm run build
npm test
```

## License

MIT © 2026 TruckerMatt

# `nano-zaps` (Nostr × Nano Bridge)

Open NIP draft, real BIP-340 Schnorr zap request/receipt library, replay-proof on-chain Nano verifier, transparent **OBS livestream alert overlay**, and zero-dependency **embeddable creator widget** supporting **WebNano** 1-click tips.

See [NIP-NANO-ZAPS.md](./NIP-NANO-ZAPS.md) for the protocol specification (`kind: 9736` / `kind: 9737`).

## Features

- **Real BIP-340 Schnorr Cryptography (`@noble/curves/secp256k1`):**
  - Generate keys, sign & verify `kind: 0` profiles, `kind: 9736` zap requests, and `kind: 9737` zap receipts
  - Strict conflicting-duplicate tag rejection and embedded zap-request cross-verification
- **Replay-Proof On-Chain Verifier (`NanoZapVerifier`):**
  - Queries `block_info` across multi-RPC failover with `redirect: "error"` and 1 MiB response caps
  - Recomputes the canonical 176-byte BLAKE2b state block hash to defeat spoofed RPC responses
  - Enforces `confirmed === "true"`, `subtype === "send"`, exact recipient link match, min/exact amount, and optional `maxBlockAgeSec`
  - Serializes per-`txHash` claims in atomic `0600` `ZapReplayStore` (`fsyncSync` + rename)
- **OBS Livestream Alert Overlay (`/overlay`):**
  - Transparent Browser Source background, live SSE alert queue (`/api/stream`), automatic reconnect
  - Strict CSP (`script-src 'self'`) and **zero `innerHTML`** (100% XSS-safe for streamer scenes)
- **Embeddable Creator Widget (`/widget.js`):**
  - Zero-dependency drop-in modal with 1-click `window.nano.send()` (WebNano extension), WebNano Web fallback, and sandboxed QR SVG (`/api/qr`)
- **NIP-01 Relay Client (`NostrRelayClient`):**
  - Publishes verified `kind: 9737` receipts and subscribes to incoming receipts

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
  --name "TruckerMatt" \
  --state-file ./zaps.zaps-state.json \
  --port 4050
```

- **OBS Browser Source URL:** `http://127.0.0.1:4050/overlay` (recommended size: `600×240`)
- **Trigger a test alert:**
  ```bash
  curl -X POST http://127.0.0.1:4050/api/zaps/test-alert \
    -H "Authorization: Bearer $NANO_ZAPS_ADMIN_KEY" \
    -H "Content-Type: application/json" \
    -d '{"senderName":"Alice","amountXno":"0.01","memo":"Awesome stream!"}'
  ```

## Embed on Any Blog or Podcast Site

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
npm run build
npm run typecheck
npm test
```

## License

MIT © 2026 TruckerMatt

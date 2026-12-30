# NIP Draft: Nostr × Nano Bridge ("Nano Zaps")

**Status:** Experimental v0.1  
**Event Kinds:** `9736` (Nano Zap Request), `9737` (Nano Zap Receipt)  
**Goal:** Instant, feeless (\$0.00), base-layer verifiable social tips across Nostr notes, podcasts, and livestreams—without Lightning channels or routing fees.

---

## 1. Address Discovery (`kind: 0` Profile Metadata)

Creators advertise their receiving Nano address by adding `nano_address` to their NIP-01 profile metadata JSON:

```json
{
  "name": "Alice",
  "about": "Building on Nano",
  "nano_address": "nano_1b5ggqf3bue5urkm3k6xh9a5iwz6jsqi5d8kd3br5h1gomrmbjofn4a7e11d"
}
```

Clients **must** verify the `kind: 0` event's BIP-340 Schnorr signature and validate the Nano address checksum (normalizing legacy `xrb_` prefixes to `nano_`).

---

## 2. Nano Zap Request (`kind: 9736`)

Signed by the sender before or alongside broadcasting the Nano send block:

```json
{
  "kind": 9736,
  "pubkey": "<sender-64-hex>",
  "created_at": 1750000000,
  "tags": [
    ["p", "<recipient-nostr-pubkey-64-hex>"],
    ["nano", "nano_..."],
    ["amount", "10000000000000000000000000000"],
    ["e", "<optional-target-event-id>"],
    ["relays", "wss://relay.example.com"]
  ],
  "content": "Great stream!"
}
```

---

## 3. Nano Zap Receipt (`kind: 9737`)

Signed by a verifier service (or the creator) **after** confirming the Nano send block on-chain:

```json
{
  "kind": 9737,
  "pubkey": "<verifier-64-hex>",
  "created_at": 1750000005,
  "tags": [
    ["p", "<recipient-nostr-pubkey-64-hex>"],
    ["nano", "nano_..."],
    ["tx", "<64-hex-confirmed-send-block-hash>"],
    ["amount", "10000000000000000000000000000"],
    ["xno", "0.01"],
    ["P", "<optional-sender-pubkey>"],
    ["e", "<optional-target-event-id>"],
    ["description", "<optional-JSON-kind-9736-zap-request>"]
  ],
  "content": "Great stream!"
}
```

---

## 4. Verification & Replay-Protection Rules

Clients and overlay servers **must** enforce:
1. Valid BIP-340 Schnorr signature and canonical NIP-01 event ID on `kind: 9737` (and embedded `kind: 9736` if present).
2. Unique tags (`p`, `nano`, `tx`, `amount`, `xno`, `P`, `e`, `description`) — reject conflicting duplicates.
3. On-chain `block_info` verification:
   - `confirmed === "true"`
   - `subtype === "send"`
   - Recomputed 176-byte BLAKE2b state block hash equals `tx`
   - Recipient decoded from `contents.link` equals `nano`
   - `amount` matches `amount` tag (and `xno` matches `rawToXno(amount)`)
4. **Global replay prevention:** Each `tx` hash may be claimed **at most once** per recipient/target context.
5. **Overlay XSS protection:** Render sender names, amounts, and memos exclusively with `textContent` (never `innerHTML`).

---

## 5. Compatibility
Uses dedicated kinds `9736` / `9737` so existing Lightning NIP-57 (`9734` / `9735`) clients are completely unaffected.

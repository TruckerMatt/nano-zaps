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

Signed by the sender for one specific payment (see section 4):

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

## 4. Binding a Payment to Its Payer

Nano blocks are public, so a block hash alone does not show who paid. A verifier **must not** attach a name, message, target event or Nostr identity to a payment on the strength of its hash.

1. **Intent.** Before paying, the client asks the verifier for an intent. The verifier returns the exact amount to pay, which is the requested amount plus a random part from 1 to 10^15 - 1 raw, and a secret claim token bound to that amount, the recipient and the issue time. The client must not be able to choose the random part.
2. **Request.** If a `kind: 9736` request is used, it is signed after the intent is issued. Its `amount` tag **must** equal the intent's exact amount, written without leading zeros, and its `created_at` must be no more than 5 minutes before the intent. Each request event id is used once. The serialized request **must** fit the receipt's `description` tag (2048 characters), and contains only the seven NIP-01 fields.
3. **Claim.** The client submits the block hash with the claim token. The payment must match the exact amount and must have been made while the intent was valid. Repeating a successful claim with the same token and block hash should return the same result and have no other effect, because the first reply may have been lost.
4. **No proof.** A payment that matches no intent may be shown anonymously. Text supplied with it **must** be dropped. A payment whose amount is not a multiple of 10^15 raw should be refused without its token, because it belongs to someone else's intent.

---

## 5. Verification & Replay-Protection Rules

Clients and overlay servers **must** enforce:
1. Valid BIP-340 Schnorr signature and canonical NIP-01 event ID on `kind: 9737` (and embedded `kind: 9736` if present).
2. Unique tags (`p`, `nano`, `tx`, `amount`, `xno`, `P`, `e`, `description`) — reject conflicting duplicates.
3. On-chain `block_info` verification:
   - `confirmed === "true"`
   - `subtype === "send"`
   - Recomputed 176-byte BLAKE2b state block hash equals `tx`
   - The block's Ed25519 signature is valid for `contents.account`
   - Recipient decoded from `contents.link` equals `nano`
   - The amount is the balance of the previous block, itself fetched and hash-verified, minus the balance of this block. The node's own `amount` field is not trusted. If the previous block is a legacy block, refuse
   - The block is not older than a maximum age (default: 1 hour)
   - The derived amount matches the `amount` tag (and `xno` matches `rawToXno(amount)`)
4. **Global replay prevention:** Each `tx` hash may be claimed **at most once**. Claims must survive a restart, or blocks from before the restart must be refused.
5. **Overlay XSS protection:** Render sender names, amounts, and memos exclusively with `textContent` (never `innerHTML`).

---

6. **Receipt signers:** Anyone can publish a correctly signed `kind: 9737` event. Accept receipts only from verifiers you trust, or check the payment on-chain yourself.

---

## 6. Compatibility
Uses dedicated kinds `9736` / `9737` so existing Lightning NIP-57 (`9734` / `9735`) clients are completely unaffected.

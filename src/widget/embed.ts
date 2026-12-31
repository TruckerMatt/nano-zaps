// Zero-dependency embeddable "Zap with Nano" button widget.
// STRICT XSS HYGIENE: uses DOM APIs + textContent exclusively (zero innerHTML).

import { IntentMemory, type StoredIntent } from "./intent-store";
import { rawToXno } from "../units";
import { claimWithAny, claimZap, requestIntent, webNanoPayUrl } from "./zap-flow";

interface WindowNanoProvider {
  send(params: { to: string; amountRaw: string }): Promise<{ hash?: string }>;
}

interface NanoZapWindow extends Window {
  nano?: WindowNanoProvider;
}

const DEFAULT_WEBNANO_URL = "https://webnano-wallet.betatestermatt.workers.dev";
const HEX_64_RE = /^[0-9a-fA-F]{64}$/;
const NANO_ADDR_RE = /^(?:nano|xrb)_[13][13-9a-km-uw-z]{59}$/;
const XNO_AMT_RE = /^\d{1,12}(?:\.\d{1,30})?$/;

function openIntentMemory(): IntentMemory {
  try {
    return new IntentMemory(window.sessionStorage);
  } catch {
    // Reading the property itself throws when the browser blocks storage.
    return new IntentMemory(null);
  }
}

const memory = openIntentMemory();

let activeCloseModal: (() => void) | null = null;

function sanitizeHttpUrl(raw: string | undefined, fallback: string): string {
  if (!raw) return fallback;
  try {
    const parsed = new URL(raw, window.location.origin);
    if (parsed.protocol !== "https:" && parsed.protocol !== "http:") return fallback;
    if (parsed.username || parsed.password) return fallback;
    return `${parsed.origin}${parsed.pathname}`.replace(/\/+$/, "");
  } catch {
    return fallback;
  }
}

function ensureStyles(): void {
  if (document.getElementById("nano-zap-widget-styles")) return;
  const style = document.createElement("style");
  style.id = "nano-zap-widget-styles";
  style.textContent = `
    .nz-backdrop { position: fixed; inset: 0; background: rgba(6, 10, 18, 0.72); display: flex; align-items: center; justify-content: center; z-index: 2147483000; font-family: system-ui, -apple-system, sans-serif; }
    .nz-modal { background: #0f172a; color: #f1f5f9; border: 1px solid #334155; border-radius: 14px; padding: 20px; width: 340px; max-width: calc(100vw - 32px); box-shadow: 0 20px 50px rgba(0,0,0,0.5); }
    .nz-title { font-size: 18px; font-weight: 700; margin: 0 0 8px; }
    .nz-sub { font-size: 13px; color: #94a3b8; margin: 0 0 12px; word-break: break-all; }
    .nz-qr { width: 200px; height: 200px; background: #fff; border-radius: 10px; display: block; margin: 0 auto 12px; }
    .nz-input { width: 100%; box-sizing: border-box; padding: 8px 10px; border-radius: 8px; border: 1px solid #475569; background: #1e293b; color: #f8fafc; margin-bottom: 8px; font-size: 13px; }
    .nz-row { display: flex; gap: 8px; flex-wrap: wrap; margin-bottom: 8px; }
    .nz-btn { flex: 1; padding: 9px 12px; border-radius: 8px; border: none; font-weight: 600; cursor: pointer; font-size: 13px; text-decoration: none; text-align: center; }
    .nz-btn-primary { background: #209ce9; color: #fff; }
    .nz-btn-secondary { background: #334155; color: #f1f5f9; }
    .nz-status { font-size: 12px; color: #7dd3fc; min-height: 16px; margin-top: 6px; word-break: break-word; }
  `;
  document.head.append(style);
}

function openZapModal(btn: HTMLElement): void {
  ensureStyles();
  // Cleanly close any previously open modal (including its keydown listener).
  if (activeCloseModal) {
    activeCloseModal();
  }

  const endpoint = sanitizeHttpUrl(btn.dataset.zapEndpoint, window.location.origin);
  const rawAddr = (btn.dataset.nanoAddress || "").trim();
  const address = NANO_ADDR_RE.test(rawAddr) ? rawAddr : "";
  const rawAmt = (btn.dataset.zapAmount || "0.01").trim();
  const amountXno = XNO_AMT_RE.test(rawAmt) && /[1-9]/.test(rawAmt) ? rawAmt : "0.01";
  const label = (btn.dataset.zapName || "Creator").trim().slice(0, 64);
  const webnanoUrl = sanitizeHttpUrl(btn.dataset.webnanoUrl, DEFAULT_WEBNANO_URL);

  const backdrop = document.createElement("div");
  backdrop.className = "nz-backdrop";

  const onKeyDown = (e: KeyboardEvent) => {
    if (e.key === "Escape") closeModal();
  };
  const closeModal = () => {
    document.removeEventListener("keydown", onKeyDown);
    backdrop.remove();
    if (activeCloseModal === closeModal) activeCloseModal = null;
  };
  activeCloseModal = closeModal;
  document.addEventListener("keydown", onKeyDown);

  const modal = document.createElement("div");
  modal.className = "nz-modal";

  const title = document.createElement("h3");
  title.className = "nz-title";
  title.textContent = `Zap ${label} (${amountXno} XNO)`;

  const sub = document.createElement("p");
  sub.className = "nz-sub";
  sub.textContent = address || "Invalid recipient address configured";

  const qr = document.createElement("img");
  qr.className = "nz-qr";
  qr.alt = "Nano Zap QR Code";
  qr.referrerPolicy = "no-referrer";
  qr.hidden = true;

  const nameInput = document.createElement("input");
  nameInput.className = "nz-input";
  nameInput.placeholder = "Your name (optional)";
  nameInput.maxLength = 64;

  const memoInput = document.createElement("input");
  memoInput.className = "nz-input";
  memoInput.placeholder = "Message (optional)";
  memoInput.maxLength = 280;

  const hashInput = document.createElement("input");
  hashInput.className = "nz-input";
  hashInput.placeholder = "Paste the 64-character block hash of your payment";
  hashInput.maxLength = 64;

  const status = document.createElement("div");
  status.className = "nz-status";

  const row1 = document.createElement("div");
  row1.className = "nz-row";

  let intent: StoredIntent | null = null;
  let claiming = false;

  const claim = async (hash: string) => {
    if (claiming) return;
    // The payment may belong to an intent from before the widget was closed.
    const open = memory.claimable(endpoint, address);
    const candidates = intent ? [intent, ...open.filter((i) => i.claimToken !== intent!.claimToken)] : open;
    // The intent this very payment was made for goes first.
    candidates.sort((a, b) => Number(b.txHash === hash) - Number(a.txHash === hash));
    if (candidates.length === 0) {
      status.textContent = "The payment is not ready yet.";
      return;
    }
    claiming = true;
    status.textContent = "Verifying on-chain...";
    const result = await claimWithAny(candidates, async ({ claimToken }) => {
      const reply = await claimZap(
        endpoint,
        {
          txHash: hash,
          claimToken,
          senderName: nameInput.value.trim() || undefined,
          memo: memoInput.value.trim() || undefined,
        },
        () => {
          status.textContent = "Waiting for the payment to be confirmed...";
        }
      );
      if (reply.code === "INVALID_CLAIM") {
        // The server will never accept this token, so its amount must not be paid (again).
        memory.remove(claimToken);
        if (intent?.claimToken === claimToken) {
          intent = null;
          sub.textContent = "This payment request is no longer valid. Close and reopen this window for a new one.";
          qr.hidden = true;
          row1.remove();
        }
      }
      return reply;
    });
    claiming = false;
    if (result.intent) memory.remove(result.intent.claimToken);
    status.textContent = result.ok ? "Zap confirmed! Thank you!" : `Error: ${result.error}`;
  };

  const showPayment = (ready: StoredIntent) => {
    intent = ready;
    // The QR, the text and the links all use the address and exact amount of the intent.
    sub.textContent = `Send exactly ${rawToXno(ready.amountRaw)} XNO to ${ready.recipientAddress} before ${new Date(ready.expiresAt * 1000).toLocaleTimeString()}`;
    qr.src = `${endpoint}/api/qr?amountRaw=${encodeURIComponent(ready.amountRaw)}`;
    qr.hidden = false;

    const win = window as NanoZapWindow;
    if (win.nano && typeof win.nano.send === "function") {
      const extBtn = document.createElement("button");
      extBtn.className = "nz-btn nz-btn-primary";
      extBtn.type = "button";
      extBtn.textContent = "1-Click WebNano Zap";
      extBtn.addEventListener("click", async () => {
        extBtn.disabled = true;
        status.textContent = "Requesting WebNano payment...";
        try {
          const res = await win.nano!.send({ to: ready.recipientAddress, amountRaw: ready.amountRaw });
          if (res && typeof res.hash === "string" && HEX_64_RE.test(res.hash)) {
            // Paid: from here on only the claim may be repeated, never the payment.
            hashInput.value = res.hash;
            memory.put({ ...ready, txHash: res.hash });
            await claim(res.hash);
            return;
          }
          status.textContent = "The wallet did not return a block hash. Check it before paying again.";
        } catch (err) {
          status.textContent = err instanceof Error ? err.message : "Payment canceled";
        }
        extBtn.disabled = false;
      });
      row1.append(extBtn);
    }

    const walletLink = document.createElement("a");
    walletLink.className = "nz-btn nz-btn-secondary";
    walletLink.href = webNanoPayUrl(webnanoUrl, ready);
    walletLink.target = "_blank";
    walletLink.rel = "noopener noreferrer";
    walletLink.textContent = "WebNano Web";
    row1.append(walletLink);
  };

  if (address) {
    const unclaimed = memory.claimable(endpoint, address).find((i) => i.txHash);
    if (unclaimed) hashInput.value = unclaimed.txHash!;
    const idleText = unclaimed
      ? "Your last payment has not been claimed yet. Press Verify Zap Hash to claim it."
      : "";
    status.textContent = "Preparing payment...";
    // Always a new amount: after a restart the server may no longer accept a stored one.
    requestIntent(endpoint, amountXno, address).then(
      (reply) => {
        const ready: StoredIntent = {
          ...reply,
          recipientAddress: address,
          endpoint,
          requestedXno: amountXno,
        };
        memory.put(ready);
        // A claim may already be running with the hash of an earlier payment.
        if (!claiming) status.textContent = idleText;
        showPayment(ready);
      },
      (err: unknown) => {
        status.textContent = `Error: ${err instanceof Error ? err.message : "Zap server unavailable"}`;
      }
    );
  }

  const row2 = document.createElement("div");
  row2.className = "nz-row";

  const verifyBtn = document.createElement("button");
  verifyBtn.className = "nz-btn nz-btn-primary";
  verifyBtn.type = "button";
  verifyBtn.textContent = "Verify Zap Hash";
  verifyBtn.addEventListener("click", async () => {
    const hash = hashInput.value.trim();
    if (!HEX_64_RE.test(hash)) {
      status.textContent = "Enter a valid 64-character hex block hash.";
      return;
    }
    await claim(hash);
  });

  const closeBtn = document.createElement("button");
  closeBtn.className = "nz-btn nz-btn-secondary";
  closeBtn.type = "button";
  closeBtn.textContent = "Close";
  closeBtn.addEventListener("click", closeModal);

  row2.append(verifyBtn, closeBtn);
  modal.append(title, sub, qr, nameInput, memoInput, row1, hashInput, row2, status);
  backdrop.append(modal);
  backdrop.addEventListener("click", (e) => {
    if (e.target === backdrop) closeModal();
  });
  document.body.append(backdrop);
}

function init(): void {
  const buttons = document.querySelectorAll<HTMLElement>("[data-nano-zap]");
  for (const btn of buttons) {
    if (btn.dataset.nanoZapBound === "1") continue;
    btn.dataset.nanoZapBound = "1";
    btn.addEventListener("click", () => openZapModal(btn));
  }
}

if (document.readyState === "loading") {
  document.addEventListener("DOMContentLoaded", init);
} else {
  init();
}

// Zero-dependency embeddable "Zap with Nano" button widget.
// STRICT XSS HYGIENE: uses DOM APIs + textContent exclusively (zero innerHTML).

interface WindowNanoProvider {
  send(params: { to: string; amount: string }): Promise<{ hash?: string }>;
}

interface NanoZapWindow extends Window {
  nano?: WindowNanoProvider;
}

const DEFAULT_WEBNANO_URL = "https://webnano-wallet.betatestermatt.workers.dev";
const HEX_64_RE = /^[0-9a-fA-F]{64}$/;
const NANO_ADDR_RE = /^(?:nano|xrb)_[13][13-9a-km-uw-z]{59}$/;
const XNO_AMT_RE = /^\d{1,12}(?:\.\d{1,30})?$/;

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

async function submitZap(
  endpoint: string,
  payload: { txHash: string; senderName?: string; memo?: string }
): Promise<{ ok: boolean; error?: string }> {
  const res = await fetch(`${endpoint}/api/zaps/submit`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });
  const data = (await res.json().catch(() => ({}))) as { error?: string };
  if (!res.ok) return { ok: false, error: data.error ?? `HTTP ${res.status}` };
  return { ok: true };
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
  qr.src = `${endpoint}/api/qr?amount=${encodeURIComponent(amountXno)}`;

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
  hashInput.placeholder = "Paste 64-char confirmed Nano tx hash";
  hashInput.maxLength = 64;

  const status = document.createElement("div");
  status.className = "nz-status";

  const row1 = document.createElement("div");
  row1.className = "nz-row";

  const win = window as NanoZapWindow;
  if (win.nano && typeof win.nano.send === "function" && address) {
    const extBtn = document.createElement("button");
    extBtn.className = "nz-btn nz-btn-primary";
    extBtn.type = "button";
    extBtn.textContent = "1-Click WebNano Zap";
    extBtn.addEventListener("click", async () => {
      status.textContent = "Requesting WebNano payment...";
      try {
        const res = await win.nano!.send({ to: address, amount: amountXno });
        if (res && typeof res.hash === "string" && HEX_64_RE.test(res.hash)) {
          hashInput.value = res.hash;
          status.textContent = "Verifying confirmed send...";
          const submitted = await submitZap(endpoint, {
            txHash: res.hash,
            senderName: nameInput.value.trim() || undefined,
            memo: memoInput.value.trim() || undefined,
          });
          status.textContent = submitted.ok ? "Zap confirmed! Thank you!" : `Error: ${submitted.error}`;
        }
      } catch (err) {
        status.textContent = err instanceof Error ? err.message : "Payment canceled";
      }
    });
    row1.append(extBtn);
  }

  if (address) {
    const walletLink = document.createElement("a");
    walletLink.className = "nz-btn nz-btn-secondary";
    walletLink.href = `${webnanoUrl}/?to=${encodeURIComponent(address)}&amount=${encodeURIComponent(amountXno)}`;
    walletLink.target = "_blank";
    walletLink.rel = "noopener noreferrer";
    walletLink.textContent = "WebNano Web";
    row1.append(walletLink);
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
    status.textContent = "Verifying on-chain...";
    try {
      const submitted = await submitZap(endpoint, {
        txHash: hash,
        senderName: nameInput.value.trim() || undefined,
        memo: memoInput.value.trim() || undefined,
      });
      status.textContent = submitted.ok ? "Zap verified & alert sent!" : `Error: ${submitted.error}`;
    } catch {
      status.textContent = "Network error submitting zap";
    }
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

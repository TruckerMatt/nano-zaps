// Transparent OBS Browser Source alert overlay.
// STRICT XSS HYGIENE: uses document.createElement + textContent exclusively (zero innerHTML).

import { displayXno } from "../units";

interface ZapAlertPayload {
  txHash?: string;
  amountXno?: string;
  senderName?: string;
  senderPubkey?: string;
  memo?: string;
}

const ALERT_DURATION_MS = 6500;
const root = document.getElementById("alert-root");
const queue: ZapAlertPayload[] = [];
let showing = false;

function formatAmount(amountXno: unknown): string {
  try {
    return displayXno(String(amountXno));
  } catch {
    return "?";
  }
}

function formatSender(payload: ZapAlertPayload): string {
  if (typeof payload.senderName === "string" && payload.senderName.trim()) {
    return payload.senderName.trim().slice(0, 64);
  }
  if (typeof payload.senderPubkey === "string" && /^[0-9a-fA-F]{64}$/.test(payload.senderPubkey)) {
    return `${payload.senderPubkey.slice(0, 8)}...`;
  }
  return "Anonymous";
}

function showNext(): void {
  if (showing || !root) return;
  const next = queue.shift();
  if (!next) return;
  showing = true;

  root.replaceChildren();

  const card = document.createElement("div");
  card.className = "zap-card";

  const badge = document.createElement("div");
  badge.className = "zap-badge";
  badge.textContent = "NANO ZAP";

  const headline = document.createElement("div");
  headline.className = "zap-headline";

  const senderSpan = document.createElement("span");
  senderSpan.textContent = `${formatSender(next)} zapped `;

  const amtSpan = document.createElement("span");
  amtSpan.className = "zap-amount";
  amtSpan.textContent = `${formatAmount(next.amountXno)} XNO`;

  headline.append(senderSpan, amtSpan);
  card.append(badge, headline);

  if (typeof next.memo === "string" && next.memo.trim()) {
    const memoEl = document.createElement("div");
    memoEl.className = "zap-memo";
    memoEl.textContent = next.memo.trim().slice(0, 280);
    card.append(memoEl);
  }

  root.append(card);

  window.setTimeout(() => {
    card.classList.add("hiding");
    window.setTimeout(() => {
      root.replaceChildren();
      showing = false;
      showNext();
    }, 320);
  }, ALERT_DURATION_MS);
}

function enqueue(payload: ZapAlertPayload): void {
  if (queue.length >= 25) queue.shift();
  queue.push(payload);
  showNext();
}

const FIRST_RETRY_MS = 1000;
const MAX_RETRY_MS = 30_000;

function connectStream(retryMs = FIRST_RETRY_MS): void {
  // The token in this page's address reserves a stream for the overlay.
  const token = new URLSearchParams(window.location.search).get("token");
  const es = new EventSource(`/api/stream${token ? `?token=${encodeURIComponent(token)}` : ""}`);
  let nextRetryMs = retryMs;
  es.addEventListener("open", () => {
    nextRetryMs = FIRST_RETRY_MS;
  });
  es.addEventListener("zap", (ev) => {
    try {
      const parsed = JSON.parse((ev as MessageEvent<string>).data) as ZapAlertPayload;
      if (parsed && typeof parsed === "object") {
        enqueue(parsed);
      }
    } catch {
      // Ignore malformed SSE event
    }
  });
  es.addEventListener("error", () => {
    // The browser reconnects by itself after a dropped connection, but gives up for
    // good after an HTTP error such as 429 or a proxy's 502.
    if (es.readyState !== EventSource.CLOSED) return;
    window.setTimeout(
      () => connectStream(Math.min(MAX_RETRY_MS, nextRetryMs * 2)),
      nextRetryMs
    );
  });
}

connectStream();

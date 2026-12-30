// Transparent OBS Browser Source alert overlay.
// STRICT XSS HYGIENE: uses document.createElement + textContent exclusively (zero innerHTML).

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
  amtSpan.textContent = `${typeof next.amountXno === "string" ? next.amountXno.slice(0, 32) : "?"} XNO`;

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

function connectStream(): void {
  const es = new EventSource("/api/stream");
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
  es.onerror = () => {
    // EventSource handles reconnect automatically
  };
}

connectStream();

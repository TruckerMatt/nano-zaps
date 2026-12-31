import { generateNostrKeyPair } from "./nostr";
import { createNanoZapServer } from "./server";
import { ZapReplayStore } from "./store";
import { isValidNanoAddress, normalizeNanoAddress, xnoToRaw } from "./types";
import { NanoZapVerifier } from "./verifier";

const VERSION = "0.2.0";
const DEFAULT_STATE_FILE = "./nano-zaps.zaps-state.json";
const DEFAULT_RPC_URL =
  "https://rainstorm.city/api,https://app.natrium.io/api,https://rpc.nano.to";

function printHelp(): void {
  console.log(`
nano-zaps v${VERSION} — Nostr x Nano Bridge (Nano Zaps)

SUBCOMMANDS:
  serve                         Run verification server, OBS overlay & embeddable widget
  verify --tx <hash> --to <addr> Verify a confirmed Nano send block on-chain
  profile-meta --nano <addr>    Print kind:0 profile JSON snippet with nano_address
  keygen                        Generate a fresh BIP-340 Nostr keypair (hex)

ENV VARS (immediately scrubbed from process.env on startup):
  NOSTR_VERIFIER_PRIVKEY        Optional 64-hex private key to sign kind:9737 receipts
  NANO_ZAPS_ADMIN_KEY           Optional Bearer key (min 16 chars) for /api/zaps/test-alert

OPTIONS:
  --nano <nano_addr>            Creator receiving Nano address
  --pubkey <64-hex>             Creator Nostr hex pubkey
  --name <display_name>         Creator display name
  --rpc-url <urls>              Comma-separated Nano RPC URL(s)
  --relays <csv>                Optional comma-separated Nostr relay ws:// or wss:// URLs
  --min-xno <decimal>           Minimum zap amount in XNO (default: 0.0001)
  --max-age <seconds>           Max accepted block age (serve default: 3600; verify: no limit)
  --state-file <path>           Replay-protection state file (default: ${DEFAULT_STATE_FILE};
                                'none' keeps claims in memory only). One server per file
  --trust-proxy                 Take client IPs from X-Forwarded-For (only behind a reverse proxy)
  --host <addr>                 Bind host (default: 127.0.0.1)
  --port <n>                    Bind port (default: 4050)
  --cors <origin>               The one site origin that may embed the widget ('*' for any)
  --tx <64-hex>                 Block hash for 'verify'
  -v, --version                 Show version
  -h, --help                    Show this help
`);
}

function parseFlag(argv: string[], i: number): { key: string; val: string; nextIdx: number } {
  const raw = argv[i];
  const eq = raw.indexOf("=");
  if (eq >= 0) {
    const key = raw.slice(0, eq);
    const val = raw.slice(eq + 1);
    if (!val) throw new Error(`Missing value for ${key}`);
    return { key, val, nextIdx: i };
  }
  const val = argv[i + 1];
  if (val === undefined || val === "" || val.startsWith("--")) {
    throw new Error(`Missing value for ${raw}`);
  }
  return { key: raw, val, nextIdx: i + 1 };
}

function isLoopbackHost(host: string): boolean {
  const h = host.toLowerCase();
  return h === "127.0.0.1" || h === "localhost" || h === "::1" || h === "[::1]";
}

async function main() {
  const verifierPrivKey = process.env.NOSTR_VERIFIER_PRIVKEY;
  const adminApiKey = process.env.NANO_ZAPS_ADMIN_KEY;
  delete process.env.NOSTR_VERIFIER_PRIVKEY;
  delete process.env.NANO_ZAPS_ADMIN_KEY;

  const argv = process.argv.slice(2);
  if (argv.length === 0 || argv[0] === "-h" || argv[0] === "--help") {
    printHelp();
    return;
  }
  if (argv[0] === "-v" || argv[0] === "--version") {
    console.log(VERSION);
    return;
  }

  const cmd = argv[0];
  let recipientAddress: string | undefined;
  let recipientPubkey: string | undefined;
  let creatorName: string | undefined;
  let rpcUrl = DEFAULT_RPC_URL;
  let nostrRelays: string[] | undefined;
  let minZapXno = "0.0001";
  let maxBlockAgeSec: number | undefined;
  let stateFile: string | undefined = DEFAULT_STATE_FILE;
  let trustProxy = false;
  let host = "127.0.0.1";
  let port = 4050;
  let corsOrigin: string | undefined;
  let txHash: string | undefined;

  for (let i = 1; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === "-h" || arg === "--help") {
      printHelp();
      return;
    }
    if (arg === "--trust-proxy") {
      trustProxy = true;
      continue;
    }
    const { key, val, nextIdx } = parseFlag(argv, i);
    i = nextIdx;
    switch (key) {
      case "--nano":
      case "--to":
        recipientAddress = val;
        break;
      case "--pubkey":
        recipientPubkey = val;
        break;
      case "--name":
        creatorName = val;
        break;
      case "--rpc-url":
        rpcUrl = val;
        break;
      case "--relays": {
        const list = val.split(",").map((s) => s.trim()).filter(Boolean);
        if (list.length === 0) throw new Error("--relays must specify at least one ws:// or wss:// URL");
        nostrRelays = list;
        break;
      }
      case "--min-xno":
        minZapXno = val;
        break;
      case "--max-age": {
        if (!/^\d+$/.test(val) || Number(val) <= 0) {
          throw new Error("--max-age must be a positive integer");
        }
        maxBlockAgeSec = Number(val);
        break;
      }
      case "--state-file":
        stateFile = val === "none" ? undefined : val;
        break;
      case "--host":
        host = val;
        break;
      case "--port": {
        if (!/^\d+$/.test(val) || Number(val) > 65535) {
          throw new Error("--port must be 0..65535");
        }
        port = Number(val);
        break;
      }
      case "--cors":
        if (val !== "*") {
          let parsed: URL;
          try {
            parsed = new URL(val);
          } catch {
            throw new Error("--cors must be '*' or a valid http(s) origin");
          }
          if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
            throw new Error("--cors must use http:// or https://");
          }
          if (
            parsed.username ||
            parsed.password ||
            parsed.search ||
            parsed.hash ||
            (parsed.pathname !== "/" && parsed.pathname !== "")
          ) {
            throw new Error("--cors must be an exact origin (e.g. https://example.com) with no path, query, or credentials");
          }
          corsOrigin = parsed.origin;
        } else {
          corsOrigin = "*";
        }
        break;
      case "--tx":
        txHash = val;
        break;
      default:
        throw new Error(`Unknown option: ${key}`);
    }
  }

  if (cmd === "keygen") {
    console.warn("[nano-zaps] Warning: keep privateKeyHex strictly secret; never commit it.");
    console.log(JSON.stringify(generateNostrKeyPair(), null, 2));
    return;
  }

  if (cmd === "profile-meta") {
    if (!recipientAddress || !isValidNanoAddress(recipientAddress)) {
      throw new Error("Valid --nano <nano_addr> is required");
    }
    const meta = {
      ...(creatorName ? { name: creatorName } : {}),
      nano_address: normalizeNanoAddress(recipientAddress),
    };
    console.log(JSON.stringify(meta, null, 2));
    return;
  }

  if (cmd === "verify") {
    if (!txHash || !recipientAddress) {
      throw new Error("--tx and --to/--nano are required for 'verify'");
    }
    const minAmountRaw = xnoToRaw(minZapXno);
    if (minAmountRaw <= 0n) {
      throw new Error("--min-xno must be greater than zero");
    }
    const verifier = new NanoZapVerifier({ rpcUrl, store: new ZapReplayStore() });
    const res = await verifier.verifyOnChainSend({
      txHash,
      expectedRecipient: recipientAddress,
      minAmountRaw,
      maxBlockAgeSec,
    });
    console.log(
      JSON.stringify(
        {
          ...res,
          amountRaw: res.amountRaw.toString(),
        },
        null,
        2
      )
    );
    return;
  }

  if (cmd === "serve") {
    if (!recipientAddress) throw new Error("--nano <nano_addr> is required for 'serve'");
    if (nostrRelays) {
      for (const r of nostrRelays) {
        try {
          const parsed = new URL(r);
          if (parsed.protocol === "ws:" && !isLoopbackHost(parsed.hostname)) {
            console.warn(
              `[nano-zaps] Warning: relay "${parsed.hostname}" uses plaintext ws:// — use wss:// in production.`
            );
          }
        } catch {
          // Validated by NostrRelayClient
        }
      }
    }
    let onStateLockLost = (): void => process.exit(1);
    const server = await createNanoZapServer({
      recipientAddress,
      recipientPubkey,
      creatorName,
      rpcUrl,
      verifierPrivKey,
      adminApiKey,
      nostrRelays,
      minZapXno,
      maxBlockAgeSec,
      stateFile,
      onStateLockLost: () => onStateLockLost(),
      trustProxy,
      host,
      port,
      corsOrigin,
    });
    console.log(`[nano-zaps] Listening on ${server.url}`);
    console.log(`[nano-zaps] OBS Overlay URL: ${server.overlayUrl}`);
    console.log(`[nano-zaps] Embed Widget: ${server.url}/widget.js`);
    if (!isLoopbackHost(host)) {
      console.warn(
        `[nano-zaps] Warning: bound to non-loopback host "${host}" over HTTP — terminate TLS in a reverse proxy.`
      );
    }

    let closing = false;
    const shutdown = async (exitCode = 0) => {
      if (closing) return;
      closing = true;
      try {
        await server.close();
      } catch (err) {
        console.error(`[nano-zaps] Shutdown error: ${err instanceof Error ? err.message : String(err)}`);
        exitCode = 1;
      } finally {
        process.exit(exitCode);
      }
    };
    onStateLockLost = () => void shutdown(1);
    process.on("SIGINT", () => void shutdown());
    process.on("SIGTERM", () => void shutdown());
    return;
  }

  throw new Error(`Unknown subcommand: ${cmd}`);
}

main().catch((err) => {
  console.error(`[nano-zaps] Error: ${err instanceof Error ? err.message : String(err)}`);
  process.exit(1);
});

import { spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, rmSync, utimesSync, writeFileSync } from "node:fs";
import http from "node:http";
import { hostname, tmpdir } from "node:os";
import { join } from "node:path";
import vm from "node:vm";
import { afterEach, describe, expect, it, vi } from "vitest";
import { buildZapRequest, generateNostrKeyPair, signNostrEvent } from "../src/nostr";
import { createNanoZapServer, type NanoZapServerInstance } from "../src/server";
import { acquireStateLock } from "../src/state-lock";
import { ZapReplayStore } from "../src/store";
import { rawToXno, xnoToRaw, type VerifiedZapRecord } from "../src/types";
import { displayXno } from "../src/units";
import { NanoZapVerifier } from "../src/verifier";
import { IntentMemory, type IntentStorage, type StoredIntent } from "../src/widget/intent-store";
import { claimWithAny, claimZap, requestIntent } from "../src/widget/zap-flow";
import { CREATOR_ADDR, OTHER_ADDR, TestLedger } from "./helpers";

const cleanups: Array<() => Promise<void> | void> = [];
afterEach(async () => {
  while (cleanups.length > 0) await cleanups.pop()!();
  vi.restoreAllMocks();
});

const nowSec = () => Math.floor(Date.now() / 1000);

function tempFile(): string {
  const dir = mkdtempSync(join(tmpdir(), "nano-zaps-review-"));
  cleanups.push(() => rmSync(dir, { recursive: true, force: true }));
  return join(dir, "zaps.zaps-state.json");
}

async function startServer(
  ledger: TestLedger,
  options: Partial<Parameters<typeof createNanoZapServer>[0]> = {}
): Promise<NanoZapServerInstance> {
  vi.spyOn(console, "warn").mockImplementation(() => {});
  const server = await createNanoZapServer({
    recipientAddress: CREATOR_ADDR,
    rpcUrl: "https://mock-rpc.local",
    fetchImpl: ledger.fetch,
    port: 0,
    ...options,
  });
  cleanups.push(() => server.close());
  return server;
}

async function post(server: NanoZapServerInstance, path: string, body: unknown) {
  const res = await fetch(`${server.url}${path}`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
  return { status: res.status, data: (await res.json()) as Record<string, any> };
}

const newIntent = async (server: NanoZapServerInstance) =>
  (await post(server, "/api/zaps/intent", { amountXno: "0.05" })).data as {
    claimToken: string;
    amountRaw: string;
  };

/** Collects the text a server streams to an overlay. */
async function openStream(server: NanoZapServerInstance): Promise<() => string> {
  let text = "";
  await new Promise<void>((resolve, reject) => {
    const req = http.get(`${server.url}/api/stream`, (res) => {
      res.setEncoding("utf8");
      res.on("data", (chunk: string) => {
        text += chunk;
        resolve();
      });
      res.on("error", () => {});
      cleanups.push(() => void req.destroy());
    });
    req.on("error", reject);
  });
  return () => text;
}

describe("1: closing the widget does not lose the claim", () => {
  const stored = (extra: Partial<StoredIntent> = {}): StoredIntent => ({
    endpoint: "https://zaps.test",
    requestedXno: "0.05",
    claimToken: "token",
    recipientAddress: CREATOR_ADDR,
    amountRaw: "1",
    amountXno: "1",
    expiresAt: 10_000,
    ...extra,
  });

  function fakeStorage(initial: Record<string, string> = {}): IntentStorage {
    const data = new Map(Object.entries(initial));
    return { getItem: (k) => data.get(k) ?? null, setItem: (k, v) => void data.set(k, v) };
  }

  it("offers an intent for payment only while there is time, and for claiming a while longer", () => {
    const storage = fakeStorage();
    new IntentMemory(storage, () => 9000).put(stored());
    const at = (now: number) => {
      const memory = new IntentMemory(storage, () => now);
      return [
        memory.payable("https://zaps.test", CREATOR_ADDR, "0.05") !== undefined,
        memory.claimable("https://zaps.test", CREATOR_ADDR).length,
      ];
    };
    expect(at(9000)).toEqual([true, 1]);
    expect(at(9800)).toEqual([false, 1]);
    expect(at(13_000)).toEqual([false, 1]);
    expect(at(13_600)).toEqual([false, 0]);

    const memory = new IntentMemory(storage, () => 9000);
    expect(memory.claimable("https://other.test", CREATOR_ADDR)).toEqual([]);
    expect(memory.payable("https://zaps.test", CREATOR_ADDR, "1")).toBeUndefined();
    memory.put(stored({ txHash: "A".repeat(64) }));
    expect(memory.payable("https://zaps.test", CREATOR_ADDR, "0.05")).toBeUndefined();
    expect(memory.claimable("https://zaps.test", CREATOR_ADDR)).toHaveLength(1);
    memory.remove("token");
    expect(new IntentMemory(storage, () => 9000).claimable("https://zaps.test", CREATOR_ADDR)).toEqual([]);
  });

  it("works with damaged, full or missing storage", () => {
    const full: IntentStorage = {
      getItem: () => '[null, 5, {"claimToken": 1}]',
      setItem: () => {
        throw new Error("quota");
      },
    };
    for (const storage of [full, null, fakeStorage({ "nano-zaps:intents:v1": "{" })]) {
      const memory = new IntentMemory(storage, () => 9000);
      expect(memory.claimable("https://zaps.test", CREATOR_ADDR)).toEqual([]);
      memory.put(stored());
      expect(memory.claimable("https://zaps.test", CREATOR_ADDR)).toHaveLength(1);
    }
  });

  it("tries the next intent only when the amount belongs to another one", async () => {
    const tried: string[] = [];
    const run = (codes: Record<string, string | undefined>) => {
      tried.length = 0;
      return claimWithAny(Object.keys(codes).map((claimToken) => ({ claimToken })), async ({ claimToken }) => {
        tried.push(claimToken);
        const code = codes[claimToken];
        return code ? { ok: false, error: claimToken, code } : { ok: true };
      });
    };
    expect(await run({ a: "AMOUNT_MISMATCH", b: undefined, c: undefined })).toMatchObject({
      ok: true,
      intent: { claimToken: "b" },
    });
    expect(await run({ a: "AMOUNT_MISMATCH", b: "AMOUNT_MISMATCH" })).toMatchObject({ ok: false, error: "a" });
    await run({ a: "NOT_CONFIRMED", b: undefined });
    expect(tried).toEqual(["a"]);
  });

  /** Just enough DOM to click through the built widget. */
  class FakeElement {
    children: FakeElement[] = [];
    listeners: Record<string, (ev: unknown) => unknown> = {};
    dataset: Record<string, string> = {};
    textContent = "";
    value = "";
    constructor(public readonly tag: string) {}
    append(...items: FakeElement[]) {
      this.children.push(...items);
    }
    remove() {}
    addEventListener(name: string, fn: (ev: unknown) => unknown) {
      this.listeners[name] = fn;
    }
    all(): FakeElement[] {
      return [this, ...this.children.flatMap((c) => c.all())];
    }
    byText(text: string): FakeElement {
      return this.all().find((e) => e.textContent === text)!;
    }
  }

  function loadPage(storage: IntentStorage, fetchImpl: typeof fetch) {
    const button = new FakeElement("button");
    button.dataset = { nanoAddress: CREATOR_ADDR, zapAmount: "0.05", zapEndpoint: "https://zaps.test" };
    const body = new FakeElement("body");
    const document = {
      readyState: "complete",
      head: new FakeElement("head"),
      body,
      getElementById: () => null,
      createElement: (tag: string) => new FakeElement(tag),
      querySelectorAll: () => [button],
      addEventListener: () => {},
      removeEventListener: () => {},
    };
    const window = { location: { origin: "https://blog.test" }, sessionStorage: storage };
    vm.runInNewContext(readFileSync("dist/widget/embed.js", "utf8"), {
      window,
      document,
      fetch: fetchImpl,
      setTimeout,
      URL,
      URLSearchParams,
    });
    return {
      open(): FakeElement {
        button.listeners.click({});
        return body.children.at(-1)!;
      },
    };
  }

  it("claims with the first intent after the widget was closed or the page reloaded", async () => {
    const storage = fakeStorage();
    const submitted: string[] = [];
    let issued = 0;
    const amountRaw = (xnoToRaw("0.05") + 7n).toString();
    const fetchImpl = (async (url: string, init: RequestInit) => {
      if (url.endsWith("/intent")) {
        issued++;
        return Response.json({
          claimToken: `token-${issued}`,
          recipientAddress: CREATOR_ADDR,
          amountRaw,
          expiresAt: nowSec() + 3600,
        });
      }
      submitted.push((JSON.parse(String(init.body)) as { claimToken: string }).claimToken);
      return Response.json({ ok: true });
    }) as unknown as typeof fetch;

    const page = loadPage(storage, fetchImpl);
    const first = page.open();
    await vi.waitFor(() => expect(first.byText("WebNano Web")).toBeDefined());
    const text = first.all().map((e) => e.textContent).join("\n");
    expect(text).toContain(`Send exactly ${rawToXno(amountRaw)} XNO`);
    expect(text).toMatch(/before .*\d/);
    first.byText("Close").listeners.click({});

    for (const reopened of [page.open(), loadPage(storage, fetchImpl).open()]) {
      await vi.waitFor(() => expect(reopened.byText("WebNano Web")).toBeDefined());
    }
    expect(issued).toBe(1);

    const last = loadPage(storage, fetchImpl).open();
    last.all().find((e) => e.tag === "input" && String((e as any).placeholder).includes("block hash"))!.value =
      "A".repeat(64);
    await last.byText("Verify Zap Hash").listeners.click({});
    expect(submitted).toEqual(["token-1"]);
    expect(last.byText("Zap confirmed! Thank you!")).toBeDefined();

    // A claimed intent is not offered again.
    loadPage(storage, fetchImpl).open();
    await vi.waitFor(() => expect(issued).toBe(2));
  });
});

describe("2: amounts on the overlay", () => {
  it("leaves out the part that identifies an intent", () => {
    expect(displayXno(rawToXno(xnoToRaw("0.05") + 123_456_789_012_345n))).toBe("0.05");
    expect(displayXno("1234.000000000000001")).toBe("1234.000000000000001");
    expect(displayXno("0.000000000000000000000000000007")).toBe("0.000000000000000000000000000007");
  });

  it("shows the short amount on the card", () => {
    const listeners: Record<string, (ev: unknown) => void> = {};
    const texts: string[] = [];
    const element = () => ({
      set textContent(text: string) {
        texts.push(text);
      },
      append() {},
      replaceChildren() {},
      classList: { add() {} },
    });
    class FakeEventSource {
      addEventListener(name: string, fn: (ev: unknown) => void) {
        listeners[name] = fn;
      }
    }
    vm.runInNewContext(readFileSync("dist/overlay/app.js", "utf8"), {
      window: { location: { search: "" }, setTimeout: () => 0 },
      document: { getElementById: element, createElement: element },
      EventSource: FakeEventSource,
      URLSearchParams,
    });
    listeners.zap({ data: JSON.stringify({ amountXno: rawToXno(xnoToRaw("0.05") + 123_456_789_012_345n) }) });
    expect(texts).toContain("0.05 XNO");
  });
});

describe("3: a claim whose reply was lost can be repeated", () => {
  it("returns the stored zap without a second alert, also after a restart", async () => {
    const stateFile = tempFile();
    const ledger = new TestLedger();
    let server = await startServer(ledger, { stateFile });
    const alerts = await openStream(server);
    const alice = await newIntent(server);
    const paid = ledger.send(CREATOR_ADDR, BigInt(alice.amountRaw));
    const claim = { txHash: paid.hash, claimToken: alice.claimToken, senderName: "Alice" };

    const first = await post(server, "/api/zaps/submit", claim);
    const again = await post(server, "/api/zaps/submit", { ...claim, senderName: "Changed" });
    expect(again).toEqual({ status: 200, data: { ok: true, repeated: true, zap: first.data.zap } });

    // Another token, or none, still gets nothing.
    const mallory = await newIntent(server);
    for (const claimToken of [mallory.claimToken, undefined]) {
      const other = await post(server, "/api/zaps/submit", { txHash: paid.hash, claimToken });
      expect(other).toMatchObject({ status: 409, data: { code: "REPLAY_DETECTED" } });
    }
    server.broadcastAlert({ txHash: "LAST" });
    await vi.waitFor(() => expect(alerts()).toContain("LAST"));
    expect(alerts().match(/event: zap/g)).toHaveLength(2);

    await server.close();
    server = await startServer(ledger, { stateFile });
    expect((await post(server, "/api/zaps/submit", claim)).data.repeated).toBe(true);
  });

  it("the widget retries after a lost reply or a proxy error", async () => {
    const replies: Array<() => Response> = [
      () => {
        throw new TypeError("network");
      },
      () => new Response("<html>", { status: 502 }),
      () => Response.json({ ok: true, repeated: true }),
    ];
    const deps = { fetch: async () => replies.shift()!(), sleep: async () => {} };
    expect(await claimZap("http://zaps.test", { txHash: "a", claimToken: "t" }, () => {}, deps)).toEqual({ ok: true });
  });
});

describe("4: one server per state file", () => {
  const holder = (pid: number, host = hostname()) => JSON.stringify({ id: "old", pid, host });
  const deadPid = () => spawnSync(process.execPath, ["-e", ""]).pid;

  it("refuses a second server, and lets it start once the first has closed", async () => {
    const stateFile = tempFile();
    const first = await startServer(new TestLedger(), { stateFile });
    await expect(startServer(new TestLedger(), { stateFile })).rejects.toThrow(/in use by another/);
    expect(existsSync(`${stateFile}.lock`)).toBe(true);
    await first.close();
    expect(existsSync(`${stateFile}.lock`)).toBe(false);
    await startServer(new TestLedger(), { stateFile });
  });

  it("releases the lock when the server cannot start", async () => {
    const stateFile = tempFile();
    await expect(startServer(new TestLedger(), { stateFile, minZapXno: "0" })).rejects.toThrow(/minZapXno/);
    expect(existsSync(`${stateFile}.lock`)).toBe(false);
  });

  it("takes over from a crashed holder, but not from a live one", async () => {
    const stateFile = tempFile();
    const path = `${stateFile}.lock`;
    const old = new Date(Date.now() - 60_000);
    const attempt = async (content: string, modified = new Date()) => {
      writeFileSync(path, content);
      utimesSync(path, modified, modified);
      const lock = await acquireStateLock(stateFile);
      lock.assertHeld();
      lock.release();
      expect(existsSync(path)).toBe(false);
    };
    await attempt(holder(deadPid()));
    // The same process id, for example 1 in a restarted container, but not a lock of this process.
    await attempt(holder(process.pid));
    // The crashed holder's process id now belongs to another program.
    await attempt(holder(process.ppid), old);
    await attempt("", old);

    await expect(attempt(holder(process.ppid))).rejects.toThrow(/in use/);
    // On another machine only the refreshed file shows whether the holder lives.
    await expect(attempt(holder(deadPid(), "another-host"))).rejects.toThrow(/in use/);
    await expect(attempt("")).rejects.toThrow(/in use/);
  });

  it("gives the lock to only one of several servers that take over together", async () => {
    const stateFile = tempFile();
    writeFileSync(`${stateFile}.lock`, holder(deadPid()));
    const results = await Promise.allSettled([1, 2, 3].map(() => acquireStateLock(stateFile)));
    const won = results.flatMap((r) => (r.status === "fulfilled" ? [r.value] : []));
    expect(won).toHaveLength(1);
    won[0].release();
  });

  it("stops writing once another server has taken over", async () => {
    const stateFile = tempFile();
    const ledger = new TestLedger();
    const server = await startServer(ledger, { stateFile });
    const other = JSON.stringify({ id: "other", pid: process.ppid, host: hostname() });
    writeFileSync(`${stateFile}.lock`, other);
    const paid = ledger.send(CREATOR_ADDR, xnoToRaw("0.05"));
    expect((await post(server, "/api/zaps/submit", { txHash: paid.hash })).status).toBe(500);
    expect(server.store.has(paid.hash)).toBe(false);
    await server.close();
    expect(readFileSync(`${stateFile}.lock`, "utf8")).toBe(other);
  });
});

const record = (n: number): VerifiedZapRecord => ({
  txHash: n.toString(16).toUpperCase().padStart(64, "0"),
  recipientAddress: CREATOR_ADDR,
  amountRaw: "1",
  amountXno: rawToXno(1n),
  verifiedAt: 1,
});

describe("5: damaged journal lines", () => {
  it("do not stop the start, and their hashes stay claimed", () => {
    vi.spyOn(console, "warn").mockImplementation(() => {});
    const stateFile = tempFile();
    const h = (n: number) => record(n).txHash;
    const lines = [
      "null",
      "7",
      JSON.stringify({ h: h(1), t: 5, zap: null }),
      JSON.stringify({ h: h(2), t: 5 }),
      JSON.stringify({ h: h(3), t: 5, zap: { ...record(3), txHash: "damaged" } }),
      `{"h":"${h(4)}","t":5,"zap":{"txH`,
      JSON.stringify({ h: h(5), t: 5, zap: record(5), req: [7, "x"] }),
    ];
    writeFileSync(`${stateFile}.journal`, `${lines.join("\n")}\n`);
    for (const store of [new ZapReplayStore({ stateFile }), new ZapReplayStore({ stateFile })]) {
      expect([1, 2, 3, 4, 5].map((n) => store.has(h(n)))).toEqual([true, true, true, true, true]);
      expect(store.list().map((z) => z.txHash)).toEqual([h(5)]);
    }
  });
});

describe("6: the widget checks the server's amount", () => {
  it("rejects amounts outside the requested range and writes the text itself", async () => {
    const requested = xnoToRaw("0.05");
    const ask = (amountRaw: bigint) =>
      requestIntent("http://zaps.test", "0.05", CREATOR_ADDR, {
        fetch: async () =>
          Response.json({
            claimToken: "t",
            recipientAddress: CREATOR_ADDR,
            amountRaw: amountRaw.toString(),
            amountXno: "0.01",
            expiresAt: 1,
          }),
        sleep: async () => {},
      });
    for (const bad of [requested - 1n, requested + 10n ** 15n, requested * 100n]) {
      await expect(ask(bad)).rejects.toThrow(/different amount/);
    }
    expect((await ask(requested)).amountXno).toBe("0.05");
    expect((await ask(requested + 10n ** 15n - 1n)).amountXno).toBe("0.050000000000000999999999999999");
  });
});

describe("7: amount tags with leading zeros", () => {
  it("are refused with 400", async () => {
    const ledger = new TestLedger();
    const creator = generateNostrKeyPair();
    const sender = generateNostrKeyPair();
    const server = await startServer(ledger, {
      recipientPubkey: creator.publicKeyHex,
      verifierPrivKey: generateNostrKeyPair().privateKeyHex,
    });
    const intent = await newIntent(server);
    const paid = ledger.send(CREATOR_ADDR, BigInt(intent.amountRaw));
    const { status, data } = await post(server, "/api/zaps/submit", {
      txHash: paid.hash,
      claimToken: intent.claimToken,
      zapRequest: signNostrEvent(
        {
          pubkey: sender.publicKeyHex,
          created_at: nowSec(),
          kind: 9736,
          tags: [
            ["p", creator.publicKeyHex],
            ["nano", CREATOR_ADDR],
            ["amount", `0${intent.amountRaw}`],
          ],
          content: "",
        },
        sender.privateKeyHex
      ),
    });
    expect(status).toBe(400);
    expect(data.code).toBe("INVALID_EVENT");
    expect(() =>
      buildZapRequest({
        senderPrivHex: sender.privateKeyHex,
        recipientPubkey: creator.publicKeyHex,
        recipientAddress: OTHER_ADDR,
        amountRaw: "01",
      })
    ).toThrow(/amountRaw/);
  });
});

describe("8: limits that had no test", () => {
  function setup(now: () => number, store = new ZapReplayStore()) {
    const ledger = new TestLedger();
    const verifier = new NanoZapVerifier({
      rpcUrl: "https://mock-rpc.local",
      store,
      fetchImpl: ledger.fetch,
      nowSeconds: now,
    });
    return { ledger, verifier };
  }

  it("refuses a payment made after the intent expired", async () => {
    const issuedAt = nowSec() - 4000;
    const { ledger, verifier } = setup(() => issuedAt + 3700);
    const claimPaidAt = (paidAt: number) => {
      const amountRaw = xnoToRaw("0.05") + BigInt(paidAt);
      return verifier.verifyAndClaimZap({
        txHash: ledger.send(CREATOR_ADDR, amountRaw, paidAt).hash,
        expectedRecipient: CREATOR_ADDR,
        intent: {
          id: "1".repeat(32),
          recipientAddress: CREATOR_ADDR,
          amountRaw: amountRaw.toString(),
          issuedAt,
          expiresAt: issuedAt + 3600,
        },
      });
    };
    await expect(claimPaidAt(issuedAt + 3661)).rejects.toMatchObject({ code: "INVALID_CLAIM" });
    await expect(claimPaidAt(issuedAt + 3660)).resolves.toBeDefined();
  });

  it("limits by the last X-Forwarded-For entry, which the proxy added", async () => {
    const server = await startServer(new TestLedger(), { trustProxy: true });
    const from = (header: string) =>
      new Promise<number>((resolve, reject) => {
        const req = http.get(
          `${server.url}/api/stream`,
          { headers: { "X-Forwarded-For": header } },
          (res) => {
            res.on("error", () => {});
            cleanups.push(() => void req.destroy());
            resolve(res.statusCode ?? 0);
          }
        );
        req.on("error", reject);
      });
    for (let i = 0; i < 16; i++) expect(await from(`203.0.113.${i}, 198.51.100.1`)).toBe(200);
    expect(await from("203.0.113.99, 198.51.100.1")).toBe(429);
    expect(await from("203.0.113.1, 198.51.100.2")).toBe(200);
  });

  it("refuses blocks from a period whose claims were forgotten", async () => {
    let now = nowSec() - 2000;
    const store = new ZapReplayStore({ maxClaimedHashes: 10, nowSeconds: () => now });
    for (let i = 1; i <= 11; i++) {
      now += 100;
      store.record(record(i));
    }
    const limit = store.minBlockTimestamp;
    expect(limit).toBeGreaterThan(now - 3600);
    const { ledger, verifier } = setup(() => now, store);
    const claimPaidAt = (paidAt: number) =>
      verifier.verifyAndClaimZap({
        txHash: ledger.send(CREATOR_ADDR, xnoToRaw("0.05"), paidAt).hash,
        expectedRecipient: CREATOR_ADDR,
      });
    await expect(claimPaidAt(limit - 1)).rejects.toMatchObject({ code: "BLOCK_TOO_OLD" });
    await expect(claimPaidAt(limit)).resolves.toBeDefined();
  });
});

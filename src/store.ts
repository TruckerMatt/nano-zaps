import { randomBytes } from "node:crypto";
import {
  closeSync,
  existsSync,
  fsyncSync,
  lstatSync,
  mkdirSync,
  openSync,
  readFileSync,
  renameSync,
  unlinkSync,
  writeFileSync,
} from "node:fs";
import { dirname } from "node:path";
import { parseAndValidateZapReceipt } from "./nostr";
import {
  HEX_64_RE,
  isValidNanoAddress,
  normalizeNanoAddress,
  rawToXno,
  UINT_RE,
  type SerializedZapState,
  type VerifiedZapRecord,
} from "./types";

const MAX_HISTORY_RECORDS = 500;
const MAX_CLAIMED_HASHES = 500_000;

/**
 * Atomic 0600 replay-proof zap store.
 * Keeps a compact permanent `claimedHashes` set separate from bounded UI `zaps` history
 * so dust spam can NEVER evict older high-value block hashes and allow replay.
 */
export class ZapReplayStore {
  private readonly stateFile?: string;
  private readonly claimedHashes = new Set<string>();
  private zaps: VerifiedZapRecord[] = [];
  private readonly locks = new Map<string, Promise<unknown>>();

  constructor(options: { stateFile?: string } = {}) {
    this.stateFile = options.stateFile;
    this.load();
  }

  private load(): void {
    if (!this.stateFile || !existsSync(this.stateFile)) return;
    if (lstatSync(this.stateFile).isSymbolicLink()) {
      throw new Error("Refusing to load symlinked nano-zaps state file");
    }
    const raw = readFileSync(this.stateFile, "utf8");
    const parsed: unknown = JSON.parse(raw);
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      throw new Error("Invalid nano-zaps state file");
    }
    const data = parsed as Partial<SerializedZapState>;
    if (data.version !== 1 || !Array.isArray(data.zaps)) {
      throw new Error("Unsupported or corrupted nano-zaps state file");
    }

    if (data.claimedHashes !== undefined) {
      if (!Array.isArray(data.claimedHashes)) {
        throw new Error("Invalid claimedHashes in state file");
      }
      for (const h of data.claimedHashes) {
        if (typeof h !== "string" || !HEX_64_RE.test(h)) {
          throw new Error("Invalid hash in claimedHashes");
        }
        this.claimedHashes.add(h.toUpperCase());
      }
    }

    const seenInHistory = new Set<string>();
    const loadedZaps: VerifiedZapRecord[] = [];
    for (const z of data.zaps) {
      if (
        !z ||
        typeof z !== "object" ||
        Array.isArray(z) ||
        typeof z.txHash !== "string" ||
        !HEX_64_RE.test(z.txHash) ||
        typeof z.recipientAddress !== "string" ||
        !isValidNanoAddress(z.recipientAddress) ||
        typeof z.amountRaw !== "string" ||
        !UINT_RE.test(z.amountRaw) ||
        BigInt(z.amountRaw) <= 0n ||
        typeof z.amountXno !== "string" ||
        z.amountXno !== rawToXno(z.amountRaw) ||
        typeof z.verifiedAt !== "number" ||
        !Number.isFinite(z.verifiedAt)
      ) {
        throw new Error("Invalid zap record in state file");
      }
      if (z.recipientPubkey !== undefined && (typeof z.recipientPubkey !== "string" || !HEX_64_RE.test(z.recipientPubkey))) {
        throw new Error("Invalid recipientPubkey in state file");
      }
      if (z.senderPubkey !== undefined && (typeof z.senderPubkey !== "string" || !HEX_64_RE.test(z.senderPubkey))) {
        throw new Error("Invalid senderPubkey in state file");
      }
      if (z.targetEventId !== undefined && (typeof z.targetEventId !== "string" || !HEX_64_RE.test(z.targetEventId))) {
        throw new Error("Invalid targetEventId in state file");
      }
      if (z.blockTimestamp !== undefined && (typeof z.blockTimestamp !== "number" || !Number.isSafeInteger(z.blockTimestamp) || z.blockTimestamp <= 0)) {
        throw new Error("Invalid blockTimestamp in state file");
      }

      const key = z.txHash.toUpperCase();
      const normAddr = normalizeNanoAddress(z.recipientAddress);
      if (seenInHistory.has(key)) {
        throw new Error(`Duplicate txHash in state file: ${key}`);
      }
      seenInHistory.add(key);

      if (z.receipt !== undefined) {
        const parsedReceipt = parseAndValidateZapReceipt(z.receipt);
        if (
          parsedReceipt.txHash !== key ||
          parsedReceipt.recipientAddress !== normAddr ||
          parsedReceipt.amountRaw !== z.amountRaw
        ) {
          throw new Error("Stored zap receipt mismatches zap record");
        }
      }

      this.claimedHashes.add(key);
      loadedZaps.push({
        ...z,
        txHash: key,
        recipientAddress: normAddr,
      });
    }
    this.zaps = loadedZaps.slice(-MAX_HISTORY_RECORDS);
  }

  public save(): void {
    if (!this.stateFile) return;
    mkdirSync(dirname(this.stateFile), { recursive: true, mode: 0o700 });
    const payload: SerializedZapState = {
      version: 1,
      claimedHashes: Array.from(this.claimedHashes),
      zaps: this.zaps.slice(-MAX_HISTORY_RECORDS),
    };
    const tmp = `${this.stateFile}.tmp-${randomBytes(8).toString("hex")}`;
    let fd: number | undefined;
    try {
      fd = openSync(tmp, "wx", 0o600);
      writeFileSync(fd, JSON.stringify(payload), { encoding: "utf8" });
      fsyncSync(fd);
      closeSync(fd);
      fd = undefined;
      renameSync(tmp, this.stateFile);
    } catch (err) {
      if (fd !== undefined) {
        try {
          closeSync(fd);
        } catch {
          // Ignore close error
        }
      }
      try {
        unlinkSync(tmp);
      } catch {
        // Ignore cleanup error
      }
      throw err;
    }
  }

  public withHashLock<T>(txHash: string, fn: () => Promise<T>): Promise<T> {
    const key = txHash.toUpperCase();
    const prev = this.locks.get(key) ?? Promise.resolve();
    const next = prev.then(fn, fn);
    const chain = next.catch(() => {});
    this.locks.set(key, chain);
    return next.finally(() => {
      if (this.locks.get(key) === chain) {
        this.locks.delete(key);
      }
    });
  }

  public has(txHash: string): boolean {
    return this.claimedHashes.has(txHash.toUpperCase());
  }

  public get(txHash: string): VerifiedZapRecord | undefined {
    const key = txHash.toUpperCase();
    return this.zaps.find((z) => z.txHash === key);
  }

  public getClaimedCount(): number {
    return this.claimedHashes.size;
  }

  public record(entry: VerifiedZapRecord): void {
    if (!HEX_64_RE.test(entry.txHash)) {
      throw new Error("Invalid txHash");
    }
    if (!isValidNanoAddress(entry.recipientAddress)) {
      throw new Error("Invalid recipientAddress");
    }
    if (!UINT_RE.test(entry.amountRaw) || BigInt(entry.amountRaw) <= 0n) {
      throw new Error("Invalid amountRaw");
    }
    const key = entry.txHash.toUpperCase();
    if (this.claimedHashes.has(key)) {
      throw new Error(`Replay detected: txHash ${key} already claimed`);
    }
    if (this.claimedHashes.size >= MAX_CLAIMED_HASHES) {
      throw new Error("Replay index capacity reached; refusing to evict claimed hashes");
    }

    const prevZaps = this.zaps.slice();
    const normalized: VerifiedZapRecord = {
      ...entry,
      txHash: key,
      recipientAddress: normalizeNanoAddress(entry.recipientAddress),
    };
    this.claimedHashes.add(key);
    this.zaps.push(normalized);
    if (this.zaps.length > MAX_HISTORY_RECORDS) {
      this.zaps = this.zaps.slice(-MAX_HISTORY_RECORDS);
    }
    try {
      this.save();
    } catch (err) {
      this.claimedHashes.delete(key);
      this.zaps = prevZaps;
      throw err;
    }
  }

  public list(limit = 50): VerifiedZapRecord[] {
    const clamped = Math.max(1, Math.min(200, Math.floor(Number.isFinite(limit) ? limit : 50)));
    return this.zaps.slice(-clamped).reverse();
  }
}

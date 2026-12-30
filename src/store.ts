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
  writeSync,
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
const DEFAULT_MAX_CLAIMED_HASHES = 500_000;
/** Rewrite the snapshot after this many journal lines, so the journal stays short. */
const COMPACT_AFTER_ENTRIES = 1000;
/** Allowed difference between this machine's clock and the node's block timestamps. */
const CLOCK_SKEW_SEC = 300;

/** One appended line: a claimed hash, when it was claimed, and what to show. */
interface JournalEntry {
  h: string;
  t: number;
  zap: VerifiedZapRecord;
  /** Nostr zap request id used by this claim, and when it can be forgotten. */
  req?: [string, number];
}

export interface ZapReplayStoreOptions {
  stateFile?: string;
  /** Number of claimed hashes kept before the oldest are dropped (see minBlockTimestamp). */
  maxClaimedHashes?: number;
  nowSeconds?: () => number;
  /** Called before every write; throwing refuses it (see acquireStateLock). */
  beforeWrite?: () => void;
}

function isValidOptionalText(value: unknown): boolean {
  return value === undefined || typeof value === "string";
}

/** Checks one stored row. Throws with a reason when it cannot be shown. */
function parseStoredZap(value: unknown): VerifiedZapRecord {
  const z = value as VerifiedZapRecord;
  if (
    !z ||
    typeof z !== "object" ||
    typeof z.txHash !== "string" ||
    !HEX_64_RE.test(z.txHash) ||
    typeof z.recipientAddress !== "string" ||
    !isValidNanoAddress(z.recipientAddress) ||
    typeof z.amountRaw !== "string" ||
    !UINT_RE.test(z.amountRaw) ||
    BigInt(z.amountRaw) <= 0n ||
    z.amountXno !== rawToXno(z.amountRaw) ||
    typeof z.verifiedAt !== "number" ||
    !Number.isFinite(z.verifiedAt) ||
    !isValidOptionalText(z.senderName) ||
    !isValidOptionalText(z.memo) ||
    !isValidOptionalText(z.intentId)
  ) {
    throw new Error("invalid zap record");
  }
  for (const key of ["recipientPubkey", "senderPubkey", "targetEventId"] as const) {
    const hex: unknown = z[key];
    if (hex !== undefined && (typeof hex !== "string" || !HEX_64_RE.test(hex))) {
      throw new Error(`invalid ${key}`);
    }
  }
  if (z.blockTimestamp !== undefined && (!Number.isSafeInteger(z.blockTimestamp) || z.blockTimestamp <= 0)) {
    throw new Error("invalid blockTimestamp");
  }
  return {
    ...z,
    txHash: z.txHash.toUpperCase(),
    recipientAddress: normalizeNanoAddress(z.recipientAddress),
  };
}

function receiptMatches(zap: VerifiedZapRecord): boolean {
  try {
    const parsed = parseAndValidateZapReceipt(zap.receipt);
    return (
      parsed.txHash === zap.txHash &&
      parsed.recipientAddress === zap.recipientAddress &&
      parsed.amountRaw === zap.amountRaw
    );
  } catch {
    return false;
  }
}

/**
 * 0600 replay-proof zap store: a snapshot file plus an append-only journal, so
 * one zap costs one appended line instead of a rewrite of the whole file.
 * Claimed hashes are kept apart from the bounded UI history, so dust can never
 * push an older hash out and make it replayable.
 */
export class ZapReplayStore {
  private readonly stateFile?: string;
  private readonly journalFile?: string;
  private readonly maxClaimedHashes: number;
  private readonly nowSeconds: () => number;
  private readonly beforeWrite: () => void;
  /** Claimed hash -> unix time it was claimed, oldest first. */
  private readonly claimedHashes = new Map<string, number>();
  private readonly usedRequests = new Map<string, number>();
  private zaps: VerifiedZapRecord[] = [];
  private readonly locks = new Map<string, Promise<unknown>>();
  private journalEntries = 0;
  private secretHex: string | undefined;
  private oldestAcceptedTimestamp = 0;

  constructor(options: ZapReplayStoreOptions = {}) {
    this.stateFile = options.stateFile;
    this.journalFile = options.stateFile ? `${options.stateFile}.journal` : undefined;
    this.maxClaimedHashes = Math.max(10, options.maxClaimedHashes ?? DEFAULT_MAX_CLAIMED_HASHES);
    this.nowSeconds = options.nowSeconds ?? (() => Math.floor(Date.now() / 1000));
    this.beforeWrite = options.beforeWrite ?? (() => {});
    this.load();
  }

  /**
   * Blocks older than this are refused, because their hashes may have been dropped
   * from the claimed set. 0 until the set has been full once.
   */
  public get minBlockTimestamp(): number {
    return this.oldestAcceptedTimestamp;
  }

  /** Secret that signs claim tokens. Kept in the state file so tokens survive a restart. */
  public get intentKeyHex(): string {
    if (!this.secretHex) {
      this.secretHex = randomBytes(32).toString("hex");
      this.save();
    }
    return this.secretHex;
  }

  private warn(message: string): void {
    console.warn(`[nano-zaps] State file: ${message}`);
  }

  private readStateFile(path: string): string | undefined {
    if (!existsSync(path)) return undefined;
    if (lstatSync(path).isSymbolicLink()) {
      throw new Error("Refusing to load symlinked nano-zaps state file");
    }
    return readFileSync(path, "utf8");
  }

  private load(): void {
    if (!this.stateFile || !this.journalFile) return;
    const raw = this.readStateFile(this.stateFile);
    if (raw !== undefined) this.loadSnapshot(raw);
    const journal = this.readStateFile(this.journalFile);
    if (journal !== undefined) {
      this.loadJournal(journal);
      // Also drops a half-written last line, so that new lines are not glued to it.
      this.save();
    }
  }

  private loadSnapshot(raw: string): void {
    const parsed: unknown = JSON.parse(raw);
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      throw new Error("Invalid nano-zaps state file");
    }
    const data = parsed as Partial<SerializedZapState>;
    if (data.version !== 1 || !Array.isArray(data.zaps)) {
      throw new Error("Unsupported or corrupted nano-zaps state file");
    }
    const loadedAt = this.nowSeconds();
    if (data.claimedHashes !== undefined) {
      if (!Array.isArray(data.claimedHashes)) {
        throw new Error("Invalid claimedHashes in state file");
      }
      const times = Array.isArray(data.claimedAt) ? data.claimedAt : [];
      data.claimedHashes.forEach((h, i) => {
        if (typeof h !== "string" || !HEX_64_RE.test(h)) {
          throw new Error("Invalid hash in claimedHashes");
        }
        const at = times[i];
        this.claimedHashes.set(h.toUpperCase(), typeof at === "number" && Number.isFinite(at) ? at : loadedAt);
      });
    }
    if (typeof data.intentKey === "string" && HEX_64_RE.test(data.intentKey)) {
      this.secretHex = data.intentKey;
    }
    if (typeof data.minBlockTimestamp === "number" && Number.isFinite(data.minBlockTimestamp)) {
      this.oldestAcceptedTimestamp = data.minBlockTimestamp;
    }
    for (const entry of Array.isArray(data.usedRequests) ? data.usedRequests : []) {
      if (Array.isArray(entry) && typeof entry[0] === "string" && typeof entry[1] === "number") {
        this.usedRequests.set(entry[0], entry[1]);
      }
    }
    for (const z of data.zaps) this.loadRow(z, loadedAt);
    this.zaps = this.zaps.slice(-MAX_HISTORY_RECORDS);
  }

  private loadJournal(journal: string): void {
    const lines = journal.split("\n");
    lines.forEach((line, i) => {
      if (!line) return;
      let entry: Partial<JournalEntry> | null = null;
      try {
        entry = JSON.parse(line) as Partial<JournalEntry> | null;
      } catch {
        // A crash during a write leaves a partial last line; that zap was never confirmed.
        if (i === lines.length - 1) return;
      }
      if (!entry || typeof entry !== "object") {
        this.warn(`skipped unreadable journal line ${i + 1}`);
        const hash = /^\{"h":"([0-9a-fA-F]{64})"/.exec(line)?.[1];
        if (hash) this.keepClaimed(hash, this.nowSeconds());
        return;
      }
      const claimedAt =
        typeof entry.t === "number" && Number.isFinite(entry.t) ? entry.t : this.nowSeconds();
      this.keepClaimed(entry.h, claimedAt);
      if (Array.isArray(entry.req) && typeof entry.req[0] === "string" && typeof entry.req[1] === "number") {
        this.usedRequests.set(entry.req[0], entry.req[1]);
      }
      this.loadRow(entry.zap, claimedAt);
    });
    this.zaps = this.zaps.slice(-MAX_HISTORY_RECORDS);
  }

  private keepClaimed(hash: unknown, claimedAt: number): void {
    if (typeof hash === "string" && HEX_64_RE.test(hash) && !this.has(hash)) {
      this.claimedHashes.set(hash.toUpperCase(), claimedAt);
    }
  }

  /** One bad row must not stop the server, but its hash stays claimed. */
  private loadRow(value: unknown, claimedAt: number): void {
    this.keepClaimed((value as { txHash?: unknown } | null | undefined)?.txHash, claimedAt);
    let zap: VerifiedZapRecord;
    try {
      zap = parseStoredZap(value);
    } catch (err) {
      this.warn(`skipped a bad history row (${err instanceof Error ? err.message : "unreadable"})`);
      return;
    }
    if (zap.receipt !== undefined && !receiptMatches(zap)) {
      this.warn(`dropped an invalid receipt for ${zap.txHash}`);
      delete zap.receipt;
    }
    this.putRow(zap);
  }

  private putRow(zap: VerifiedZapRecord): void {
    const at = this.zaps.findIndex((z) => z.txHash === zap.txHash);
    if (at >= 0) this.zaps[at] = zap;
    else this.zaps.push(zap);
  }

  /** Writes a full snapshot and removes the journal it replaces. */
  public save(): void {
    if (!this.stateFile || !this.journalFile) return;
    this.beforeWrite();
    mkdirSync(dirname(this.stateFile), { recursive: true, mode: 0o700 });
    const payload: SerializedZapState = {
      version: 1,
      claimedHashes: Array.from(this.claimedHashes.keys()),
      claimedAt: Array.from(this.claimedHashes.values()),
      zaps: this.zaps.slice(-MAX_HISTORY_RECORDS),
      usedRequests: Array.from(this.usedRequests.entries()),
      ...(this.secretHex ? { intentKey: this.secretHex } : {}),
      ...(this.oldestAcceptedTimestamp > 0 ? { minBlockTimestamp: this.oldestAcceptedTimestamp } : {}),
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
    // A crash before this line is harmless: replaying the journal changes nothing.
    if (existsSync(this.journalFile)) unlinkSync(this.journalFile);
    this.journalEntries = 0;
  }

  private appendJournal(entry: JournalEntry): void {
    if (!this.stateFile || !this.journalFile) return;
    this.beforeWrite();
    if (this.journalEntries >= COMPACT_AFTER_ENTRIES) this.save();
    mkdirSync(dirname(this.journalFile), { recursive: true, mode: 0o700 });
    const fd = openSync(this.journalFile, "a", 0o600);
    try {
      writeSync(fd, `${JSON.stringify(entry)}\n`);
      fsyncSync(fd);
    } catch (err) {
      // The line may be half written: start a fresh journal before the next one.
      this.journalEntries = COMPACT_AFTER_ENTRIES;
      throw err;
    } finally {
      closeSync(fd);
    }
    this.journalEntries++;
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

  public hasUsedRequest(eventId: string): boolean {
    return this.usedRequests.has(eventId.toLowerCase());
  }

  public get(txHash: string): VerifiedZapRecord | undefined {
    const key = txHash.toUpperCase();
    return this.zaps.find((z) => z.txHash === key);
  }

  public getClaimedCount(): number {
    return this.claimedHashes.size;
  }

  /** Make room by dropping the oldest tenth, and refuse blocks from that period from now on. */
  private dropOldestClaims(): void {
    let left = Math.ceil(this.maxClaimedHashes / 10);
    let newestDropped = 0;
    for (const [hash, at] of this.claimedHashes) {
      if (left-- <= 0) break;
      newestDropped = Math.max(newestDropped, at);
      this.claimedHashes.delete(hash);
    }
    this.oldestAcceptedTimestamp = Math.max(
      this.oldestAcceptedTimestamp,
      newestDropped + CLOCK_SKEW_SEC
    );
    this.save();
  }

  /**
   * Claims a hash. An existing record can be replaced only when it is anonymous
   * and the new one is not, that is, when the payer proves the payment is theirs.
   */
  public record(
    entry: VerifiedZapRecord,
    usedRequest?: { eventId: string; expiresAt: number }
  ): void {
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
    const requestId = usedRequest?.eventId.toLowerCase();
    if (requestId && this.usedRequests.has(requestId)) {
      throw new Error("Replay detected: zap request already used");
    }
    const upgrades = this.get(key)?.anonymous === true && entry.anonymous !== true;
    if (this.has(key) && !upgrades) {
      throw new Error(`Replay detected: txHash ${key} already claimed`);
    }
    if (!this.has(key) && this.claimedHashes.size >= this.maxClaimedHashes) {
      this.dropOldestClaims();
    }

    const now = this.nowSeconds();
    const normalized: VerifiedZapRecord = {
      ...entry,
      txHash: key,
      recipientAddress: normalizeNanoAddress(entry.recipientAddress),
    };
    // Write first: when the disk refuses, nothing in memory has changed.
    this.appendJournal({
      h: key,
      t: now,
      zap: normalized,
      ...(requestId ? { req: [requestId, usedRequest!.expiresAt] } : {}),
    });
    if (!this.has(key)) this.claimedHashes.set(key, now);
    if (requestId) {
      for (const [id, expiresAt] of this.usedRequests) {
        if (expiresAt < now) this.usedRequests.delete(id);
      }
      this.usedRequests.set(requestId, usedRequest!.expiresAt);
    }
    this.putRow(normalized);
    if (this.zaps.length > MAX_HISTORY_RECORDS) {
      this.zaps = this.zaps.slice(-MAX_HISTORY_RECORDS);
    }
  }

  public list(limit = 50): VerifiedZapRecord[] {
    const clamped = Math.max(1, Math.min(200, Math.floor(Number.isFinite(limit) ? limit : 50)));
    return this.zaps.slice(-clamped).reverse();
  }
}

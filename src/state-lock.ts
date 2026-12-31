import { randomUUID } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, renameSync, statSync, unlinkSync, utimesSync, writeFileSync } from "node:fs";
import { hostname } from "node:os";
import { dirname } from "node:path";

const HEARTBEAT_MS = 3000;
/** A holder that has been silent this long is gone, or asleep and no longer allowed to write. */
const STALE_MS = 15_000;
const SETTLE_MS = 200;

export interface StateLock {
  /** Throws when another server has taken the file over, for example while this one was asleep. */
  assertHeld(): void;
  release(): void;
}

export interface StateLockOptions {
  /** Called once when the lock is lost: another server took it over, or its file was deleted. */
  onLost?: (error: Error) => void;
  /** How often the holder refreshes the lock file (default: 3000). */
  heartbeatMs?: number;
}

interface Holder {
  id: string;
  pid: number;
  host: string;
}

/** Locks held by this process. */
const heldHere = new Set<string>();

function readHolder(path: string): Partial<Holder> | null {
  try {
    const parsed: unknown = JSON.parse(readFileSync(path, "utf8"));
    return parsed && typeof parsed === "object" ? (parsed as Partial<Holder>) : null;
  } catch {
    return null;
  }
}

function isRunning(pid: number): boolean {
  try {
    process.kill(pid, 0);
    return true;
  } catch (err) {
    return (err as NodeJS.ErrnoException).code === "EPERM";
  }
}

/** True when the holder crashed: its process is gone, or it stopped refreshing the file. */
function isAbandoned(path: string): boolean {
  let modified: number;
  try {
    modified = statSync(path).mtimeMs;
  } catch {
    return true;
  }
  if (Math.abs(Date.now() - modified) > STALE_MS) return true;
  const holder = readHolder(path);
  if (typeof holder?.pid !== "number" || holder.host !== hostname()) return false;
  // A restarted container often gets the process id of the one that crashed.
  if (holder.pid === process.pid) return !heldHere.has(String(holder.id));
  return !isRunning(holder.pid);
}

/**
 * Makes this process the only server that uses a state file. The lock is a file that its
 * holder refreshes, so it also works between containers that share a folder, unless they
 * share a hostname too or their machines' clocks differ by more than STALE_MS.
 */
export async function acquireStateLock(
  stateFile: string,
  options: StateLockOptions = {}
): Promise<StateLock> {
  const path = `${stateFile}.lock`;
  const id = randomUUID();
  const content = JSON.stringify({ id, pid: process.pid, host: hostname() } satisfies Holder);
  const isOurs = () => readHolder(path)?.id === id;

  mkdirSync(dirname(path), { recursive: true, mode: 0o700 });
  try {
    writeFileSync(path, content, { flag: "wx", mode: 0o600 });
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code !== "EEXIST") throw err;
    const inUse = new Error(
      `State file ${stateFile} is in use by another nano-zaps server. Give each server its own --state-file. ` +
        `If the other one has just crashed, try again in ${STALE_MS / 1000} seconds.`
    );
    if (!isAbandoned(path)) throw inUse;
    const tmp = `${path}.${id}`;
    writeFileSync(tmp, content, { flag: "wx", mode: 0o600 });
    try {
      renameSync(tmp, path);
    } catch (renameErr) {
      unlinkSync(tmp);
      throw renameErr;
    }
    // Of several servers that take over at the same moment, the last one keeps the lock.
    await new Promise((resolve) => setTimeout(resolve, SETTLE_MS));
    if (!isOurs()) throw inUse;
  }
  heldHere.add(id);

  /** True when we hold the lock; reports its loss, but not a file that is unreadable for a moment. */
  const check = (): boolean => {
    if (!heldHere.has(id)) return false;
    const holder = readHolder(path);
    if (holder?.id === id) return true;
    if (holder || !existsSync(path)) {
      heldHere.delete(id);
      clearInterval(timer);
      options.onLost?.(lostError());
    }
    return false;
  };
  const lostError = () =>
    new Error(
      `Lost the lock on state file ${stateFile}: another nano-zaps server took it over, or ${path} was deleted`
    );

  const timer = setInterval(() => {
    try {
      if (check()) utimesSync(path, new Date(), new Date());
    } catch {
      // Tried again at the next beat; assertHeld protects the state file meanwhile.
    }
  }, options.heartbeatMs ?? HEARTBEAT_MS);
  timer.unref();

  return {
    assertHeld() {
      if (!check()) throw lostError();
    },
    release() {
      clearInterval(timer);
      if (!heldHere.delete(id)) return;
      try {
        if (isOurs()) unlinkSync(path);
      } catch {
        // An abandoned lock is recovered by the next start.
      }
    },
  };
}

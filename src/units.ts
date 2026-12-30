// XNO amounts, free of dependencies so that the browser files can use them too.

export const RAW_PER_XNO = 10n ** 30n;
/** Tip amounts are whole multiples of this; the part below it identifies the intent. */
export const INTENT_OFFSET_UNIT = 10n ** 15n;
const XNO_DECIMAL_RE = /^\d{1,12}(?:\.\d{1,30})?$/;

export function xnoToRaw(xno: string): bigint {
  const trimmed = xno.trim();
  if (!XNO_DECIMAL_RE.test(trimmed)) {
    throw new Error(`Invalid XNO decimal amount: "${xno}"`);
  }
  const [whole, frac = ""] = trimmed.split(".");
  return BigInt(whole) * RAW_PER_XNO + BigInt(frac.padEnd(30, "0"));
}

export function rawToXno(raw: bigint | string): string {
  const val = typeof raw === "bigint" ? raw : BigInt(raw);
  if (val < 0n) return `-${rawToXno(-val)}`;
  const whole = val / RAW_PER_XNO;
  const frac = (val % RAW_PER_XNO).toString().padStart(30, "0").replace(/0+$/, "");
  return frac.length > 0 ? `${whole}.${frac}` : whole.toString();
}

/** The amount without the part that only identifies an intent. For display, never for payment. */
export function displayXno(amountXno: string): string {
  const raw = xnoToRaw(amountXno);
  const shown = raw - (raw % INTENT_OFFSET_UNIT);
  return rawToXno(shown > 0n ? shown : raw);
}

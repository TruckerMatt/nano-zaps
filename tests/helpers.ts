import { computeStateBlockHash } from "../src/blake2b";
import { block, wallet } from "../src/nano-web";
import { xnoToRaw } from "../src/types";

export const CREATOR_ADDR = "nano_1b5ggqf3bue5urkm3k6xh9a5iwz6jsqi5d8kd3br5h1gomrmbjofn4a7e11d";
export const OTHER_ADDR = "nano_3t6k35gi95xu6tergt6p69ck76ogmitsa8mnijtpxm9fkcm736xtoncuohr3";

type SignedBlock = ReturnType<typeof block.send>;

export interface TestSend {
  hash: string;
  signed: SignedBlock;
  amountRaw: bigint;
}

/** A signed send plus the signed block before it, as a real ledger would hold them. */
export class TestLedger {
  public readonly blocks = new Map<string, Record<string, unknown>>();
  private count = 0;

  constructor(private readonly seedByte = "55") {}

  public send(to: string, amountRaw: bigint, timestamp?: number): TestSend {
    const acct = wallet.legacyAccounts(this.seedByte.padStart(64, "0"), 0, 0)[0];
    this.count++;
    const balance = xnoToRaw("1000").toString();
    const opened = block.receive(
      {
        walletBalanceRaw: "0",
        toAddress: acct.address,
        representativeAddress: acct.address,
        frontier: this.count.toString(16).padStart(64, "0"),
        transactionHash: "a".repeat(64),
        amountRaw: balance,
        work: "0123456789abcdef",
      },
      acct.privateKey
    );
    const previous = computeStateBlockHash(opened)!;
    const signed = block.send(
      {
        walletBalanceRaw: balance,
        fromAddress: acct.address,
        toAddress: to,
        representativeAddress: acct.address,
        frontier: previous,
        amountRaw: amountRaw.toString(),
        work: "0123456789abcdef",
      },
      acct.privateKey
    );
    const hash = computeStateBlockHash(signed)!;
    this.blocks.set(previous, { confirmed: "true", subtype: "receive", amount: balance, contents: opened });
    this.blocks.set(hash, {
      confirmed: "true",
      subtype: "send",
      amount: amountRaw.toString(),
      local_timestamp: String(timestamp ?? Math.floor(Date.now() / 1000)),
      contents: signed,
    });
    return { hash, signed, amountRaw };
  }

  public readonly fetch: typeof fetch = async (_url, init) => {
    const body = JSON.parse(String(init?.body ?? "{}")) as { hash?: string };
    return Response.json(this.blocks.get(String(body.hash).toUpperCase()) ?? { error: "Block not found" });
  };
}

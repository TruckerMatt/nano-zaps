// @ts-expect-error plain JavaScript build helper without types
import { buildBrowserAssets } from "../scripts/browser-assets.mjs";

/** The server serves these files from dist, so a fresh clone needs them before the tests. */
export default async function setup(): Promise<void> {
  await buildBrowserAssets();
}

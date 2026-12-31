import { copyFileSync, mkdirSync } from "node:fs";
import { build } from "esbuild";

/** Overlay and widget files that the server serves. Also built before the tests run. */
export async function buildBrowserAssets() {
  mkdirSync("dist/overlay", { recursive: true });
  await build({
    entryPoints: ["src/overlay/app.ts"],
    outfile: "dist/overlay/app.js",
    bundle: true,
    format: "iife",
    platform: "browser",
    target: "es2022",
  });
  copyFileSync("src/overlay/index.html", "dist/overlay/index.html");
  copyFileSync("src/overlay/styles.css", "dist/overlay/styles.css");

  await build({
    entryPoints: ["src/widget/embed.ts"],
    outfile: "dist/widget/embed.js",
    bundle: true,
    format: "iife",
    platform: "browser",
    target: "es2022",
  });
}

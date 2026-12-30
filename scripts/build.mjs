import { rmSync } from "node:fs";
import { build } from "esbuild";
import { buildBrowserAssets } from "./browser-assets.mjs";

rmSync("dist", { recursive: true, force: true });

await build({
  entryPoints: ["src/index.ts"],
  outfile: "dist/index.js",
  bundle: true,
  format: "esm",
  platform: "node",
  target: "node20",
  packages: "external",
});

await build({
  entryPoints: ["src/cli.ts"],
  outfile: "dist/cli.js",
  bundle: true,
  format: "esm",
  platform: "node",
  target: "node20",
  packages: "external",
  banner: {
    js: "#!/usr/bin/env node",
  },
});

await buildBrowserAssets();

console.log("Built nano-zaps successfully.");

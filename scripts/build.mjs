import { copyFileSync, mkdirSync, rmSync } from "node:fs";
import { build } from "esbuild";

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

console.log("Built nano-zaps successfully.");

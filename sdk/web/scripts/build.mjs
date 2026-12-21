import { build } from "esbuild";
import { mkdir } from "node:fs/promises";
import { resolve } from "node:path";

const distDir = resolve(process.cwd(), "dist");
await mkdir(distDir, { recursive: true });

const shared = {
  entryPoints: ["src/index.ts"],
  bundle: true,
  minify: true,
  sourcemap: true,
  target: ["es2022"],
  legalComments: "none",
  logLevel: "info",
};

await Promise.all([
  build({
    ...shared,
    format: "esm",
    outfile: "dist/index.js",
  }),
  build({
    ...shared,
    format: "cjs",
    outfile: "dist/index.cjs",
  }),
  build({
    ...shared,
    format: "iife",
    globalName: "EkycWebSdk",
    outfile: "dist/ekyc-web-sdk.global.js",
  }),
]);

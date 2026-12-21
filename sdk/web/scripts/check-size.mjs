import { readFile } from "node:fs/promises";
import { resolve } from "node:path";
import { gzipSync } from "node:zlib";

const MAX_GZIP_BYTES = 250 * 1024; // 250 KB limit per T3.1 DoD
const files = ["dist/index.js", "dist/ekyc-web-sdk.global.js"];

let failed = false;
console.log("Bundle size check (limit: 250 KB gzip):");
for (const rel of files) {
  const full = resolve(process.cwd(), rel);
  const raw = await readFile(full);
  const gz = gzipSync(raw, { level: 9 });
  const rawKb = (raw.byteLength / 1024).toFixed(2);
  const gzKb = (gz.byteLength / 1024).toFixed(2);
  const ok = gz.byteLength <= MAX_GZIP_BYTES;
  if (!ok) failed = true;
  console.log(
    `  ${rel.padEnd(28)} raw=${rawKb.padStart(7)} KB  gzip=${gzKb.padStart(6)} KB  [${ok ? "PASS" : "FAIL"}]`,
  );
}

if (failed) {
  console.error("ERROR: bundle exceeds 250 KB gzip budget.");
  process.exit(1);
}

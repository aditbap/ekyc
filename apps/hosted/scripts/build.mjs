import { build } from "esbuild";
import { copyFile, mkdir, readFile, writeFile } from "node:fs/promises";
import { resolve } from "node:path";

const rootDir = process.cwd();
const distDir = resolve(rootDir, "dist");

await mkdir(distDir, { recursive: true });

await build({
  entryPoints: [resolve(rootDir, "src/main.ts")],
  bundle: true,
  format: "esm",
  platform: "browser",
  target: ["es2022"],
  minify: true,
  sourcemap: true,
  legalComments: "none",
  logLevel: "info",
  outfile: resolve(distDir, "main.js"),
});

await copyFile(resolve(rootDir, "src/styles.css"), resolve(distDir, "styles.css"));

const rawHtml = await readFile(resolve(rootDir, "index.html"), "utf8");
const rewrittenHtml = rawHtml
  .replace(/href="\.?\/?src\/styles\.css"/g, 'href="/styles.css"')
  .replace(/src="\.?\/?src\/main\.ts"/g, 'src="/main.js"');

if (!rewrittenHtml.includes('href="/styles.css"') || !rewrittenHtml.includes('src="/main.js"')) {
  throw new Error("Failed to rewrite asset paths in index.html for dist output.");
}

await writeFile(resolve(distDir, "index.html"), rewrittenHtml, "utf8");

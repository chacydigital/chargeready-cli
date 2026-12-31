import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { pathToFileURL } from "node:url";
import { build } from "esbuild";

const CLI_ROOT = path.resolve(import.meta.dirname, "..");

/**
 * Bundles a TypeScript module from src/ into a temp .mjs file using the esbuild devDependency
 * and dynamically imports it. Works on Node >= 20 without leaving artifacts in dist/.
 */
export async function importSrc(relSrcPath) {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "chargeready-test-"));
  const outfile = path.join(tmpDir, "mod.mjs");
  try {
    await build({
      entryPoints: [path.join(CLI_ROOT, "src", relSrcPath)],
      bundle: true,
      platform: "node",
      format: "esm",
      target: "node20",
      outfile,
      logLevel: "silent",
    });
    return await import(pathToFileURL(outfile).href);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

export function withTempProject(files) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "chargeready-proj-"));
  for (const [rel, content] of Object.entries(files)) {
    const abs = path.join(dir, rel);
    fs.mkdirSync(path.dirname(abs), { recursive: true });
    fs.writeFileSync(abs, content, "utf8");
  }
  return {
    dir,
    cleanup() {
      fs.rmSync(dir, { recursive: true, force: true });
    },
  };
}

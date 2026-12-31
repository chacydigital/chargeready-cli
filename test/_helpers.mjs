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

/**
 * Public-repo fixtures store placeholder tokens instead of literal key-shaped strings,
 * so the committed files never contain live-key-shaped text. Tests scan a temp copy in
 * which the tokens are replaced with the fake values at runtime. Behaviour is identical.
 */
const FIXTURE_TOKENS = {
  __CR_SK_LIVE__: "sk_" + "live_",
  __CR_RK_LIVE__: "rk_" + "live_",
  __CR_PK_LIVE__: "pk_" + "live_",
  __CR_WHSEC__: "wh" + "sec_",
  __CR_EYJ__: "e" + "yJ",
  __CR_SERVICE_ROLE__: "service_" + "role",
};

export function materializeFixture(name) {
  const src = path.resolve(import.meta.dirname, "fixtures", name);
  const dest = fs.mkdtempSync(path.join(os.tmpdir(), "chargeready-fixture-" + name + "-"));
  fs.cpSync(src, dest, { recursive: true });
  const stack = [dest];
  while (stack.length) {
    const dir = stack.pop();
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) {
        stack.push(full);
        continue;
      }
      let text = fs.readFileSync(full, "utf8");
      let changed = false;
      for (const [token, value] of Object.entries(FIXTURE_TOKENS)) {
        if (text.includes(token)) {
          text = text.split(token).join(value);
          changed = true;
        }
      }
      if (changed) fs.writeFileSync(full, text, "utf8");
    }
  }
  return dest;
}

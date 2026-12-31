#!/usr/bin/env node
/**
 * Local secret scan for the repository and an optional unpacked Pro ZIP.
 * Excludes test/fixtures/ and node_modules/. Hits whose key-like value contains
 * the exact token _FAKE_FOR_TESTS_ are allowlisted. Files with NUL bytes are
 * scanned as latin1 instead of being skipped as binary.
 */
import fs from "node:fs";
import path from "node:path";

const DEFAULT_ROOT = path.resolve(import.meta.dirname, "..");
const PREFIX_RE = /(sk_live_|sk_test_|rk_live_|rk_test_|whsec_|ghp_|eyJ)/g;
const KEY_LIKE_RE =
  /\b(?:sk_live_|sk_test_|rk_live_|rk_test_|whsec_|ghp_)[A-Za-z0-9_-]{4,}\b|\beyJ[A-Za-z0-9_-]*\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b/g;
const ALLOW_TOKEN = "_FAKE_FOR_TESTS_";

const SKIP_DIR_NAMES = new Set(["node_modules", ".git", ".wrangler", "coverage"]);

function parseArgs(argv) {
  let root = DEFAULT_ROOT;
  let zipDir;
  for (let i = 0; i < argv.length; i++) {
    if (argv[i] === "--root") {
      root = path.resolve(argv[++i] ?? "");
    } else if (!zipDir) {
      zipDir = argv[i];
    }
  }
  return { root, zipDir };
}

function isFixturePath(relPosix) {
  return /(^|\/)test\/fixtures\//.test(relPosix);
}

function walk(dir, files = []) {
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      if (SKIP_DIR_NAMES.has(entry.name)) continue;
      walk(full, files);
    } else if (entry.isFile()) {
      files.push(full);
    }
  }
  return files;
}

function relPosix(root, file) {
  return path.relative(root, file).split(path.sep).join("/");
}

function scanTree(root, { fixturesOnly = false, label }) {
  const hits = [];
  const fails = [];
  const files = walk(root);
  for (const file of files) {
    const rel = relPosix(root, file);
    const fixture = isFixturePath(rel);
    if (fixturesOnly ? !fixture : fixture) continue;
    const buf = fs.readFileSync(file);
    const text = buf.toString("latin1");
    const lines = text.split(/\r?\n/);
    lines.forEach((line, idx) => {
      PREFIX_RE.lastIndex = 0;
      if (!PREFIX_RE.test(line)) return;
      KEY_LIKE_RE.lastIndex = 0;
      const values = [...line.matchAll(KEY_LIKE_RE)].map((m) => m[0]);
      if (values.length === 0) {
        hits.push({
          label,
          file: rel,
          line: idx + 1,
          kind: "prefix-mention",
          value: "prefix-only",
          allowlisted: true,
        });
        return;
      }
      for (const value of values) {
        const fake = value.includes(ALLOW_TOKEN);
        const rec = {
          label,
          file: rel,
          line: idx + 1,
          kind: "key-like",
          value,
          allowlisted: fake,
        };
        hits.push(rec);
        if (!fake) fails.push(rec);
      }
    });
  }
  return { hits, fails };
}

function printHits(title, hits) {
  console.log(title);
  if (hits.length === 0) {
    console.log("  (none)");
    return;
  }
  for (const hit of hits) {
    const status = hit.allowlisted ? "ALLOW" : "FAIL";
    console.log(`  ${status}  ${hit.label}:${hit.file}:${hit.line}  ${hit.kind}  ${hit.value}`);
  }
}

const { root: ROOT, zipDir: zipDirArg } = parseArgs(process.argv.slice(2));
let failed = 0;

const repoScan = scanTree(ROOT, { fixturesOnly: false, label: "repo" });
printHits("REPO_SCAN (excluding test/fixtures and node_modules)", repoScan.hits);
if (repoScan.fails.length > 0) {
  failed += repoScan.fails.length;
  console.error(`REPO_SCAN failed: ${repoScan.fails.length} key-like value(s) without _FAKE_FOR_TESTS_`);
} else {
  console.log("PASS  repo scan: zero non-allowlisted key-like values");
}

const fixtureScan = scanTree(ROOT, { fixturesOnly: true, label: "fixture" });
printHits("FIXTURE_SCAN (every key-like value must contain _FAKE_FOR_TESTS_)", fixtureScan.hits.filter((h) => h.kind === "key-like"));
if (fixtureScan.fails.length > 0) {
  failed += fixtureScan.fails.length;
  console.error(`FIXTURE_SCAN failed: ${fixtureScan.fails.length} key-like value(s) without _FAKE_FOR_TESTS_`);
} else {
  console.log("PASS  fixture scan: every key-like value contains _FAKE_FOR_TESTS_");
}

if (zipDirArg) {
  const zipRoot = path.resolve(zipDirArg);
  if (!fs.existsSync(zipRoot)) {
    console.error(`Unpacked ZIP directory not found: ${zipRoot}`);
    process.exit(1);
  }
  const zipScan = scanTree(zipRoot, { fixturesOnly: false, label: "zip" });
  printHits(`ZIP_SCAN ${zipRoot}`, zipScan.hits);
  if (zipScan.fails.length > 0) {
    failed += zipScan.fails.length;
    console.error(`ZIP_SCAN failed: ${zipScan.fails.length} key-like value(s) without _FAKE_FOR_TESTS_`);
  } else {
    console.log("PASS  unpacked ZIP scan: zero non-allowlisted key-like values");
  }
} else {
  console.log("ZIP_SCAN skipped (pass unpacked ZIP directory as argv[2])");
}

if (failed > 0) {
  console.error(`\nSecret scan failed with ${failed} finding(s)`);
  process.exit(1);
}
console.log("\nSecret scan passed");

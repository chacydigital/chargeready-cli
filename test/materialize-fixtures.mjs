#!/usr/bin/env node
/**
 * Copies tracked fixtures into a gitignored folder and replaces placeholder
 * tokens with runtime-built fake keys so scanners still see key-shaped values.
 */
import fs from "node:fs";
import path from "node:path";
import {
  fakeJwt,
  fakePkLive,
  fakePkTest,
  fakeSkLive,
} from "./fake-keys.mjs";

const TEST_DIR = path.resolve(import.meta.dirname);
const SRC = path.join(TEST_DIR, "fixtures");
const DEST = path.join(TEST_DIR, ".generated");

const REPLACEMENTS = {
  __FAKE_PK_TEST__: fakePkTest("BrokenKey1234567890"),
  __FAKE_PK_LIVE__: fakePkLive("LivePub1234567890"),
  __FAKE_SK_LIVE__: fakeSkLive("LeakedSecret1234567890"),
  __FAKE_SERVICE_ROLE_JWT__: fakeJwt("service_role", "service_role"),
  __FAKE_ANON_JWT__: fakeJwt("anon", "anon"),
};

function isBinary(buf) {
  return buf.includes(0);
}

function copyDir(from, to) {
  fs.mkdirSync(to, { recursive: true });
  for (const entry of fs.readdirSync(from, { withFileTypes: true })) {
    const src = path.join(from, entry.name);
    const dest = path.join(to, entry.name);
    if (entry.isDirectory()) copyDir(src, dest);
    else if (entry.isFile()) {
      const buf = fs.readFileSync(src);
      if (isBinary(buf)) {
        fs.writeFileSync(dest, buf);
        continue;
      }
      let out = buf.toString("utf8");
      for (const [token, value] of Object.entries(REPLACEMENTS)) {
        out = out.split(token).join(value);
      }
      fs.writeFileSync(dest, out, "utf8");
    }
  }
}

fs.rmSync(DEST, { recursive: true, force: true });
copyDir(SRC, DEST);
console.log(`Wrote materialized fixtures to ${DEST}`);

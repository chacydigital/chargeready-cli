import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, it } from "node:test";

const REPO_ROOT = path.resolve(import.meta.dirname, "..");
const SCAN = path.join(REPO_ROOT, "scripts", "secret-scan.mjs");

describe("secret scan", () => {
  it("fails when a random-looking key without _FAKE_FOR_TESTS_ is planted", () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "chargeready-scan-"));
    try {
      const planted = "sk_" + "live_" + "Zx91Qa77Lm02PlantedKey";
      fs.writeFileSync(path.join(dir, "leak.env"), `STRIPE_SECRET=${planted}\n`, "utf8");
      const res = spawnSync(process.execPath, [SCAN, "--root", dir], {
        encoding: "utf8",
      });
      assert.equal(res.status, 1);
      assert.match(res.stderr + res.stdout, /Secret scan failed/);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("scans files that contain NUL bytes instead of skipping them as binary", () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "chargeready-scan-nul-"));
    try {
      const planted = "sk_" + "live_" + "NulByteKey99";
      fs.writeFileSync(
        path.join(dir, "blob.bin"),
        Buffer.concat([Buffer.from("STRIPE_SECRET="), Buffer.from(planted), Buffer.from([0, 1, 2])]),
      );
      const res = spawnSync(process.execPath, [SCAN, "--root", dir], {
        encoding: "utf8",
      });
      assert.equal(res.status, 1);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});

import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { describe, it } from "node:test";
import { fakeRkLive, fakeSkLive, fakeWhsec } from "./fake-keys.mjs";
import { withTempProject } from "./_helpers.mjs";

const CLI_ROOT = path.resolve(import.meta.dirname, "..");
const CLI_BIN = path.join(CLI_ROOT, "dist", "cli.mjs");
const BROKEN_APP = path.join(CLI_ROOT, "test", ".generated", "broken-app");
const FIXED_APP = path.join(CLI_ROOT, "test", ".generated", "fixed-app");

function runCli(args, env = {}) {
  return spawnSync(process.execPath, [CLI_BIN, ...args], {
    cwd: CLI_ROOT,
    encoding: "utf8",
    env: { ...process.env, NO_COLOR: "1", ...env },
  });
}

describe("CLI end-to-end", () => {
  it("exits 1 on broken-app with deterministic ordering and CR-DNS-01 skipped", () => {
    const res = runCli(["check", BROKEN_APP]);
    assert.equal(res.status, 1);
    assert.match(res.stdout, /CR-ENV-01/);
    assert.match(res.stdout, /CR-SUPA-01/);
    assert.match(res.stdout, /CR-STRIPE-01/);
    assert.match(res.stdout, /CR-STRIPE-02/);
    assert.match(res.stdout, /CR-SUPA-02/);
    assert.match(res.stdout, /CR-SUPA-03/);
    assert.match(res.stdout, /SKIP.*CR-DNS-01/);
    assert.match(res.stdout, /Exit code 1/);
    // Q1 Option B: show Pro tip line in text output only
    assert.equal(
      res.stdout.includes(
        "Tip: Run ChargeReady Pro for live 2-user RLS isolation, Stripe test<->live parity, and tailored fix prompts.",
      ),
      true,
    );
  });

  it("exits 0 on fixed-app without --domain", () => {
    const res = runCli(["check", FIXED_APP]);
    assert.equal(res.status, 0);
    assert.match(res.stdout, /PASS.*CR-ENV-01/);
    assert.match(res.stdout, /SKIP.*CR-DNS-01/);
    assert.match(res.stdout, /0 failed/);
    assert.match(res.stdout, /Exit code 0/);
  });

  it("supports --format json with deterministic severity sorting", () => {
    const res = runCli(["check", BROKEN_APP, "--format", "json"]);
    assert.equal(res.status, 1);
    assert.equal(res.stdout.includes("Tip: Run ChargeReady Pro"), false);
    const report = JSON.parse(res.stdout);
    assert.equal(report.summary.exitCode, 1);
    assert.equal(report.results.length, 7);

    const rank = { critical: 4, high: 3, medium: 2, low: 1 };
    for (let i = 1; i < report.findings.length; i++) {
      const prev = report.findings[i - 1];
      const curr = report.findings[i];
      assert.ok(rank[prev.severity] >= rank[curr.severity]);
    }
  });

  it("handles --only, --skip, --ci, --fail-on, --version, and --help", () => {
    const ver = runCli(["--version"]);
    assert.equal(ver.status, 0);
    assert.equal(ver.stdout.trim(), "1.0.1");

    const help = runCli(["--help"]);
    assert.equal(help.status, 0);
    assert.match(help.stdout, /Usage: chargeready check/);

    const only = runCli(["check", BROKEN_APP, "--only", "CR-SUPA-02", "--format", "json"]);
    assert.equal(only.status, 1);
    const onlyReport = JSON.parse(only.stdout);
    assert.deepEqual(onlyReport.results.map((r) => r.checkId), ["CR-SUPA-02"]);

    // --fail-on critical wins over --ci when only a high finding is present
    const ciOverride = runCli([
      "check",
      BROKEN_APP,
      "--only",
      "CR-SUPA-02",
      "--ci",
      "--fail-on",
      "critical",
    ]);
    assert.equal(ciOverride.status, 0);

    const skip = runCli(["check", BROKEN_APP, "--skip", "CR-ENV-01,CR-SUPA-01,CR-STRIPE-01,CR-STRIPE-02,CR-SUPA-02,CR-SUPA-03"]);
    assert.equal(skip.status, 0);
  });

  it("exits 2 on invalid flags, --include-tests, or missing directory", () => {
    const bogus = runCli(["check", BROKEN_APP, "--bogus"]);
    assert.equal(bogus.status, 2);
    assert.match(bogus.stderr, /Unknown option "--bogus"/);
    assert.equal(runCli(["check", BROKEN_APP, "--include-tests"]).status, 2);
    assert.equal(runCli(["check", path.join(CLI_ROOT, "does-not-exist")]).status, 2);
    assert.equal(runCli(["check", BROKEN_APP, "--format", "html"]).status, 2);
    assert.equal(runCli(["check", BROKEN_APP, "--fix-prompt", "lovable"]).status, 2);
  });
});

describe("Cross-cutting acceptance checks (M1)", () => {
  it("never leaks synthetic raw secrets in text or JSON output", () => {
    const secrets = [
      fakeSkLive("TESTSECRET9999"),
      fakeWhsec("TESTSECRET9999"),
      fakeRkLive("TESTSECRET9999"),
    ];
    const proj = withTempProject({
      ".env.production": [
        `NEXT_PUBLIC_STRIPE_SECRET=${secrets[0]}`,
        `VITE_WEBHOOK_SECRET=${secrets[1]}`,
        `PUBLIC_STRIPE_RK=${secrets[2]}`,
      ].join("\n"),
    });
    try {
      const textRes = runCli(["check", proj.dir, "--format", "text"]);
      const jsonRes = runCli(["check", proj.dir, "--format", "json"]);
      assert.equal(textRes.status, 1);
      assert.equal(jsonRes.status, 1);
      for (const secret of secrets) {
        assert.equal(textRes.stdout.includes(secret), false);
        assert.equal(textRes.stderr.includes(secret), false);
        assert.equal(jsonRes.stdout.includes(secret), false);
        assert.equal(jsonRes.stderr.includes(secret), false);
      }
    } finally {
      proj.cleanup();
    }
  });

  it("has zero runtime dependencies in packages/cli/package.json", () => {
    const pkg = JSON.parse(fs.readFileSync(path.join(CLI_ROOT, "package.json"), "utf8"));
    const deps = pkg.dependencies;
    assert.ok(deps === undefined || Object.keys(deps).length === 0);
  });

  it("maintains strict Free/Pro isolation in npm pack --dry-run", () => {
    const npmExecPath = process.env.npm_execpath;
    const pack = npmExecPath
      ? spawnSync(process.execPath, [npmExecPath, "pack", "--dry-run", "--json"], {
          cwd: CLI_ROOT,
          encoding: "utf8",
        })
      : spawnSync(process.platform === "win32" ? "npm.cmd" : "npm", ["pack", "--dry-run", "--json"], {
          cwd: CLI_ROOT,
          encoding: "utf8",
        });
    assert.equal(pack.status, 0, pack.stderr);
    const parsed = JSON.parse(pack.stdout);
    const files = parsed[0]?.files ?? [];
    for (const f of files) {
      assert.equal(f.path.includes("packages/pro"), false);
      assert.equal(f.path.includes("html-report"), false);
      assert.equal(f.path.includes("prompts/"), false);
    }

    const bundleText = fs.readFileSync(CLI_BIN, "utf8");
    assert.equal(/CR-PRO-/.test(bundleText), false);
    assert.equal(bundleText.includes("--fix-prompt"), false);
    assert.equal(bundleText.includes("packages/pro"), false);
  });
});

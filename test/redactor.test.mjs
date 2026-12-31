import assert from "node:assert/strict";
import { describe, it } from "node:test";
import {
  fakeJwt,
  fakePkTest,
  fakeRkLive,
  fakeRkTest,
  fakeSkLive,
  fakeSkTest,
  fakeWhsec,
} from "./fake-keys.mjs";
import { importSrc } from "./_helpers.mjs";

const { redactSecrets, redactFinding } = await importSrc("redactor.ts");

describe("redactSecrets", () => {
  it("masks Stripe live, test, restricted, publishable, and webhook secrets", () => {
    const inputs = [
      [fakeSkLive("TESTSECRET9999"), "sk_live_••••9999"],
      [fakeSkTest("TESTSECRET1234"), "sk_test_••••1234"],
      [fakeRkLive("TESTSECRET9999"), "rk_live_••••9999"],
      [fakeRkTest("TESTSECRET5678"), "rk_test_••••5678"],
      [fakePkTest("BrokenKey1234567890"), "pk_test_••••7890"],
      [fakeWhsec("TESTSECRET9999"), "whsec_••••9999"],
    ];

    for (const [raw, expected] of inputs) {
      const masked = redactSecrets(raw);
      assert.equal(masked, expected);
      assert.equal(masked.includes(raw), false);
    }
  });

  it("masks JWTs including fake fixture JWTs", () => {
    const fakeJwtValue = fakeJwt("service_role", "role");
    const realShapeJwt = fakeJwt("service_role", "sig9999");

    const m1 = redactSecrets(fakeJwtValue);
    assert.equal(m1, `eyJ••••${fakeJwtValue.slice(-4)}`);
    assert.equal(m1.includes("FAKE"), false);
    assert.equal(m1.includes(fakeJwtValue), false);

    const m2 = redactSecrets(realShapeJwt);
    assert.equal(m2, "eyJ••••9999");
    assert.equal(m2.includes(realShapeJwt.split(".")[1]), false);
  });

  it("masks non-JWT SERVICE_ROLE assignments and is idempotent", () => {
    const input = 'SUPABASE_SERVICE_ROLE_KEY="FAKE_super_secret_value_4321"';
    const once = redactSecrets(input);
    assert.equal(once.includes("FAKE_super_secret_value"), false);
    assert.match(once, /••••4321/);
    assert.equal(redactSecrets(once), once);
  });

  it("masks secrets across all finding fields", () => {
    const secret = fakeSkLive("TESTSECRET9999");
    const f = redactFinding({
      checkId: "CR-ENV-01",
      severity: "critical",
      title: `Found ${secret}`,
      file: `src/${secret}.ts`,
      line: 1,
      detail: `NEXT_PUBLIC_STRIPE_SECRET=${secret}`,
      impact: `Exposes ${secret}`,
      doc: `https://example.com/${secret}`,
    });

    const joined = JSON.stringify(f);
    assert.equal(joined.includes(secret), false);
    assert.match(joined, /sk_live_••••9999/);
  });
});

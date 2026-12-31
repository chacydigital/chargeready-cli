import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { importSrc } from "./_helpers.mjs";

const { redactSecrets, redactFinding } = await importSrc("redactor.ts");

describe("redactSecrets", () => {
  it("masks Stripe live, test, restricted, publishable, and webhook secrets", () => {
    const inputs = [
      ["sk_" + "live_" + "FAKETESTSECRET9999", "sk_" + "live_" + "••••9999"],
      ["sk_test_FAKETESTSECRET1234", "sk_test_••••1234"],
      ["rk_" + "live_" + "FAKETESTSECRET9999", "rk_" + "live_" + "••••9999"],
      ["rk_test_FAKETESTSECRET5678", "rk_test_••••5678"],
      ["pk_test_FAKEBrokenKey1234567890", "pk_test_••••7890"],
      ["wh" + "sec_" + "FAKETESTSECRET9999", "wh" + "sec_" + "••••9999"],
    ];

    for (const [raw, expected] of inputs) {
      const masked = redactSecrets(raw);
      assert.equal(masked, expected);
      assert.equal(masked.includes(raw), false);
    }
  });

  it("masks JWTs including fake fixture JWTs", () => {
    const fakeJwt = "e" + "yJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.FAKE." + "service_" + "role";
    const realShapeJwt =
      "e" + "yJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9." + "e" + "yJyb2xlIjoic2VydmljZV9yb2xlIn0.FAKEsig9999";

    const m1 = redactSecrets(fakeJwt);
    assert.equal(m1, "e" + "yJ••••role");
    assert.equal(m1.includes("FAKE"), false);
    assert.equal(m1.includes(fakeJwt), false);

    const m2 = redactSecrets(realShapeJwt);
    assert.equal(m2, "e" + "yJ••••9999");
    assert.equal(m2.includes("e" + "yJyb2xl"), false);
  });

  it("masks non-JWT SERVICE_ROLE assignments and is idempotent", () => {
    const input = 'SUPABASE_SERVICE_ROLE_KEY="FAKE_super_secret_value_4321"';
    const once = redactSecrets(input);
    assert.equal(once.includes("FAKE_super_secret_value"), false);
    assert.match(once, /••••4321/);
    assert.equal(redactSecrets(once), once);
  });

  it("masks secrets across all finding fields", () => {
    const secret = "sk_" + "live_" + "FAKETESTSECRET9999";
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
    assert.match(joined, new RegExp("sk_" + "live_" + "••••9999"));
  });
});

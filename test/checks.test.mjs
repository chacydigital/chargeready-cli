import assert from "node:assert/strict";
import http from "node:http";
import path from "node:path";
import { describe, it } from "node:test";
import { fakeJwt, fakePkLive, fakePkTest, fakeSkLive } from "./fake-keys.mjs";
import { importSrc, withTempProject } from "./_helpers.mjs";

const FIXTURES_DIR = path.resolve(import.meta.dirname, ".generated");
const BROKEN_APP = path.join(FIXTURES_DIR, "broken-app");
const FIXED_APP = path.join(FIXTURES_DIR, "fixed-app");
const WORKERS_D1_APP = path.join(FIXTURES_DIR, "workers-d1-app");

const {
  crEnv01,
  crSupa01,
  crStripe01,
  crStripe02,
  crSupa02,
  crSupa03,
  crDns01,
} = await importSrc("checks/index.ts");

function startMockDohServer(recordsByHost) {
  return new Promise((resolve, reject) => {
    const server = http.createServer((req, res) => {
      const url = new URL(req.url ?? "/", "http://127.0.0.1");
      const name = (url.searchParams.get("name") ?? "").toLowerCase();
      const txts = recordsByHost[name] ?? [];
      res.writeHead(200, { "content-type": "application/dns-json" });
      res.end(
        JSON.stringify({
          Status: txts.length > 0 ? 0 : 3,
          Answer: txts.map((data) => ({ name, type: 16, data: `"${data}"` })),
        }),
      );
    });
    server.on("error", reject);
    server.listen(0, "127.0.0.1", () => {
      const addr = server.address();
      if (!addr || typeof addr === "string") {
        reject(new Error("Failed to get mock server address"));
        return;
      }
      const baseUrl = `http://127.0.0.1:${addr.port}`;
      const mockFetch = async (input, init) => {
        const parsed = new URL(String(input));
        const target = `${baseUrl}${parsed.pathname}${parsed.search}`;
        return fetch(target, init);
      };
      resolve({
        mockFetch,
        close: () => new Promise((r) => server.close(() => r())),
      });
    });
  });
}

describe("CR-ENV-01", () => {
  it("flags pk_test_, VITE_SUPABASE_SERVICE_ROLE, and NEXT_PUBLIC_STRIPE_SECRET on broken-app and masks secrets", async () => {
    const res = await crEnv01.run({ dir: BROKEN_APP });
    assert.equal(res.status, "fail");
    assert.equal(res.findings.length, 3);
    for (const f of res.findings) {
      assert.equal(f.severity, "critical");
      assert.equal(f.checkId, "CR-ENV-01");
      assert.equal(f.file, ".env.production");
    }
    const serialized = JSON.stringify(res);
    assert.equal(serialized.includes(fakePkTest("BrokenKey1234567890")), false);
    assert.equal(serialized.includes(fakeSkLive("LeakedSecret1234567890")), false);
    assert.equal(serialized.includes(fakeJwt("service_role")), false);
    assert.match(serialized, /••••/);
  });

  it("passes on fixed-app", async () => {
    const res = await crEnv01.run({ dir: FIXED_APP });
    assert.equal(res.status, "pass");
    assert.equal(res.findings.length, 0);
  });

  it("ignores .env.example, *.test.ts, and nested fixtures/ subfolders inside the target", async () => {
    const proj = withTempProject({
      ".env.example": `NEXT_PUBLIC_STRIPE_SECRET=${fakeSkLive("ExampleOnly9999")}\n`,
      "src/helper.test.ts": `const k = "${fakeSkLive("TestOnly9999")}";\n`,
      "test/fixtures/sample/.env.production": `VITE_STRIPE_PK=${fakePkTest("Nested9999")}\n`,
      ".env.production": `VITE_STRIPE_PK=${fakePkLive("LiveOk1234")}\n`,
    });
    try {
      const res = await crEnv01.run({ dir: proj.dir });
      assert.equal(res.status, "pass");
      assert.equal(res.findings.length, 0);
    } finally {
      proj.cleanup();
    }
  });

  it("detects service_role JWT via decoded base64url role claim even without SERVICE_ROLE in var name", async () => {
    const header = Buffer.from(JSON.stringify({ alg: "HS256", typ: "JWT" })).toString("base64url");
    const payload = Buffer.from(
      JSON.stringify({ role: "service_role", marker: "_FAKE_FOR_TESTS_" }),
    ).toString("base64url");
    const jwt = `${header}.${payload}._FAKE_FOR_TESTS_sig9999`;
    const proj = withTempProject({
      ".env.production": `VITE_DB_KEY=${jwt}\n`,
    });
    try {
      const res = await crEnv01.run({ dir: proj.dir });
      assert.equal(res.status, "fail");
      assert.equal(res.findings.length, 1);
      assert.equal(res.findings[0].severity, "critical");
      assert.equal(JSON.stringify(res).includes(jwt), false);
    } finally {
      proj.cleanup();
    }
  });
});

describe("CR-SUPA-01", () => {
  it("flags stripe-webhook missing verify_jwt = false on broken-app", async () => {
    const res = await crSupa01.run({ dir: BROKEN_APP });
    assert.equal(res.status, "fail");
    assert.equal(res.findings.length, 1);
    assert.equal(res.findings[0].severity, "critical");
    assert.equal(res.findings[0].file, "supabase/functions/stripe-webhook/index.ts");
  });

  it("passes on fixed-app", async () => {
    const res = await crSupa01.run({ dir: FIXED_APP });
    assert.equal(res.status, "pass");
    assert.equal(res.findings.length, 0);
  });

  it("does not flag non-webhook Edge Functions", async () => {
    const proj = withTempProject({
      "supabase/functions/get-profile/index.ts":
        'Deno.serve(() => new Response("ok"));\n',
      "supabase/config.toml": "[auth]\nsite_url = \"https://app.example.com\"\n",
    });
    try {
      const res = await crSupa01.run({ dir: proj.dir });
      assert.equal(res.status, "pass");
      assert.equal(res.findings.length, 0);
    } finally {
      proj.cleanup();
    }
  });
});

describe("CR-STRIPE-01", () => {
  it("flags req.json() and missing constructEvent on broken-app", async () => {
    const res = await crStripe01.run({ dir: BROKEN_APP });
    assert.equal(res.status, "fail");
    assert.equal(res.findings.every((f) => f.severity === "critical"), true);
    const titles = res.findings.map((f) => f.title).join(" | ");
    assert.match(titles, /constructEvent/i);
    assert.match(titles, /req\.json/i);
  });

  it("passes on fixed-app (constructEventAsync)", async () => {
    const res = await crStripe01.run({ dir: FIXED_APP });
    assert.equal(res.status, "pass");
    assert.equal(res.findings.length, 0);
  });

  it("reports LOW for manual Web Crypto HMAC verification on workers-d1-app", async () => {
    const res = await crStripe01.run({ dir: WORKERS_D1_APP });
    assert.equal(res.status, "fail");
    assert.equal(res.findings.length, 1);
    assert.equal(res.findings[0].severity, "low");
    assert.equal(
      res.findings[0].title.includes(
        "manual Stripe signature verification detected; static check can't confirm it end to end",
      ),
      true,
    );
  });

  it("reports LOW, not OK, when HMAC and timingSafeEqual live in a helper that also signs unrelated payloads", async () => {
    const res = await crStripe01.run({
      dir: path.join(FIXTURES_DIR, "manual-hmac-multifile"),
    });
    assert.equal(res.status, "fail");
    assert.equal(res.findings.length, 1);
    assert.equal(res.findings[0].severity, "low");
    assert.equal(res.findings.some((f) => f.severity === "critical" || f.severity === "high"), false);
  });

  it("flags HMAC with a plain === compare as high", async () => {
    const res = await crStripe01.run({
      dir: path.join(FIXTURES_DIR, "manual-hmac-plain-eq"),
    });
    assert.equal(res.status, "fail");
    assert.equal(res.findings.some((f) => f.severity === "high"), true);
    assert.equal(res.findings.some((f) => f.severity === "critical"), false);
  });

  it("flags a stripe-signature read with no HMAC as critical", async () => {
    const res = await crStripe01.run({
      dir: path.join(FIXTURES_DIR, "header-no-hmac"),
    });
    assert.equal(res.status, "fail");
    assert.equal(res.findings.some((f) => f.severity === "critical"), true);
  });

  it("flags manual HMAC with no timestamp check as medium", async () => {
    const res = await crStripe01.run({
      dir: path.join(FIXTURES_DIR, "manual-hmac-no-timestamp"),
    });
    assert.equal(res.findings.some((f) => f.severity === "medium"), true);
    assert.equal(res.findings.some((f) => f.severity === "critical" || f.severity === "high"), false);
  });

  it("recognizes synchronous constructEvent (Node) and delegated helper imports", async () => {
    const proj = withTempProject({
      "src/api/verify.ts":
        'export function verifyStripe(stripe: any, body: string, sig: string, secret: string) { return stripe.webhooks.constructEvent(body, sig, secret); }\n',
      "src/api/webhook.ts":
        'import { verifyStripe } from "./verify";\nexport async function handler(req: Request, stripe: any) { const raw = await req.text(); const sig = req.headers.get("stripe-signature") ?? ""; return verifyStripe(stripe, raw, sig, "s"); }\n',
    });
    try {
      const res = await crStripe01.run({ dir: proj.dir });
      assert.equal(res.status, "pass");
      assert.equal(res.findings.length, 0);
    } finally {
      proj.cleanup();
    }
  });
});

describe("CR-STRIPE-02", () => {
  it("flags client DB write on ?success=true and client-controlled unit_amount on broken-app", async () => {
    const res = await crStripe02.run({ dir: BROKEN_APP });
    assert.equal(res.status, "fail");
    assert.equal(res.findings.length, 2);
    assert.equal(res.findings.every((f) => f.severity === "high"), true);
    const files = res.findings.map((f) => f.file).sort();
    assert.deepEqual(files, ["src/api/checkout.ts", "src/pages/Success.tsx"]);
  });

  it("passes on fixed-app", async () => {
    const res = await crStripe02.run({ dir: FIXED_APP });
    assert.equal(res.status, "pass");
    assert.equal(res.findings.length, 0);
  });

  it("passes when session_id is read for UI display only (no DB write)", async () => {
    const proj = withTempProject({
      "src/pages/Thanks.tsx":
        'export function Thanks() { const id = new URLSearchParams(window.location.search).get("session_id"); return <div>Order {id}</div>; }\n',
    });
    try {
      const res = await crStripe02.run({ dir: proj.dir });
      assert.equal(res.status, "pass");
      assert.equal(res.findings.length, 0);
    } finally {
      proj.cleanup();
    }
  });
});

describe("CR-SUPA-02", () => {
  it("flags await supabase.* inside onAuthStateChange on broken-app", async () => {
    const res = await crSupa02.run({ dir: BROKEN_APP });
    assert.equal(res.status, "fail");
    assert.equal(res.findings.length, 1);
    assert.equal(res.findings[0].severity, "high");
    assert.equal(res.findings[0].file, "src/lib/auth.ts");
  });

  it("passes on fixed-app and when deferred via setTimeout(..., 0)", async () => {
    const fixed = await crSupa02.run({ dir: FIXED_APP });
    assert.equal(fixed.status, "pass");
    assert.equal(fixed.findings.length, 0);

    const proj = withTempProject({
      "src/lib/auth.ts":
        'supabase.auth.onAuthStateChange(async (_e, s) => { setTimeout(() => { void supabase.from("profiles").select("*"); }, 0); });\n',
    });
    try {
      const res = await crSupa02.run({ dir: proj.dir });
      assert.equal(res.status, "pass");
      assert.equal(res.findings.length, 0);
    } finally {
      proj.cleanup();
    }
  });
});

describe("CR-SUPA-03", () => {
  it("flags orders (no RLS), profiles (USING true + no WITH CHECK), and get_user_orders on broken-app", async () => {
    const res = await crSupa03.run({ dir: BROKEN_APP });
    assert.equal(res.status, "fail");
    const summary = res.findings.map((f) => `${f.severity}:${f.title}`).join("\n");
    assert.match(summary, /critical:Table "orders" missing ENABLE ROW LEVEL SECURITY/);
    assert.match(summary, /critical:Overly permissive RLS policy USING \(true\) on table "profiles"/);
    assert.match(summary, /high:RLS policy on "profiles" missing WITH CHECK clause/);
    assert.match(summary, /high:Unsafe SECURITY DEFINER function "get_user_orders"/);
  });

  it("passes on fixed-app", async () => {
    const res = await crSupa03.run({ dir: FIXED_APP });
    assert.equal(res.status, "pass");
    assert.equal(res.findings.length, 0);
  });

  it("flags a quoted SQL table identifier that contains HTML markup", async () => {
    const proj = withTempProject({
      "supabase/migrations/001.sql":
        'CREATE TABLE "<script>alert(1)</script>" (id uuid primary key, user_id uuid);\n',
    });
    try {
      const res = await crSupa03.run({ dir: proj.dir });
      assert.equal(res.status, "fail");
      assert.equal(
        res.findings.some((f) => f.title.includes('<script>alert(1)</script>')),
        true,
      );
    } finally {
      proj.cleanup();
    }
  });

  it("skips D1 SQL outside supabase/ and reports the skipped files", async () => {
    const res = await crSupa03.run({ dir: WORKERS_D1_APP });
    assert.equal(res.status, "pass");
    assert.equal(res.findings.length, 0);
    assert.equal(
      (res.notes ?? []).some((note) => note.includes("migrations/0001_init.sql")),
      true,
    );
  });

  it("flags a Supabase project table missing RLS as critical", async () => {
    const res = await crSupa03.run({
      dir: path.join(FIXTURES_DIR, "supabase-missing-rls"),
    });
    assert.equal(res.status, "fail");
    assert.equal(
      res.findings.some(
        (f) => f.severity === "critical" && f.title.includes('Table "orders" missing ENABLE ROW LEVEL SECURITY'),
      ),
      true,
    );
  });

  it("still scans Supabase SQL outside supabase/ when @supabase/supabase-js is a dependency", async () => {
    const res = await crSupa03.run({
      dir: path.join(FIXTURES_DIR, "supabase-sql-outside"),
    });
    assert.equal(res.status, "fail");
    assert.equal(
      res.findings.some(
        (f) => f.severity === "critical" && f.title.includes('Table "invoices" missing ENABLE ROW LEVEL SECURITY'),
      ),
      true,
    );
  });

  it("emits medium (not critical) for public read-only SELECT USING (true)", async () => {
    const proj = withTempProject({
      "supabase/migrations/001.sql":
        'CREATE TABLE plans (id uuid primary key, name text);\nALTER TABLE plans ENABLE ROW LEVEL SECURITY;\nCREATE POLICY "public_read" ON plans FOR SELECT USING (true);\n',
    });
    try {
      const res = await crSupa03.run({ dir: proj.dir });
      assert.equal(res.status, "fail");
      assert.equal(res.findings.length, 1);
      assert.equal(res.findings[0].severity, "medium");
    } finally {
      proj.cleanup();
    }
  });
});

describe("CR-DNS-01", () => {
  it("skips with zero network calls when --domain is omitted", async () => {
    let called = false;
    const res = await crDns01.run({
      dir: FIXED_APP,
      fetch: async () => {
        called = true;
        throw new Error("Should not call fetch");
      },
    });
    assert.equal(called, false);
    assert.equal(res.status, "skip");
    assert.equal(res.findings.length, 0);
  });

  it("flags missing SPF, DMARC, and DKIM as medium using mock DoH server", async () => {
    const mock = await startMockDohServer({});
    try {
      const res = await crDns01.run({
        dir: FIXED_APP,
        domain: "example.com",
        fetch: mock.mockFetch,
      });
      assert.equal(res.status, "fail");
      assert.equal(res.findings.length, 3);
      assert.equal(res.findings.every((f) => f.severity === "medium"), true);
    } finally {
      await mock.close();
    }
  });

  it("passes when mock DoH returns valid SPF, DMARC, and DKIM TXT records", async () => {
    const mock = await startMockDohServer({
      "example.com": ["v=spf1 include:_spf.example.com ~all"],
      "_dmarc.example.com": ["v=DMARC1; p=quarantine; rua=mailto:dmarc@example.com"],
      "resend._domainkey.example.com": ["v=DKIM1; k=rsa; p=MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A"],
    });
    try {
      const res = await crDns01.run({
        dir: FIXED_APP,
        domain: "example.com",
        fetch: mock.mockFetch,
      });
      assert.equal(res.status, "pass");
      assert.equal(res.findings.length, 0);
    } finally {
      await mock.close();
    }
  });
});

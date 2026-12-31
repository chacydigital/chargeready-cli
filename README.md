# ChargeReady

**Local-first pre-live Stripe & Supabase cutover verifier for Lovable, Bolt, Cursor, Claude Code, Replit, and Antigravity apps.**

Catch the silent production bugs that break apps after test mode:
- Supabase Edge Functions returning **HTTP 401** to Stripe webhooks (missing `verify_jwt = false`)
- Missing Stripe webhook signature verification or JSON-parsed request bodies
- `pk_test_`, `price_test_`, `sk_live_`, or `service_role` keys leaked into client env/bundles
- Client-trusted `?success=true` order fulfillment and client-controlled checkout amounts
- `onAuthStateChange` async deadlocks in `supabase-js`
- SQL migrations missing `ENABLE ROW LEVEL SECURITY`, missing `WITH CHECK`, or unsafe `SECURITY DEFINER` functions
- Missing SPF, DMARC, or DKIM records for Auth and receipt emails

**100% local-first. Zero telemetry. Zero runtime dependencies. Your keys never leave your machine.**

The only optional network lookup is the email DNS check (`--domain`), which queries public DNS-over-HTTPS at Cloudflare for that domain's SPF, DMARC, and DKIM records. Without `--domain`, ChargeReady makes no network calls.

## Quick Start

```bash
npx chargeready check .
```

Check email deliverability DNS records too:

```bash
npx chargeready check . --domain yourdomain.com
```

Run in CI (exits `1` on any `critical` or `high` finding):

```bash
npx chargeready check . --ci --format json
```

## Free (MIT) vs. ChargeReady Pro ($39 one-time)

- **Free (`npx chargeready`, MIT):** 7 local static + DNS pre-live checks, terminal & JSON output, CI exit codes.
- **Pro ([chargeready.chacydigital.com](https://chargeready.chacydigital.com)):** Adds live two-user cross-tenant Supabase RLS & Storage isolation testing, Stripe Test ↔ Live parity & webhook 401/signature probing, idempotency & Auth cutover checks, a self-contained HTML report, a drop-in GitHub Action, and copy-paste fix prompts for Lovable, Bolt, Cursor, Claude Code, and Antigravity.

## License

MIT © 2026 Chacy Digital.  
Support: `support@chacydigital.com`

*ChargeReady is an independent product by Chacy Digital. Not affiliated with or endorsed by Stripe, Supabase, Lovable, Bolt, Cursor, Anthropic, or Google.*

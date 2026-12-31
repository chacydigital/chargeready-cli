# Changelog

All notable changes to ChargeReady will be documented in this file.

## [Unreleased]

## [1.0.1]
- 1.0.1: fixes CR-STRIPE-01 and CR-SUPA-03 false positives on Web-Crypto HMAC and D1 projects
- Manual Stripe signature verification now reports LOW, never OK. Function-scoped analysis waits for 1.1.
- Fixture files keep placeholder tokens; `npm run fixtures` materializes runtime-built keys, including JWTs, in every fixture file.
- Secret scan allowlists the exact `_FAKE_FOR_TESTS_` token, scans `dist-release/`, and scans NUL-containing files as bytes.
- Pro ZIP build uses the esbuild JS API with deterministic UTC timestamps.

## [1.0.0]

### Added
- Initial v1.0.0 specification: 7 Free static & DNS pre-live checks (`CR-ENV-01` through `CR-DNS-01`), zero runtime dependencies, offline test suite with `broken-app` and `fixed-app` fixtures.

### Deviations
- ChargeReady Pro `CR-PRO-RPC-01` is static-only. It inspects the anon OpenAPI schema and never invokes any RPC, because that is safer than probing.
- Tracked fixture `.env.production` files now store placeholder tokens. `npm run fixtures` materializes scan-ready copies with runtime-built keys in gitignored `test/.generated/`, because GitHub push protection blocked live-key-shaped literals.

# Changelog

All notable changes to ChargeReady will be documented in this file.

## [Unreleased]

### Added
- Initial v1.0.0 specification: 7 Free static & DNS pre-live checks (`CR-ENV-01` through `CR-DNS-01`), zero runtime dependencies, offline test suite with `broken-app` and `fixed-app` fixtures.

### Deviations
- ChargeReady Pro `CR-PRO-RPC-01` is static-only. It inspects the anon OpenAPI schema and never invokes any RPC, because that is safer than probing.

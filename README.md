# Bonfyre Tor Control Plane

Tor orchestration control plane for daemon lifecycle, ephemeral onion services, per-client x25519 authorization, circuit renewal, and exit-country constrained fetches.

## Build and test

```bash
cd cmd/BonfyreTor
make
./tests/smoke.sh ./bonfyre-tor
```

Verified standalone on macOS (arm64) as of December 2026. CI wiring in progress.

## Third-party code

- Vendored tor runtime (`vendor/tor-20261209`) remains under its original LGPL-3.0 licensing.
- Project-authored code in this repository is MIT-licensed (see LICENSE).

## Provenance

Maintained as a standalone project and extracted from a larger personal codebase so it can be built, tested, and reused independently.

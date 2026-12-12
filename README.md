# Bonfyre Tor Control Plane

[![ci](https://github.com/Nickgonzales76017/bonfyre-tor-control-plane/actions/workflows/ci.yml/badge.svg)](https://github.com/Nickgonzales76017/bonfyre-tor-control-plane/actions/workflows/ci.yml)

Tor orchestration control plane for daemon lifecycle, ephemeral onion services, per-client x25519 authorization, circuit renewal, and exit-country constrained fetches.

## Build and test

```bash
cd cmd/BonfyreTor
make
./tests/smoke.sh ./bonfyre-tor
```

CI runs on every push (see badge above).

CI runs the full smoke test on a macOS runner, including a real Tor bootstrap over the live network. The vendored `tor` binary is arm64 macOS only; a Linux path needs a source build of Tor.

## Third-party code

- Vendored tor runtime (`vendor/tor-20261209`) remains under Tor's own 3-clause BSD license; the upstream text is included at `vendor/tor-20261209/LICENSE`.
- Project-authored code in this repository is MIT-licensed (see LICENSE).

## Provenance

Maintained as a standalone project and extracted from a larger personal codebase so it can be built, tested, and reused independently.

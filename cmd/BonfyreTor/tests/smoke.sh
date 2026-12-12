#!/bin/sh
# BonfyreTor: spawn a workspace-local Tor daemon, bootstrap a real circuit,
# mint an ephemeral onion service, renew circuits, and shut down. Nothing
# is installed system-wide; the daemon lives and dies inside the test dir.
set -eu
tor=${1:?bonfyre-tor required}
case "$tor" in /*) ;; *) tor="$(pwd)/$tor" ;; esac
root=$(CDPATH= cd -- "$(dirname -- "$0")/../../.." && pwd)
bin="$root/vendor/tor-20261209/prefix/bin/tor"
[ -x "$bin" ] || { echo "tor: SKIP (vendored tor not built)"; exit 0; }
export BONFYRE_TOR_BINARY="$bin"
tmp=$(mktemp -d "${TMPDIR:-/tmp}/bonfyre-tor-test.XXXXXX")
trap 'export BONFYRE_TOR_REGISTRY="$tmp/registry.db"; "$tor" down --dir "$tmp/d" >/dev/null 2>&1 || true; "$tor" unserve --name desk-exec >/dev/null 2>&1 || true; "$tor" unserve --name keyed >/dev/null 2>&1 || true; rm -rf "$tmp"' EXIT INT TERM
fail() { echo "tor: FAIL: $1" >&2; exit 1; }
free_port() { python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])'; }
socks=$(free_port); control=$(free_port)
"$tor" up --dir "$tmp/d" --socks-port "$socks" --control-port "$control" --timeout 240 | grep -q '"up":true' || fail 'daemon did not bootstrap'
"$tor" status --dir "$tmp/d" | grep -q '"circuit":true' || fail 'no circuit'
svc=$("$tor" add-onion --dir "$tmp/d" --port "80,127.0.0.1:9" 2>/dev/null | python3 -c 'import sys,json; print(json.load(sys.stdin)["service_id"])') || fail 'add-onion failed'
[ "${#svc}" = 56 ] || fail "service id shape wrong: $svc"
"$tor" newnym --dir "$tmp/d" | grep -q '"newnym":true' || fail 'newnym failed'
"$tor" del-onion --dir "$tmp/d" --service-id "$svc" | grep -q '"deleted"' || fail 'del-onion failed'
"$tor" down --dir "$tmp/d" | grep -q '"down":true' || fail 'down failed'
"$tor" status --dir "$tmp/d" | grep -q '"up":false' || fail 'still up after down'
export BONFYRE_TOR_REGISTRY="$tmp/registry.db" BONFYRE_TOR_BASEDIR="$tmp/svc"
h1=$("$tor" serve --name desk-exec --target "127.0.0.1:9" 2>/dev/null | tail -1 | python3 -c 'import sys,json; print(json.load(sys.stdin)["hostname"])') || fail 'serve failed'
case "$h1" in *.onion) ;; *) fail "hostname shape wrong: $h1";; esac
[ "${#h1}" = 62 ] || fail 'hostname length wrong'
"$tor" serves | grep -q '"name":"desk-exec"' || fail 'serves hides it'
"$tor" serve-get --name desk-exec | grep -q "$h1" || fail 'serve-get wrong'
ap=$("$tor" auth-issue --service desk-exec --person "user:7" 2>/dev/null | python3 -c 'import sys,json; print(json.load(sys.stdin)["auth_private"])') || fail 'auth-issue failed'
case "$ap" in descriptor:x25519:*) ;; *) fail "auth_private shape wrong";; esac
"$tor" auth-list --service desk-exec | grep -q 'user:7' || fail 'auth-list hides it'
"$tor" auth-remove --service desk-exec --person "user:7" | grep -q '"removed"' || fail 'auth-remove failed'
"$tor" unserve --name desk-exec | grep -q '"unserved"' || fail 'unserve failed'
"$tor" serves | grep -q '"services":\[\]' || fail 'registry not empty'
# Keyed serving is deterministic: same seed, same address, twice.
python3 -c 'import secrets; print(secrets.token_hex(32))' >"$tmp/seed.hex"
k1=$("$tor" serve --name keyed --target "127.0.0.1:9" --key-file "$tmp/seed.hex" 2>/dev/null | tail -1 | python3 -c 'import sys,json; print(json.load(sys.stdin)["hostname"])') || fail 'keyed serve failed'
"$tor" unserve --name keyed >/dev/null || fail 'keyed unserve failed'
k2=$("$tor" serve --name keyed --target "127.0.0.1:9" --key-file "$tmp/seed.hex" 2>/dev/null | tail -1 | python3 -c 'import sys,json; print(json.load(sys.stdin)["hostname"])') || fail 'keyed re-serve failed'
[ "$k1" = "$k2" ] || fail 'keyed hostname unstable'
[ "$k1" != "$h1" ] || fail 'keyed collides with ephemeral'
# Keyed serving is correct: the address must equal the v3 address the
# seed's libsodium Ed25519 key defines (independent oracle).
kwant=$(python3 - "$(cat "$tmp/seed.hex")" <<'EOF'
import base64, ctypes, hashlib, sys
sod = ctypes.CDLL("/opt/homebrew/lib/libsodium.dylib")
pk, sk = ctypes.create_string_buffer(32), ctypes.create_string_buffer(64)
sod.crypto_sign_seed_keypair(pk, sk, bytes.fromhex(sys.argv[1].strip()))
pub = bytes(pk)
chk = hashlib.sha3_256(b".onion checksum" + pub + b"\x03").digest()[:2]
print(base64.b32encode(pub + chk + b"\x03").decode().lower() + ".onion")
EOF
) || fail 'keyed oracle failed'
[ "$k1" = "$kwant" ] || fail "keyed hostname wrong: $k1 vs $kwant"
"$tor" unserve --name keyed >/dev/null || fail 'keyed unserve 2 failed'
echo "tor: PASS (bootstrap, circuit, onion, newnym, serve, auth, keyed, down)"

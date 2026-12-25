#!/usr/bin/env python3
"""The emergency key of emergency recovery is a hybrid age identity, made whole again from two parts (backlog 365,
docs/design/emergency-recovery.md, "Why 256 bits").

With store.py's own functions and the age it finds: age-keygen's own hybrid identity holds 32 bytes; 32 random bytes under
the hybrid prefix are an identity age takes (a public key of the post-quantum kind, the same every time); they are split
into three parts and two of them give them back; a file encrypted for the public key, as a store's list of keys does it,
has an mlkem768x25519 stanza and opens with the identity from the parts; 16 bytes are refused. Prints facts, never a key.

Needs age 1.3 or later (or the control image's). No network. Run from a checkout, best in the control image:

    podman run --rm --network none -v "$PWD":/src:ro,z -w /src --entrypoint python3 -e PYTHONDONTWRITEBYTECODE=1 \\
        -e KIWI_SERVER_HOME=/src ghcr.io/derlocke-ng/kiwi-server-control:2 tests/drills/emergency-key-pq.py

Exit 1 when one of them is not so. Proved first on 25 Dec 2026 in the control image 2.422.0 (age 1.3.2).
"""
import os
import sys
import tempfile

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))), "lib"))
from kiwiserver import parts, store, util     # noqa: E402

failed = []


def check(what, ok):
    print("%s  %s" % ("ok  " if ok else "FAIL", what))
    if not ok:
        failed.append(what)


def raw_of(identity):
    """An age identity's bytes (bech32 back; store.py writes it, nothing in it reads it)."""
    s = identity.lower()
    acc = bits = 0
    out = bytearray()
    for c in s[s.rindex("1") + 1:-6]:
        acc, bits = (acc << 5) | store._BECH32.index(c), bits + 5
        if bits >= 8:
            bits -= 8
            out.append((acc >> bits) & 255)
    return bytes(out)


print("age %s, makes hybrid keys: %s" % (store.age_version(), store.makes_pq()))
made, _public = store.keygen(True)
check("age-keygen's hybrid identity holds 32 bytes", len(raw_of(made)) == 32)
check("those bytes under the hybrid prefix are that identity", store._bech32("age-secret-key-pq-", raw_of(made)).upper() == made)

secret = os.urandom(32)
identity = store._bech32("age-secret-key-pq-", secret).upper()
public = store.public_of(identity)
check("32 random bytes are a hybrid identity (public key of %d characters)" % len(public), store.is_pq(public) and store.is_public(public))
check("the same bytes give the same public key", store.public_of(store._bech32("age-secret-key-pq-", secret).upper()) == public)

three = parts.split(secret)
check("split into 3 parts of 33 words", [len(p.split()) for p in three] == [33] * 3)
again = parts.combine([three[2], three[0]])
check("two parts give the 32 bytes back", again == secret)

with tempfile.TemporaryDirectory(dir=os.environ.get("XDG_RUNTIME_DIR") or "/dev/shm") as d:
    listed = os.path.join(d, "secrets.recipients")
    util.write_text(listed, "# emergency\n%s\n" % public)
    blob = store.encrypt_bytes(listed, b"a network backup stand-in")
    stanzas = [line.split()[1] for line in blob[:400].decode(errors="replace").splitlines() if line.startswith("-> ")]
    check("encrypted for it: stanza %s" % ",".join(stanzas), stanzas == ["mlkem768x25519"])
    path = os.path.join(d, "x.age")
    with open(path, "wb") as f:
        f.write(blob)
    check("it opens with the identity from the parts",
          store.decrypt_file(store._bech32("age-secret-key-pq-", again).upper(), path) == b"a network backup stand-in")

try:
    store.public_of(store._bech32("age-secret-key-pq-", os.urandom(16)).upper())
    check("16 bytes are refused by age", False)
except util.KiwiError:
    check("16 bytes are refused by age", True)

print("FAILED: %d" % len(failed) if failed else "PASS")
sys.exit(1 if failed else 0)

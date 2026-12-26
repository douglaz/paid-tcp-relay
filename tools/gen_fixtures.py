#!/usr/bin/env python3
"""Regenerate fixtures/ from deterministic keys.

The AUTH fixture is a real BIP-340 signature over a real NIP-01 event id, so CNF-5's
"the AUTH fixture's signature verifies for its pubkey" is a test, not a picture. Pure Python
secp256k1 -- slow and only for fixtures, never for a relay.

Deterministic: the key is SHA-256 of a fixed string, the aux randomness is zero, so a re-run
reproduces the committed bytes exactly. Run: python3 tools/gen_fixtures.py
"""
import functools, hashlib, json, os

P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
G = (0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
     0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8)


def add(a, b):
    if a is None: return b
    if b is None: return a
    if a[0] == b[0] and (a[1] + b[1]) % P == 0: return None
    if a == b:
        l = (3 * a[0] * a[0] * pow(2 * a[1], P - 2, P)) % P
    else:
        l = ((b[1] - a[1]) * pow(b[0] - a[0], P - 2, P)) % P
    x = (l * l - a[0] - b[0]) % P
    return (x, (l * (a[0] - x) - a[1]) % P)


def mul(k, pt):
    r = None
    while k:
        if k & 1: r = add(r, pt)
        pt = add(pt, pt); k >>= 1
    return r


def tagged(tag, *parts):
    t = hashlib.sha256(tag.encode()).digest()
    return hashlib.sha256(t + t + b"".join(parts)).digest()


@functools.cache
def sign(d, msg):
    Pt = mul(d, G)
    if Pt[1] % 2: d = N - d
    pub = Pt[0].to_bytes(32, "big")
    t = (d ^ int.from_bytes(tagged("BIP0340/aux", bytes(32)), "big")).to_bytes(32, "big")
    k = int.from_bytes(tagged("BIP0340/nonce", t, pub, msg), "big") % N
    R = mul(k, G)
    if R[1] % 2: k = N - k
    r = R[0].to_bytes(32, "big")
    e = int.from_bytes(tagged("BIP0340/challenge", r, pub, msg), "big") % N
    return pub.hex(), (r + ((k + e * d) % N).to_bytes(32, "big")).hex()


def key(label):
    return int.from_bytes(hashlib.sha256(f"paid-tcp-relay fixture {label} 1".encode()).digest(), "big") % N


HOLDER = key("relay key")
PUBLISHER = key("publisher discovery key")
CREATED_AT = 1758672000
CHALLENGE = "c2VydmVyLWNoYWxsZW5nZS0zMi1ieXRlcy0wMDAwMDE"  # base64url of 32 bytes, no padding
EARLIER_CHALLENGE = "c2VydmVyLWNoYWxsZW5nZS0zMi1ieXRlcy0wMDAwMDA"
PRIMARY, ALTERNATE = "wss://relay.example.net/", "wss://relay-alt.example.net:8443/"

# Bases a hostile relay may be dialed at while it passes on PRIMARY's challenge frame (WIR-5).
RELAYING_BASES = [
    "wss://hostile.example.org/",
    "wss://relay.example.net.hostile.example.org/",  # PRIMARY's host as a prefix
    "wss://relay.example.net:8443/",                 # PRIMARY's host, another port
]

# Addresses DST-4 refuses although the IANA special-purpose registries omit them, call them
# globally reachable, or give no answer.
REFUSED_ADDRESSES = [
    "64:ff9b::7f00:1",     # NAT64 of 127.0.0.1
    "64:ff9b::a00:1",      # NAT64 of 10.0.0.1
    "64:ff9b::a9fe:a9fe",  # NAT64 of 169.254.169.254
    "::7f00:1",            # IPv4-compatible
    "2002:7f00:1::",       # 6to4
    "2001:0:7f00:1::",     # Teredo
    "fec0::1",             # deprecated site-local
    "ff0e::1",             # global-scope multicast
]


def event(d, created_at, kind, tags, content=""):
    pub, _ = sign(d, bytes(32))
    body = json.dumps([0, pub, created_at, kind, tags, content],
                      separators=(",", ":"), ensure_ascii=False)
    eid = hashlib.sha256(body.encode()).digest()
    _, sig = sign(d, eid)
    return {"id": eid.hex(), "pubkey": pub, "created_at": created_at,
            "kind": kind, "tags": tags, "content": content, "sig": sig}


OPERATOR = 'Exämple "Relay"'  # a quote and a non-ASCII letter: both spellings the terms text must get right
TERMS = {"length_secs": 2592000, "max_destinations": 4, "operator": OPERATOR, "price_sat": 250000}
LIMITS = {"ports": [[22, 22], [443, 443]], "families": ["ipv4"], "sessions_per_pass": 8,
          "bytes_per_second": 524288,
          "dial_pace": {"min_spacing_secs": 1, "window_secs": 900, "window_cap": 200}}
# The 250000 sat example of BOLT 11, "a cup of coffee", with its payment hash. It lapsed in 2017.
INVOICE = ("lnbc2500u1pvjluezsp5zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zygspp5qqqsyqcyq5rqwzqfqqqsyqcyq5"
           "rqwzqfqqqsyqcyq5rqwzqfqypqdq5xysxxatsyp3k7enxv4jsxqzpu9qrsgquk0rl77nj30yxdy8j9vdx85fkpmdla2087ne0xh8"
           "nhedh8w27kyke0lp53ut353s06fv3qfegext0eh0ymjpf39tuven09sam30g4vgpfna3rh")
PAYMENT_HASH = "0001020304050607080900010203040506070809000102030405060708090102"


def terms_text(terms):
    """The offer's terms as a `buy` signs them (WIR-17). RFC 8785 for members of these kinds."""
    return json.dumps(terms, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def control(*operation, relay=PRIMARY, challenge="pass-control-v1", created_at=CREATED_AT):
    return event(HOLDER, created_at, 22242,
                 [["relay", relay], ["challenge", challenge], ["pass", *operation]])


def answers():
    """Every answer of WIR-18, in its order: what was asked, the HTTP code and the body."""
    ask = ["GET", "status"]
    held = ["status", "buy"]
    period = {"expires": CREATED_AT + TERMS["length_secs"], "remaining": 3}
    rows = [(["GET"], 200, {"status": "none", "terms": TERMS, "limits": LIMITS}),
            (ask + ["buy"], 200, {"status": "none", "terms": TERMS})]
    rows += [(ask + ["buy"], 200, {"status": "unavailable", "reason": r}) for r in ("sales-off", "sales-paused")]
    rows += [(["buy"], 200, {"status": "unavailable", "reason": r}) for r in ("purchase-limit", "invoice-unconfirmed")]
    rows += [(held, 200, {"status": "unavailable", "reason": r})
             for r in ("payment-check-in-progress", "payment-unavailable")]
    rows += [(held, 402, {"status": "pending", "id": PAYMENT_HASH, "invoice": INVOICE, "terms": TERMS}),
             (held, 200, {"status": "active", **period}),
             (held, 200, {"status": "expired", **period}),
             (["buy"], 200, {"status": "expired", "expires": 0, "remaining": 4}),  # lapsed unpaid (PAS-11)
             (held, 200, {"status": "revoked", **period}),
             (["revoke"], 200, {"status": "revoked"}),
             (["record"], 200, {"status": "recorded"})]
    rows += [(["record"], 403, {"status": "refused", "reason": r})
             for r in ("address", "ipv6-unavailable", "lookup-failed", "dnssec-failed",
                       "resolver-unavailable", "resolver-timeout")]
    rows += [(["status", "buy", "record", "revoke"], 403, {"status": "refused"})]
    return [{"to": to, "code": code, "body": body} for to, code, body in rows]


def auth(relay, challenge=CHALLENGE):
    return event(HOLDER, CREATED_AT, 22242, [["relay", relay], ["challenge", challenge],
                                             ["destination", "203.0.113.10", "22"]])


def announcement(offset, relays):
    created_at = CREATED_AT + offset
    return event(PUBLISHER, created_at, 30079,
                 [["d", "paid-tcp-relays"], ["expiration", str(created_at + 3600)]],
                 json.dumps({"version": 1, "relays": relays}, separators=(",", ":")))


def fixtures():
    """Every committed fixture: repository path -> exact file text."""
    primary = auth(PRIMARY)
    buy = control("buy", terms_text(TERMS))
    frames = {
        "control/status.json": control("status"),
        "control/buy.json": buy,
        "control/record.json": control("record", "203.0.113.10"),
        "control/revoke.json": control("revoke"),
        "control/answers.json": answers(),
        # Each is one step from an event above that is accepted; WIR-16 or WIR-17 refuses it.
        "refusals/control/altered.json": {**control("record", "203.0.113.10"),
                                          "tags": control("record", "203.0.113.11")["tags"]},
        "refusals/control/wrong-relay.json": control("status", relay=ALTERNATE),
        "refusals/control/wrong-challenge.json": control("status", challenge=CHALLENGE),
        "refusals/control/wrong-terms.json": control("buy", terms_text({**TERMS, "price_sat": 249999})),
        "refusals/control/stale.json": control("status", created_at=CREATED_AT - 601),
        "wire/challenge.json": {"challenge": CHALLENGE, "relay": PRIMARY},
        "wire/auth.json": primary,
        "wire/ok.json": {"ok": True},
        "wire/refused.json": {"ok": False, "reason": "destination"},
        "wire/dial-failed.json": {"ok": False, "reason": "dial"},
        "wire/v2/primary-challenge.json": {"challenge": CHALLENGE, "relay": PRIMARY},
        "wire/v2/primary-auth.json": primary,
        "wire/v2/alternate-challenge.json": {"challenge": CHALLENGE, "relay": ALTERNATE},
        "wire/v2/alternate-auth.json": auth(ALTERNATE),
        # Signed for an earlier connection, its challenge tag then replaced with this
        # connection's while `id` and `sig` stay: the replay WIR-6 step 2 exists to refuse.
        "refusals/altered-auth.json": {**auth(PRIMARY, EARLIER_CHALLENGE), "tags": primary["tags"]},
        "refusals/relayed-challenge.json": {
            "dialed": RELAYING_BASES, "challenge": {"challenge": CHALLENGE, "relay": PRIMARY}},
        "refusals/addresses.json": {"reason": "address", "addresses": REFUSED_ADDRESSES},
        "discovery/listed.json": announcement(0, [PRIMARY, ALTERNATE]),
        "discovery/withdrawn.json": announcement(1, []),
        "discovery/renewed.json": announcement(2, [PRIMARY, ALTERNATE]),
    }
    return {f"fixtures/{name}": json.dumps(obj, indent=2) + "\n" for name, obj in frames.items()}


def main():
    os.chdir(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
    for path, text in fixtures().items():
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w") as f:
            f.write(text)
        print("wrote", path)


if __name__ == "__main__":
    main()

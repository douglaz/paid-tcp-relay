#!/usr/bin/env python3
"""Regression tests for the gates, the refusal vectors and the rules those vectors exercise.

Offline. Gate tests run the real script on a scratch copy of this repository.
"""
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from urllib.parse import urlsplit

import gen_fixtures
from check_ids import docs, read
from check_obligations import load

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def fixture(name):
    with open(os.path.join(ROOT, "fixtures", name)) as f:
        return json.load(f)


def origin(url):
    u = urlsplit(url)
    return u.scheme, u.hostname, u.port or 443


class Gates(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.repo = os.path.join(tmp.name, "repo")
        shutil.copytree(ROOT, self.repo, ignore=shutil.ignore_patterns(".git", ".beads", "__pycache__"))

    def gate(self, name):
        return subprocess.run([sys.executable, f"tools/{name}.py"], cwd=self.repo,
                              capture_output=True, text=True)

    def edit(self, path, change):
        path = os.path.join(self.repo, path)
        with open(path) as f:
            text = f.read()
        with open(path, "w") as f:
            f.write(change(text))

    def test_fixture_gate_rejects_an_altered_auth_tag(self):
        self.assertEqual(self.gate("check_fixtures").returncode, 0)
        self.edit("fixtures/wire/auth.json", lambda t: t.replace("203.0.113.10", "203.0.113.11"))
        self.assertEqual(self.gate("check_fixtures").returncode, 1)

    def test_fixture_gate_rejects_a_missing_fixture(self):
        os.remove(os.path.join(self.repo, "fixtures/discovery/withdrawn.json"))
        self.assertEqual(self.gate("check_fixtures").returncode, 1)

    def test_citation_gate_fails_closed_without_a_usable_baseline(self):
        self.edit("00-overview.md", lambda t: t + "\n`OVR-1` says it is fine to restate.\n")
        baseline = os.path.join(self.repo, "tools/citation-baseline.json")
        self.edit("tools/citation-baseline.json", lambda t: "{")
        self.assertNotEqual(self.gate("check_citations").returncode, 0)
        os.remove(baseline)
        self.assertNotEqual(self.gate("check_citations").returncode, 0)
        self.assertFalse(os.path.exists(baseline), "the gate must not write its own baseline")


class Rules(unittest.TestCase):
    def assertRule(self, rid, *phrases):
        text = " ".join(load()[rid][1].split())
        for phrase in phrases:
            self.assertIn(phrase, text)

    def test_signer_matches_bip340_vector_0(self):
        self.assertEqual(gen_fixtures.sign(3, bytes(32))[1],
                         "e907831f80848d1069a5371b402410364bdf1c5f8307b0084c55f1ce2dca8215"
                         "25f66a4a85ea8b71e482a74f382d2ce5ebeee8fdb2172f477df4900d310536c0")

    def test_altered_auth_is_caught_only_by_recomputing_the_id(self):
        self.assertRule("WIR-6", "event id the relay recomputes from the received event's own fields",
                        "`sig` verifies over that recomputed id")
        auth = fixture("refusals/altered-auth.json")
        # Everything a relay that trusts the received id would look at is in order...
        self.assertEqual(gen_fixtures.sign(gen_fixtures.HOLDER, bytes.fromhex(auth["id"])),
                         (auth["pubkey"], auth["sig"]))
        self.assertEqual(auth["tags"], fixture("wire/auth.json")["tags"])
        self.assertIn(["challenge", fixture("wire/challenge.json")["challenge"]], auth["tags"])
        # ...and the id is not this event's.
        body = json.dumps([0] + [auth[k] for k in ("pubkey", "created_at", "kind", "tags", "content")],
                          separators=(",", ":"), ensure_ascii=False)
        self.assertNotEqual(hashlib.sha256(body.encode()).hexdigest(), auth["id"])

    def test_a_relayed_challenge_is_stopped_only_by_comparing_origins(self):
        self.assertRule("WIR-4", "Under `/v1/`, `relay` MUST have the origin that connection was opened under.")
        self.assertRule("WIR-5", "For `/v1/`, before sending AUTH a client MUST require the challenge's `relay` to have "
                        "the origin it dialed", "On mismatch it MUST send no AUTH and terminate.")
        self.assertRule("CNF-3", "`fixtures/refusals/relayed-challenge.json`")
        vector = fixture("refusals/relayed-challenge.json")
        frame = vector["challenge"]
        # A client that signs the frame as received hands over the AUTH the honest relay accepts...
        self.assertEqual(frame, fixture("wire/challenge.json"))
        self.assertEqual(gen_fixtures.auth(frame["relay"], frame["challenge"]), fixture("wire/auth.json"))
        # ...and nothing but the base it dialed tells it so.
        self.assertTrue(vector["dialed"])
        for base in vector["dialed"]:
            self.assertNotEqual(origin(base), origin(frame["relay"]))

    def test_an_auth_naming_another_relay_is_refused_under_v1(self):
        self.assertRule("WIR-6", "the `relay` tag names this relay (under `/v1/`, by an origin it serves)")
        self.assertRule("CNF-3", "`fixtures/wire/v2/alternate-auth.json`")
        accepted, other = (dict(map(lambda t: (t[0], t[1:]), fixture(f)["tags"]))
                           for f in ("wire/auth.json", "wire/v2/alternate-auth.json"))
        self.assertNotEqual(origin(accepted.pop("relay")[0]), origin(other.pop("relay")[0]))
        self.assertEqual(accepted, other)  # only the relay tag gives it away

    def test_ipv6_forms_of_ipv4_addresses_are_refused(self):
        self.assertRule("DST-4", "`64:ff9b::/96`", "any other NAT64 prefix", "`::/96`",
                        "`2002::/16`", "`2001::/32`")
        self.assertRule("DST-6", "The registries only add refusals.", "`fec0::/10`")
        self.assertIn("64:ff9b::a9fe:a9fe", fixture("refusals/addresses.json")["addresses"])

    def test_pacing_is_shared_by_every_port_of_a_host(self):
        self.assertRule("DST-3", "different ports of one host MUST share one spacing and one window")
        self.assertRule("CNF-13", "across many ports of that host")
        self.assertRule("OPR-1", "paced per recorded host")

    def test_no_document_sells_a_quota_the_set_does_not_define(self):
        self.assertRule("PAS-8", "no rule here meters or caps the bytes")
        for path in sum(docs(), []):
            self.assertNotRegex(" ".join(read(path).split()), r"paid quota|\bbilled\b", path)


if __name__ == "__main__":
    unittest.main()

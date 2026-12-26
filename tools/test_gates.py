#!/usr/bin/env python3
"""Regression tests for the gates, the refusal vectors and the rules those vectors exercise.

Offline. Gate tests run the real script on a scratch copy of this repository.
"""
import hashlib
import json
import os
import re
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


def copy_repo(src, dst):
    """The tracked set only: build output is large, and a dangling `result` link stops copytree."""
    shutil.copytree(src, dst, ignore=shutil.ignore_patterns(
        ".git", ".beads", "__pycache__", ".lake", "result*", ".context", ".gstack"))


def bip340_verifies(pub, msg, sig):
    """BIP-340 verification from the BIP's text, sharing no code with the signer it checks."""
    p, n = 2**256 - 2**32 - 977, 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
    g = (0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
         0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8)

    def add(a, b):
        if not a or not b or (a[0] == b[0] and a != b):
            return None if a and b else a or b
        m = 3 * a[0]**2 * pow(2 * a[1], -1, p) if a == b else (b[1] - a[1]) * pow(b[0] - a[0], -1, p)
        x = (m * m - a[0] - b[0]) % p
        return x, (m * (a[0] - x) - a[1]) % p

    def mul(k, point):
        out = None
        for bit in bin(k)[2:]:
            out = add(add(out, out), point if bit == "1" else None)
        return out

    x, r, s = int(pub, 16), int(sig[:64], 16), int(sig[64:], 16)
    y = pow(x**3 + 7, (p + 1) // 4, p)
    if x >= p or r >= p or s >= n or (y * y - x**3 - 7) % p:
        return False
    tag = hashlib.sha256(b"BIP0340/challenge").digest()
    e = int.from_bytes(hashlib.sha256(tag * 2 + bytes.fromhex(sig[:64] + pub) + msg).digest(), "big")
    point = add(mul(s, g), mul(-e % n, (x, y if y % 2 == 0 else p - y)))
    return point is not None and point[1] % 2 == 0 and point[0] == r


def event_id(event):
    body = json.dumps([0] + [event[k] for k in ("pubkey", "created_at", "kind", "tags", "content")],
                      separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(body.encode()).hexdigest()


class Gates(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.repo = os.path.join(tmp.name, "repo")
        copy_repo(ROOT, self.repo)

    def gate(self, name):
        return subprocess.run([sys.executable, f"tools/{name}.py"], cwd=self.repo,
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)

    def assertPasses(self, name):
        run = self.gate(name)
        self.assertEqual(run.returncode, 0, run.stdout)

    def assertRejects(self, name, diagnostic):
        """A crash also exits 1, so the exit status alone proves nothing."""
        run = self.gate(name)
        self.assertIn(diagnostic, run.stdout)
        self.assertEqual(run.returncode, 1, run.stdout)

    def edit(self, path, change):
        path = os.path.join(self.repo, path)
        with open(path) as f:
            text = f.read()
        with open(path, "w") as f:
            f.write(change(text))

    def replace(self, path, old, new):
        def change(text):
            self.assertIn(old, text)
            return text.replace(old, new)
        self.edit(path, change)

    def test_scratch_copy_skips_build_output(self):
        os.symlink("/nonexistent", os.path.join(self.repo, "result-1"))
        os.makedirs(os.path.join(self.repo, "formal/.lake/build"))
        copy = self.repo + "-copy"
        copy_repo(self.repo, copy)
        self.assertFalse(os.path.lexists(os.path.join(copy, "result-1")))
        self.assertFalse(os.path.exists(os.path.join(copy, "formal/.lake")))

    def test_expect_fail_needs_the_diagnostic_and_not_just_a_failure(self):
        def control(script):
            return subprocess.run(["bash", "tools/expect-fail.sh", "FAIL: x", "bash", "-c", script],
                                  cwd=self.repo, capture_output=True).returncode
        self.assertEqual(control("echo 'FAIL: x' >&2; exit 1"), 0)
        self.assertEqual(control("echo Traceback; exit 1"), 1)
        self.assertEqual(control("echo 'FAIL: x'"), 1)

    def test_fixture_gate_rejects_an_altered_auth_tag(self):
        self.assertPasses("check_fixtures")
        self.replace("fixtures/wire/auth.json", "203.0.113.10", "203.0.113.11")
        self.assertRejects("check_fixtures", "FAIL fixtures/wire/auth.json: differs from")

    def test_fixture_gate_rejects_a_missing_fixture(self):
        os.remove(os.path.join(self.repo, "fixtures/discovery/withdrawn.json"))
        self.assertRejects("check_fixtures", "FAIL fixtures/discovery/withdrawn.json: missing")

    def test_fixture_gate_rejects_a_file_nothing_generates(self):
        for name in ("wire/extra.json", "wire/notes.txt"):
            path = os.path.join(self.repo, "fixtures", name)
            with open(path, "w") as f:
                f.write("{}\n")
            self.assertRejects("check_fixtures", f"FAIL fixtures/{name}: not produced by")
            os.remove(path)

    def test_citation_gate_fails_closed_without_a_usable_baseline(self):
        self.edit("00-overview.md", lambda t: t + "\n`OVR-1` says it is fine to restate.\n")
        baseline = os.path.join(self.repo, "tools/citation-baseline.json")
        self.edit("tools/citation-baseline.json", lambda t: "{")
        self.assertRejects("check_citations", "FAIL: unusable baseline citation-baseline.json")
        os.remove(baseline)
        self.assertRejects("check_citations", "FAIL: unusable baseline citation-baseline.json")
        self.assertFalse(os.path.exists(baseline), "the gate must not write its own baseline")

    def test_citation_gate_searches_an_adr_only_when_the_sentence_names_it(self):
        quote = "the port restriction made it **smaller**"  # ADR-0003's words, not OVR-1's
        self.edit("00-overview.md", lambda t: t + f'\n`OVR-1` says, as `ADR-0003` does, "{quote}".\n')
        self.assertPasses("check_citations")
        self.edit("00-overview.md", lambda t: t + f'\n`OVR-1` says "{quote}".\n')
        self.assertRejects("check_citations", "attributes to OVR-1 a phrase OVR-1 does not contain")

    def test_citation_gate_ignores_an_adr_named_only_inside_a_quote(self):
        own = "reachable on **any port**, never on one port alone (`ADR-0003`)"  # DST-2's words
        other = "the port restriction made it **smaller**"  # ADR-0003's
        self.edit("00-overview.md", lambda t: t + f'\n`DST-2` says "{own}".\n')
        self.assertPasses("check_citations")
        self.edit("00-overview.md", lambda t: t + f'\n`DST-2` says "{own}" and "{other}".\n')
        self.assertRejects("check_citations", '"the port restriction made it smaller"')

    def test_citation_gate_checks_a_quote_containing_a_historical_word(self):
        self.edit("00-overview.md", lambda t: t + '\n`OVR-1` says "a retired pass is still good".\n')
        self.assertRejects("check_citations", '"a retired pass is still good"')

    def test_identifier_gate_rejects_losing_the_highest_requirement(self):
        self.assertPasses("check_ids")
        self.edit("05-conformance-checklist.md", lambda t: t.partition("- [ ] **CNF-23**")[0])
        self.assertRejects("check_ids", "NUMBER GAPS: {'CNF': [23]}")

    def test_identifier_gate_makes_a_new_requirement_raise_the_high_water_mark(self):
        self.edit("05-conformance-checklist.md", lambda t: t + "\n- [ ] **CNF-24** New. (`OVR-1`)\n")
        self.assertRejects("check_ids", "ABOVE HIGH_WATER: {'CNF': 24}")

    def test_identifier_gate_rejects_a_withdrawn_id_still_defined(self):
        self.replace("README.md", "| Identifier | Was | Why it went |\n|---|---|---|\n",
                     "| Identifier | Was | Why it went |\n|---|---|---|\n| `OVR-1` | a | b |\n")
        self.assertRejects("check_ids", "DEFINED AND WITHDRAWN: ['OVR-1']")

    def test_identifier_gate_rejects_conflict_markers_in_the_bundle(self):
        self.edit("bundle/timing.toml", lambda t: t + "<<<<<<< ours\n")
        self.assertRejects("check_ids", "CONFLICT MARKERS: ['bundle/timing.toml']")

    def test_coverage_gate_rejects_trading_one_uncovered_requirement_for_another(self):
        item = "- [ ] **CNF-1** The implementation"
        self.replace("05-conformance-checklist.md", item, "- [ ] **CNF-1** (`WIR-11`) The implementation")
        self.edit("00-overview.md", lambda t: t + "\n**OVR-7** Cited by nothing.\n")
        self.assertRejects("check_coverage", "FAIL: newly uncovered: OVR-7")

    def test_coverage_gate_makes_new_coverage_shrink_the_baseline(self):
        self.assertPasses("check_coverage")
        self.replace("05-conformance-checklist.md", "- [ ] **CNF-1** ", "- [ ] **CNF-1** (`WIR-11`) ")
        self.assertRejects("check_coverage", "FAIL: no longer uncovered, drop from the baseline: WIR-11")
        self.replace("tools/coverage-baseline.json", '"DST-8",\n    "WIR-11"', '"DST-8"')
        self.assertPasses("check_coverage")

    def test_timing_gate_rejects_a_figure_no_document_cites_and_a_citation_with_no_figure(self):
        self.assertPasses("check_timing")
        self.replace("bundle/timing.toml", "\nwindow_cap = 200", "\nwindow_limit = 200")
        self.assertRejects("check_timing", "FAIL relay.window_cap is cited but")
        self.assertRejects("check_timing", "FAIL relay.window_limit is defined but no root document cites it")

    def test_timing_gate_rejects_a_figure_that_is_not_positive(self):
        for old, new in (("window_cap = 200", "window_cap = 0"), ('"15m"', '"0m"'), ('"30s"', '"soon"')):
            with self.subTest(new):
                self.replace("bundle/timing.toml", old, new)
                self.assertRejects("check_timing", "is not a positive integer or duration")
                self.replace("bundle/timing.toml", new, old)

    def test_timing_gate_rejects_a_figure_of_the_wrong_kind(self):
        for name, old, new, kind in (("window_cap", "200", '"200s"', "an integer count"),
                                     ("window", '"15m"', "900", "a duration string"),
                                     ("auth_timeout", '"30s"', "30", "a duration string")):
            with self.subTest(name):
                self.replace("bundle/timing.toml", f"\n{name} = {old}", f"\n{name} = {new}")
                shown = new.replace('"', "'")
                self.assertRejects("check_timing", f"FAIL relay.{name} = {shown} is not {kind}")
                self.replace("bundle/timing.toml", f"\n{name} = {new}", f"\n{name} = {old}")

    def test_timing_gate_reads_only_the_one_live_lean_definition(self):
        path = "formal/RelayFormal/Pacing.lean"
        good = ("def specParams : Params where\n  spacing := 1\n  window := 900\n  cap := 200\n"
                "  spacing_le := by decide")
        commented = "-- " + good.replace("\n", "\n-- ")
        drifted = "def specParams : Params := ⟨1, 900, 201, by decide⟩"
        for stale in (commented, f"/- old /- nested -/ {good} -/", f'def note := "/-"\n{commented}',
                      f'def note := "{good}"'):
            with self.subTest(stale):
                self.replace(path, good, f"{stale}\n{drifted}")
                self.assertRejects("check_timing", f"FAIL {path} copies min_spacing, window, window_cap as []")
                self.replace(path, f"{stale}\n{drifted}", f"{stale}\n{good}")
                self.assertPasses("check_timing")
                self.replace(path, f"{stale}\n{good}", good)
        self.replace(path, good, f"{good}\n{good}")
        self.assertRejects("check_timing", f"FAIL {path} copies")

    def test_timing_gate_rejects_a_lean_copy_that_drifts(self):
        for path, old, new in (("Pacing", "cap := 200", "cap := 201"),
                               ("Pacing", "cap := 200", "cap := 200 + 1"),
                               ("Session", "dialTimeout := 15", "dialTimeout := 15 * 100"),
                               ("Session", "dialTimeout := 15", "dialTimeout := 16")):
            with self.subTest(path):
                path = f"formal/RelayFormal/{path}.lean"
                self.replace(path, old, new)
                self.assertRejects("check_timing", f"FAIL {path} copies")
                self.replace(path, new, old)

    def test_obligation_gate_reads_past_a_dot_inside_a_name(self):
        self.edit("00-overview.md", lambda t: t + "\n**OVR-7** `OPR-1` MUST apply `relay.no_such_cap`.\n")
        self.assertRejects("check_obligations", "mentions none of: no_such_cap")

    def test_obligation_gate_wants_the_whole_name_in_the_target(self):
        duty = "\n**OVR-7** `OVR-8` MUST apply `relay.window_cap`.\n\n**OVR-8** Apply `%s`.\n"
        for name in ("global_window_cap", "relay.window_cap_max"):
            with self.subTest(name):
                self.edit("00-overview.md", lambda t: t + duty % name)
                self.assertRejects("check_obligations", "mentions none of: window_cap")
                self.replace("00-overview.md", duty % name, "")
        self.edit("00-overview.md", lambda t: t + duty % "relay.window_cap")
        self.assertPasses("check_obligations")

    def test_obligation_gate_tracks_four_letter_names(self):
        self.edit("00-overview.md", lambda t: t + "\n**OVR-7** `OPR-8` MUST check the `dial`.\n")
        self.assertRejects("check_obligations", "mentions none of: dial")


class Workflow(unittest.TestCase):
    def setUp(self):
        text = read(os.path.join(ROOT, ".github/workflows/gates.yml"))
        self.top, _, jobs = text.partition("\njobs:\n")
        parts = re.split(r"(?m)^  (\w+):\n", jobs)
        self.jobs = dict(zip(parts[1::2], parts[2::2]))

    def test_every_job_is_bounded_and_shares_the_same_pinned_actions(self):
        self.assertEqual(set(self.jobs), {"gates", "formal"})
        pins = [re.findall(r"uses: (\S+)", job) for job in self.jobs.values()]
        self.assertEqual(pins[0], pins[1])
        for pin in pins[0]:
            self.assertRegex(pin, r"@[0-9a-f]{40}$")
        self.assertIn("\n    timeout-minutes: 15\n", self.jobs["gates"])
        self.assertIn("\n    timeout-minutes: 45\n", self.jobs["formal"])

    def test_only_superseded_pull_request_runs_are_cancelled(self):
        self.assertIn("group: gates-${{ github.event_name == 'pull_request' && github.ref || github.run_id }}\n"
                      "  cancel-in-progress: true", self.top)

    def test_the_formal_job_builds_replays_and_refuses_sorry(self):
        self.assertIn("lake build && lake env leanchecker RelayFormal", self.jobs["formal"])
        # In the root module, which an audit compiled inside the library cannot see.
        self.assertIn("theorem ci_false : False := sorry\\n' >> RelayFormal.lean", self.jobs["formal"])
        self.assertIn('expect-fail.sh "ci_false depends on the axiom sorryAx" lake build', self.jobs["formal"])

    def test_every_gate_has_a_control_that_names_its_diagnostic(self):
        gates = set(re.findall(r"python3 tools/(check_\w+)\.py", read(os.path.join(ROOT, "tools/check-all.sh"))))
        controls = re.findall(r'expect-fail\.sh "[^"]+" \\\n\s+python3 tools/(check_\w+)\.py', self.jobs["gates"])
        self.assertEqual(sorted(gates), sorted(controls))


class Rules(unittest.TestCase):
    def assertRule(self, rid, *phrases):
        text = " ".join(load()[rid][1].split())
        for phrase in phrases:
            self.assertIn(phrase, text)

    def test_signer_matches_bip340_vector_0(self):
        self.assertEqual(gen_fixtures.sign(3, bytes(32))[1],
                         "e907831f80848d1069a5371b402410364bdf1c5f8307b0084c55f1ce2dca8215"
                         "25f66a4a85ea8b71e482a74f382d2ce5ebeee8fdb2172f477df4900d310536c0")

    def test_committed_signatures_verify_independently_of_the_signer(self):
        self.assertTrue(bip340_verifies(  # BIP-340 vector 0
            "f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9", bytes(32),
            "e907831f80848d1069a5371b402410364bdf1c5f8307b0084c55f1ce2dca8215"
            "25f66a4a85ea8b71e482a74f382d2ce5ebeee8fdb2172f477df4900d310536c0"))
        # Named here, not found by their `sig`: a generator that stopped signing one would hide it.
        signed = {name: fixture(name) for name in (
            "wire/auth.json", "wire/v2/primary-auth.json", "wire/v2/alternate-auth.json",
            "discovery/listed.json", "discovery/renewed.json", "discovery/withdrawn.json",
            "control/status.json", "control/buy.json", "control/record.json", "control/revoke.json",
            "refusals/control/wrong-relay.json", "refusals/control/wrong-challenge.json",
            "refusals/control/wrong-terms.json", "refusals/control/stale.json",
            "refusals/control/altered.json", "refusals/altered-auth.json")}
        names = [path.removeprefix("fixtures/") for path in gen_fixtures.fixtures()]
        self.assertEqual({name for name in names if "sig" in fixture(name)}, signed.keys())
        for name, event in signed.items():
            with self.subTest(name):
                self.assertTrue(bip340_verifies(event["pubkey"], bytes.fromhex(event["id"]), event["sig"]))
                self.assertFalse(bip340_verifies(event["pubkey"], bytes(32), event["sig"]))
                self.assertEqual(event_id(event) == event["id"], "altered" not in name)

    def test_control_vectors_follow_the_wire_rules(self):
        skew = 600  # relay.auth_skew, in seconds
        self.assertRegex(read(os.path.join(ROOT, "bundle/timing.toml")), r'(?m)^auth_skew = "10m"')
        answers = fixture("control/answers.json")
        terms = answers[0]["body"]["terms"]
        # WIR-17's terms text, spelled out by hand so that no serializer is trusted to be right.
        text = ('{"length_secs":2592000,"max_destinations":4,'
                '"operator":"Exämple \\"Relay\\"","price_sat":250000}')
        self.assertEqual(json.loads(text), terms)
        base, challenge = fixture("wire/challenge.json")["relay"], fixture("wire/challenge.json")["challenge"]
        self.assertNotEqual(len(challenge), len("pass-control-v1"))

        def faults(event):
            relay, chal, (_, op, *rest) = event["tags"]
            return [name for name, bad in (
                ("altered", event_id(event) != event["id"]), ("wrong-relay", relay != ["relay", base]),
                ("wrong-challenge", chal != ["challenge", "pass-control-v1"]),
                ("wrong-terms", op == "buy" and rest != [text]),
                ("stale", abs(event["created_at"] - gen_fixtures.CREATED_AT) > skew)) if bad]
        for op in ("status", "buy", "record", "revoke"):
            event = fixture(f"control/{op}.json")
            self.assertEqual((event["tags"][2][1], faults(event)), (op, []))
        for name in ("altered", "wrong-relay", "wrong-challenge", "wrong-terms", "stale"):
            self.assertEqual(faults(fixture(f"refusals/control/{name}.json")), [name])

    def test_answer_examples_and_the_rule_name_the_same_statuses_and_reasons(self):
        rule = load()["WIR-18"][1]
        rows = re.findall(r"^\| ([^|]+) \| (\d+) \| `(\w+)` \|", rule, re.M)
        listed = {(to, code, status) for tos, code, status in rows
                  for to in re.findall(r"`(\w+)`", tos.replace("any `POST`", "`status` `buy` `record` `revoke`"))}
        bodies = fixture("control/answers.json")
        self.assertEqual({(to, str(a["code"]), a["body"]["status"]) for a in bodies for to in a["to"]}, listed)
        self.assertEqual({a["body"]["reason"] for a in bodies if "reason" in a["body"]},
                         set(re.findall(r"^- `([a-z0-9-]+)`:", rule, re.M)))

    def test_the_pending_answer_matches_the_signed_terms_and_its_invoice(self):
        """WIR-18's three comparisons, reading the invoice itself. It is a historical one, long expired."""
        body = next(a["body"] for a in fixture("control/answers.json") if a["body"]["status"] == "pending")
        self.assertEqual(body["terms"], json.loads(fixture("control/buy.json")["tags"][2][2]))
        prefix, data = body["invoice"].rsplit("1", 1)
        words = ["qpzry9x8gf2tvdw0s3jn54khce6mua7l".index(c) for c in data]
        polymod = 1
        for v in [ord(c) >> 5 for c in prefix] + [0] + [ord(c) & 31 for c in prefix] + words:
            top, polymod = polymod >> 25, (polymod & 0x1ffffff) << 5 ^ v
            for i, g in enumerate((0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3)):
                polymod ^= g if top >> i & 1 else 0
        self.assertEqual(polymod, 1)
        micro_btc = re.fullmatch(r"lnbc(\d+)u", prefix)[1]
        self.assertEqual(int(micro_btc) * 100, body["terms"]["price_sat"])
        fields, at = {}, 7  # past the timestamp; the last 110 words are the signature and checksum
        while at < len(words) - 110:
            size = words[at + 1] * 32 + words[at + 2]
            fields[words[at]] = words[at + 3:at + 3 + size]
            at += 3 + size
        bits = "".join(f"{w:05b}" for w in fields[1])[:256]
        self.assertEqual(f"{int(bits, 2):064x}", body["id"])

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
        self.assertNotEqual(event_id(auth), auth["id"])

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
                        "the NAT64 prefixes its network translates are part of that inventory",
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

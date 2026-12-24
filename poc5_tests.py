"""Public-board and process tests. Run python3 poc5_tests.py [--rounds 10 --seed 42]."""
import argparse
from collections import Counter
from contextlib import redirect_stdout
from copy import deepcopy
from hashlib import sha512
import json
import os
import random
import unittest

import poc4
import poc5

DEFAULT_NAMES = ("Alice", "Bob", "Charlie")


def capture(scenario, slots=4, names=DEFAULT_NAMES):
    messages = []
    reports = poc5.run(scenario, slots, log=poc5.quiet,
                       publish=lambda text: messages.append(json.loads(text)), roster=names)
    return messages, reports


def select(messages, kind):
    return [m for m in messages if m["type"] == kind]


# Compute expected digests from raw public JSON without calling lab.session,
# Component.encode, Round.snapshot or the protocol's serialization helpers.
def digest(*parts):
    framed = b"".join(len(p).to_bytes(8, "big") + p for p in parts)
    return sha512(b"FusionLab-v1" + framed).digest()


def component_id(c):
    return digest(b"component", c["kind"].encode(), c["reference"].encode(),
                  c["value"].encode(), bytes.fromhex(c["component_key"]),
                  bytes.fromhex(c["spend_key"]))


def transcript(messages, active, include_items=True):
    groups = []
    regs = {m["sender"]: m["body"] for m in select(messages, "register")}
    for name in sorted(active):
        body = regs[name]
        rows = [bytes.fromhex(row["C"] + row["A"] + row["image"]) for row in body["rows"]]
        groups.append(digest(b"group", name.encode(),
                             int(body["blind_sum"]).to_bytes(32, "little"), *rows))
    ids = sorted({component_id(m["body"]["component"]) for m in select(messages, "admit")})
    return digest(b"round", bytes.fromhex(messages[0]["round_id"]), *groups,
                  *(ids if include_items else [])).hex()


def replay(messages):
    board = poc4.PublicBoard()
    for message in messages:
        board.post(json.dumps(message, sort_keys=True, separators=(",", ":")))
    r = poc4.Round(bytes.fromhex(messages[0]["round_id"]), DEFAULT_NAMES, 4, board)
    # Silence the local teaching prints, not exceptions.
    with open(os.devnull, "w") as sink, redirect_stdout(sink):
        return r.snapshot().snapshot()


class BoardTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.messages, cls.reports = capture("normal")

    def test_public_reconstruction(self):
        self.assertEqual(Counter(m["type"] for m in self.messages),
                         dict(register=3, freeze=3, admit=12, validate=3, sign=6, final=1))
        expected = transcript(self.messages, DEFAULT_NAMES)
        root = transcript(self.messages, DEFAULT_NAMES, False)
        for m in self.messages:
            self.assertEqual(m["sender"] is None, m["type"] in ("admit", "sign", "final"))
            if m["type"] == "freeze":
                self.assertEqual(m["body"]["root"], root)
            if m["type"] in ("validate", "sign", "final"):
                self.assertEqual(m["body"]["tx"], expected)
        for report in self.reports.values():
            self.assertEqual(report, dict(status="final", signatures=6, tx=expected))

    def test_balance_and_signature_order(self):
        items = [m["body"]["component"] for m in select(self.messages, "admit")]
        self.assertEqual(sum(int(c["value"]) for c in items), 0)
        signatures = {m["body"]["input_id"]: m["body"]["signature"]
                      for m in select(self.messages, "sign")}
        ids = sorted(component_id(c).hex() for c in items if c["kind"] == "input")
        self.assertEqual(sorted(signatures), ids)
        expected = [dict(input_id=i, signature=signatures[i]) for i in ids]
        self.assertEqual(select(self.messages, "final")[0]["body"]["inputs"], expected)

    def test_reordered_batches(self):
        shuffled = []
        for kind in ("register", "freeze", "admit"):
            shuffled.extend(reversed(select(self.messages, kind)))
        self.assertEqual(replay(shuffled), replay(self.messages))
        self.assertEqual(transcript(shuffled, DEFAULT_NAMES), self.reports["Bob"]["tx"])

    def test_repeated_admission_counts_once(self):
        repeated = self.messages + select(self.messages, "admit")[:1]
        self.assertEqual(len(replay(repeated)), 12)

    def test_missing_registration_stops(self):
        incomplete = [m for m in self.messages
                      if (m["type"], m["sender"]) != ("register", "Charlie")]
        with self.assertRaisesRegex(ValueError, "missing registration"):
            replay(incomplete)

    def test_inconsistent_freeze_stops(self):
        other = deepcopy(self.messages)
        select(other, "freeze")[0]["body"]["root"] = "00" * 64
        with self.assertRaisesRegex(ValueError, "registration disagreement"):
            replay(other)

    def test_missing_freeze_cannot_advance_directly(self):
        missing = select(self.messages, "freeze")[0]
        with self.assertRaisesRegex(ValueError, "registration disagreement"):
            replay([m for m in self.messages if m is not missing])


class ProcessTests(unittest.TestCase):
    def test_bart_and_lisa_same_registration(self):
        messages, reports = capture("simpsons")
        self.assertEqual(len(messages), 3)
        self.assertEqual(messages[1], dict(test="bart", proofs=[]))
        self.assertEqual(len(messages[2]["proofs"][0]), 3)
        commitment = messages[0]["registration"]["rows"][0]["C"]
        for name in DEFAULT_NAMES:
            self.assertEqual(reports[name]["commitment"], commitment)
            self.assertEqual(reports[name]["results"], dict(
                bart=dict(valid=False, branches=0), lisa=dict(valid=True, branches=3)))

    def test_dropout_revision_reuses_retained_rows(self):
        messages, reports = capture("dropout")
        self.assertEqual(len(select(messages, "register")), 3)
        self.assertEqual(reports["Charlie"]["status"], "dropped")
        acks = select(messages, "freeze")
        self.assertEqual([m["body"]["freeze_revision"] for m in acks], [0, 0, 1, 1])
        for m in acks:
            names = DEFAULT_NAMES if m["body"]["freeze_revision"] == 0 else DEFAULT_NAMES[:2]
            self.assertEqual(m["body"]["root"], transcript(messages, names, False))
        self.assertEqual(len(select(messages, "admit")), 8)
        self.assertEqual(reports["Alice"]["tx"], transcript(messages, DEFAULT_NAMES[:2]))

    def test_minimum_two(self):
        messages, reports = capture("dropout", names=DEFAULT_NAMES[:2])
        self.assertEqual(reports["Alice"]["status"], "aborted")
        self.assertEqual(Counter(m["type"] for m in messages), dict(register=2, freeze=1))

    def check_blame(self, scenario):
        messages, reports = capture(scenario)
        self.assertFalse(select(messages, "final"))
        self.assertEqual(len(select(messages, "sign")), 5 if scenario == "missing" else 0)
        tx = transcript(messages, DEFAULT_NAMES)
        signed = {m["body"]["input_id"] for m in select(messages, "sign")}
        components = [m["body"]["component"] for m in select(messages, "admit")]
        eligible = sorted(component_id(c).hex() for c in components if scenario == "omitted"
                          or c["kind"] != "input" or component_id(c).hex() in signed)
        self.assertEqual(len(eligible), 11)
        self.assertEqual(len(select(messages, "blame")), 3)
        for m in select(messages, "blame"):
            self.assertEqual(m["body"]["eligible"], eligible)
            self.assertEqual(m["body"]["tx"], tx)
        for name in DEFAULT_NAMES:
            self.assertEqual(reports[name], dict(status="blame", eligible=11, tx=tx,
                             checks=dict(Alice=True, Bob=True, Charlie=False)))

    def test_missing_signature_keeps_original_transcript(self):
        self.check_blame("missing")

    def test_missing_component_skips_signing(self):
        self.check_blame("omitted")


def extra_case(scenario, names, slots):
    def check():
        messages, reports = capture(scenario, slots, names)
        case = unittest.TestCase()
        active = names[:-1] if scenario == "dropout" else names
        if len(active) < 2:
            case.assertEqual(reports[active[0]]["status"], "aborted")
            case.assertFalse(select(messages, "admit"))
            return
        expected = transcript(messages, active)
        failure = scenario in ("missing", "omitted")
        for name in active:
            report = reports[name]
            case.assertEqual(report["tx"], expected)
            case.assertEqual(report["status"], "blame" if failure else "final")
            if failure:
                case.assertEqual(report["eligible"], slots * len(active) - 1)
                case.assertEqual(report["checks"], {n: n != names[-1] for n in active})
        case.assertEqual(len(select(messages, "final")), int(not failure))
    return unittest.FunctionTestCase(check, description=f"{scenario}, roster {names}, slots {slots}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rounds", type=int, default=0, help="extra randomized process rounds")
    parser.add_argument("--seed", type=int, default=42, help="scenario selection only")
    args = parser.parse_args()
    if args.rounds < 0:
        parser.error("rounds must be nonnegative")
    suite = unittest.defaultTestLoader.loadTestsFromModule(__import__("__main__"))
    rng = random.Random(args.seed)
    for _ in range(args.rounds):
        roster = list(("Alice", "Bob", "Charlie", "Dana")[:rng.randint(2, 4)])
        rng.shuffle(roster)
        mode = rng.choice(("normal", "missing", "omitted", "dropout"))
        suite.addTest(extra_case(mode, tuple(roster), rng.randint(4, 6)))
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    raise SystemExit(0 if result.wasSuccessful() else 1)

"""Trace anonymous admission, input signing and participant accountability.

Run python3 poc3.py or python3 poc3.py --scenario missing. Use --test for tests.
Synthetic Ed25519 signatures only. No BCH sighash, UTXO validation or network.
The simulator has all wallets. Public diagnostics never print their input maps.
"""
import argparse
from dataclasses import dataclass, replace
import unittest

import cashfusion_poc2 as lab


def short(data):
    """Abbreviate identifiers for display only."""
    return data.hex()[:12]


@dataclass(frozen=True)
class UnsignedRound:
    round_id: bytes
    items: tuple[lab.Component, ...]
    transcript: bytes

    @classmethod
    def freeze(cls, pool, slots, registrations):
        items = pool.snapshot()
        if pool.root != lab.session(pool.rid, (), registrations):
            raise ValueError("Registration changed after admission")
        if not lab.check_public(slots, items, registrations):
            raise ValueError("Incomplete or inconsistent component set")
        if sum(item.value for item in items) != 0:
            raise ValueError("Amounts do not balance")
        if not any(item.kind == "input" for item in items):
            raise ValueError("No inputs to sign")
        return cls(pool.rid, items, lab.session(pool.rid, items, registrations))

    def inputs(self):
        for position, item in enumerate(self.items):
            if item.kind == "input":
                yield position, item

    def signing_message(self, position):
        # Position in the frozen component list, including outputs and blanks.
        item = self.items[position]
        if item.kind != "input":
            raise ValueError("Only inputs can be signed")
        return lab.digest(b"poc3/input", self.transcript, lab.enc(position), item.encode())


@dataclass(frozen=True)
class SignedInput:
    original: lab.Component
    signature: bytes


def sign_wallet(unsigned, wallet):
    """Local wallet operation. Only detached signatures leave the wallet."""
    keys = {s.item: s.spend_secret for s in wallet if s.item.kind == "input"}
    return {
        item.encode(): lab.sign(keys[item], unsigned.signing_message(position))
        for position, item in unsigned.inputs() if item in keys
    }


def collect_signatures(unsigned, wallets):
    packets = {}
    for wallet in wallets.values():
        for identifier, signature in sign_wallet(unsigned, wallet).items():
            if identifier in packets:
                raise ValueError("Duplicate signature submission")
            packets[identifier] = signature
    return packets


def verify_signatures(unsigned, packets, log):
    """Rebuild each message locally. Never accept a replacement input or key."""
    expected = {item.encode() for _, item in unsigned.inputs()}
    if set(packets) - expected:
        raise ValueError("Signature for an unknown input")

    verified = []
    for position, item in unsigned.inputs():
        identifier = item.encode()
        message = unsigned.signing_message(position)
        if identifier not in packets:
            status = "MISSING"
        elif lab.signed(item.spend, message, packets[identifier]):
            status = "valid"
            verified.append(SignedInput(item, packets[identifier]))
        else:
            status = "INVALID"
        log(f"  position {position:2}  input {short(identifier)}  "
            f"message {short(message)}  {status}")
    return tuple(verified)


def check_participants(unsigned, registrations, wallets, phase, eligible, log):
    """Simulate local proof creation and independent public verification."""
    if lab.session(unsigned.round_id, unsigned.items, registrations) != unsigned.transcript:
        raise ValueError("Round changed after freeze")
    ring = lab.Ring(unsigned.round_id, unsigned.transcript, phase, eligible)
    results = {}
    for name, (rows, _) in registrations.items():
        wallet = wallets.get(name)
        proofs = () if wallet is None else ring.bundle(name, rows, wallet)
        passed = ring.verify_bundle(name, rows, proofs)
        results[name] = passed
        status = "all slots verified" if passed else "missing or invalid bundle"
        log(f"  {name}  {len(proofs)}/{len(rows)} proofs  {status}")
    return results


def run(slots, scenario, log=print):
    rid, wallets, registrations = lab.register(slots)
    pool = lab.Admission(rid, slots, registrations)
    log(f"1. Registration  {len(registrations)} participants x {slots} slots")
    log(f"  registration digest {short(pool.root)}")
    packets = [pool.submit(secret) for wallet in wallets.values() for secret in wallet]
    lab.rng.shuffle(packets)
    if scenario == "omitted":
        packets.pop()
    for packet in packets:
        status = pool.receive(*packet)
        if status != "accepted":
            raise ValueError(status)
    log(f"2. Admission  {len(pool.accepted)}/{len(pool.rows)} accepted")
    if len(pool.accepted) != len(pool.rows):
        log("STOP  incomplete admission. No signatures requested.")
        return False

    unsigned = UnsignedRound.freeze(pool, slots, registrations)
    inputs = list(unsigned.inputs())
    log(f"3. Frozen transcript {short(unsigned.transcript)}  {len(inputs)} inputs")
    for position, item in inputs:
        log(f"  position {position:2}  input {short(item.encode())}  "
            f"public key {short(item.spend)}")
    log("4. Verify all registered participants before signing")
    validation = check_participants(unsigned, registrations, wallets,
                                    b"validation", unsigned.items, log)
    if not all(validation.values()):
        log("STOP  participant verification incomplete.")
        return False

    signatures = collect_signatures(unsigned, wallets)
    first, second = (item.encode() for _, item in inputs[:2])
    if scenario == "missing":
        del signatures[first]
    elif scenario == "swapped":
        signatures[first], signatures[second] = signatures[second], signatures[first]
    elif scenario == "changed":
        # Model one wallet signing a different proposed transaction.
        changed = list(unsigned.items)
        index = next(i for i, item in enumerate(changed) if item.kind == "output")
        new_digits = "8" * 80 if changed[index].digits == "9" * 80 else "9" * 80
        changed[index] = replace(changed[index], digits=new_digits)
        other = UnsignedRound(rid, tuple(changed), lab.session(rid, changed, registrations))
        _, target = inputs[0]
        owner = next(wallet for wallet in wallets.values()
                     if any(secret.item == target for secret in wallet))
        signatures[first] = sign_wallet(other, owner)[first]
        log(f"  Simulated conflicting transcript {short(other.transcript)}")

    log(f"5. Verify detached signatures against {short(unsigned.transcript)}")
    signed = verify_signatures(unsigned, signatures, log)
    log(f"  {len(signed)}/{len(inputs)} inputs verified")
    if len(signed) == len(inputs):
        log("PASS  every original input has a valid signature for this round.")
        return True

    # Keep the original transcript. Only the proof candidate set shrinks.
    valid_inputs = {entry.original for entry in signed}
    eligible = tuple(item for item in unsigned.items
                     if item.kind != "input" or item in valid_inputs)
    log(f"6. Accountability  {len(eligible)}/{len(unsigned.items)} eligible components")
    check_participants(unsigned, registrations, wallets, b"blame", eligible, log)
    log("STOP  incomplete signing. A failed bundle alone does not establish intent.")
    return False


class Tests(unittest.TestCase):
    def test_scenarios(self):
        for scenario in SCENARIOS:
            with self.subTest(scenario=scenario):
                trace = []
                self.assertEqual(run(4, scenario, trace.append), scenario == "normal")
                if scenario in ("missing", "changed", "swapped"):
                    self.assertTrue(any("missing or invalid bundle" in line for line in trace))
                    self.assertIn("4/6" if scenario == "swapped" else "5/6", " ".join(trace))

    def test_same_key_cannot_substitute_for_another_input(self):
        a, b = [s.item for s in lab.make_player(4, 2) if s.item.kind == "input"]
        pk, sk = lab.keypair()
        items = (replace(a, spend=pk), replace(b, spend=pk))
        unsigned = UnsignedRound(b"fixture", items, b"shared transcript")
        signature = lab.sign(sk, unsigned.signing_message(0))
        packets = {item.encode(): signature for item in items}
        self.assertEqual(verify_signatures(unsigned, packets, lambda _: None),
                         (SignedInput(items[0], signature),))

    def test_absent_wallet(self):
        rid, wallets, regs, items, tx, _ = lab.setup(4)
        del wallets["Charlie"]
        results = check_participants(UnsignedRound(rid, items, tx), regs, wallets,
                                     b"validation", items, lambda _: None)
        self.assertEqual(results, {"Alice": True, "Bob": True, "Charlie": False})


SCENARIOS = ("normal", "omitted", "missing", "swapped", "changed")

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--slots", type=int, choices=range(4, 24), default=4)
    parser.add_argument("--scenario", choices=SCENARIOS, default="normal")
    parser.add_argument("--test", action="store_true")
    args = parser.parse_args()
    if args.test:
        unittest.main(argv=["poc3.py"], verbosity=2)
    else:
        run(args.slots, args.scenario)

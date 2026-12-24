"""Fusion board v1. Synthetic data only. See PROTOCOL.md."""
import argparse
from dataclasses import asdict, dataclass, replace
import json
import os
import sys
import secrets
from typing import Protocol
import unittest

import cashfusion_poc2 as lab
from poc3 import UnsignedRound, verify_signatures


def require(condition, message):
    if not condition:
        raise ValueError(message)


def encode(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), allow_nan=False)


def binary(value, size):
    require(type(value) is str and len(value) == 2 * size, "wrong hex length")
    data = bytes.fromhex(value)
    require(data.hex() == value, "noncanonical hex")
    return data


# Transport boundary. One stream per round. A read returns a stable snapshot.
class Transport(Protocol):
    def post(self, message: str) -> None: ...
    def read(self) -> tuple[str, ...]: ...


class PublicBoard:
    def __init__(self):
        self._messages = []

    def post(self, message):
        require(type(message) is str, "expected JSON text")
        self._messages.append(message)

    def read(self):
        return tuple(self._messages)


# Wallet boundary. The private signing key stays inside the wallet.
@dataclass(frozen=True)
class UTXO:
    reference: str
    amount: int
    public_key: bytes


class Wallet(Protocol):
    def get_utxos(self) -> tuple[UTXO, ...]: ...
    def get_fresh_address(self) -> str: ...
    def sign_input(self, tx: UnsignedRound, position: int) -> bytes: ...


def fresh_id():
    return str(secrets.randbelow(9 * 10**79) + 10**79)


class DemoWallet:
    def __init__(self, count):
        self._keys = {}
        self._addresses = set()
        for _ in range(count):
            pk, sk = lab.keypair()
            coin = UTXO(fresh_id(), 1000 + secrets.randbelow(49001), pk)
            self._keys[coin] = sk

    def get_utxos(self):
        return tuple(self._keys)

    def get_fresh_address(self):
        address = fresh_id()
        self._addresses.add(address)
        return address

    def sign_input(self, tx, position):
        item = tx.items[position]
        coin = UTXO(item.digits, item.value, item.spend)
        require(coin in self._keys, "unknown wallet input")
        received = -sum(i.value for i in tx.items
                        if i.kind == "output" and i.digits in self._addresses)
        require(received == sum(c.amount for c in self._keys), "wrong wallet payout")
        return lab.sign(self._keys[coin], tx.signing_message(position))


# Wire codecs. Scalars are decimal strings to preserve full precision.
def pack_proof(proof):
    return [[str(x) for x in branch] for branch in proof]


def unpack_proof(proof):
    require(type(proof) is list, "expected proof array")
    result = []
    for branch in proof:
        require(type(branch) is list and len(branch) == 4, "bad branch")
        for x in branch:
            require(type(x) is str and len(x) <= 76 and x.isascii()
                    and x.isdigit() and str(int(x)) == x and int(x) < lab.Q, "bad scalar")
        result.append(tuple(map(int, branch)))
    return tuple(result)


def pack_item(item):
    return dict(kind=item.kind, reference=item.digits, value=str(item.value),
                component_key=item.P.hex(), spend_key=item.spend.hex())


def unpack_item(data):
    require(type(data) is dict and type(data.get("value")) is str, "bad component")
    kind = data["kind"]
    item = lab.Component(kind, data["reference"], int(data["value"]),
                         binary(data["component_key"], 32),
                         binary(data["spend_key"], 32 if kind == "input" else 0))
    require(lab.well_formed(item) and pack_item(item) == data, "invalid component")
    return item


def pack_registration(rows, blind):
    return dict(rows=[{k: v.hex() for k, v in asdict(row).items()} for row in rows],
                blind_sum=str(blind))


def unpack_registration(data):
    rows = tuple(lab.Slot(**{k: binary(v, 32) for k, v in row.items()})
                 for row in data["rows"])
    blind = int(data["blind_sum"])
    require(pack_registration(rows, blind) == data, "bad registration")
    return rows, blind


MIN_PARTICIPANTS = 2

FIELDS = {
    "register": {"rows", "blind_sum"},
    "freeze": {"root", "freeze_revision"},
    "admit": {"component", "proof"},
    "validate": {"tx", "proofs"},
    "sign": {"tx", "input_id", "signature"},
    "blame": {"tx", "eligible", "proofs"},
    "final": {"tx", "inputs"},
}
ANONYMOUS = {"admit", "sign", "final"}


@dataclass(frozen=True)
class Round:
    rid: bytes
    names: tuple[str, ...]
    slots: int
    board: Transport
    revision: int = 0
    removed: tuple[str, ...] = ()

    def acknowledgment(self, root):
        return {"root": root.hex(), "freeze_revision": self.revision}

    def message(self, kind, sender, body):
        return encode(dict(version=1, round_id=self.rid.hex(), type=kind,
                           sender=sender, body=body))

    def read(self, kind):
        for text in self.board.read():
            msg = json.loads(text)
            sender, body, tag = msg["sender"], msg["body"], msg["type"]
            require(tag in FIELDS and type(body) is dict and set(body) == FIELDS[tag],
                    "bad message fields")
            require(text == self.message(tag, sender, body), "wrong round or encoding")
            if tag in ("register", "freeze"):
                require(sender in self.names + self.removed, "unknown participant")
                if tag == "freeze":
                    revision = body["freeze_revision"]
                    require(type(revision) is int and 0 <= revision <= self.revision,
                            "unexpected freeze revision")
                    if revision < self.revision:
                        continue
                if tag == "register" and sender in self.removed:
                    continue
            require(sender is None if tag in ANONYMOUS else sender in self.names,
                    "unexpected sender")
            if tag == kind:
                yield sender, body

    def named(self, kind):
        messages = {}
        for name, body in self.read(kind):
            require(name not in messages, "duplicate named message")
            messages[name] = body
        return messages

    def registrations(self):
        messages = self.named("register")
        require(set(messages) == set(self.names), "missing registration")
        return {n: unpack_registration(b) for n, b in messages.items()}

    def snapshot(self, log=None):
        pool = lab.Admission(self.rid, self.slots, self.registrations())
        freeze = self.named("freeze")
        require(freeze == {n: self.acknowledgment(pool.root) for n in self.names},
                "registration disagreement")
        if log:
            log("  3.5   [public board] Check each component and its admission proof")
        for number, (_, body) in enumerate(self.read("admit"), 1):
            item = unpack_item(body["component"])
            proof = unpack_proof(body["proof"])
            status = pool.receive(item, proof)
            if log:
                log(f"        Packet {number:02}  id {item.encode().hex()[:16]}  "
                    f"{item.kind:6}  {item.value:+,} sats  {len(proof)} branches  {status}")
            require(status in ("accepted", "duplicate"), status)
        return pool


class Participant:
    def __init__(self, name, wallet: Wallet, session: Round, log=print):
        self.name = name
        self.wallet = wallet
        self.session = session
        log(f"  [private demo] {name}")
        log("  1.2   Fetch wallet inputs with wallet.get_utxos()")
        coins = wallet.get_utxos()
        self.coins = coins
        for index, coin in enumerate(coins, 1):
            log(f"    UTXO {index}  {coin.amount:,} sats")
            log(f"      reference  {coin.reference}")
            log(f"      spend key (public)  {coin.public_key.hex()}")
        total = sum(c.amount for c in coins)
        log(f"  1.3   Total input value  {total:,} sats")
        require(0 < len(coins) < session.slots, "invalid wallet size")
        entries = [("input", c.reference, c.amount, c.public_key) for c in coins]
        address = wallet.get_fresh_address()
        log(f"  1.4   Fresh receiving address  {address}")
        entries.append(("output", address, -total, b""))
        log(f"  1.5   Created output  {-total:,} sats (signed contribution)")
        while len(entries) < session.slots:
            entries.append(("blank", fresh_id(), 0, b""))
        log(f"  1.6   Blank components created  {len(entries) - len(coins) - 1}")
        lab.rng.shuffle(entries)
        log(f"  1.7   Shuffled {len(entries)} components  " +
            " ".join(kind for kind, *_ in entries))
        self.secrets = []
        for kind, ref, amount, key in entries:
            x = lab.rand()
            item = lab.Component(kind, ref, amount, lab.mul(x), key)
            self.secrets.append(lab.Secret(item, lab.rand(), lab.rand(), x, b""))
        log(f"  1.8   Generated ephemeral keys and private randomness for {len(self.secrets)} slots")
        self.approved = None
        self.frozen_root = None

    def post(self, kind, body):
        self.session.board.post(self.session.message(kind, self.name, body))

    def registration(self, log=None):
        rows = tuple(s.register(self.session.rid) for s in self.secrets)
        if log:
            log(f"  1.9   Generated {len(rows)} rows of commitments C, A and key images")
        blind_sum = sum(s.s for s in self.secrets) % lab.Q
        if log:
            log(f"  1.10  Aggregate blinding factor  {blind_sum}")
        return rows, blind_sum

    def freeze(self, log=print):
        r = self.session
        log(f"  [{self.name}]")
        regs = r.registrations()
        log(f"  2.1   Read one registration per participant  {', '.join(regs)}")
        require(regs[self.name] == self.registration(), "own registration changed")
        log(f"  2.2   Matched {self.name}'s posted rows and blind_sum to local records")
        # Admission calls check_regs before computing the registration root.
        pool = lab.Admission(r.rid, r.slots, regs)
        log(f"  2.3   Verified {r.slots} slots per participant and valid blinding sums")
        log(f"  2.4   Verified C, A and image points in {len(pool.rows)} rows "
            "and checked that all images are unique")
        log("  2.5   Verified committed balances  sum(A) = blind_sum × H")
        for name, (rows, blind) in regs.items():
            log(f"        {name}  {len(rows)} amount commitments  PASS  blind_sum {blind}")
        self.acknowledge(pool.root, log)

    def acknowledge(self, root, log):
        self.frozen_root = root
        log(f"  2.6   Computed registration root  {self.frozen_root.hex()}")
        self.post("freeze", self.session.acknowledgment(root))
        log(f"  2.7   Posted {self.name}'s freeze acknowledgment")

    def admissions(self, log):
        r = self.session
        pool = r.snapshot()
        require(pool.root == self.frozen_root, "root changed")
        log(f"  3.1   [private demo] {self.name} confirmed freeze revision {r.revision} "
            f"and root {pool.root.hex()[:16]}…")
        log(f"  3.2   Build one proof per component against all {len(pool.rows)} rows")
        for secret in self.secrets:
            item, proof = pool.submit(secret)
            yield r.message("admit", None, dict(component=pack_item(item), proof=pack_proof(proof)))

        log(f"  3.3   Prepared {len(self.secrets)} admit messages with sender=null")

    def prove(self, phase, tx, eligible):
        ring = lab.Ring(tx.round_id, tx.transcript, phase, eligible)
        rows, _ = self.registration()
        bundle = ring.bundle(self.name, rows, self.secrets)
        return [pack_proof(p) for p in bundle]

    def validate(self, ledger, log):
        log(f"  [{self.name}]")
        r = self.session
        pool = r.snapshot()
        require(pool.root == self.frozen_root, "root changed")
        log(f"  4.1   Rebuilt admission and confirmed root {pool.root.hex()[:16]}…")
        tx = UnsignedRound.freeze(pool, r.slots, r.registrations())
        log(f"  4.2   Verified {len(tx.items)} components, unique references and keys, "
            f"net {sum(i.value for i in tx.items):+,} sats")
        for _, item in tx.inputs():
            require(ledger.get(item.digits) == UTXO(item.digits, item.value, item.spend),
                    "unrecognized UTXO")
        log(f"  4.3   Matched {len(list(tx.inputs()))} inputs to the demo ledger "
            "by reference, amount and public key")
        require(all(s.item in tx.items for s in self.secrets), "own component missing")
        log(f"  4.4   Found all {len(self.secrets)} local components unchanged")
        log(f"  4.5   Recomputed unsigned transcript  {tx.transcript.hex()}")
        proofs = self.prove(b"validation", tx, tx.items)
        self.approved = tx
        self.post("validate", dict(tx=tx.transcript.hex(), proofs=proofs))

        log(f"  4.6   Saved unsigned round and posted {len(proofs)} validation proofs")

    def respond_to_blame(self, log):
        log(f"  [{self.name}]")
        # Derive candidates locally. Never accept a caller-supplied subset.
        r = self.session
        tx = self.approved
        if tx is None:
            pool = r.snapshot()
            require(pool.root == self.frozen_root, "root changed")
            items = pool.snapshot()
            require(len(items) < len(pool.rows), "no admission failure")
            tx = UnsignedRound(r.rid, items, lab.session(r.rid, items, r.registrations()))
            eligible = items
        else:
            signed = signed_set(r, tx, lambda _: None)
            eligible = eligible_set(tx, signed)
            require(len(eligible) < len(tx.items), "no signing failure")
        log(f"  7.2   Rebuilt {len(eligible)} eligible components from the board")
        source = "partial admission" if self.approved is None else "original unsigned"
        log(f"  7.3   Using {source} transcript  {tx.transcript.hex()}")
        proofs = self.prove(b"blame", tx, eligible)
        if proofs:
            log(f"  7.4   Generated {len(proofs)} fresh proofs over {len(eligible)} candidates")
        else:
            log("  7.4   Cannot cover every local row. Prepared an empty bundle.")
        self.post("blame", dict(tx=tx.transcript.hex(),
                  eligible=[i.encode().hex() for i in eligible],
                  proofs=proofs))
        log(f"  7.5   Posted {self.name}'s eligible IDs and blame bundle")

    def signatures(self, log):
        log(f"  [private demo] {self.name}")
        tx = self.approved
        require(tx is not None and all(check_bundles(self.session, tx, tx.items, "validate").values()),
                "validation incomplete")
        log("  5.1   Confirmed local approval and all validation bundles")
        owned = {s.item for s in self.secrets}
        inputs = [(pos, item) for pos, item in tx.inputs() if item in owned]
        log(f"  5.2   Located {len(inputs)} wallet inputs in the frozen list")
        for pos, item in inputs:
            signature = self.wallet.sign_input(tx, pos)
            log(f"  5.3   Wallet checked coin and payout for position {pos}")
            log(f"  5.4   Created detached signature for input {item.encode().hex()[:12]} "
                f"on transcript {tx.transcript.hex()[:16]}…")
            yield self.session.message("sign", None, dict(
                tx=tx.transcript.hex(), input_id=item.encode().hex(), signature=signature.hex()))


def check_bundles(r, tx, eligible, kind):
    phase = b"validation" if kind == "validate" else b"blame"
    ring = lab.Ring(r.rid, tx.transcript, phase, eligible)
    messages = r.named(kind)
    results = {}
    for name, (rows, _) in r.registrations().items():
        body = messages.get(name)
        ok = body is not None and body["tx"] == tx.transcript.hex()
        if ok and kind == "blame":
            ok = body["eligible"] == [i.encode().hex() for i in eligible]
        if ok:
            require(type(body["proofs"]) is list, "bad bundle")
            proofs = tuple(unpack_proof(p) for p in body["proofs"])
            ok = ring.verify_bundle(name, rows, proofs)
        results[name] = ok
    return results


def signed_set(r, tx, log):
    packets = {}
    for _, body in r.read("sign"):
        require(body["tx"] == tx.transcript.hex(), "wrong signing transcript")
        key = binary(body["input_id"], 64)
        require(key not in packets, "duplicate signature")
        packets[key] = binary(body["signature"], 64)
    return verify_signatures(tx, packets, log)


def eligible_set(tx, signed):
    good = {entry.original for entry in signed}
    return tuple(i for i in tx.items if i.kind != "input" or i in good)


def publish_batch(board, packets):
    # Simulation only. Shuffling provides no network anonymity.
    lab.rng.shuffle(packets)
    for packet in packets:
        board.post(packet)


class TerminalLog:
    # Registration, freeze, admission, validation, signing, finalization, blame.
    colors = (96, 94, 95, 36, 93, 92, 91)

    def __init__(self):
        self.color = 0

    def __call__(self, line):
        heading = line[:3] in ("1. ", "2. ", "3. ", "4. ", "5. ", "6. ", "7. ")
        if heading:
            self.color = self.colors[int(line[0]) - 1]
            if line[0] != "1":
                print()
        style = "1;" if heading else ""
        print(f"\033[{style}{self.color}m{line}\033[0m")


def fetch_participants() -> tuple[str, ...]:
    """Return the ordered aliases for one round. Local demo source for now."""
    return ("Alice", "Bob", "Charlie")


def freeze_round(r, peers, scenario, log):
    log("2. Freeze registrations")
    original = r.registrations()
    lab.Admission(r.rid, r.slots, original)
    while True:
        log(f"  Freeze revision {r.revision}  {', '.join(r.names)}")
        regs = {name: original[name] for name in r.names}
        require(r.registrations() == regs, "registration changed during freeze")
        expected = lab.session(r.rid, (), regs)
        for peer in peers:
            peer.session = r
            if scenario == "dropout" and r.revision == 0 and peer is peers[-1]:
                continue
            if r.revision == 0:
                peer.freeze(log)
            else:
                log(f"  [{peer.name}]")
                current = r.registrations()
                require(current == regs, "registration changed during retry")
                peer.acknowledge(lab.session(r.rid, (), current), log)

        # The simulator closes this batch here, before any admission traffic.
        replies = r.named("freeze")
        require(all(body == r.acknowledgment(expected) for body in replies.values()),
                "registration disagreement")
        absent = tuple(name for name in r.names if name not in replies)
        if not absent:
            frozen = r.snapshot()
            require(all(peer.frozen_root == frozen.root for peer in peers), "local root mismatch")
            log(f"  2.8   All {len(peers)} acknowledgments match the registration root. "
                f"Frozen {len(frozen.rows)} rows. Admission can begin.")
            return r, peers

        log(f"  2.8   Deadline reached. Missing acknowledgments from {', '.join(absent)}.")
        require(not any(r.read("admit")), "cannot retry after admission")
        peers = [p for p in peers if p.name in replies]
        if len(peers) < MIN_PARTICIPANTS:
            log(f"  STOP  Fewer than {MIN_PARTICIPANTS} participants remain.")
            return r, []
        r = replace(r, names=tuple(p.name for p in peers), revision=r.revision + 1,
                    removed=r.removed + absent)
        log("  Retaining original commitments. Repeating steps 2.6–2.8.")


def run(board: Transport, slots=4, scenario="normal", log=print, *, roster_source=None):
    source = fetch_participants if roster_source is None else roster_source
    names = tuple(source())
    require(len(names) >= MIN_PARTICIPANTS and all(type(n) is str and n.strip() for n in names)
            and len(set(names)) == len(names), "invalid participant roster")
    r = Round(secrets.token_bytes(32), names, slots, board)
    demo_inputs = {"Alice": 2, "Charlie": 3}
    wallets = [DemoWallet(demo_inputs.get(name, 1)) for name in names]
    log(f"1. Registration  {slots} slots each  round {r.rid.hex()[:12]}")
    log(f"  1.1   Fetched participant list  {', '.join(names)}")
    peers = []
    for name, wallet in zip(names, wallets):
        peer = Participant(name, wallet, r, log)
        peers.append(peer)
        body = pack_registration(*peer.registration(log))
        peer.post("register", body)
        log(f"  1.11  Posted {name}'s registration JSON to the public board  "
            f"{len(body['rows'])} rows + blind_sum")
    ledger = {c.reference: c for peer in peers for c in peer.coins}
    r, peers = freeze_round(r, peers, scenario, log)
    if not peers:
        return "aborted"
    log("3. Anonymous admission")
    packets = [m for peer in peers for m in peer.admissions(log)]
    if scenario == "omitted":
        packets.pop()
        log("        [private demo] Withheld one message before posting")
    publish_batch(board, packets)
    log(f"  3.4   Shuffled and posted {len(packets)} separate messages (simulated delivery)")
    pool = r.snapshot(log)
    expected = len(pool.rows)
    log(f"  3.6   Counted {len(pool.accepted)}/{expected} distinct components. "
        "Repeated IDs count once.")
    items = pool.snapshot()
    log("  3.7   Sorted accepted components by full component ID")
    for kind in ("input", "output", "blank"):
        values = [item.value for item in items if item.kind == kind]
        log(f"        {kind:6}  count {len(values):3}  total {sum(values):+,} sats")
    regs = r.registrations()
    tx = UnsignedRound(r.rid, items, lab.session(r.rid, items, regs))
    log(f"  3.8   Snapshot transcript  {tx.transcript.hex()}")
    if len(items) == expected:
        log("  3.9   Full count reached. Proceed to Phase 4 validation.")
    else:
        log(f"  3.9   Short by {expected - len(items)}. Skip signing and enter admission blame.")
    eligible = items
    if len(items) == len(pool.rows):
        log("4. Validate the unsigned transaction")
        for peer in peers:
            peer.validate(ledger, log)
        checks = check_bundles(r, tx, items, "validate")
        log(f"  4.7   Validation bundles by active alias  {checks}")
        require(all(checks.values()), "validation failed")
        log("5. Sign inputs")
        packets = [m for peer in peers for m in peer.signatures(log)]
        if scenario == "missing":
            packets.pop()  # Omit one signature from the last participant.
        publish_batch(board, packets)
        log(f"  5.5   Shuffled and posted {len(packets)} anonymous signature messages")
        log("  5.6   Verify each signature against the original input and transcript")
        signed = signed_set(r, tx, log)
        eligible = eligible_set(tx, signed)
        count = len(list(tx.inputs()))
        log(f"  5.7   {len(signed)}/{count} signatures valid. " +
            ("Proceed to finalization." if eligible == items else "Enter signing blame."))
        if eligible == items:
            log("6. Finalize the signed transaction")
            log(f"  6.1   All {len(items)} original components remain eligible")
            final = dict(tx=tx.transcript.hex(), inputs=[
                dict(input_id=s.original.encode().hex(), signature=s.signature.hex())
                for s in signed])
            log(f"  6.2   Assembled {len(signed)} signatures in frozen input order")
            for entry in final["inputs"]:
                log(f"        Input {entry['input_id'][:12]}  signature {entry['signature'][:16]}…")
            board.post(r.message("final", None, final))
            log(f"  6.3   Posted final record for transcript {final['tx'][:16]}…")
            require(list(r.read("final")) == [(None, final)], "conflicting final")
            log("  6.4   Read back one matching final record. No blockchain broadcast.")
            return "final"

    log("7. Blame")
    if len(items) < expected:
        log(f"  7.1   Incomplete admission  {len(items)}/{expected} components. No signing.")
    else:
        log("  7.1   Incomplete signing. Keep original unsigned components with valid "
            "signatures, plus all outputs and blanks.")
        for pos, item in tx.inputs():
            if item not in eligible:
                log(f"        Excluded position {pos}  input {item.encode().hex()[:12]}")
    for peer in peers:
        peer.respond_to_blame(log)
    checks = check_bundles(r, tx, eligible, "blame")
    log("  7.6   Checked transcript, eligible IDs and proof bundles")
    for name, ok in checks.items():
        status = "PASS" if ok else "INCOMPLETE (exclusion candidate)"
        log(f"        {name}  {status}")
    log("        Round stopped without finalization.")
    return checks


class Tests(unittest.TestCase):
    def assert_trace(self, trace, phase, count):
        labels = {line.split()[0] for line in trace if line.startswith(f"  {phase}.")}
        self.assertEqual(labels, {f"{phase}.{i}" for i in range(1, count + 1)})

    def test_custom_roster(self):
        board = PublicBoard()
        run(board, log=lambda _: None, roster_source=lambda: ("Dana", "Eli"))
        messages = map(json.loads, board.read())
        self.assertEqual([m["sender"] for m in messages if m["type"] == "register"],
                         ["Dana", "Eli"])

    def test_normal(self):
        board = PublicBoard()
        trace = []
        self.assertEqual(run(board, log=trace.append), "final")
        self.assertEqual(sum("wallet.get_utxos()" in line for line in trace), 3)
        self.assertEqual(sum("UTXO " in line for line in trace), 6)
        self.assertFalse(any("[private demo]" in line for line in board.read()))
        messages = list(map(json.loads, board.read()))
        labels = [line.split()[0] for line in trace if line.startswith("  1.")]
        self.assertEqual(labels, ["1.1"] + [f"1.{i}" for i in range(2, 12)] * 3)
        steps = [line.split()[0] for line in trace if line.startswith("  2.")]
        self.assertEqual(steps, [f"2.{i}" for i in range(1, 8)] * 3 + ["2.8"])
        steps = [line.split()[0] for line in trace if line.startswith("  3.")]
        self.assertEqual(steps, ["3.1", "3.2", "3.3"] * 3 + [f"3.{i}" for i in range(4, 10)])
        packets = [line for line in trace if line.startswith("        Packet ")]
        self.assertEqual(len(packets), 12)
        self.assertTrue(all(line.endswith("12 branches  accepted") for line in packets))
        self.assertTrue(any(line.endswith(messages[-1]["body"]["tx"])
                            for line in trace if line.startswith("  3.8 ")))
        roots = [line.split()[-1] for line in trace if line.startswith("  2.6 ")]
        self.assertEqual(roots, [m["body"]["root"] for m in messages if m["type"] == "freeze"])
        self.assertEqual(len(set(roots)), 1)
        sums = [line.split()[-1] for line in trace if line.startswith("  1.10 ")]
        self.assertEqual(sums, [m["body"]["blind_sum"] for m in messages
                                if m["type"] == "register"])
        for phase, count in [(4, 7), (5, 7), (6, 4), (7, 0)]:
            self.assert_trace(trace, phase, count)
        self.assertEqual(len(messages[-1]["body"]["inputs"]), 6)
        for m in messages:
            if m["type"] in ANONYMOUS:
                self.assertIsNone(m["sender"])

    def test_dropout(self):
        board = PublicBoard()
        self.assertEqual(run(board, scenario="dropout", log=lambda _: None), "final")
        messages = list(map(json.loads, board.read()))
        self.assertEqual(sum(m["type"] == "register" for m in messages), 3)
        replies = [m["body"] for m in messages if m["type"] == "freeze"]
        self.assertEqual([b["freeze_revision"] for b in replies], [0, 0, 1, 1])
        self.assertNotEqual(replies[0]["root"], replies[-1]["root"])
        self.assertEqual(sum(m["type"] == "admit" for m in messages), 8)
        self.assertEqual(len(messages[-1]["body"]["inputs"]), 3)

    def test_minimum(self):
        board = PublicBoard()
        result = run(board, scenario="dropout", log=lambda _: None,
                     roster_source=lambda: ("Alice", "Bob"))
        self.assertEqual(result, "aborted")
        self.assertTrue(all(json.loads(m)["type"] in ("register", "freeze")
                            for m in board.read()))

    def test_freeze_disagreement(self):
        class ConflictingBoard(PublicBoard):
            def post(self, message):
                data = json.loads(message)
                if data["type"] == "freeze" and data["sender"] == "Bob":
                    data["body"]["root"] = "00" * 64
                super().post(encode(data))

        board = ConflictingBoard()
        trace = []
        with self.assertRaisesRegex(ValueError, "registration disagreement"):
            run(board, log=trace.append)
        self.assertFalse(any(line.startswith("  2.8") for line in trace))
        self.assertFalse(any(json.loads(m)["type"] == "admit" for m in board.read()))

    def test_failures(self):
        for scenario in ("missing", "omitted"):
            with self.subTest(scenario=scenario):
                board = PublicBoard()
                trace = []
                self.assertEqual(run(board, 4, scenario, trace.append),
                                 dict(Alice=True, Bob=True, Charlie=False))
                types = [json.loads(m)["type"] for m in board.read()]
                self.assertNotIn("final", types)
                self.assert_trace(trace, 6, 0)
                self.assert_trace(trace, 7, 6)
                for phase in (4, 5):
                    self.assert_trace(trace, phase, 0 if scenario == "omitted" else 7)
                if scenario == "omitted":
                    self.assertNotIn("sign", types)

    def test_cross_round(self):
        board = PublicBoard()
        r = Round(bytes(32), ("Alice",), 4, board)
        board.post(r.message("freeze", "Alice", r.acknowledgment(bytes(64))))
        other = Round(secrets.token_bytes(32), r.names, 4, board)
        with self.assertRaises(ValueError):
            other.named("freeze")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--slots", type=int, choices=range(4, 24), default=4)
    parser.add_argument("--scenario", choices=("normal", "missing", "omitted", "dropout"), default="normal")
    parser.add_argument("--color", action="store_true", help="force colored diagnostics")
    parser.add_argument("--jsonl", action="store_true", help="print only public messages")
    parser.add_argument("--test", action="store_true")
    args = parser.parse_args()
    if args.test:
        unittest.main(argv=["poc4.py"], verbosity=2)
    else:
        board = PublicBoard()
        log = print
        if args.jsonl:
            log = lambda _: None
        elif args.color or (sys.stdout.isatty() and "NO_COLOR" not in os.environ
                            and os.getenv("TERM") != "dumb"):
            log = TerminalLog()
        run(board, args.slots, args.scenario, log)
        if args.jsonl:
            print(*board.read(), sep="\n")

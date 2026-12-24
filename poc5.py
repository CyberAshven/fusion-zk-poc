"""Separate Python processes for Fusion Board. Synthetic data only.
Run python3 poc5.py --scenario simpsons or python3 poc5.py --test.
"""
import argparse
from contextlib import redirect_stdout
from dataclasses import replace
import json
import multiprocessing as mp
import os
import secrets
import unittest

import poc4 as protocol
from poc4 import lab, require

SCENARIOS = ("normal", "dropout", "omitted", "missing", "bart", "lisa", "simpsons")


def quiet(_):
    pass


def send(pipe, data):
    pipe.send_bytes(protocol.encode(data).encode("utf8"))


def receive(pipe):
    return json.loads(pipe.recv_bytes())


class BoardClient(protocol.PublicBoard):
    """Stage outgoing envelopes locally. Only read back closed public batches."""

    def __init__(self, pipe):
        super().__init__()
        self.pipe = pipe
        self.pending = []

    def post(self, message):
        self.pending.append(message)

    def close_batch(self, phase):
        send(self.pipe, dict(phase=phase, messages=self.pending))
        self.pending.clear()
        for message in receive(self.pipe):
            super().post(message)


def public_directory(board, wallet):
    # Bootstrap simulated chain data separately from the protocol envelopes.
    for coin in wallet.get_utxos():
        board.post(protocol.encode(dict(reference=coin.reference, amount=coin.amount,
                                        key=coin.public_key.hex())))
    board.close_batch("ledger")
    coins = {}
    for text in board.read():
        data = json.loads(text)
        coin = protocol.UTXO(data["reference"], data["amount"], bytes.fromhex(data["key"]))
        require(coin.reference not in coins, "duplicate coin")
        coins[coin.reference] = coin
    return coins


def participant(pipe, name, names, rid, slots, scenario):
    # Created after spawn. The relay never constructs or receives a wallet.
    wallet = protocol.DemoWallet({"Alice": 2, "Charlie": 3}.get(name, 1))
    ledger = public_directory(BoardClient(pipe), wallet)
    board = BoardClient(pipe)
    r = protocol.Round(rid, names, slots, board)
    peer = protocol.Participant(name, wallet, r, quiet)
    peer.post("register", protocol.pack_registration(*peer.registration()))
    board.close_batch("register")

    original = r.registrations()
    while True:
        if not (scenario == "dropout" and name == names[-1] and r.revision == 0):
            peer.freeze(quiet)
        board.close_batch("freeze")
        regs = r.registrations()
        require(regs == {n: original[n] for n in r.names}, "registration changed")
        root = lab.session(rid, (), regs)
        replies = r.named("freeze")
        require(all(b == r.acknowledgment(root) for b in replies.values()), "root conflict")
        absent = tuple(n for n in r.names if n not in replies)
        if not absent:
            break
        if name in absent:
            return {"status": "dropped"}
        active = tuple(n for n in r.names if n in replies)
        if len(active) < protocol.MIN_PARTICIPANTS:
            return {"status": "aborted"}
        r = replace(r, names=active, revision=r.revision + 1, removed=r.removed + absent)
        peer.session = r

    packets = list(peer.admissions(quiet))
    if scenario == "omitted" and name == names[-1]:
        packets.pop()
    for packet in packets:
        board.post(packet)
    board.close_batch("admit")
    pool = r.snapshot()
    items = pool.snapshot()
    eligible = items
    if len(items) < len(pool.rows):
        tx = protocol.UnsignedRound(rid, items, lab.session(rid, items, regs))
    else:
        peer.validate(ledger, quiet)
        tx = peer.approved
        board.close_batch("validate")
        # signatures() independently verifies every participant's validation bundle.
        packets = list(peer.signatures(quiet))
        if scenario == "missing" and name == names[-1]:
            packets.pop()
        for packet in packets:
            board.post(packet)
        board.close_batch("sign")
        signed = protocol.signed_set(r, tx, quiet)
        eligible = protocol.eligible_set(tx, signed)
        if eligible == items:
            final = dict(tx=tx.transcript.hex(), inputs=[
                dict(input_id=s.original.encode().hex(), signature=s.signature.hex())
                for s in signed])
            if name == r.names[0]:
                board.post(r.message("final", None, final))
            board.close_batch("final")
            require(list(r.read("final")) == [(None, final)], "final mismatch")
            return dict(status="final", tx=final["tx"], signatures=len(signed))

    peer.respond_to_blame(quiet)
    board.close_batch("blame")
    checks = protocol.check_bundles(r, tx, eligible, "blame")
    return dict(status="blame", tx=tx.transcript.hex(), eligible=len(eligible), checks=checks)


def simpsons(pipe, name, rid, scenario):
    """One-row teaching fixture. Only Alice creates and holds the witness."""
    board = BoardClient(pipe)
    if name == "Alice":
        blanks = [s for s in lab.make_player(5, 1) if s.item.kind == "blank"]
        secret, foo, bar = blanks
        row = secret.register(rid)
        board.post(protocol.encode(dict(
            registration=protocol.pack_registration((row,), secret.s),
            components=[protocol.pack_item(s.item) for s in (foo, bar, secret)])))
    board.close_batch("fixture")
    fixture = json.loads(board.read()[0])
    rows, blind = protocol.unpack_registration(fixture["registration"])
    regs = {"Alice": (rows, blind)}
    require(lab.check_regs(1, regs), "bad teaching row")
    items = tuple(map(protocol.unpack_item, fixture["components"]))
    tx = lab.session(rid, sorted(items, key=lab.Component.encode), regs)
    tests = ("bart", "lisa") if scenario == "simpsons" else (scenario,)
    results = {}
    for test in tests:
        candidates = items[:2] if test == "bart" else items
        ring = lab.Ring(rid, tx, b"blame", sorted(candidates, key=lab.Component.encode))
        if name == "Alice":
            bundle = ring.bundle("Alice", rows, [secret])
            board.post(protocol.encode(dict(test=test, proofs=[protocol.pack_proof(p) for p in bundle])))
        board.close_batch(test)
        response = json.loads(board.read()[-1])
        require(response["test"] == test, "wrong test")
        proofs = tuple(map(protocol.unpack_proof, response["proofs"]))
        valid = ring.verify_bundle("Alice", rows, proofs)
        results[test] = dict(valid=valid, branches=len(proofs[0]) if proofs else 0)
    return dict(status="demo", commitment=rows[0].C.hex(), results=results)


def worker(pipe, name, names, rid, slots, scenario):
    # Suppress the teaching library's private reconstruction printouts.
    with pipe, open(os.devnull, "w") as sink, redirect_stdout(sink):
        try:
            if scenario in ("bart", "lisa", "simpsons"):
                result = simpsons(pipe, name, rid, scenario)
            else:
                result = participant(pipe, name, names, rid, slots, scenario)
            send(pipe, dict(phase="done", result=result))
        except Exception as exc:
            send(pipe, dict(phase="error", error=type(exc).__name__))
            raise


HEADINGS = dict(ledger="Synthetic UTXO directory", register="1. Registration",
                freeze="2. Freeze", admit="3. Admission", validate="4. Validation",
                sign="5. Signing", final="6. Finalization", blame="7. Blame",
                fixture="Teaching fixture", bart="Bart Simpson test", lisa="Lisa Simpson test")


def run(scenario="normal", slots=4, log=print, publish=quiet, roster=None):
    require(scenario in SCENARIOS and 4 <= slots <= 23, "bad scenario or slot count")
    names = tuple(protocol.fetch_participants() if roster is None else roster)
    require(len(names) >= 2 and len(set(names)) == len(names) and "Alice" in names,
            "demo requires Alice and at least one other unique alias")
    rid = secrets.token_bytes(32)
    context = mp.get_context("spawn")
    pipes, processes, reports = {}, [], {}
    log(f"Board PID {os.getpid()}   round {rid.hex()[:16]}")
    try:
        for name in names:
            parent, child = context.Pipe()
            process = context.Process(target=worker, name=name,
                                      args=(child, name, names, rid, slots, scenario))
            process.start()
            child.close()
            processes.append(process)
            pipes[name] = parent
            log(f"  {name} PID {process.pid}")

        # The relay sees packet origins. Only the shuffled batch is public.
        while pipes:
            phase, batch = None, []
            for name, pipe in list(pipes.items()):
                if not pipe.poll(300):
                    raise TimeoutError(f"{name} worker did not respond")
                packet = receive(pipe)
                tag = packet["phase"]
                if tag == "error":
                    raise RuntimeError(f"{name} failed with {packet['error']}")
                if tag == "done":
                    reports[name] = packet["result"]
                    pipe.close()
                    del pipes[name]
                    continue
                require(phase in (None, tag), "participants disagree on phase")
                phase = tag
                for message in packet["messages"]:
                    if tag in protocol.FIELDS:
                        envelope = json.loads(message)
                        expected = None if tag in protocol.ANONYMOUS else name
                        require(envelope["type"] == tag and envelope["sender"] == expected,
                                "wrong message type or alias")
                    batch.append(message)
            if phase is None:
                break
            if phase in ("ledger", "admit", "sign"):
                lab.rng.shuffle(batch)
            log(f"{HEADINGS[phase]}  {len(batch)} messages")
            if phase in ("bart", "lisa"):
                candidates = "foo, bar" if phase == "bart" else "foo, bar, original component"
                log(f"  Candidates  {candidates}")
            if phase == "freeze" and batch:
                body = json.loads(batch[0])["body"]
                log(f"  Revision {body['freeze_revision']}  root {body['root'][:16]}")
            if phase != "ledger":
                for message in batch:
                    publish(message)
            for pipe in pipes.values():
                send(pipe, batch)

        active = []
        for name, result in reports.items():
            if result["status"] == "dropped":
                log(f"  {name} left during freeze")
                continue
            active.append(result)
            if result["status"] == "demo":
                for test, outcome in result["results"].items():
                    verdict = "accepted" if outcome["valid"] else "rejected"
                    log(f"  {name}  {test}  {outcome['branches']} branches  {verdict}")
            else:
                log(f"  {name} independently reports {result['status']}  {result.get('tx', '')[:16]}")
        require(active and all(result == active[0] for result in active), "worker disagreement")
        result = active[0]
        if result["status"] == "demo":
            log(f"  Fixed commitment {result['commitment']}")
            for test, outcome in result["results"].items():
                detail = "PASS — fresh three-branch proof verified" if outcome["valid"] else "FAIL — no proof supplied"
                log(f"  {HEADINGS[test]}  {detail}")
        elif result["status"] == "blame":
            log(f"  {result['eligible']} eligible components  {result['checks']}")
        elif result["status"] == "final":
            log(f"  {result['signatures']} signatures verified. No blockchain broadcast.")
        return reports
    finally:
        for pipe in pipes.values():
            pipe.close()
        for process in processes:
            process.join(1)
            if process.is_alive():
                process.terminate()
                process.join()


class Tests(unittest.TestCase):
    def test_rounds(self):
        for scenario in ("normal", "dropout", "omitted", "missing"):
            with self.subTest(scenario=scenario):
                messages = []
                reports = run(scenario, log=quiet, publish=lambda s: messages.append(json.loads(s)))
                result = reports["Bob"]
                self.assertEqual(len(reports), 3)
                if scenario in ("normal", "dropout"):
                    self.assertEqual(result["signatures"], 6 if scenario == "normal" else 3)
                    self.assertEqual(messages[-1]["type"], "final")
                else:
                    self.assertEqual(result["checks"], dict(Alice=True, Bob=True, Charlie=False))
                    self.assertEqual(result["eligible"], 11)
                    self.assertFalse(any(m["type"] == "final" for m in messages))

    def test_simpsons(self):
        reports = run("simpsons", log=quiet)
        for name in ("Bob", "Charlie"):
            self.assertEqual(reports[name]["results"], dict(
                bart=dict(valid=False, branches=0), lisa=dict(valid=True, branches=3)))

    def test_minimum(self):
        reports = run("dropout", log=quiet, roster=("Alice", "Bob"))
        self.assertEqual(reports["Alice"]["status"], "aborted")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--scenario", choices=SCENARIOS, default="normal")
    parser.add_argument("--slots", type=int, choices=range(4, 24), default=4)
    parser.add_argument("--jsonl", action="store_true", help="print public board messages only")
    parser.add_argument("--color", action="store_true")
    parser.add_argument("--test", action="store_true")
    args = parser.parse_args()
    if args.test:
        unittest.main(argv=["poc5.py"], verbosity=2)
    else:
        log = protocol.TerminalLog() if args.color else print
        run(args.scenario, args.slots, quiet if args.jsonl else log, print if args.jsonl else quiet)

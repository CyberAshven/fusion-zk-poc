"""Halves the proof size of cashfusion_poc2.py without changing registrations or trust assumptions.

Put this file next to cashfusion_poc2.py. It needs nothing else: Python 3.10+ and the same libsodium.

  python3 smaller_proofs.py                  3 players x 23 slots, compares 4-scalar and 2-scalar proofs
  python3 smaller_proofs.py --players 10     10 players x 23 slots
  python3 smaller_proofs.py --test           unit tests (soundness, boundaries, codec, short-cycle)

In cashfusion_poc2.py each branch of an OR proof carries four scalars (c, u, v, w): u proves the
opening of C - mG, v proves the opening of A - aG, w proves the key image pair (P, B) -> (P, image),
and c holds the branch challenge. Here two reductions remove two scalars per branch:
1. A random linear combination alpha = scalar("comb", context) folds C - mG and A - aG into a single
   commitment D = (C - mG) + alpha * (A - aG) with blinding secret t = r + alpha * s mod Q, dropping v.
2. Chaining challenges around the ring (c_{k+1} = scalar("AOS2", context, k, T1, T3, T4)) replaces the
   N branch challenges with a single starting scalar c_0, reducing a proof from 128 * N bytes to
   32 + 64 * N bytes. Including the 4-byte branch index k prevents short-cycle proof repetition.

Demo only, like cashfusion_poc2.py. Never use real keys.
"""
import argparse
from dataclasses import replace
import secrets
import time
import unittest

import cashfusion_poc2 as poc

poc.print = lambda *what, **how: None

EVENT_LIMIT = 65536
HEAD = 800
ENVELOPE_OVERHEAD = 418


def _alpha(context):
    return poc.scalar(b"comb", context) or 1


def _ring_hash(context, k, T1, T3, T4):
    return poc.scalar(b"AOS2", context, k.to_bytes(4, "big"), T1 + T3 + T4)


def _step_from_d(D, P, B, image, c, u, w):
    T1 = poc.sub(poc.mul(u, poc.H), poc.mul(c, D))
    T3 = poc.sub(poc.mul(w), poc.mul(c, P))
    T4 = poc.sub(poc.mul(w, B), poc.mul(c, image))
    return T1, T3, T4


def step_commit(alpha, row, base, c, u, w):
    mG, aG, P, B = base
    D = poc.add(poc.sub(row.C, mG), poc.mul(alpha, poc.sub(row.A, aG)))
    return _step_from_d(D, P, B, row.image, c, u, w)


def _prove_entries(context, alpha, entries, j, secret):
    n = len(entries)
    a, d = poc.rand(), poc.rand()
    _, P_j, B_j, _ = entries[j]
    Tj = (poc.mul(a, poc.H), poc.mul(d), poc.mul(d, B_j))
    challenges = [0] * n
    branches = [None] * n
    challenges[(j + 1) % n] = _ring_hash(context, j, *Tj)
    for step in range(1, n):
        k = (j + step) % n
        u = secrets.randbelow(poc.Q)
        w = secrets.randbelow(poc.Q)
        branches[k] = (u, w)
        D_k, P_k, B_k, img_k = entries[k]
        T_k = _step_from_d(D_k, P_k, B_k, img_k, challenges[k], u, w)
        challenges[(k + 1) % n] = _ring_hash(context, k, *T_k)
    t = (secret.r + alpha * secret.s) % poc.Q
    c_j = challenges[j]
    branches[j] = ((a + c_j * t) % poc.Q, (d + c_j * secret.x) % poc.Q)
    return (challenges[0], tuple(branches))


def _verify_entries(context, alpha, entries, proof):
    if not entries or type(proof) is not tuple or len(proof) != 2:
        return False
    c0, branches = proof
    if type(c0) is not int or not 0 <= c0 < poc.Q:
        return False
    if type(branches) is not tuple or len(branches) != len(entries):
        return False
    for z in branches:
        if type(z) is not tuple or len(z) != 2:
            return False
        if type(z[0]) is not int or type(z[1]) is not int:
            return False
        if not (0 <= z[0] < poc.Q and 0 <= z[1] < poc.Q):
            return False
    c = c0
    for k, ((D, P, B, image), (u, w)) in enumerate(zip(entries, branches)):
        c = _ring_hash(context, k, *_step_from_d(D, P, B, image, c, u, w))
    return c == c0


def prove_ring(context, pairs, j, secret):
    """Prove knowledge of (r, s, x) for pairs[j] = (row, base) without revealing j."""
    alpha = _alpha(context)
    entries = [
        (poc.add(poc.sub(row.C, base[0]), poc.mul(alpha, poc.sub(row.A, base[1]))),
         base[2], base[3], row.image)
        for row, base in pairs
    ]
    return _prove_entries(context, alpha, entries, j, secret)


def verify_ring(context, pairs, proof):
    """Verify a 2-scalar AOS/LSAG proof over pairs = [(row, base), ...]."""
    if not pairs:
        return False
    alpha = _alpha(context)
    entries = [
        (poc.add(poc.sub(row.C, base[0]), poc.mul(alpha, poc.sub(row.A, base[1]))),
         base[2], base[3], row.image)
        for row, base in pairs
    ]
    return _verify_entries(context, alpha, entries, proof)


def pack(proof):
    c0, branches = proof
    return poc.enc(c0) + b"".join(poc.enc(u) + poc.enc(w) for u, w in branches)


def unpack(raw):
    if type(raw) is not bytes or len(raw) < 96 or (len(raw) - 32) % 64 != 0:
        raise ValueError("not a 2-scalar proof")
    c0 = int.from_bytes(raw[:32], "little")
    scalars = [int.from_bytes(raw[i:i + 32], "little") for i in range(32, len(raw), 32)]
    branches = tuple((scalars[i], scalars[i + 1]) for i in range(0, len(scalars), 2))
    return (c0, branches)


class Admission:
    """Reverse direction (same API as cashfusion_poc2.Admission): one item, hidden row."""

    def __init__(self, rid, slots, regs):
        if not poc.check_regs(slots, regs):
            raise ValueError("invalid registration")
        self.rid = rid
        self.root = poc.session(rid, (), regs)
        self.rows = tuple(row for name in sorted(regs) for row in regs[name][0])
        self.accepted = {}

    def statement(self, item):
        ctx = poc.digest(b"admission", self.root, item.encode())
        base = poc.bases(self.rid, item)
        return ctx, [(row, base) for row in self.rows]

    def _entries(self, item):
        ctx = poc.digest(b"admission", self.root, item.encode())
        alpha = _alpha(ctx)
        mG, aG, P, B = poc.bases(self.rid, item)
        shift = poc.add(mG, poc.mul(alpha, aG))
        entries = [
            (poc.sub(poc.add(row.C, poc.mul(alpha, row.A)), shift), P, B, row.image)
            for row in self.rows
        ]
        return ctx, alpha, entries

    def submit(self, secret):
        j = self.rows.index(secret.register(self.rid))
        ctx, alpha, entries = self._entries(secret.item)
        return secret.item, _prove_entries(ctx, alpha, entries, j, secret)

    def receive(self, item, proof):
        if not poc.well_formed(item):
            return "invalid component"
        key = item.encode()
        if key in self.accepted:
            return "duplicate"
        ctx, alpha, entries = self._entries(item)
        if not _verify_entries(ctx, alpha, entries, proof):
            return "invalid proof"
        self.accepted[key] = item
        return "accepted"

    def snapshot(self):
        return tuple(self.accepted[k] for k in sorted(self.accepted))


class Ring:
    """Forward direction (same API as cashfusion_poc2.Ring): one row, hidden item."""

    def __init__(self, rid, tx, phase, items):
        self.items = tuple(items)
        self.context = poc.digest(b"ring", rid, tx, phase, *(i.encode() for i in items))
        self.meta = [
            (poc.scalar(b"identifier", rid, i.encode()), i.value, i.P, poc.hp(b"image", i.P))
            for i in items
        ]
        self.bases = [(poc.mul(m), poc.mul(v), P, B) for m, v, P, B in self.meta]

    def statement(self, name, index, row):
        ctx = poc.digest(b"forward", self.context, name.encode(), poc.enc(index),
                         row.C, row.A, row.image)
        return ctx, [(row, b) for b in self.bases]

    def _entries(self, name, index, row):
        ctx = poc.digest(b"forward", self.context, name.encode(), poc.enc(index),
                         row.C, row.A, row.image)
        alpha = _alpha(ctx)
        row_comb = poc.add(row.C, poc.mul(alpha, row.A))
        entries = [
            (poc.sub(row_comb, poc.mul((m + alpha * v) % poc.Q)), P, B, row.image)
            for m, v, P, B in self.meta
        ]
        return ctx, alpha, entries

    def prove(self, name, index, row, secret):
        ctx, alpha, entries = self._entries(name, index, row)
        return _prove_entries(ctx, alpha, entries, self.items.index(secret.item), secret)

    def verify(self, name, index, row, proof):
        ctx, alpha, entries = self._entries(name, index, row)
        return _verify_entries(ctx, alpha, entries, proof)

    def bundle(self, name, rows, secrets_):
        if any(s.item not in self.items for s in secrets_):
            return ()
        return tuple(self.prove(name, i, row, s) for i, (row, s) in enumerate(zip(rows, secrets_)))

    def verify_bundle(self, name, rows, proofs):
        return len(rows) == len(proofs) and all(
            self.verify(name, i, row, p) for i, (row, p) in enumerate(zip(rows, proofs)))


def nip44_padded_len(n):
    if n <= 32:
        return 32
    power = 1 << (n - 1).bit_length()
    chunk = 32 if power <= 256 else power // 8
    return chunk * ((n - 1) // chunk + 1)


def event_bytes(raw_proof, head=HEAD):
    plain = head + 1 + raw_proof
    framed = 1 + 32 + 2 + nip44_padded_len(plain) + 32
    b64_len = ((framed + 2) // 3) * 4
    return ENVELOPE_OVERHEAD + b64_len


def max_players(bytes_for_n, slots=23, limit=EVENT_LIMIT):
    players = 0
    while event_bytes(bytes_for_n((players + 1) * slots)) <= limit:
        players += 1
    return players


def register_players(num_players, slots):
    rid = secrets.token_bytes(32)
    players = {
        f"P{i + 1}": poc.make_player(slots, 1 + (i % 3))
        for i in range(num_players)
    }
    regs = {
        name: (tuple(s.register(rid) for s in group), sum(s.s for s in group) % poc.Q)
        for name, group in players.items()
    }
    return rid, players, regs


def demo(num_players, slots):
    rid, players, regs = register_players(num_players, slots)
    n = num_players * slots
    old_pool = poc.Admission(rid, slots, regs)
    new_pool = Admission(rid, slots, regs)
    sample = players["P1"][0]
    ctx, pairs = new_pool.statement(sample.item)
    j = new_pool.rows.index(sample.register(rid))

    t0 = time.perf_counter()
    old_proof = poc.prove_or(ctx, pairs, j, sample)
    old_prove_ms = (time.perf_counter() - t0) * 1000
    t0 = time.perf_counter()
    assert poc.verify_or(ctx, pairs, old_proof)
    old_verify_ms = (time.perf_counter() - t0) * 1000

    t0 = time.perf_counter()
    item, new_proof = new_pool.submit(sample)
    new_prove_ms = (time.perf_counter() - t0) * 1000
    t0 = time.perf_counter()
    assert new_pool.receive(item, new_proof) == "accepted"
    new_verify_ms = (time.perf_counter() - t0) * 1000

    old_raw = n * 128
    new_raw = len(pack(new_proof))
    old_ev = event_bytes(old_raw)
    new_ev = event_bytes(new_raw)
    print(f"Round shape: {num_players} players x {slots} slots = {n} rows")
    print(f"4-scalar CDS  (cashfusion_poc2): raw {old_raw:6d} B | event {old_ev:6d} B | "
          f"1N {n * old_ev / 2**20:5.2f} MiB | 2N {2 * n * old_ev / 2**20:5.2f} MiB | "
          f"prove {old_prove_ms:5.1f} ms | verify {old_verify_ms:5.1f} ms | "
          f"max players <= 64 KiB: {max_players(lambda r: r * 128, slots)}")
    print(f"2-scalar AOS2 (smaller_proofs):  raw {new_raw:6d} B | event {new_ev:6d} B | "
          f"1N {n * new_ev / 2**20:5.2f} MiB | 2N {2 * n * new_ev / 2**20:5.2f} MiB | "
          f"prove {new_prove_ms:5.1f} ms | verify {new_verify_ms:5.1f} ms | "
          f"max players <= 64 KiB: {max_players(lambda r: 32 + r * 64, slots)}")

    # Demonstrate full admission and omission/withholding blame with 3 players for speed
    if num_players > 3:
        b_rid, b_players, b_regs = register_players(3, slots)
    else:
        b_rid, b_players, b_regs = rid, players, regs
    b_pool = Admission(b_rid, slots, b_regs)
    names = sorted(b_players)
    omitter = names[-1]
    for name in names:
        for i, s in enumerate(b_players[name]):
            if name == omitter and i == 0:
                continue
            if b_pool.receive(*b_pool.submit(s)) != "accepted":
                raise RuntimeError("honest admission failed")
    partial = b_pool.snapshot()
    tx_partial = poc.session(b_rid, partial, b_regs)
    ring_omit = Ring(b_rid, tx_partial, b"validation", partial)
    omit_res = {
        name: ring_omit.verify_bundle(name, b_regs[name][0],
                                      ring_omit.bundle(name, b_regs[name][0], b_players[name]))
        for name in names
    }
    print(f"Omitted component ({len(partial)}/{len(b_pool.rows)} admitted): "
          f"failed = {[k for k, ok in omit_res.items() if not ok]}")
    assert [k for k, ok in omit_res.items() if not ok] == [omitter]

    b_pool.receive(*b_pool.submit(b_players[omitter][0]))
    items = b_pool.snapshot()
    assert len(items) == len(b_pool.rows) and poc.check_public(slots, items, b_regs)
    tx = poc.session(b_rid, items, b_regs)
    sigs = {
        s.item.digits: poc.sign(s.spend_secret, tx)
        for group in b_players.values() for s in group if s.item.kind == "input"
    }
    withholder = names[0]
    target = next(s.item for s in b_players[withholder] if s.item.kind == "input")
    del sigs[target.digits]
    subset = poc.acceptable(items, tx, sigs)
    ring_blame = Ring(b_rid, tx, b"blame", subset)
    blame_res = {
        name: ring_blame.verify_bundle(name, b_regs[name][0],
                                       ring_blame.bundle(name, b_regs[name][0], b_players[name]))
        for name in names
    }
    print(f"Withheld signature ({len(sigs)}/{len(sigs) + 1} signed): "
          f"failed = {[k for k, ok in blame_res.items() if not ok]}")
    assert [k for k, ok in blame_res.items() if not ok] == [withholder]


def _setup(n):
    rid, players, regs = poc.register(n)
    items = tuple(sorted((s.item for group in players.values() for s in group), key=poc.Component.encode))
    tx = poc.session(rid, items, regs)
    sigs = {s.item.digits: poc.sign(s.spend_secret, tx)
            for group in players.values() for s in group if s.item.kind == "input"}
    return rid, players, regs, items, tx, sigs


class SmallerProofChecks(unittest.TestCase):
    def setUp(self):
        self.rid, self.players, self.regs, self.items, self.tx, self.sigs = _setup(5)
        self.ring = Ring(self.rid, self.tx, b"validation", self.items)
        self.s = next(s for s in self.players["Charlie"] if s.item.kind == "input")
        self.i = self.players["Charlie"].index(self.s)
        self.row = self.regs["Charlie"][0][self.i]
        self.args = ("Charlie", self.i, self.row)

    def test_precomp_matches_naive_all_kinds(self):
        pool = Admission(self.rid, 5, self.regs)
        for kind in ("input", "output", "blank"):
            s = next(s for s in self.players["Charlie"] if s.item.kind == kind)
            idx = self.players["Charlie"].index(s)
            row = self.regs["Charlie"][0][idx]
            ctx_a, pairs_a = pool.statement(s.item)
            alpha_a = _alpha(ctx_a)
            naive_a = [
                (poc.add(poc.sub(r.C, b[0]), poc.mul(alpha_a, poc.sub(r.A, b[1]))),
                 b[2], b[3], r.image)
                for r, b in pairs_a
            ]
            _, alpha_a2, fast_a = pool._entries(s.item)
            self.assertEqual(alpha_a, alpha_a2)
            self.assertEqual(naive_a, fast_a)
            ctx_r, pairs_r = self.ring.statement("Charlie", idx, row)
            alpha_r = _alpha(ctx_r)
            naive_r = [
                (poc.add(poc.sub(r.C, b[0]), poc.mul(alpha_r, poc.sub(r.A, b[1]))),
                 b[2], b[3], r.image)
                for r, b in pairs_r
            ]
            _, alpha_r2, fast_r = self.ring._entries("Charlie", idx, row)
            self.assertEqual(alpha_r, alpha_r2)
            self.assertEqual(naive_r, fast_r)

    def test_single_branch_ring(self):
        rid = secrets.token_bytes(32)
        s = poc.make_player(4, 1)[0]
        row = s.register(rid)
        ctx = poc.digest(b"single", rid, s.item.encode())
        pairs = [(row, poc.bases(rid, s.item))]
        proof = prove_ring(ctx, pairs, 0, s)
        self.assertEqual(len(pack(proof)), 96)
        self.assertEqual(unpack(pack(proof)), proof)
        self.assertTrue(verify_ring(ctx, pairs, proof))
        c0, branches = proof
        self.assertFalse(verify_ring(ctx, pairs, ((c0 + 1) % poc.Q, branches)))
        self.assertFalse(verify_ring(ctx, pairs, ((c0 - 1) % poc.Q, branches)))

    def test_short_cycle_rejected(self):
        rid = secrets.token_bytes(32)
        s = poc.make_player(4, 1)[0]
        pair = (s.register(rid), poc.bases(rid, s.item))
        ctx = poc.digest(b"cycle", rid, s.item.encode())
        p1 = prove_ring(ctx, [pair], 0, s)
        self.assertTrue(verify_ring(ctx, [pair], p1))
        # Repeating a valid 1-branch response on a 2-branch duplicate statement must fail.
        repeated = (p1[0], (p1[1][0], p1[1][0]))
        self.assertFalse(verify_ring(ctx, [pair, pair], repeated))

    def test_pack_unpack_boundaries(self):
        proof = self.ring.prove(*self.args, self.s)
        raw = pack(proof)
        self.assertEqual(len(raw), 32 + 64 * len(self.items))
        self.assertEqual(unpack(raw), proof)
        for bad_len in (0, 31, 32, 95, 97, len(raw) - 1, len(raw) + 1):
            with self.assertRaises(ValueError):
                unpack(bytes(bad_len))
        with self.assertRaises(ValueError):
            unpack("00" * 96)

    def test_missing_and_corrupt_signatures(self):
        self.assertEqual(poc.acceptable(self.items, self.tx, self.sigs), self.items)
        del self.sigs[self.s.item.digits]
        restricted = poc.acceptable(self.items, self.tx, self.sigs)
        self.assertEqual(len(restricted), len(self.items) - 1)
        self.sigs[self.s.item.digits] = bytes(64)
        self.assertEqual(poc.acceptable(self.items, self.tx, self.sigs), restricted)
        self.assertNotIn(self.s.item, poc.acceptable(self.items, b"other", self.sigs))

    def test_replay_and_tampering(self):
        proof = self.ring.prove(*self.args, self.s)
        c0, branches = proof
        self.assertTrue(self.ring.verify(*self.args, proof))
        self.assertFalse(self.ring.verify("Bob", self.i, self.row, proof))
        self.assertFalse(self.ring.verify("Charlie", (self.i + 1) % 5, self.row, proof))
        restricted = tuple(i for i in self.items if i != self.s.item)
        blame = Ring(self.rid, self.tx, b"blame", restricted)
        self.assertFalse(blame.verify(*self.args, proof))
        self.assertFalse(self.ring.verify(*self.args, (c0, branches[:-1])))
        phase = Ring(self.rid, self.tx, b"blame", self.items)
        self.assertFalse(phase.verify(*self.args, proof))
        for delta in (1, -1):
            self.assertFalse(self.ring.verify(*self.args, ((c0 + delta) % poc.Q, branches)))
            u, w = branches[0]
            b_u = (((u + delta) % poc.Q, w),) + branches[1:]
            b_w = ((u, (w + delta) % poc.Q),) + branches[1:]
            self.assertFalse(self.ring.verify(*self.args, (c0, b_u)))
            self.assertFalse(self.ring.verify(*self.args, (c0, b_w)))

    def test_bad_scalar_types_and_bounds(self):
        proof = self.ring.prove(*self.args, self.s)
        c0, branches = proof
        u0, w0 = branches[0]
        bad_proofs = [
            None,
            [],
            (c0,),
            (c0, branches, 0),
            (poc.Q, branches),
            (-1, branches),
            (True, branches),
            (c0, list(branches)),
            (c0, ((poc.Q, w0),) + branches[1:]),
            (c0, ((-1, w0),) + branches[1:]),
            (c0, ((u0, poc.Q),) + branches[1:]),
            (c0, ((u0, -1),) + branches[1:]),
            (c0, ((True, w0),) + branches[1:]),
            (c0, ((u0, False),) + branches[1:]),
            (c0, ([u0, w0],) + branches[1:]),
            (c0, ((u0,),) + branches[1:]),
            (c0, ((u0, w0, 0),) + branches[1:]),
        ]
        for bad in bad_proofs:
            self.assertFalse(self.ring.verify(*self.args, bad), bad)

    def test_inconsistent_witness(self):
        for field in ("A", "C", "image"):
            row = replace(self.row, **{field: poc.add(getattr(self.row, field), poc.mul(1))})
            proof = self.ring.prove("Charlie", self.i, row, self.s)
            self.assertFalse(self.ring.verify("Charlie", self.i, row, proof))

    def test_duplicate_and_balance(self):
        self.assertTrue(poc.check_public(5, self.items, self.regs))
        blank = next(s for s in self.players["Alice"] if s.item.kind == "blank")
        bob = list(self.players["Bob"])
        idx = next(k for k, s in enumerate(bob) if s.item.kind == "blank")
        bob[idx] = replace(blank, r=poc.rand(), s=poc.rand())
        bad_regs = dict(self.regs)
        bad_regs["Bob"] = (tuple(s.register(self.rid) for s in bob), sum(s.s for s in bob) % poc.Q)
        self.assertFalse(poc.check_public(5, self.items, bad_regs))
        rows, total = self.regs["Alice"]
        bad_bal = dict(self.regs)
        bad_bal["Alice"] = (rows, (total + 1) % poc.Q)
        self.assertFalse(poc.check_public(5, self.items, bad_bal))
        self.assertFalse(self.ring.verify_bundle("Alice", rows, ()))

    def test_admission_and_bijection(self):
        rid, players, regs = poc.register(5)
        pool = Admission(rid, 5, regs)
        alice = next(s for s in players["Alice"] if s.item.kind == "input")
        item, proof = pool.submit(alice)

        extra = poc.make_player(4, 1)[0]
        fake = prove_ring(*pool.statement(extra.item), 0, extra)
        self.assertEqual(pool.receive(extra.item, fake), "invalid proof")
        self.assertEqual(pool.receive(item, proof), "accepted")
        self.assertEqual(pool.receive(item, proof), "duplicate")

        fresh = pool.submit(alice)
        self.assertNotEqual(fresh[1], proof)
        self.assertTrue(verify_ring(*pool.statement(item), fresh[1]))
        self.assertEqual(pool.receive(*fresh), "duplicate")

        for delta in (1, -1):
            changed = replace(item, value=item.value + delta)
            self.assertEqual(pool.receive(changed, proof), "invalid proof")

        bob_row = regs["Bob"][0][0]
        wrong_reg = prove_ring(*pool.statement(item), pool.rows.index(bob_row), alice)
        other_pool = Admission(rid, 5, regs)
        self.assertEqual(other_pool.receive(item, wrong_reg), "invalid proof")

        other_round = Admission(secrets.token_bytes(32), 5, regs)
        self.assertEqual(other_round.receive(item, proof), "invalid proof")
        self.assertEqual(other_round.receive(item, (proof[0], proof[1][:-1])), "invalid proof")

        pool_omit = Admission(rid, 5, regs)
        for group in players.values():
            for s in group:
                if s != alice:
                    self.assertEqual(pool_omit.receive(*pool_omit.submit(s)), "accepted")
        partial = pool_omit.snapshot()
        self.assertFalse(poc.check_public(5, partial, regs))
        partial_tx = poc.session(rid, partial, regs)
        partial_ring = Ring(rid, partial_tx, b"validation", partial)
        self.assertEqual(
            {n: partial_ring.verify_bundle(n, regs[n][0], partial_ring.bundle(n, regs[n][0], g))
             for n, g in players.items()},
            {"Alice": False, "Bob": True, "Charlie": True},
        )

        # Complete admission of N distinct items covers every player item without Phase 4 proofs.
        self.assertEqual(len(partial) + 1, len(pool_omit.rows))
        pool_full = Admission(rid, 5, regs)
        for group in players.values():
            for s in group:
                self.assertEqual(pool_full.receive(*pool_full.submit(s)), "accepted")
        full = pool_full.snapshot()
        self.assertEqual(len(full), len(pool_full.rows))
        self.assertTrue(poc.check_public(5, full, regs))
        self.assertTrue(all(s.item in full for group in players.values() for s in group))

        # Verify forward proof bundle still agrees with full admission.
        full_tx = poc.session(rid, full, regs)
        full_ring = Ring(rid, full_tx, b"validation", full)
        for name, group in players.items():
            self.assertTrue(full_ring.verify_bundle(name, regs[name][0], full_ring.bundle(name, regs[name][0], group)))

    def test_verify_ring_empty_pairs(self):
        self.assertFalse(verify_ring(b"ctx", [], (0, ())))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--players", type=int, default=3, help="players, 2 to 20")
    parser.add_argument("--slots", type=int, default=23, help="slots per player, 4 to 23")
    parser.add_argument("--test", action="store_true")
    args = parser.parse_args()
    if args.test:
        unittest.main(argv=["smaller_proofs.py"], verbosity=2)
    elif 2 <= args.players <= 20 and 4 <= args.slots <= 23:
        demo(args.players, args.slots)
    else:
        parser.error("choose 2 to 20 players and 4 to 23 slots")

"""Checks for the real coins of regtest_round.py. No network and no node.

  python3 nostr_tests/coins.py 1 20        a number to start from, and seconds for the damaged coins"""
import pathlib, sys; sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
import collections, decimal, random, secrets, time
import amounts, nostr_round as r, regtest_round as g, cashfusion_poc2 as poc
rnd = random.Random(int(sys.argv[1]) if len(sys.argv) > 1 else 1)
left = float(sys.argv[2]) if len(sys.argv) > 2 else 20
ok = lambda name, v: res.append(bool(v)) or print(("pass " if v else "FAIL ") + name)
res, hx, rid = [], secrets.token_hex, b"1" * 32

# the size of a message must not show an input, also when its coin is in it
most = 2**60 - 1
full = {"input": {"salt": hx(32), "txid": hx(32), "n": 2**32 - 1, "key": hx(33), "amount": most, "own": hx(64)},
        "output": {"salt": hx(32), "script": hx(25), "amount": most}, "blank": {"salt": hx(32)}}
def message(kind, coin, value, spend, digits="1" * 80, size=12):
    return {"t": "component", "kind": kind, "digits": digits, "value": value, "P": "ab" * 32, "spend": spend,
            "coin": coin, "proof": bytes(size * 128)}
ok("an input, an output and a blank are equally long, for 2 to 10 players and 4 to 23 slots",
   all(len({len(r.dump(message(kind, coin, -most * (kind == "output"), hx(32) * (kind == "input"), size=n)))
    for kind, coin in full.items()}) == 1 for n in {a * b for a in range(2, 11) for b in range(4, 24)}))

# one coin that comes twice, the second time written in another way
def player(node):
    p = object.__new__(g.Player)
    p.__dict__.update(known={}, tried={}, rid=rid, flag=0x41, node=node, agree=lambda *a: None, say=lambda *a: None)
    return p
def made(kind, coin, d):
    """A component where everything fits to the coin, as its owner would send it."""
    pub = g.compressed(d) if kind == "input" else b""
    item = poc.Component(kind, g.name_of(kind, coin), g.worth(kind, coin), poc.mul(5), pub[1:])
    return item, {**coin, "own": g.sign(d, r.sha(b"my coin" + rid + item.digits.encode())).hex()} if d else coin
def coin(d, **more):
    return {"salt": hx(32), "txid": "ab" * 32, "n": 1, "key": g.compressed(d).hex(), "amount": 100_000, **more}
there = lambda amount: lambda what, txid, n: {"value": decimal.Decimal(amount),
                                              "scriptPubKey": {"hex": g.lock(g.compressed(7)).hex()}}
p = player(there("0.001")); one, two = (made("input", coin(7, txid=x), 7) for x in ("ab" * 32, "AB" * 32))
ok("a coin and its owner fit", p.fits(one[0], {"coin": one[1]}) and p.fits(two[0], {"coin": two[1]}))
ok("a coin is accepted once, and not at all if it comes twice, also when its number is written in another way",
   p.look_up((one[0],)) == (one[0],) and p.look_up((one[0], two[0])) == ())
p.node = there("0.00099999")
ok("a coin with one satoshi less than its owner says is not accepted", p.look_up((one[0],)) == ())
thief = made("input", coin(7), 8)
ok("the coin of somebody else does not fit",
   not p.fits(poc.Component("input", thief[0].digits, thief[0].value, thief[0].P, g.compressed(7)[1:]),
              {"coin": thief[1]}))

# who plays with whom, from the sizes in the notes
def together(offers, size=10):
    """What each of them works out: its group, and the size of the outputs."""
    found = {}
    for me in offers:
        p = player(None); p.__dict__.update(me=me, size=size, least=3, notes={n: n for n in offers})
        p.suits = lambda n: set(offers[n]); found[me] = p.group_of(rnd.sample(sorted(offers), len(offers))), p.tier
    return found
small, large = [22_000, 33_000], [2_200_000, 3_300_000]
got = together({**{f"s{n}": small for n in range(4)}, **{f"l{n}": large[1:] for n in range(3)}, "one": [470_000]})
ok("small and large coins play apart, everybody works out the same, and one that fits nobody is alone",
   all(got[f"s{n}"] == (["s0", "s1", "s2", "s3"], 22_000) for n in range(4)) and got["one"][0] == ["one"]
   and all(got[f"l{n}"] == (["l0", "l1", "l2"], 3_300_000) for n in range(3)))
got = together({f"{n:02}": small if n % 3 else large for n in range(30)}); each = {tuple(g) for g, _ in got.values()}
ok("30 players become groups of at most 10, and everybody is in the one it works out",
   sorted(map(len, each)) == [10, 10, 10] and all(got[n] == (list(g), got[g[0]][1]) for g in each for n in g))
ok("sizes that are not sizes stop nobody",
   together({"a": small, "b": small, "c": small, "d": ["x", None, True, -1, 1.5, float("nan"), float("inf"), 10**400, (),
                                                       *small]})["a"] == (["a", "b", "c", "d"], 22_000))

# the outputs that a player makes
def makes(tier, count, slots, cheat=None):
    p = player(None); p.__dict__.update(tier=tier, slots=slots, cheat=cheat)
    p.purse = [(d, coin(d, amount=a)) for a in amounts.some_coins(tier, count, slots) for d in [rnd.randrange(1, r.N)]]
    items = [s.item for s in p.coins()]; outs = [p.known[i.digits]["amount"] for i in items if i.kind == "output"]
    least, most = amounts.outputs(count, slots)
    return len(items) == slots and sum(i.value for i in items) == 0 and least <= len(outs) <= most and min(outs) >= 10_000 \
        and sum(p.known[i.digits]["amount"] for i in items if i.kind == "input") - sum(c["amount"] for _, c in p.purse) \
        == 1000 * (cheat == "lie")
ok("coins and outputs come to zero with the fees, and the liar says 1000 satoshis more",
   all(makes(rnd.choice(amounts.TIERS), rnd.randint(1, 3), slots, cheat) for slots in (4, 9, 23) for cheat in (None, "lie")
       for _ in range(5)))

# sending the finished transaction
def sends(there, refuses=None):
    """Which questions the node gets, and how long that takes."""
    asked, begin = [], time.time()
    def node(what, *more):
        asked.append(what)
        if what == "sendrawtransaction" and refuses: raise RuntimeError(refuses)
        return there if what == "gettxout" else None
    p = player(node); p.__dict__.update(jitter=0.3, tier=22_000, slots=4, cheat=None)
    p.keep = lambda done, seconds: [time.sleep(0.01) for _ in iter(done, True)]
    p.purse = [(7, coin(7, amount=60_000))]; items = tuple(s.item for s in p.coins())
    try: facts = p.send(items, b"x" * 32, {i.digits: bytes(64) for i in items if i.kind == "input"})
    except SystemExit: return "stopped"
    ins, outs = facts["amounts"]
    return asked, time.time() - begin < 0.5 and facts["fee"] == sum(ins) - sum(outs) == 300 + 100 * len(outs)
ok("a transaction that the node has already is not sent again, and otherwise once",
   sends({"value": 1}) == (["gettxout"], True) and sends(None) == (["gettxout", "sendrawtransaction"], True))
ok("another player may be faster, but a transaction that the node refuses stops the player",
   sends(None, "txn-already-in-mempool") == (["gettxout", "sendrawtransaction"], True)
   and sends(None, "bad-txns-in-belowout") == "stopped")

# damaged coins, where the sender makes everything else fit. None of them may stop a player
odd = [None, True, -1, 0, 1.5, 2**31, 2**32 - 1, 2**32, 2**60, 10**400, float("inf"), float("nan"), "", "x", "00",
       "\u00e9", [], {}, [None], "=" * 8, "A" * 4096]
def strict(what, txid, n):
    """As strict as Bitcoin Cash Node 29.2.0, which was asked."""
    if len(txid) != 64 or type(n) is not int or not -2**31 <= n < 2**31: raise RuntimeError("refused")
    return rnd.choice([None, {"value": 1, "scriptPubKey": {"hex": "00"}}])
seen, end = collections.Counter(), time.time() + left
while time.time() < end:
    d = rnd.randrange(1, r.N)
    kind, c = rnd.choice([("input", coin(d)),
                          ("output", {"salt": hx(32), "script": g.lock(g.compressed(d)).hex(), "amount": 100_000})])
    for _ in range(rnd.randint(0, 2)):
        at = rnd.choice(sorted(c))
        was = c[at]
        c[at] = rnd.choice([*odd, *([was.upper(), f" {was[:-2]} "] * 4 if type(was) is str else [])])
    try: item, c = made(kind, c, d if kind == "input" else 0)
    except Exception: continue      # nobody can send that
    p = player(strict)
    try:
        fits = p.fits(item, {"coin": c}) and poc.well_formed(item); seen["that fit" if fits else "that do not"] += 1
        if fits: p.look_up((item,)); whole = p.transaction((item,), b"x")[1]; kind == "input" and whole.message(0, 0x61)
    except Exception as why:
        seen["that stop the player"] += 1
        print("  ", type(why).__name__, str(why)[:60], str(c)[:200])
print("damaged coins:", ", ".join(f"{n} {what}" for what, n in sorted(seen.items())))
ok("no damaged coin stops a player",
   not seen["that stop the player"] and seen["that fit"] > 9 and seen["that do not"] > 9)
print(sum(res), "of", len(res)); sys.exit(not all(res))

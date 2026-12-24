"""Sends damaged and hostile messages into every place that reads one. Nothing from outside may stop a player.

  python3 nostr_tests/fuzz.py 1 60        a number to start from, and seconds"""
import pathlib, sys; sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
import collections, json, queue, random, secrets, struct, time
import nostr_round as r, regtest_round as g, cashfusion_poc2 as poc
rnd = random.Random(int(sys.argv[1]) if len(sys.argv) > 1 else 1); left = float(sys.argv[2]) if len(sys.argv) > 2 else 40
odd = [None, True, -1, 0, 2**70, 10**400, -10**400, 1.5, float("inf"), float("-inf"), float("nan"), "", "x", "00", "é", "0" * 64, "[" * 20000,
       [], [[]], {}, {"a": 1}, [None], ["p"], [["p"]], [["p", 5]], [["p", None]], "=" * 8, "A" * 4096, "-1", "0x", "1_0", " 5 "]
def player(wave):
    p = object.__new__(r.Player); p.key = r.Key(); p.me = p.key.pub.hex(); now = time.time()
    p.__dict__.update(size=10, least=3, slots=4, pool="t", hidden=True, wait=0, margin=0, cheat=None, start=now, inbox=queue.Queue(), seen=set(),
        bytes_in=0, notes={}, gone=set(), names=[], refused={}, sent=0, largest=0, over=False, wave=wave, work=0, jitter=0, late=0, awaited=list, cutoff=min(20, wave // 6), group=[],
        invites={}, checked={}, missed=0, ahead=0, regs={}, states={}, lists={}, halted=set(), begin=now, again=3, note=[], posts=[], mine={}, has={}, packets=[], sigs={}, proofs=[], subs={}, room="00" * 32, round=secrets.token_bytes(32), turn=int(now) // wave + 1 if wave else 0)
    p.notes = {p.me: {}}        # a player always has its own
    p.publish = lambda *a, **k: None; p.say = p.tell = lambda *a: None
    return p
def paths(x, at=()):
    yield at
    for k, v in (x.items() if isinstance(x, dict) else enumerate(x) if isinstance(x, list) else ()): yield from paths(v, at + (k,))
def damage(x):
    x = json.loads(json.dumps(x)); at = rnd.choice(list(paths(x)))
    if not at: return rnd.choice(odd)
    y = x
    for k in at[:-1]: y = y[k]
    if rnd.random() < .2 and isinstance(y, dict): del y[at[-1]]
    else: y[at[-1]] = rnd.choice(odd)
    return x
def signed(key, e):
    """An attacker can sign whatever it likes, so the id and signature are right for the damaged event."""
    try: i = r.sha(r.event_text(e)); return {**e, "id": i.hex(), "sig": key.sign(i).hex()}
    except Exception: return e
def nested(key, to, rumor, kind):
    """A private message with anything inside it."""
    seal = signed(key, {"pubkey": key.pub.hex(), "created_at": 1, "kind": 13, "tags": [], "content": r.encrypt(key.shared(to), rumor)})
    if rnd.random() < .2: seal = damage(seal)
    once = r.Key(); return signed(once, {"pubkey": once.pub.hex(), "created_at": int(time.time()), "kind": kind, "tags": [["p", to.hex()]], "content": r.encrypt(once.shared(to), json.dumps(seal))})
def text(x): return rnd.choice(["[" * 20000, "{", "1e999", "NaN", "-" * 9, "5"]) if rnd.random() < .1 else json.dumps(x)
def tail(proof):
    """What stands behind the text of a message: the proof, one that is too short, long or changed, or nothing."""
    at = rnd.randrange(len(proof)); n = 32 * rnd.randrange(len(proof) // 32)
    return rnd.choice([b"\0" + proof] * 9 + [b"", b"\0", b"\0" + proof[:at], b"\0" + proof[:n], b"\0" + proof * 2, b"\0" + proof[:n] + b"\xff" * 32 + proof[n + 32:],
                       b"\0" + bytes(len(proof)), b"\0" + proof[:at] + bytes([proof[at] ^ 1]) + proof[at + 1:], b"\0" * 9 + proof, proof])
found, tried, kinds = collections.Counter(), 0, collections.Counter()
class Done(BaseException): pass
def feed(name, p, event, act, ends=False):
    """Runs one step of the loop that reads messages, and counts what it does not catch. One that ends by itself goes on
    with the code that uses what came out."""
    global tried
    tried += 1; kinds[name] += 1; p.inbox.put(event)
    get = p.inbox.get; n = [0]
    def once(timeout=0):
        n[0] += 1
        if n[0] > 2 and not ends: raise Done
        return get(timeout=0) if not p.inbox.empty() else (_ for _ in ()).throw(queue.Empty())
    p.inbox.get = once
    try: act(p)
    except (Done, SystemExit): pass
    except Exception as why:
        found[f"{name}: {type(why).__name__}: {str(why)[:60]}"] += 1
    finally: p.inbox.get = get
end = time.time() + left; K = [r.Key() for _ in range(3)]
rid, players, regs = poc.register(4); s = players["Alice"][0]; pool = poc.Admission(rid, 4, regs); item, proof = pool.submit(s)
other = min(set(regs) - {"Alice"}); items = tuple(sorted((x.item for group in players.values() for x in group), key=poc.Component.encode)); tx = poc.session(rid, items, regs)
cleared = poc.Ring(rid, tx, b"blame", items).prove(other, 0, regs[other][0][0], players[other][0]); used = collections.Counter()
def round_player(kind=r.Player, **more):
    p = player(0); p.__class__ = kind
    p.__dict__.update(rid=rid, regs=regs, names=sorted(regs), me="Alice", wait=0.02, again=9, agree=lambda *a: None, **more); return p
def admit(p):       # what a round does with the components that came
    p.pump(lambda: False, 0.02)
    while p.packets:
        item, proof, m = p.packets.pop(); used["component " + (pool.receive(item, proof) if p.fits(item, m) else "with a coin that does not fit")] += 1; r.dump(m); pool.accepted.clear()
def clear(p):       # and with the proofs of completeness
    kept = {}; p.settle = lambda what, digest, have, *more: kept.update(have()); p.ring("blame", tx, items, ())
    used["proof of one slot kept" if kept else "proof refused"] += 1; [r.dump(m) for m in kept.values()]
def node(what, txid, n):
    """As strict as Bitcoin Cash Node, which was asked."""
    if len(txid) != 64 or type(n) is not int or not -2**31 <= n < 2**31: raise RuntimeError("refused")
    return rnd.choice([None, {"value": 1, "scriptPubKey": {"hex": "00"}}])
def coins(p):       # a damaged coin, where the sender makes everything else fit
    p.pump(lambda: False, 0.02); fits = []
    while p.packets:
        item, proof, m = p.packets.pop(); fits += [item] * bool(p.fits(item, m) and poc.well_formed(item)); r.dump(m)
    used[f"{len(fits)} coins that fit"] += 1; good = p.look_up(fits)
    if fits: p.transaction(fits, tx)[1].message(0, 0x61) if fits[0].kind == "input" else p.transaction(fits, tx)
def made_to_fit():
    d = rnd.randrange(1, r.N); pub = g.compressed(d); c = {"salt": "11" * 32, "txid": "22" * 32, "n": 1, "key": pub.hex(), "amount": 100_000}; kind = "input"
    if rnd.random() < .4: kind, c = "output", {"salt": "11" * 32, "script": g.lock(pub).hex(), "amount": 100_000}
    for _ in range(rnd.randint(0, 2)):
        at = rnd.choice(sorted(c)); was = c[at]; c[at] = rnd.choice([*odd, 2**31, 2**32 - 1, 2**60, *([was.upper(), f" {was[:-2]} "] * 4 if type(was) is str else [])])
    try: item = poc.Component(kind, g.name_of(kind, c), g.worth(kind, c), poc.mul(5), pub[1:] if kind == "input" else b"")
    except Exception: return None
    if kind == "input": c["own"] = g.sign(d, r.sha(b"my coin" + rid + item.digits.encode())).hex()
    return {"t": "component", "kind": kind, "digits": item.digits, "value": item.value, "P": item.P.hex(), "spend": item.spend.hex(), "coin": c}
while time.time() < end:
    k = rnd.choice(K)
    for wave in (0, 120):
        p = player(wave); note = {"players": 10, "slots": 4, "memory": 1}; now = int(time.time())
        e = {"pubkey": k.pub.hex(), "created_at": now, "kind": r.NOTE, "tags": [["t", "t"]], "content": text(damage(note))}
        act = r.Player.gather if wave else r.Player.meet
        feed(f"public note, wave {wave}", p, rnd.choice([damage(signed(k, e)), signed(k, damage(e) if rnd.random() < .7 else e)]), act)
        rumor = {"pubkey": k.pub.hex(), "created_at": now, "kind": 14, "tags": [], "content": text(damage(note))}
        p = player(wave); feed(f"hidden note, wave {wave}", p, nested(k, p.boxes()[0].pub, text(damage(rumor)), r.WRAP), act)
        p = player(wave); names = sorted([p.me] + [x.pub.hex() for x in K]); inv = {"key": "11" * 32, "players": names, "notes": [signed(k, e)]}
        rumor["content"] = text(damage(inv)); feed(f"round key, wave {wave}", p, nested(k, p.key.pub, text(damage(rumor) if rnd.random() < .5 else rumor), r.KIND), act)
    m = rnd.choices([{"t": "component", "kind": item.kind, "digits": item.digits, "value": item.value, "P": item.P.hex(), "spend": item.spend.hex()},
        {"t": "signature", "digits": item.digits, "sig": "00" * 64}, {"t": "registration", "rows": r.b64(b"\1" * 384), "blind": "0x5"},
        {"t": "state", "hashes": {"registrations": ["00" * 32, time.time()]}, "has": {"components": ["00" * 8]}}, {"t": "proof", "name": other, "phase": "blame", "row": 0}, {"t": "stop", "what": "components"}], (4, 1, 1, 1, 3, 1))[0]
    behind = {"component": (admit, proof), "proof": (clear, cleared)}.get(m["t"]); p = round_player() if behind else player(0)
    if not behind: p.names = [k.pub.hex() for k in K]
    step, pf = behind or (lambda p: p.pump(lambda: False, 0.02), proof); send = lambda p, data: signed(k, {"pubkey": k.pub.hex(), "created_at": 1, "kind": r.KIND, "tags": [], "content": r.encrypt(p.round, data)})
    feed("round message " + m["t"], p, send(p, text(damage(m) if rnd.random() < .6 else m).encode() + (tail(r.pack(pf)) if behind or rnd.random() < .1 else b"")), step, True)
    if m := made_to_fit():
        p = round_player(g.Player, known={}, tried={}, flag=0x41, node=node); feed("coin", p, send(p, json.dumps(m).encode() + b"\0" + r.pack(proof)), coins, True)
    raw = bytes([2]) + secrets.token_bytes(32); ck, cn, mk = r.expand(p.round, raw[1:33])      # right key, empty or odd body
    body = secrets.token_bytes(rnd.choice([0, 1, 2, 3])); bad = r.b64(raw + body + __import__("hmac").digest(mk, raw[1:33] + body, "sha256"))
    p = player(0); p.names = [k.pub.hex()]; ck, cn, mk = r.expand(p.round, raw[1:33]); bad = r.b64(raw + body + __import__("hmac").digest(mk, raw[1:33] + body, "sha256"))
    feed("short body", p, signed(k, {"pubkey": k.pub.hex(), "created_at": 1, "kind": r.KIND, "tags": [], "content": bad}), lambda p: p.pump(lambda: False, 0.02), True)
print("behind the reader:", ", ".join(f"{n} {what}" for what, n in sorted(used.items())))
print(tried, "messages,", sum(found.values()), "stopped the player")
for k, n in found.most_common(): print(f"  {n:5} {k}")
if not all(used[x] for x in ("component accepted", "component invalid proof", "proof of one slot kept", "proof refused", "1 coins that fit")): sys.exit("not every check was reached, give it more time")
sys.exit(bool(found))

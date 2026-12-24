"""Sends damaged and hostile messages into every place that reads one. Nothing from outside may stop a player.

  python3 nostr_tests/fuzz.py 1 60        a number to start from, and seconds"""
import pathlib, sys; sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
import collections, json, queue, random, secrets, struct, time
import nostr_round as r, cashfusion_poc2 as poc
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
found, tried, kinds = collections.Counter(), 0, collections.Counter()
def feed(name, p, event, act):
    """Runs one step of the loop that reads messages, and counts what it does not catch."""
    global tried
    tried += 1; kinds[name] += 1; p.inbox.put(event)
    class Done(BaseException): pass
    get = p.inbox.get; n = [0]
    def once(timeout=0):
        n[0] += 1
        if n[0] > 2: raise Done
        return get(timeout=0) if not p.inbox.empty() else (_ for _ in ()).throw(queue.Empty())
    p.inbox.get = once
    try: act(p)
    except (Done, SystemExit): pass
    except Exception as why:
        found[f"{name}: {type(why).__name__}: {str(why)[:60]}"] += 1
    finally: p.inbox.get = get
end = time.time() + left; K = [r.Key() for _ in range(3)]
rid, players, regs = poc.register(4); s = players["Alice"][0]; pool = poc.Admission(rid, 4, regs); item, proof = pool.submit(s)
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
    m = rnd.choice([{"t": "component", "kind": item.kind, "digits": item.digits, "value": item.value, "P": item.P.hex(), "spend": item.spend.hex(), "proof": r.pack(proof)},
        {"t": "signature", "digits": item.digits, "sig": "00" * 64}, {"t": "registration", "rows": r.b64(b"\1" * 384), "blind": "0x5"},
        {"t": "state", "hashes": {"registrations": ["00" * 32, time.time()]}, "has": {"components": ["00" * 8]}}, {"t": "proof", "name": "00" * 32, "phase": "blame", "row": 0, "proof": r.pack(proof)}, {"t": "stop", "what": "components"}])
    p = player(0); p.names = [k.pub.hex() for k in K]; p.wait = 0.05; p.regs = {}
    def step(p):
        p.pump(lambda: False, 0.05); got = pool.accepted.copy()       # what comes out is used by the code after it
        while p.packets: pool.receive(*p.packets.pop())
        pool.accepted.clear(); pool.accepted.update(got)
    feed("round message " + m["t"], p, signed(k, {"pubkey": k.pub.hex(), "created_at": 1, "kind": r.KIND, "tags": [], "content": r.encrypt(p.round, text(damage(m)))}), step)
    raw = bytes([2]) + secrets.token_bytes(32); ck, cn, mk = r.expand(p.round, raw[1:33])      # right key, empty or odd body
    body = secrets.token_bytes(rnd.choice([0, 1, 2, 3])); bad = r.b64(raw + body + __import__("hmac").digest(mk, raw[1:33] + body, "sha256"))
    p = player(0); p.names = [k.pub.hex()]; ck, cn, mk = r.expand(p.round, raw[1:33]); bad = r.b64(raw + body + __import__("hmac").digest(mk, raw[1:33] + body, "sha256"))
    feed("short body", p, signed(k, {"pubkey": k.pub.hex(), "created_at": 1, "kind": r.KIND, "tags": [], "content": bad}), step)
print(tried, "messages,", sum(found.values()), "stopped the player")
for k, n in found.most_common(): print(f"  {n:5} {k}")
sys.exit(bool(found))

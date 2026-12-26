"""Checks for meeting, private messages and sending. No network.

  python3 nostr_tests/round.py"""
import pathlib, sys; sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
import json, time, queue, types, secrets
import nostr_round as r, cashfusion_poc2 as poc
ok = lambda name, v: print(("pass " if v else "FAIL ") + name) or v
def fails(f):
    try: f()
    except (ValueError, KeyError, TypeError): return True
    return False
a, b, c = r.Key(), r.Key(), r.Key()
res = []
res.append(ok("both sides derive the same key", a.shared(b.pub) == b.shared(a.pub)))
# official NIP-44 example: sec1=1, sec2=2
k1, k2 = r.Key(1), r.Key(2)
res.append(ok("NIP-44 conversation key vector",
              k1.shared(k2.pub).hex() == "c41c775356fd92eadc63ff5a0dc1da211b268cbea22316767095b2871ea1412d"))
e = r.wrap(a, b.pub, {"x": 1})
res.append(ok("receiver reads it and learns the sender",
              r.unwrap(b, e)[0] == a.pub.hex() and r.unwrap(b, e)[2] == {"x": 1}))
res.append(ok("the sender is not visible outside", a.pub.hex() not in json.dumps(e)))
res.append(ok("someone else cannot read it", fails(lambda: r.unwrap(c, e))))
res.append(ok("a changed message is refused", fails(lambda: r.unwrap(b, {**e, "created_at": e["created_at"] - 1}))))
# sealed by c, claiming to be a
rumor = {"pubkey": a.pub.hex(), "created_at": int(time.time()), "kind": 14, "tags": [], "content": "{}"}
seal = r.make_event(c, 13, [], r.encrypt(c.shared(b.pub), json.dumps(rumor))); once = r.Key()
forged = r.make_event(once, r.KIND, [["p", b.pub.hex()]], r.encrypt(once.shared(b.pub), json.dumps(seal)))
res.append(ok("a message signed by someone else is refused", fails(lambda: r.unwrap(b, forged))))
old = r.wrap(a, b.pub, {}, r.WRAP, days=2)
res.append(ok("ordinary wrap has kind 1059", old["kind"] == 1059))
names = sorted(k.pub.hex() for k in (a, b, c))
res.append(ok("the pick ignores order", len({r.first(p) for p in (names, names[::-1], names[1:] + names[:1])}) == 1))

# meeting rules, no network
def player(size, cheat=None):
    p = object.__new__(r.Player)
    p.key = r.Key(); p.me = p.key.pub.hex()
    p.__dict__.update(packets=[], sigs={}, jitter=0, late=0, awaited=list, posts=[], note=[], halted=set(),
                      begin=time.time() - 3, again=3, size=size, least=min(3, size), slots=4, pool="t", hidden=False,
                      wait=1, margin=1, cheat=cheat,
        start=time.time(), inbox=queue.Queue(), seen=set(), bytes_in=0, notes={}, gone=set(), names=[], refused={},
        sent=0, largest=0, over=False,
        wave=0, work=0, cutoff=0, turn=0, group=[], invites={}, checked={}, missed=0, ahead=0, states={}, mine={},
        has={})
    p.publish = lambda *x, **k: None
    p.say = lambda t: p.__dict__.setdefault("said", []).append(t)
    return p
def note(k, size=3, when=None, slots=4):
    return r.make_event(k, r.NOTE, [["t", "t"]], json.dumps({"players": size, "slots": slots}),
                        0 if when is None else when)
def try_meet(p, seconds):
    real, t0 = time.time, time.time()
    class Stop(Exception): pass
    get = p.inbox.get
    def limited(timeout):
        if real() - t0 > seconds: raise Stop
        return get(timeout=timeout)
    p.inbox.get = limited
    try: return p.meet()
    except Stop: return None
def setup(picked):     # a 3 player group where the wanted side is picked
    while True:
        p, ks = player(3), [r.Key(), r.Key()]
        g = sorted([p.me] + [k.pub.hex() for k in ks])
        lead = r.first(g)
        if (lead == p.me) == picked: return p, ks, g, next((k for k in ks if k.pub.hex() == lead), None)
p, ks, g, _ = setup(True); [p.inbox.put(note(k)) for k in ks]
got = try_meet(p, 5)
res.append(ok("picked player makes a key for the group it saw", got and got[0] == g and len(got[1]) == 32))
p, ks, g, lead = setup(False); [p.inbox.put(note(k)) for k in ks]
p.inbox.put(r.wrap(lead, p.key.pub, {"key": "11"*32, "players": g}))
got = try_meet(p, 5); res.append(ok("takes the key from the picked player", got == (g, bytes.fromhex("11"*32))))
p, ks, g, lead = setup(False); other = next(k for k in ks if k is not lead); [p.inbox.put(note(k)) for k in ks]
p.inbox.put(r.wrap(other, p.key.pub, {"key": "22"*32, "players": g}))
res.append(ok("refuses a key from a player who was not picked", try_meet(p, 1) is None))
while True:            # a list with a player whose note was never seen
    p, ks = player(3), [r.Key(), r.Key()]; g = sorted([p.me] + [k.pub.hex() for k in ks])
    if r.first(g) == ks[0].pub.hex(): break
p.inbox.put(note(ks[0])); p.inbox.put(r.wrap(ks[0], p.key.pub, {"key": "33"*32, "players": g}))
res.append(ok("refuses a list with a player it has not seen", try_meet(p, 1) is None))
while True:
    p, k = player(3), r.Key(); g = sorted([p.me, k.pub.hex()])
    if r.first(g) == k.pub.hex(): break
p.inbox.put(note(k)); p.inbox.put(r.wrap(k, p.key.pub, {"key": "44"*32, "players": g}))
res.append(ok("refuses a group that is too small", try_meet(p, 1) is None))
p, ks, g, _ = setup(True); p.inbox.put(note(ks[0])); p.inbox.put(note(ks[1], when=61))
res.append(ok("does not count a note of 61 seconds ago", try_meet(p, 2) is None))
p, ks, g, _ = setup(True); p.inbox.put(note(ks[0])); p.inbox.put(note(ks[1], slots=5))
res.append(ok("does not count a note for another kind of round", try_meet(p, 2) is None))
p, ks, g, _ = setup(True)
p.inbox.put(note(ks[0]))
bad = note(ks[1])
bad["content"] = bad["content"].replace("3", "3 ")
p.inbox.put(bad)
res.append(ok("does not count a note with a bad signature", try_meet(p, 2) is None))
p, ks, g, lead = setup(False); [p.inbox.put(note(k)) for k in ks]
for junk in ({}, {"players": g}, {"players": 5, "key": "11"*32}, {"players": [[1], {}], "key": "11"*32},
             {"players": g, "key": "11"}, {"players": g, "key": 7}, [], "x"):
    p.inbox.put(r.wrap(lead, p.key.pub, junk))
p.inbox.put(r.wrap(lead, p.key.pub, {"key": "55"*32, "players": g}))
got = try_meet(p, 5); res.append(ok("malformed invitations do no harm", got == (g, bytes.fromhex("55"*32))))
def start_test(left, lie=False):
    """Two players report on a step. The other one repeats what we say, or saw another time."""
    p, o = player(2), r.Key(); t = time.time(); p.names = sorted([p.me, o.pub.hex()]); p.round = b"k"*32; p.mine = {}
    p.states = {n: {"components": ["aa", t + left]} for n in p.names}
    def publish(m, *x, **k):
        if m["t"] == "stop": return
        for n in p.names:
            h = {k2: list(v) for k2, v in m["hashes"].items()}
            if lie and n != p.me: h = {k2: ["bb", v[1]] for k2, v in h.items()}
            p.states[n].update({k2: v for k2, v in h.items() if k2 not in p.states[n]})
    p.publish = publish
    p.together("components", "signatures"); return p.begin
for left, want in ((1, "is kept"), (-0.1, "is replaced by a later one"), (40, "stops the player")):
    t = time.time()
    try:
        begin = start_test(left)
        did = "sent too early" if time.time() < begin else "is kept" if begin == max(begin,
                t + left) and begin - t < left + 0.1 else "is replaced by a later one" if begin > t + 1 else "?"
    except SystemExit: did = "stops the player"
    res.append(ok(f"agreed start {left} s from now {want}", did == want))
try: start_test(1, lie=True); good = False
except SystemExit as why: good = "do not agree" in str(why)
res.append(ok("a player told another start time stops the round", good))
# a circuit that takes 40 s: what is sent must carry a new time, and count once
p = player(2); p.round, p.room, p.relays, p.tor, p.packets, p.sigs = b"k"*32, "00"*32, ["one", "two"], 1, [], {}
real_time, real_connect, skew, sent = time.time, r.Socket.connect, [0], []
class Slow:
    sock = types.SimpleNamespace(settimeout=lambda seconds: None)
    def send(self, m): sent.append((m[1], time.time()))
    def recv(self): return ["OK", "", True, ""]
    def close(self): pass
def connect(url, tor, seconds): skew[0] += 40 if url == "two" else 0; return Slow()
time.time = lambda: real_time() + skew[0]; r.Socket.connect = connect
body = {"t": "signature", "digits": "5", "sig": "00"}; e5 = p.sealed(r.Key(), body)
for url in p.relays: p.deliver(body, e5, url, [])
time.time, r.Socket.connect = real_time, real_connect
took = [p.handle(ev, r.load(r.decrypt(p.round, ev["content"]))) for ev, _ in sent]
res.append(ok("a slow circuit gets a new time and a new key",
              all(0 <= now - ev["created_at"] < 21 for ev, now in sent)
              and sent[1][0]["created_at"] > sent[0][0]["created_at"] and sent[0][0]["pubkey"] != sent[1][0]["pubkey"]))
res.append(ok("the same signature in two events counts once", took == [True, False] and len(p.sigs["5"]) == 1))
def deliver(fail, *relays):
    p.refused, tries, got = {}, dict.fromkeys(relays, 0), []
    body = {"t": "signature", "digits": "6", "sig": "00"}
    e = p.sealed(r.Key(), body)
    def connect(url, tor, seconds):
        tries[url] += 1
        if fail(url, tries[url]): raise OSError("down")
        return Slow()
    r.Socket.connect, r.time.sleep, nap = connect, lambda s: None, time.sleep
    try: [p.deliver(body, e, url, got) for url in relays]
    finally: r.Socket.connect, r.time.sleep = real_connect, nap
    return tries, got
res.append(ok("a message gets through after five failed tries",
              deliver(lambda url, n: n < 6, "ws://good") == ({"ws://good": 6}, ["ws://good"])))
res.append(ok("a dead relay gets three tries if another one has the message",
              deliver(lambda url, n: url == "ws://bad", "ws://good", "ws://bad") == ({"ws://good": 1, "ws://bad": 3},
                      ["ws://good"])))
waits = []; real_connect2 = r.Socket.connect
def patient(url, tor, seconds): waits.append(seconds); raise OSError("slow")
r.Socket.connect, r.time.sleep, nap = patient, lambda s: None, time.sleep
p.deliver({"t": "x"}, p.sealed(r.Key(), {"t": "x"}), "ws://slow", [])
r.Socket.connect, r.time.sleep = real_connect2, nap
res.append(ok("it gives up a slow circuit after 15 seconds, and then waits longer", waits == [15, 25] + [30] * 6))
res.append(ok("and eight if no other one has it", deliver(lambda url, n: True, "ws://bad") == ({"ws://bad": 8}, [])))
# the size of a message must not show what kind of component is in it
def component(kind, size, more={}):
    value = {"input": 2**60 - 1, "output": 1 - 2**60, "blank": 0}[kind]
    return {"t": "component", "kind": kind, "digits": "1" * 80, "value": value, "P": "ab" * 32,
            "spend": "cd" * 32 * (kind == "input"), "proof": bytes(32 + size * 64), **more}
p, kinds = player(3), ("input", "output", "blank"); p.round, p.room = b"k"*32, "00"*32
size = lambda m: len(json.dumps(p.sealed(r.Key(), m, lane=0)))
res.append(ok("an input, an output and a blank are equally long, for 2 to 10 players and 4 to 23 slots",
    all(len({len(r.dump(component(kind, n))) for kind in kinds}) == 1
        for n in {a * b for a in range(2, 11) for b in range(4, 24)})
        and len({size(component(kind, 230)) for kind in kinds}) == 1))
res.append(ok("a component arrives as it was sent",
              all(r.load(r.decrypt(p.round, p.sealed(r.Key(), m, lane=0)["content"])) == m
                  for m in (component(kind, 12) for kind in kinds))))
p.names, p.packets, m = [p.me], [], component("input", 12); e = {"pubkey": p.me}
res.append(ok("one with too much in front of the proof is refused, and so is a proof that is cut off or in the text",
    all(fails(lambda: p.handle(e, bad))
        for bad in ({**m, "more": "x" * r.HEAD}, {**m, "proof": bytes(32 + 12 * 64 - 1)}, {**m, "proof": "00"},
                    {**m, "proof": [0] * 128}, {k: v for k, v in m.items() if k != "proof"}))
    and not p.packets and p.handle(e, m) and len(p.packets) == 1))
# permessage-deflate negotiation and plain-relay fallback
import base64, socket, threading
big = r.make_event(r.Key(), r.KIND, [["p", "aa" * 32]], base64.b64encode(secrets.token_bytes(16384)).decode())
raw_len = len(json.dumps(["EVENT", "sub", big], separators=(",", ":")).encode())
relay = r.built_in_relay()
ws_sub = r.Socket.connect(relay, 0); ws_pub = r.Socket.connect(relay, 0)
ws_sub.send(["REQ", "sub", {"kinds": [r.KIND], "#p": ["aa" * 32]}])
time.sleep(0.05)
ws_pub.send(["EVENT", big])
got_ok, got_ev = ws_pub.recv(), ws_sub.recv()
res.append(ok("permessage-deflate negotiates and shrinks encrypted events on the wire",
    ws_sub.deflate and ws_pub.deflate and got_ok[0] == "OK" and got_ev[2] == big and ws_sub.wire_in < raw_len * 0.85))
ws_sub.close(); ws_pub.close()
srv = socket.create_server(("127.0.0.1", 0))
def plain_serve():
    conn, _ = srv.accept()
    pw = r.Socket(conn, False)
    while pw.file.readline().strip(): pass
    conn.sendall(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
    msg = pw.recv(); pw.send(["ECHO", msg]); pw.close()
threading.Thread(target=plain_serve, daemon=True).start()
ws_plain = r.Socket.connect(f"ws://127.0.0.1:{srv.getsockname()[1]}", 0)
ws_plain.send(["PING", 1]); echoed = ws_plain.recv(); ws_plain.close(); srv.close()
res.append(ok("falls back to uncompressed WebSocket when a relay does not offer deflate",
    not ws_plain.deflate and echoed == ["ECHO", ["PING", 1]]))
print(sum(res), "of", len(res)); sys.exit(not all(res))

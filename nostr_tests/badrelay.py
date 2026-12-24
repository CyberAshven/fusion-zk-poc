"""Whole rounds of five players through a relay that misbehaves. Start it in the folder of nostr_round.py.

  python3 nostr_tests/badrelay.py CASE

hide   it never shows the note of one player to two others
late   it holds back the note of one player until after the start
flood  someone posts 300 junk notes and repeats every good one 50 times
lossy  every player misses a part of all messages of the round, also when they are sent again. LOSS=0.1, or
       0.3 for only the components, signatures and proofs
dead   at the start the connection of one player dies without a word
slow   the first connection of every player for the large messages brings only 2 KB per second
control one player's connection for the short messages stops answering in the middle of the round
still  one player stands still for 8 seconds right before the start, so all have to take a new time"""
import pathlib, sys; sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
import inspect, json, os, random, secrets, signal, subprocess, threading, time
import nostr_round as r
case, wave, work = sys.argv[1], 30, 14
src = inspect.getsource(r.built_in_relay)
a = "        return e[\"kind\"] in q[\"kinds\"]"; assert src.count(a) == 1
src = src.replace(a, "        if hook(e, q, subs): return False\n" + a)
a = " if kept.get(name) != e else []"; assert src.count(a) == 1
if case == "flood": src = src.replace(a, "")        # this relay passes on every repeat
order, start, victim, blind = [], [0], [None], set()
a = "                msg = ws.recv()\n"
assert src.count(a) == 1
src = src.replace(a, a + "                stall(ws, subs, msg)\n")
lost, dead, loss, reached = [0, 0], [None], float(os.environ.get("LOSS", "0.3")), {}
def owner(q, subs):
    """The connection behind a query, and who listens on it."""
    ws = next((w for (w, s), x in list(subs.items()) if x is q), None)
    return ws, next((x["#p"][0] for (w, s), x in list(subs.items()) if w is ws and s == "mail"), None)
control, closed, stopped = [], set(), [None]
def stall(ws, subs, msg=None):
    if case == "slow":      # the first five that listen to nothing but large messages
        for w in {w for w, name in list(subs)}:
            if w not in large and len(large) < 5 and (w, "large") in subs: large.append(w)
    if case == "control" and msg:
        if msg[0] == "REQ" and msg[1] == "notes": control.append(ws)     # the connection for the short messages
        elif ws in control and msg[0] == "CLOSE" and msg[1] in ("mail", "notes"): closed.add(ws)
        elif stopped[0] is None and ws in closed and msg[0] == "EVENT" and msg[1]["kind"] == r.KIND:
            stopped[0] = ws; print("control: the short-message connection of one player stops answering", flush=True)
        if stopped[0] is ws: time.sleep(10**6)
    if case != "dead" or time.time() < start[0] - 1: return
    if dead[0] is None: dead[0] = ws
    if dead[0] is ws: time.sleep(10**6)
def hook(e, q, subs):
    if case == "dead": return dead[0] is not None and owner(q, subs)[0] is dead[0]
    if case == "control": return stopped[0] is not None and owner(q, subs)[0] is stopped[0]
    if case == "lossy" and e["kind"] == r.KIND and q["kinds"] == [r.KIND] and owner(q, subs)[1] != q["#p"][0] and \
            (loss < 0.3 or len(e["content"]) > 3000 or e["pubkey"] not in order):
        lost[1] += 1; gone = random.random() < loss; lost[0] += gone
        if e["pubkey"] not in order: reached[e["id"]] = reached.get(e["id"], 0) + (not gone)
        return gone
    if e["kind"] == r.KIND: return False
    if e["kind"] == r.NOTE:
        if e["pubkey"] not in order: order.append(e["pubkey"])
        if victim[0] is None and len(order) == 3: victim[0] = e["pubkey"]       # the third to arrive
        if e["pubkey"] == victim[0] and case == "late": return time.time() < start[0] + 1
        if e["pubkey"] == victim[0] and case == "hide":
            ws = next((w for (w, s), x in list(subs.items()) if x is q), None)
            who = next((x["#p"][0] for (w, s), x in list(subs.items()) if w is ws and s == "mail"), None)
            return who in order[:2]
    return False
real_send, large = r.Socket.send, []
def slow_send(self, what):
    if case == "slow" and what[0] == "EVENT" and self in large: time.sleep(len(json.dumps(what)) / 2000)
    real_send(self, what)
r.Socket.send = slow_send
env = dict(vars(r), hook=hook, stall=stall); exec(src, env); relay = env["built_in_relay"]()
while time.time() % wave > 6: time.sleep(0.1)
start[0] = (int(time.time()) // wave + 1) * wave; name = secrets.token_hex(6); out = [[] for _ in range(5)]
def play(n):
    time.sleep(1.5 * n)
    p = subprocess.Popen([sys.executable, "-u", os.environ.get("SCRIPT", "nostr_round.py"), "--join", name, "--wave",
                          str(wave), "--work", str(work), "--slots", "5", "--jitter", "1", "--wait",
                          "30" if case == "dead" else "8", "--relay", relay], stdout=subprocess.PIPE,
                          stderr=subprocess.STDOUT, text=True)
    timer = threading.Timer(start[0] + (75 if case in ("hide", "late", "flood") else 150) - time.time(), p.kill)
    timer.start()
    for l in p.stdout:
        if case == "still" and n == 1 and "have their proofs ready" in l:
            p.send_signal(signal.SIGSTOP)
            print("still: player 2 stands still for 8 seconds", flush=True)
            time.sleep(8)
            p.send_signal(signal.SIGCONT)
        out[n].append((time.time() - start[0], l.rstrip()))
    timer.cancel()
def flood():
    ws = r.Socket.connect(relay, 0); time.sleep(8); pool, turn = "zk-fusion-demo-" + name, start[0] // wave; sent = 0
    for n in range(300):
        e = r.make_event(r.Key(), r.NOTE, [["t", pool]], json.dumps({"players": 10, "slots": 5, "memory": n}))
        ws.send(["EVENT", e])
        sent += 1
    good = r.Socket.connect(relay, 0); good.send(["REQ", "x", {"kinds": [r.NOTE], "#t": [pool]}]); got = []
    good.sock.settimeout(2)
    try:
        while True:
            m = good.recv()
            if m[0] == "EVENT" and r.zero_bits(r.event_id(m[2])) >= work: got.append(m[2])
    except OSError: pass
    for e in got:
        for n in range(50): ws.send(["EVENT", e]); sent += 1
    print(f"flood: {sent} notes sent, {len(got)} good ones repeated", flush=True)
ts = [threading.Thread(target=play, args=(n,)) for n in range(5)] + ([threading.Thread(target=flood)] if case == "flood"
                                                                     else [])
for t in ts: t.start()
for t in ts: t.join()
for n, o in enumerate(out):
    x = next((json.loads(l[7:]) for _, l in o if l.startswith("RESULT ")), None)
    held = " (the one whose note was held back)" * bool(x and x["me"] == victim[0] or not x and case == "late")
    print(f"{case} | player {n + 1}{held}: " + (f"wave {x['wave'] * wave - start[0]:+d} s, {x['outcome']} with "
          f"{len(x['players'])}, {x['seconds']} s" if x else f"no round, last line: {o[-1][1][9:] if o else ''}"))
if case == "lossy":
    print(f"{lost[0]} of {lost[1]} deliveries were lost, {sum(not n for n in reached.values())} of {len(reached)} "
          "components and signatures reached nobody")
if case in ("lossy", "dead", "slow", "control", "still"):
    longest = max(out, key=len); print("\n".join(f"  {t:+6.1f} {l}" for t, l in longest if not l.startswith("RESULT")))

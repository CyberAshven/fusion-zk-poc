"""Checks for --wave and --work, for messages that get lost, and for relays that stop answering. No network, takes a minute.

  python3 nostr_tests/waves.py"""
import pathlib, sys; sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
import json, queue, secrets, time
import nostr_round as r
res = []
def ok(name, v): res.append(bool(v)); print(("pass " if v else "FAIL ") + name)
runs = [0]; real_memory = r.memory_work
def counted(*a): runs[0] += 1; return real_memory(*a)
r.memory_work = counted

def player(wave=120, work=0, size=10, starts_in=30, key=None):
    """A player whose wave starts in so many seconds."""
    p = object.__new__(r.Player); p.key = key or r.Key(); p.me = p.key.pub.hex()
    p.__dict__.update(size=size, least=3, slots=4, pool="t", hidden=False, wait=2, jitter=0, late=0, awaited=list,
                      posts=[], margin=1, cheat=None, start=time.time(),
        inbox=queue.Queue(), seen=set(), bytes_in=0, notes={}, gone=set(), names=[], refused={}, sent=0, largest=0,
        over=False,
        wave=wave, work=work, cutoff=min(20, wave // 6), group=[], invites={}, checked={}, missed=0, ahead=0,
        halted=set(), begin=0, again=3, note=[], out=[], said=[], regs={}, subs={}, lists={}, states={}, mine={},
        has={}, packets=[], proofs=[], sigs={}, room='00' * 32)
    p.turn = 10**6; shift[0] = p.turn * wave - starts_in - real_time()
    p.publish = lambda body, event=None: p.out.append(event or body)
    p.say, p.tell = p.said.append, lambda m: None
    return p
real_time, shift = time.time, [0]
r.time.time = lambda: real_time() + shift[0]

def note(p, key, when=None, bits=None, memory=None, **changes):
    """What another player would post for the wave of p, or a wrong one."""
    n = {"players": p.size, "slots": p.slots, **changes}
    bits = p.work if bits is None else bits
    if p.work or memory is not None:
        n["memory"] = memory if memory is not None else next(i for i in range(10**6)
                                                             if real_memory(p.pool, p.wave, p.turn, key.pub.hex(),
                                                                     i) >= r.MEMORY_BITS)
    past = 0 if when is None else int(time.time()) - when
    return r.make_event(key, r.NOTE, [["t", p.pool]], json.dumps(n), past, bits)

# which wave a note belongs to
p = player(starts_in=15); start = p.turn * p.wave
ok("signed one second before the cutoff: this wave", p.turn_of(start - p.cutoff - 1) == p.turn)
ok("signed at the cutoff: the next wave", p.turn_of(start - p.cutoff) == p.turn + 1)
ok("a wave takes notes for exactly its own length",
   p.turn_of(start - p.cutoff - p.wave) == p.turn and p.turn_of(start - p.cutoff - p.wave - 1) == p.turn - 1)
ok("a note one second before the cutoff counts", p.counts(note(p, r.Key(), start - p.cutoff - 1)))
ok("a note at the cutoff does not", p.counts(note(p, r.Key(), start - p.cutoff)) is None)
ok("a note for a round with other slots does not",
   p.counts(note(p, r.Key(), start - 21, slots=5)) is None and p.counts(note(p, r.Key(), start - 21, slots=4)))
k = r.Key(); e = note(p, k, start - 21)
ok("it counts for the key that signed it", p.counts(e) == k.pub.hex())
def raises(f):
    try: return f() is None
    except (ValueError, StopIteration): return True
ok("a note with a changed time does not count", raises(lambda: p.counts({**e, "created_at": e["created_at"] - 1})))

# proof of work
p = player(work=10); k = r.Key(); e = note(p, k); got = r.zero_bits(r.event_id(e))
ok("a note with the work counts", p.counts(e) == k.pub.hex())
p.work = got; ok(f"exactly the {got} zero bits it has are enough", p.counts(e) == k.pub.hex())
p.work = got + 1; ok("one bit more is refused", p.counts(e) is None)
p.work = 10
ok("the nonce does not work for another key", r.zero_bits(r.event_id({**e, "pubkey": r.Key().pub.hex()})) < 10)
low = next(i for i in range(1000) if real_memory(p.pool, p.wave, p.turn, k.pub.hex(), i) == r.MEMORY_BITS - 1)
high = next(i for i in range(1000) if real_memory(p.pool, p.wave, p.turn, k.pub.hex(), i) == r.MEMORY_BITS)
ok("exactly enough Argon2id bits count", p.counts(note(p, k, memory=high)) == k.pub.hex())
ok("one Argon2id bit less does not", p.counts(note(p, k, memory=low)) is None)
ok("no Argon2id nonce does not",
   p.counts(r.make_event(k, r.NOTE, [["t", "t"]], json.dumps({"players": 10, "slots": 4, "memory": "x"}), 0,
                         10)) is None)
body = json.loads(e["content"]); runs[0] = 0
for i in range(200):        # the flood that was possible before: one piece of cheap work, many expensive checks
    body["memory"] = 10**6 + i
    try: p.counts({**e, "content": json.dumps(body)})
    except (ValueError, StopIteration): pass
ok(f"200 other Argon2id nonces behind one piece of work cost {runs[0]} Argon2id runs", runs[0] == 0)
p.checked, runs[0] = {}, 0
for i in range(200): p.counts(e)
ok(f"the same note 200 times costs {runs[0]} Argon2id run", runs[0] == 1)

# a damaged copy that arrives first
p = player(starts_in=30); k = r.Key(); e = note(p, k)
for bad in ({**e, "sig": "00" * 64}, {**e, "content": e["content"] + " "}, {**e, "tags": 5}, {}, 7, None):
    p.inbox.put(bad)
p.inbox.put(e); p.enter = lambda: None; p.notes = {p.me: note(p, p.key)}
def listen(p, seconds):
    class Stop(Exception): pass
    get, until = p.inbox.get, real_time() + seconds
    def limited(timeout):
        if real_time() > until: raise Stop
        return get(timeout=0.02)
    p.inbox.get = limited
    try: return p.gather()
    except Stop: return None
    finally: p.inbox.get = get
listen(p, 0.5)
ok("a damaged copy of a note that comes first does not hide the good one", set(p.notes) == {p.me, k.pub.hex()})

# a note that is padded to make the invitation too big
size = lambda e: len(json.dumps(json.dumps(e)))
def padded(p, key, fill, total):
    """A note that counts except for its size, which is exactly total."""
    def make(n, more=0):
        return r.make_event(key, r.NOTE, [["t", p.pool], ["x", fill * n], ["y", "a" * more]],
                            json.dumps({"players": p.size, "slots": p.slots}))
    n = (total - size(make(0))) // (size(make(1)) - size(make(0))); return make(n, total - size(make(n)))
p = player(); k = r.Key()
ok(f"a note of {r.NOTE_LIMIT} bytes counts and one more byte does not",
   p.counts(padded(p, k, "a", r.NOTE_LIMIT)) and p.counts(padded(p, k, "a", r.NOTE_LIMIT + 1)) is None)
worst = max(len(json.dumps(r.wrap(k, k.pub,
                                  {"key": "11" * 32, "players": ["0" * 64] * 10,
                                   "notes": [padded(p, r.Key(), fill, r.NOTE_LIMIT) for _ in range(10)]}),
            separators=(",", ":"))) for fill in ("a", '"', "\\", "\n", "\1", "é"))
ok(f"ten of them, with anything in them, fit into one event ({worst} bytes)", worst < r.EVENT_LIMIT)

# times that are not times, and text that cannot be read
def refused(f):
    try: f()
    except (OSError, *r.UNREADABLE): return True
for when in (10**400, -10**400, -1, 2**40, 1.5, float("inf"), "5", None, True):
    p = player(); k = r.Key(); e = {**note(p, k), "created_at": when}; i = r.sha(r.event_text(e))
    e.update(id=i.hex(), sig=k.sign(i).hex())
    if not (refused(lambda: p.counts(e)) and refused(lambda: r.event_ok(e))): break
else: when = "all"
ok(f"a time that is not a plain number is refused ({when if when == 'all' else str(when)[:20]})", when == "all")

# clocks
p = player(starts_in=60); k = r.Key(); now = int(time.time())
ok("a note signed 5 seconds ahead counts and one of 6 seconds does not",
   p.counts(note(p, k, now + 5)) == k.pub.hex() and p.counts(note(p, k, now + 6)) is None and "slow" in p.hint())
e = note(p, k, now + 6)
p.counts(e)
shift[0] += 30
ok("later it does, because the list of the picked player may have it", p.counts(e) == k.pub.hex())
def agreed(ahead):
    """What happens when the latest start time in the reports is this many seconds away, with a margin of 1."""
    p = player()
    p.names, sleep, r.time.sleep = ["a", "b"], time.sleep, lambda s: None
    p.keep = lambda *a: None
    p.states = {"a": {"x": ("", time.time())}, "b": {"x": ("", time.time() + ahead)}}
    news = []
    def same(step, *a):
        if step.startswith("new "):
            news.append(step)
            [known.update({step: ("", time.time() + 1)}) for known in p.states.values()]
        return True
    p.same = same
    try: p.together("x", "y"); return "goes on" + " with a new time" * len(news)
    except SystemExit as why: return str(why)
    finally: r.time.sleep = sleep
ok("an agreed start that is too far away stops it",
   agreed(5.9) == "goes on" and "clocks" in agreed(6.1) and agreed(0.3) == "goes on")
ok("one that is too close is replaced by a new one", agreed(0.2) == agreed(-3) == "goes on with a new time")
def held_up(seconds):
    """The same, when something holds the player up while it waits for the start."""
    p = player()
    p.names, p.states, p.same = ["a"], {"a": {"x": ("", time.time() + 1)}}, lambda *a: True
    p.keep = lambda *a: shift.__setitem__(0, shift[0] + 1 + seconds)
    try: p.together("x", "y"); return "goes on"
    except SystemExit as why: return str(why)
ok("a player that is held up stops instead of sending late", held_up(0.9) == "goes on" and "not ready" in held_up(1.1))

# groups
def grouping(n, size=10):
    names = [secrets.token_hex(32) for _ in range(n)]; p = player(size=size); out = set()
    for me in names:
        p.me = me; g = p.group_of(set(names)); out.add(tuple(g))
        if me not in g: return None
    return sorted(map(len, out)) if sorted(x for g in out for x in g) == sorted(names) else None
for n, want in ((3, [3]), (10, [10]), (11, [5, 6]), (20, [10, 10]), (21, [7, 7, 7])):
    ok(f"{n} players make groups of {want}, the same for everyone", grouping(n) == want)

# invitations
def table(n, starts_in=-0.01, missing=0, lead=None):
    """Player p and n - 1 others. p has not seen the notes of `missing` of them."""
    while True:
        p = player(starts_in=30)
        ks = [r.Key() for _ in range(n - 1)]
        names = sorted([p.me] + [k.pub.hex() for k in ks])
        head = next((k for k in ks if k.pub.hex() == r.first(names)), None)
        if (head is None) == (lead == "me"): break
    notes = {k.pub.hex(): note(p, k) for k in ks}; notes[p.me] = note(p, p.key)
    unseen = [k.pub.hex() for k in ks if k is not head][:missing] if head else [k.pub.hex() for k in ks][:missing]
    p.notes = {x: e for x, e in notes.items() if x not in unseen}; assert all(p.counts(e) for e in notes.values())
    p.checked = {}; shift[0] += 30 - starts_in
    return p, ks, names, head, notes, unseen
KEY = bytes.fromhex("11" * 32)
def used(p, seconds=1.2):
    """Whether it goes on with the key that was sent. It may be the picked one for the list it has itself, and then
    uses its own."""
    got = listen(p, seconds); return got is not None and got[1] == KEY
def invitation(p, sender, names, notes, key="11" * 32):
    return r.wrap(sender, p.key.pub, {"key": key, "players": names, "notes": notes})
p, ks, names, head, notes, _ = table(4); p.inbox.put(invitation(p, head, names, []))
ok("takes the key from the picked player", listen(p, 3) == (names, KEY))
p, ks, names, head, notes, un = table(4, missing=1); p.inbox.put(invitation(p, head, names, list(notes.values())))
ok("a player that missed a note takes it from the invitation", listen(p, 3) == (names, KEY))
p, ks, names, head, notes, un = table(4, missing=1)
late = notes[un[0]]
p.inbox.put(late)
p.inbox.put(invitation(p, head, names, list(notes.values())))
ok("also when that note reached it after the start", listen(p, 3) == (names, KEY))
p, ks, names, head, notes, un = table(4, missing=1)
p.inbox.put(invitation(p, head, names, [notes[x] for x in names if x not in un]))
ok("refuses a list with a player whose note nobody shows", not used(p))
p, ks, names, head, notes, un = table(4, missing=1)
old = note(p, next(k for k in ks if k.pub.hex() == un[0]), p.turn * p.wave - p.cutoff)
p.inbox.put(invitation(p, head, names, [old if x in un else notes[x] for x in names]))
ok("refuses a list with a note for another wave", not used(p))
def later(seconds):
    p, ks, names, head, notes, _ = table(4)
    shift[0] += seconds
    e = invitation(p, head, names, [])
    shift[0] -= seconds
    p.inbox.put(e)
    return used(p, 1.2)
ok("refuses a key that was signed more than 5 seconds in the future", later(4) and not later(7))
p, ks, names, head, notes, _ = table(4)
other = next(k for k in ks if k is not head)
p.inbox.put(invitation(p, other, names, list(notes.values())))
ok("refuses a key from a player who was not picked", not used(p))
p, ks, names, head, notes, _ = table(4); less = [x for x in names if x != p.me]
p.inbox.put(invitation(p, next(k for k in ks if k.pub.hex() == r.first(less)), less, list(notes.values())))
ok("refuses a list without itself", not used(p))
def limits(n):
    p, ks, names, head, notes, _ = table(4); p.size = 10
    while True:
        more = ks + [r.Key() for _ in range(n - 4)] if n > 4 else ks[:n - 1]
        names = sorted([p.me] + [k.pub.hex() for k in more])
        head = next((k for k in more if k.pub.hex() == r.first(names)), None)
        if head: break
        ks = [r.Key() for _ in ks]
    before = p.turn * p.wave - 60
    p.notes = {k.pub.hex(): note(p, k, before) for k in more + [p.key]}; p.group = names
    return p.fair(head.pub.hex(), names, [], 0)
ok("a list of 10 is accepted and one of 11 is not", limits(10) and not limits(11))
ok("a list of 3 is accepted and one of 2 is not", limits(3) and not limits(2))
def sizes(tier, *offers, seen=None):
    """Whether p accepts this size of outputs. The first offer is its own, and the last note comes with the key. With
    seen, p has another note of that player already."""
    p, ks, names, head, notes, _ = table(len(offers)); before = p.turn * p.wave - 60
    more = [head] + [k for k in ks if k is not head]
    p.notes = {k.pub.hex(): note(p, k, before, tiers=t) for k, t in zip([p.key] + more, offers)}
    last = p.notes.pop(more[-1].pub.hex())
    if seen: p.notes[more[-1].pub.hex()] = note(p, more[-1], before - 1, tiers=seen)
    p.inbox.put(r.wrap(head, p.key.pub, {"key": "11" * 32, "players": names, "tier": tier, "notes": [last]}))
    return used(p, 1.2) and p.tier == tier
ok("a size of outputs that fits everybody is accepted", sizes(20, [10, 20], [20], [20, 30], [20]))
ok("and one that does not fit somebody is not", not sizes(20, [10, 20], [20], [20], [10, 30])
   and not sizes(20, [10], [20], [20], [20]) and not sizes([20], [20], [20], [20], [20]))
ok("a player that posts two different notes does not keep the others from playing",
   sizes(20, [20], [20], [20], [20], seen=[10]) and sizes(20, [20], [20], [20], [10], seen=[20])
   and not sizes(20, [20], [20], [20], [10], seen=[30]))
ok("size 0 is one like the others", sizes(0, [0], [0], [0], [0]) and not sizes(20, [20], [20], [20], [0]))
# two players saw different notes, so there are two lists
while True:
    p, ks, names, head, notes, un = table(5, missing=0)
    short = names[:]
    short.remove(next(x for x in names if x not in (p.me, r.first(names))))
    second = next((k for k in ks if k.pub.hex() == r.first(short)), None)
    if second and second is not head: break
p.inbox.put(invitation(p, second, short, list(notes.values()), "22" * 32))
p.inbox.put(invitation(p, head, names, list(notes.values())))
ok("with two lists everyone takes the longer one", listen(p, 3) == (names, KEY))
p, ks, names, _, notes, _ = table(4, lead="me"); got = listen(p, 3)
ok("the picked player sends the key and all notes to each of the others",
   got and got[0] == names and len(p.out) == 3 and all(
    r.unwrap(k, e)[2] == {"key": got[1].hex(), "players": names, "tier": 0, "notes": [notes[x] for x in names]} for k,
    e in ((k, next(e for e in p.out if ["p", k.pub.hex()] in e["tags"])) for k in ks)))
p, ks, names, head, notes, _ = table(4); p.wait = 0.3
listen(p, 1.2)
ok("a picked player that stays silent is left out", head.pub.hex() in p.gone and any("silent" in t for t in p.said))
p, ks, names, head, notes, _ = table(3)
p.gone = {ks[0].pub.hex()}
called = []
p.enter = lambda: (called.append(1), setattr(p, "turn", p.turn + 1))
listen(p, 0.3); ok("two are not enough, so it waits for the next wave", called == [1])
p, ks, names, head, notes, _ = table(4); p.inbox.put(note(p, r.Key(), p.turn * p.wave - 60)); listen(p, 0.3)
ok("a note that arrives after the start is not added to the list", set(p.notes) == set(names))
# hidden notes
p = player(starts_in=30, work=6); p.hidden = True; k = r.Key(); start = p.turn * p.wave
def hide(when, work=6):
    real, r.time.time = r.time.time, lambda: when
    try:
        n = next(i for i in range(10**6) if real_memory(p.pool, p.wave, p.turn, k.pub.hex(), i) >= r.MEMORY_BITS)
        return r.wrap(k, p.boxes()[0].pub, {"players": 10, "slots": 4, "memory": n}, r.WRAP, [], 2, work)
    finally: r.time.time = real
ok("a hidden note counts, and only the pool key shows who posted it",
   p.counts(e := hide(start - 25)) == k.pub.hex() and k.pub.hex() not in json.dumps(e))
last, late = hide(start - p.cutoff - 1), hide(start - p.cutoff); shift[0] += 20      # now neither is in the future
ok("a hidden note counts until the cutoff", p.counts(last) == k.pub.hex() and p.counts(late) is None)
while r.zero_bits(r.event_id(e := hide(start - 25, 0))) >= 6: pass
ok("a hidden note without the work does not", p.counts(e) is None)
# registrations
p, k = player(), r.Key()
p.names, secret = [k.pub.hex()], r.poc.make_player(4, 1)
blind = sum(s.s for s in secret) % r.poc.Q
def register(blind, n=4):
    rows = b"".join(x.C + x.A + x.image for x in (s.register(b"1" * 32) for s in secret[:n]))
    return p.handle(r.make_event(k, r.KIND, [], "x"), {"t": "registration", "rows": r.b64(rows), "blind": hex(blind)})
ok("a registration that does not balance or has other slots is dropped",
   not register((blind + 1) % r.poc.Q) and not register(blind, 3) and not p.regs)
ok("a good one is kept, and only once", register(blind) and not register(blind) and set(p.regs) == {k.pub.hex()})
# memory work
a = ["t", 120, p.turn, "aa", 7]
bits = {real_memory(*a[:i], other, *a[i + 1:]) for i, other in enumerate(["u", 360, p.turn + 1, "ab", 8])}
same = [r.sha(json.dumps(x).encode())
        for x in (a, *([*a[:i], o, *a[i + 1:]] for i, o in enumerate(["u", 360, p.turn + 1, "ab", 8])))]
ok("the memory work is for one pool, wave length, wave, key and nonce",
   len(set(same)) == 6 and real_memory(*a) == real_memory(*a))
# posting
checks, real_ok = [0], r.event_ok
def counted_ok(e): checks[0] += 1; return real_ok(e)
p = player()
e = note(p, r.Key(), p.turn * p.wave - p.cutoff)
r.event_ok = counted_ok
p.counts(e)
r.event_ok = real_ok
ok("a public note for another wave is dropped before its signature is checked", checks[0] == 0)
p = player(work=8, starts_in=60); p.turn = 0; p.queries = lambda: {"mail": 0, "notes": 0}; r.Player.enter(p)
ok("its own note counts for the wave it says", p.counts(p.out[0]) == p.me and p.turn == 10**6)
p = player(work=8, starts_in=19); p.turn = 0; p.queries = lambda: {"mail": 0, "notes": 0}; r.Player.enter(p)
ok("after the cutoff it posts for the next wave", p.counts(p.out[0]) == p.me and p.turn == 10**6 + 1)
p = player(starts_in=60); p.turn, calls, real_make = 0, [], r.make_event
p.queries = lambda: {"mail": 0, "notes": 0}
def slow(*a, **k):
    calls.append(1); e = real_make(*a, **k); shift[0] += 55 if len(calls) == 1 else 0; return e
r.make_event = slow; r.Player.enter(p); r.make_event = real_make
ok("if the work took until just before the start, it posts for the next wave",
   len(calls) == 2 and p.turn == 10**6 + 1 and p.counts(p.out[-1]) == p.me)
# messages that get lost
import threading
class Any(dict): __missing__ = lambda self, k: {"t": "x", "d": 1}      # for the liar, who lists what it does not have
def settled(have, lose=lambda frm, to, m: False, liar=None, n=4, late=None, wait=0.6, goes_on=False):
    """Players that each start with some messages agree on them. lose() says which deliveries fail. Returns the result
    of each, and all that was sent."""
    ps, out, log = [player() for _ in range(n)], [None] * n, []
    names = sorted(p.me for p in ps)
    ps.sort(key=lambda p: p.me)
    for i, p in enumerate(ps):
        p.__dict__.update(names=names, states={}, mine={}, packets=[], round=b"k" * 32, wait=wait)
        got = Any({str(d): {"t": "x", "d": d} for d in have[i]})
        def publish(m, event=None, i=i):
            if i == liar: m = {**m, "has": {k: ["nobody has this"] for k in m.get("has", ())}}
            log.append((i, "list" if m.get("has") else m["t"], m.get("d")))
            e = r.make_event(ps[i].key, r.KIND, [], r.encrypt(b"k" * 32, json.dumps({**m, "n": len(log)})))
            for j, q in enumerate(ps):
                if not lose(i, j, m): q.inbox.put(e)
        def handle(e, m, p=p, got=got, real=p.handle):
            if m["t"] != "x": return real(e, m)
            new = str(m["d"]) not in got; got[str(m["d"])] = {"t": "x", "d": m["d"]}; return new
        p.publish, p.handle = publish, handle
        def go(i=i, p=p, got=got):
            if late == i: real_sleep(1)
            try:
                step = p.settle("things", lambda: r.sha(json.dumps(sorted(got)).encode()), lambda: got)
                if goes_on:     # to the next step, like in a round, and ends like one
                    p.agree("next step", b"1" * 32)
                    for _ in range(3): p.report(); real_sleep(1)
                out[i] = step, sorted(got)
            except SystemExit as why: out[i] = str(why)
        p.go = go
    ts = [threading.Thread(target=p.go) for p in ps]; [t.start() for t in ts]; [t.join() for t in ts]
    return out, [x for x in log if x[1] == "x"], [x for x in log if x[1] == "list"]
real_sleep, shift[0] = time.sleep, 0; full = {1, 2, 3}
def lossy(kind, to_whom, times):        # loses the first deliveries of everything of one kind to some players
    seen = []
    def lose(frm, to, m):
        key = to, frm if kind == "list" else m.get("d")
        if ("list" if m.get("has") else m["t"]) != kind or to not in to_whom or seen.count(key) == times: return False
        seen.append(key); return True
    return lose
from concurrent.futures import ThreadPoolExecutor
cases = dict(same=([full] * 4,), missing=([full, full, {1, 3}, {2, 3}],), all_different=([{1}, {2}, {3}, {4}],),
    lost_again=([full, full, full, {1}], lossy("x", [3], 2)),
    mute=([full, full, full, {1}], lambda frm, to, m: m["t"] == "x" and frm < 2),
    hopeless=([full, full, full, {1}], lambda frm, to, m: m["t"] == "x" and to == 3),
    lost_list=([{1, 3}, full, {1, 3}, {1, 3}], lossy("list", [1], 1), None, 4, None, 8),
    liar=([full, full, full, {1}], lambda *a: False, 1))
with ThreadPoolExecutor() as pool: got = dict(zip(cases, pool.map(lambda c: settled(*c), cases.values())))
out, again, lists = got["same"]
ok("players that have the same messages send none again and no lists",
   out == [("things", ["1", "2", "3"])] * 4 and not again and not lists)
out, again, lists = got["missing"]
ok("missing messages are sent again, each by two players, and then all have them",
   out == [("things, try 2", ["1", "2", "3"])] * 4 and len(set(again)) == 4
   and sorted(d for _, _, d in again) == [1, 1, 2, 2])
out, again, lists = got["all_different"]
ok("also when every player has something else",
   out == [("things, try 2", ["1", "2", "3", "4"])] * 4
   and sorted((i, d) for i, _, d in again) == [(0, 1), (1, 2), (2, 3), (3, 4)])
out, again, lists = got["lost_again"]
ok("a message that gets lost again is sent once more",
   out == [("things, try 3", ["1", "2", "3"])] * 4 and sorted(d for _, _, d in again) == [2] * 4 + [3] * 4)
out, again, lists = got["mute"]
ok("if two of the three that have it are not heard, the third is asked at the next try",
   all(type(o) is tuple and o[0] in ("things, try 2", "things, try 3") and o[1] == ["1", "2", "3"] for o in out)
   and {i for i, _, d in again if d == 2} >= {2})
out, again, lists = got["hopeless"]
ok("after four tries it stops", all("do not agree on things" in str(o) for o in out) and len(again) == 12)
out, again, lists = got["lost_list"]
ok("a player that missed the lists gets them again, while the others wait for what only it has",
   out == [("things, try 2", ["1", "2", "3"])] * 4)
out, again, lists = got["liar"]
ok("a false list costs time and nothing else", out == [("things, try 2", ["1", "2", "3"])] * 4)
import random
chance = random.Random(7)
def often(frm, to, m): return frm != to and chance.random() < 0.15
with ThreadPoolExecutor() as pool:
    many = list(pool.map(lambda n: settled([full, {1, 2}, {2, 3}, {3}], often, None, 4, None, 6, True), range(8)))
agreed_on = sum(all(type(o) is tuple and o[1] == ["1", "2", "3"] for o in out) for out, _, _ in many)
# the last report can get lost each time
ok(f"with 15 % of all messages lost, reports and lists too, {agreed_on} of 8 groups agree", agreed_on >= 7)
# the last report before a quiet time
p = player()
p.names, p.same, t0 = ["a"], lambda *a: True, real_time()
shift[0] = 0
p.states = {"a": {"x": ("", time.time() + 4.4)}}
p.margin = 5
p.mine = {"x": 1}
p.together("x", "y")
took = real_time() - t0
ok(f"while waiting for the agreed start it repeats its report, and then starts in time ({took:.2f} of 4.40 s)",
   p.out == [{"t": "state", "hashes": {"x": 1}, "has": {}}] and 4.39 < took < 4.5)
import io, contextlib
def ending(after):
    """How long a player stays after its result, and what it sends. The other one is ready after so many seconds."""
    p, o = player(), r.Key()
    p.names, p.round, p.wait, p.again, t0 = sorted([p.me, o.pub.hex()]), b"k" * 32, 2, 0.3, real_time()
    p.states = {n: {"signatures": ("aa", 0)} for n in p.names}
    send = lambda k, m: p.inbox.put(r.make_event(k, r.KIND, [], r.encrypt(b"k" * 32, json.dumps(m))))
    real = p.publish
    def publish(m, event=None): real(m); send(p.key, m)
    p.publish = publish
    if after is not None:
        threading.Timer(after, send, (o, {"t": "state", "hashes": {"end": ["", 0]}, "has": {}})).start()
    p.finish("x", []); return real_time() - t0, p.out
with contextlib.redirect_stdout(io.StringIO()), ThreadPoolExecutor() as pool:
    (soon, out), (never, _) = pool.map(ending, (1.2, None))
ok(f"at the end it repeats its report until the others are there too ({soon:.1f} of 1.2 s), but not for ever "
   f"({never:.1f} of 2 s)", 1.2 <= soon < 2 <= never < 3.1 and len(out) >= 3
   and all(m["t"] == "state" and "end" in m["hashes"] for m in out))
p = player()
p.wait, calls, reports, held = 0.1, [], [], {"a": 1}
p.same = lambda *a: calls.append(1) or len(calls) > 1
p.keep = lambda *a: None
def everyone(what, listed, each=None): reports.append(p.has); p.lists = {s: {p.me: set(h)} for s, h in p.has.items()}
p.everyone, p.names = everyone, [p.me]
p.settle("things", lambda: b"", lambda: held, lambda: held.update(late=2))
ok("what came while it waited is on its list too", reports == [{"things": ["a", "late"]}])
p = player()
e = note(p, r.Key())
p.inbox.put(e)
p.inbox.put(e)
first = p.news(1)
size_of = len(json.dumps(e, separators=(",", ":")))
try: p.news(1); again_too = True
except queue.Empty: again_too = False
ok("the same event from a second relay counts as received, but is not used again",
   first == e and not again_too and p.bytes_in == 2 * size_of)

# a relay that stops reading
import base64, hashlib, socket
def stuck():
    """A relay that opens the connection and then never reads again."""
    server = socket.create_server(("127.0.0.1", 0)); held = []
    def serve():
        while True:
            c = server.accept()[0]
            held.append(c)
            head = c.recv(4096).decode()
            key = next(l.split(": ")[1] for l in head.split("\r\n") if l.lower().startswith("sec-websocket-key"))
            c.sendall(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
            threading.Thread(target=talk, args=(c,), daemon=True).start()
    def talk(c):        # it still sends something, so only the sending side can notice
        try:
            while True: c.sendall(b'\x81\x0e["NOTICE","x"]'); real_sleep(1)
        except OSError: pass
    threading.Thread(target=serve, daemon=True).start(); return f"ws://127.0.0.1:{server.getsockname()[1]}", held
r.QUIET = 6
bad, held = stuck()
good = r.built_in_relay()
p = player()
del p.tell, p.publish
p.named, p.tor, p.subs = {}, 0, {"round": {"kinds": [r.KIND], "#p": ["ab" * 32]}}
p.listen(bad)
p.listen(good)
big = [r.make_event(r.Key(), r.KIND, [["p", "ab" * 32]], str(n) + "x" * 60000) for n in range(200)]
real_sleep(0.3)
t0 = real_time()
for e in big: p.tell(["EVENT", e])
took = real_time() - t0; until = real_time() + 10
while p.inbox.qsize() < 200 and real_time() < until: real_sleep(0.05)
ok(f"a relay that stops reading holds up neither the player ({took:.2f} s for 12 MB) nor the other relay "
   f"({p.inbox.qsize()} of 200 came back)", took < 1 and p.inbox.qsize() == 200)
until = real_time() + 40
while len(held) < 2 and real_time() < until: real_sleep(0.1)
ok("and after a while it dials that relay again", len(held) >= 2); p.leave(); r.QUIET = 20
# a player that stops reading, and the relay in this file
url = r.built_in_relay()
lazy, busy = r.Socket.connect(url, 0), r.Socket.connect(url, 0)
ask = {"kinds": [r.KIND], "#p": ["ab" * 32]}
lazy.send(["REQ", "x", ask]); real_sleep(0.3); busy.send(["REQ", "x", ask]); real_sleep(0.3); came = []
def count():
    try:
        while True: came.append(busy.recv()[2]["id"])
    except OSError: pass
threading.Thread(target=count, daemon=True).start(); post = r.Socket.connect(url, 0)
for e in big: post.send(["EVENT", e])
until = real_time() + 10
while len(came) < 200 and real_time() < until: real_sleep(0.05)
got = len(came)
lazy.frame(9, b"x")
lazy.send(["EVENT", e := r.make_event(r.Key(), r.KIND, [["p", "ab" * 32]], "from the lazy one")])
until = real_time() + 5
while len(came) < 201 and real_time() < until: real_sleep(0.05)
ok(f"a player that stops reading does not hold up the others ({got} of 200), and is still heard",
   got == 200 and came[-1] == e["id"])
for ws in (lazy, busy, post): ws.close()
# a relay that is down at first, and a note that a new connection has to know
def dialing(fails, others):
    """How often a player dials a relay that is down for so many tries, and whether it gets there."""
    p = player()
    p.named, p.tor, p.over = dict.fromkeys(others), 0, False
    n, naps, real_connect, sleep = [0], [], r.Socket.connect, time.sleep
    def connect(url, tor, seconds=30):
        n[0] += 1
        if n[0] <= fails: raise OSError("down")
        return real_connect(up, 0)
    up = r.built_in_relay(); r.Socket.connect, r.time.sleep = connect, naps.append
    try: p.listen("ws://x")
    finally: r.Socket.connect, r.time.sleep = real_connect, sleep
    return n[0], "ws://x" in p.named, max(naps, default=0), p.refused
ok("a relay that is down gets four tries if there is no other one",
   dialing(99, [])[:2] == (4, False) and dialing(3, [])[:2] == (4, True))
n, there, longest, why = dialing(30, ["ws://y"])
ok("and is dialed until it is back if there is one, with pauses of 10 seconds at most",
   (n, there, longest) == (31, True, 10) and list(why.values()) == [30])
p = player()
del p.tell, p.publish
p.named, p.tor, p.subs, url = {}, 0, {"notes": {"kinds": [r.NOTE], "#t": ["t"]}}, r.built_in_relay()
p.note = [["EVENT", e := note(p, p.key)]]
p.listen(url)
real_sleep(0.3)
q = player()
q.named, q.tor, q.subs = {}, 0, {"notes": {"kinds": [r.NOTE], "#t": ["t"]}}
q.listen(url)
ok("a new connection gets the note of this player again", q.inbox.get(timeout=3) == e)
p.leave()
q.leave()
p = player(starts_in=60)
p.turn = 0
p.queries = lambda: {"mail": 0, "notes": 0}
r.Player.enter(p)
ok("that is the note for the wave it is in", p.note == [["EVENT", p.out[0]]])
shift[0] = 0

# a relay that answers late, or not at all
def silent(answer):
    """A relay that takes messages and says nothing until answer() is true. Returns when each one came and when it was
    closed."""
    server, came, gone = socket.create_server(("127.0.0.1", 0)), [], []
    def serve(sock):
        ws = r.Socket(sock, False)
        key = [l.split(b":")[1].strip() for l in iter(ws.file.readline, b"\r\n")
               if l.lower().startswith(b"sec-websocket-key")][0]
        sock.sendall(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
        try:
            while True:
                m = ws.recv()
                if m[0] == "EVENT":
                    came.append(real_time())
                    while not answer(): real_sleep(0.02)
                    ws.send(["OK", m[1]["id"], True, ""])
        except OSError: gone.append(real_time())
    def loop():
        while True: threading.Thread(target=serve, args=(server.accept()[0],), daemon=True).start()
    threading.Thread(target=loop, daemon=True).start(); return f"ws://127.0.0.1:{server.getsockname()[1]}", came, gone
def sender(*relays):
    p = player()
    del p.tell, p.publish
    p.named, p.tor, p.subs, p.round, p.relays, p.jitter = {}, 0, {"round": {"kinds": [r.KIND],
            "#p": [p.room]}}, b"k" * 32, list(relays), 1
    return p
late = [False]
url, came, gone = silent(lambda: late[0])
good = r.built_in_relay()
p = sender(url, good)
p.listen(good)
real_sleep(0.3)
t0 = real_time()
p.publish_anonymously([{"t": "component", "n": n} for n in range(23)]); real_sleep(1.6)
ok(f"a relay that holds back its answers holds back no message, neither here ({len(came)} of 23) nor at the other relay "
   f"({p.inbox.qsize()} of 23)", len(came) == 23 and max(came) - t0 < 1.4 and p.inbox.qsize() == 23)
end = threading.Thread(target=p.leave, daemon=True)
end.start()
real_sleep(0.3)
still, waits, first = len(gone), end.is_alive(), refused(lambda: p.named[good].frame(9, b""))
late[0] = True
end.join(3)
ok(f"when a player leaves, its anonymous messages do not stop with it ({still} of 23 did, {len(gone)} end after the "
   "answer)", first and still == 0 and waits and len(gone) == 23 and not end.is_alive())
tries = []; p = sender("x"); p.over = True; real_connect = r.Socket.connect
def down(*a): tries.append(1); raise OSError("down")
r.Socket.connect = down
p.deliver({"t": "x"}, r.make_event(r.Key(), r.KIND, [], "x"), "x", [])
r.Socket.connect = real_connect
ok("and after that it does not try again", len(tries) == 1)
# a relay that says the same again and again
p = player()
p.names, p.round, p.margin, k = [p.me], b"k" * 32, 5, r.Key()
e = r.make_event(k, r.KIND, [], r.encrypt(b"k" * 32, json.dumps({"t": "x"})))
p.handle = lambda *a: False
t0 = real_time()
def again():
    while real_time() - t0 < 5: p.inbox.put(e); real_sleep(0.05)
threading.Thread(target=again, daemon=True).start(); p.keep(lambda: real_time() - t0 > 4, 9)
ok("a relay that repeats an old message does not stop the player from repeating its report",
   [m["t"] for m in p.out] == ["state"])
p = player()
p.names, p.late, asked = ["a", "b"], 60, []
p.keep = lambda done, seconds, each=None: asked.append(seconds)
try: p.everyone("x", lambda: [])
except SystemExit: pass
ok("it waits for the others as long as a late message can take", asked == [p.wait * 3 + 60])

def slowly(repeats):
    """The other player needs 2.5 seconds for its report. Without a sign of life p waits for 1.5."""
    p, o = player(), r.Key()
    p.names, p.round, p.wait, p.late = sorted([p.me, o.pub.hex()]), b"k" * 32, 0.5, 0
    p.states = {p.me: {"x": ("aa", 0)}}
    t0 = real_time()
    def say(m):
        p.inbox.put(r.make_event(o, r.KIND, [],
                                 r.encrypt(b"k" * 32, json.dumps({"t": "state", "hashes": m, "has": {}}))))
    def other():
        while real_time() - t0 < 2.4: real_sleep(0.4); say({"before": ["bb", 1]}) if repeats else None
        say({"before": ["bb", 1], "x": ["aa", 1]})
    threading.Thread(target=other, daemon=True).start()
    try: p.everyone("x", lambda: [n for n, known in p.states.items() if "x" in known]); return "goes on"
    except SystemExit as why: return str(why)
with ThreadPoolExecutor() as pool: patient, short = pool.map(slowly, (True, False))
ok("a slow player gets more time while it repeats its last report, and a silent one does not",
   patient == "goes on" and "no report on x from player" in short)
# nobody is brought to send alone
def start(say=None, left=1.2, other_time=True, lie=False, late=0):
    """Player p and another one before the start. The other one says something at the last moment, or is too late so many
    times, or went on alone."""
    p, o, s = player(), r.Key(), r.Key()
    p.names, p.round, p.margin, p.wait = sorted([p.me, o.pub.hex()]), b"k" * 32, 2, 3
    t = time.time() + left
    p.states = {n: {"x": ("aa", t)} for n in p.names}
    send = lambda k, m: p.inbox.put(r.make_event(k, r.KIND, [], r.encrypt(b"k" * 32, json.dumps(m))))
    real = p.publish
    def publish(m, event=None):
        real(m); send(p.key, m)
        if m["t"] == "state" and other_time:
            send(o, {**m, "hashes": {k: ["bb" if lie else h, w] for k, (h, w) in m["hashes"].items()}})
        if m["t"] == "state" and say == "late":
            for step in ["start time for the y" + f", try {n}" * (n > 1) for n in range(1, late + 1)]:
                if step in m["hashes"]: send(o, {"t": "stop", "what": step})
        if m["t"] == "stop" and say == "alone": send(r.Key(), {"t": "signature", "digits": "5", "sig": "00"})
        if m["t"] == "state" and say in ("stop", "stranger", "another step"):
            send(s if say == "stranger" else o, {"t": "stop", "what": "y" if say != "another step" else "z"})
    p.publish = publish
    try: p.together("x", "y"); return "goes on" if time.time() >= p.begin else "sent too early", p.out
    except SystemExit as why: return str(why), p.out
told = lambda out, what="y": any(m == {"t": "stop", "what": what} for m in out)
# 1, and 2 more for each new time
tries = lambda out: max((len(m["hashes"]) for m in out if m["t"] == "state"), default=0)
why, out = start(); ok("two players that are ready go on", why == "goes on" and not told(out))
why, out = start("stop"); ok("if one is not ready the other does not go on alone", "is not ready for the y" in why)
ok("a stop from a stranger, or for another step, changes nothing",
   start("stranger")[0] == "goes on" and start("another step")[0] == "goes on")
why, out = start(other_time=False)
ok("a player that does not hear from the other in time says so, and never goes on alone",
   "no report on new start time for the y, try 2" in why and told(out, "start time for the y"))
why, out = start("late", late=1)
ok("if the other one is late once, both take a new time and go on", why == "goes on" and tries(out) == 3)
why, out = start("late", late=3); ok("also if it is late three times", why == "goes on" and tries(out) == 7)
why, out = start("late", late=4); ok("after four times it stops", "not ready before the agreed start" in why)
why, out = start("alone", left=0.4)
ok("if one has sent alone, the others do not follow later", "before the others were ready" in why)
why, out = start(lie=True)
ok("also if the other one saw another start time", "do not agree on the start time" in why and told(out))
why, out = start(left=8); ok("also if the start is too far away", "clocks" in why and told(out))
# the time in anonymous events
p = player(); p.round, shift[0], times = b"k" * 32, 0, set()
for off in (0, 1.5, 3):         # three clocks that are not the same
    p.begin = 1000
    real, r.time.time = r.time.time, lambda: 1012 + off
    e = p.nameless({"t": "x"})
    times.add(e["created_at"])
    r.time.time = real
ok("the time in an anonymous event does not show whose clock is off", times == {1000})

# proofs that get lost
def cleared(times):
    """Three honest players prove that they are complete. The first copies of all proofs of one of them get lost."""
    rid, ps, secret = b"1" * 32, [player() for _ in range(3)], {}; regs = {}; out = [None] * 3
    for p in ps:
        secret[p.me] = r.poc.make_player(4, 1)
        regs[p.me] = tuple(s.register(rid) for s in secret[p.me]), sum(s.s for s in secret[p.me]) % r.poc.Q
    items = tuple(sorted((s.item for g in secret.values() for s in g), key=r.poc.Component.encode))
    tx = r.poc.session(rid, items, regs)
    count = {}
    for p in ps:
        p.__dict__.update(names=sorted(regs), regs=regs, rid=rid, round=b"k" * 32, wait=1.5)
        def publish(m, event=None, p=p):
            e = r.make_event(p.key, r.KIND, [],
                             r.encrypt(b"k" * 32, r.dump({**m, "n": secrets.token_hex(4)} if m["t"] != "proof" else m)))
            if m["t"] == "proof" and m["name"] == ps[0].me:
                count[m["row"]] = count.get(m["row"], 0) + 1
                if count[m["row"]] <= times: return
            for q in ps: q.inbox.put(e)
        p.publish = publish
    def go(i):
        try: out[i] = ps[i].ring("validation", tx, items, secret[ps[i].me])
        except SystemExit as why: out[i] = str(why)
    ts = [threading.Thread(target=go, args=(i,)) for i in range(3)]; [t.start() for t in ts]; [t.join() for t in ts]
    return out
ok("an honest player whose proofs get lost sends them again and is not named", cleared(1) == [[]] * 3)
# steps that do not end
p = player(); p.names, p.round, p.wait, r.LONGEST = [p.me], b"k" * 32, 0.5, 2; t0, n = real_time(), [0]
def junk(event, m): return True
p.handle = junk; key = r.Key()
def feed():
    while real_time() - t0 < 4:
        p.inbox.put({**(e := r.make_event(key, r.KIND, [], r.encrypt(b"k" * 32, json.dumps({"n": n[0]}))))})
        n[0] += 1
        real_sleep(0.1)
threading.Thread(target=feed, daemon=True).start(); p.pump(lambda: False, p.wait); took = real_time() - t0
ok(f"messages without an end do not hold a player for ever ({took:.1f} of 2 s)", 1.9 < took < 2.7); r.LONGEST = 300
print(sum(res), "of", len(res)); sys.exit(not all(res))

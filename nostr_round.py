"""Runs cashfusion_poc2.py over Nostr, with every player as its own process.

Put this file next to cashfusion_poc2.py. It needs nothing else: Python 3.10+
and the same libsodium. The proofs, checks and blame come from that file as is,
this one only moves them between processes.

  python3 nostr_round.py                          3 players, built in relay
  python3 nostr_round.py --withhold               one player keeps back a signature
  python3 nostr_round.py --omit                   one player keeps back a component
  python3 nostr_round.py --players 4 --silent     the player picked to send the key leaves
  python3 nostr_round.py --players 10             10 players, 230 components
  python3 nostr_round.py --tor --relay wss://relay.primal.net --relay wss://relay.nostr.net

These start all players on one machine, and with --tor they share one Tor, which
is fine for 3 players but not for 10. To start each player yourself, on the same or
on other machines, use the same name, relays and number of players for all:

  python3 nostr_round.py --join some-name --players 3 --tor --tor-port 9050 --relay wss://relay.primal.net

With --wave the rounds start at fixed times instead, here every 6 minutes, and the
number of players is open. 3 to 10 of those who came before the start play together:

  python3 nostr_round.py --join some-name --wave 360 --work 20 --tor --relay wss://relay.primal.net

Meeting: every player makes a new key and posts a public note signed by it. Once
enough notes are there, a hash over all their keys picks who sends the round key.
It goes to each of the others in a private message (NIP-59), and they check the
list of players in it against the notes they saw. If anyone goes quiet before
the round starts, the rest pick again without them. With --hidden the notes are
private messages too, to a key that everybody running this can work out.

Waves: a note belongs to a wave by the time that is signed in it, which has to be a
little before the start. So everybody sorts the notes in the same way, also when some
arrive late. Whoever sends the round key sends the notes along, which helps a player
that missed one. If more than 10 come they are cut into groups, so filling the list
keeps nobody out. With --work each note has to carry a proof of work, which is
Nostr's own (NIP-13) plus a small one that needs 16 MiB of memory (Argon2id). It
makes a flood of notes expensive. It does not stop someone who wants to be a few
players at once.

The round: every message is one Nostr event, encrypted once (NIP-44) to the round
key. A proof goes in as bytes and not as text, which saves about a fifth of the traffic.
What stands before it is filled up to the same length, so that the size of a message
does not show whether it is an input, an output or a blank. Components and signatures
are signed by a new key each time and sent at a random moment on a connection of their
own, with --tor also on their own circuit. Registrations, proofs of completeness and the
hash of what a player has accepted are signed by the key of that player.

There is no coordinator: nobody continues until every player reports the same hash.
Those reports also carry a time, and everyone starts sending at the latest one, so the
clocks of the players have to be right within a few seconds. A note or a round key that
was signed more than 5 seconds in the future is ignored. Whoever is not ready in time
says so. Then nobody sends, because a player that sends alone would show which
components belong together, and all agree on a new time. If every relay of a round works
against one player this can still happen, so use at least two that have nothing to do
with each other.

Lost messages: over Tor a connection can break in the middle of a round, or become very
slow. So every player listens on a few of them, one for the short messages and the others
for the large ones. The short ones also go over the first of the others, so they still
arrive when one connection stands still. One that broke, or brings less than 50 KB per
second while messages are waiting, is replaced by a new one, and many relays then send
what was missed, because they keep these messages for a few minutes. If the reports
still differ, everybody says which components, signatures or proofs it has, and two
players that have a missing one send it again. Each of them can be checked by itself, so
it does not matter who sends it. Nobody lists its own component or signature before a
relay has returned it, so the list does not show who made it. What reached nobody in
time stays lost, and then its sender is named, although it did nothing wrong.

Some relays only show private messages after a login, which this does not do, so
--hidden needs at least one relay that does not ask for it.

Demo only, like the file it runs. Never use real keys.
"""
import argparse, base64, ctypes as ct, hashlib, hmac, itertools, json, os, queue, random
import secrets, socket, ssl, struct, subprocess, sys, threading, time, zlib
from urllib.parse import urlparse

import cashfusion_poc2 as poc
import smaller_proofs as sp
poc.print = lambda *what, **how: None      # it prints every step of a proof, too much for a whole round

KIND = 21059            # ephemeral, so relays pass it on and keep it for some minutes at most
NOTE = 12230            # replaceable, so relays keep the latest note of each key
WRAP = 1059             # an ordinary private message, for --hidden
FRESH = 60              # seconds a note counts
AHEAD = 5               # seconds that the clock of another player may be ahead of this one
LONGEST = 300           # seconds that one step of a round can take, whatever arrives
QUIET = 20              # seconds without a sign of life until a connection counts as lost
SLOW = 50_000           # bytes per second. A connection that has messages waiting and brings less is replaced
MEMORY_BITS = 4         # zero bits asked of Argon2id, so 16 tries on average
NOTE_LIMIT = 2500       # bytes, so that the notes of 10 players always fit into one private message
EVENT_LIMIT = 65536     # strfry default, used by the built in relay
HEAD = 800              # bytes in front of a proof. The longest is an input with a real coin, about 700
UNREADABLE = (ValueError, KeyError, TypeError, IndexError, AttributeError, StopIteration, OverflowError,
              RecursionError, struct.error)     # what a malformed message can raise
sha = lambda b: hashlib.sha256(b).digest()
b64 = lambda b: base64.b64encode(b).decode()
unb64 = lambda s: base64.b64decode(s, validate=True)

# --- secp256k1 and BIP340, only for signing Nostr events -------------------
P = 2**256 - 2**32 - 977
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
G = (0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
     0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8, 1)

def dbl(p):
    x, y, z = p
    if not y:
        return (0, 1, 0)
    a, s = x*x % P, 4*x*y*y % P
    m = 3*a % P
    x2 = (m*m - 2*s) % P
    return x2, (m*(s - x2) - 8*pow(y, 4, P)) % P, 2*y*z % P

def plus(p, q):
    if not p[2]: return q
    if not q[2]: return p
    z1, z2 = p[2]*p[2] % P, q[2]*q[2] % P
    u1, u2 = p[0]*z2 % P, q[0]*z1 % P
    s1, s2 = p[1]*z2*q[2] % P, q[1]*z1*p[2] % P
    if u1 == u2:
        return dbl(p) if s1 == s2 else (0, 1, 0)
    h, r = u2 - u1, s2 - s1
    h2 = h*h % P
    h3, v = h*h2 % P, u1*h2 % P
    x = (r*r - h3 - 2*v) % P
    return x, (r*(v - x) - s1*h3) % P, h*p[2]*q[2] % P

def times(k, p=G):
    out = (0, 1, 0)
    for bit in bin(k)[2:]:
        out = dbl(out)
        if bit == "1":
            out = plus(out, p)
    return out

def affine(p):
    zi = pow(p[2], -1, P)
    return p[0]*zi*zi % P, p[1]*zi*zi*zi % P

def tagged(tag, *parts):
    t = sha(tag.encode())
    return sha(t + t + b"".join(parts))

class Key:
    def __init__(self, d=None):
        d = d or secrets.randbelow(N-1) + 1
        x, y = affine(times(d))
        self.d, self.pub = (N - d if y & 1 else d), x.to_bytes(32, "big")
    def sign(self, msg):
        k = int.from_bytes(tagged("BIP0340/nonce", self.d.to_bytes(32, "big"),
                                  secrets.token_bytes(32), self.pub, msg), "big") % N
        x, y = affine(times(k))
        k = N - k if y & 1 else k
        r = x.to_bytes(32, "big")
        e = int.from_bytes(tagged("BIP0340/challenge", r, self.pub, msg), "big") % N
        return r + ((k + e*self.d) % N).to_bytes(32, "big")
    def shared(self, pub):      # the NIP-44 conversation key with someone
        x = int.from_bytes(pub, "big")
        point = times(self.d, (x, pow(x**3 + 7, (P+1)//4, P), 1))
        return hmac.digest(b"nip44-v2", affine(point)[0].to_bytes(32, "big"), "sha256")

def schnorr_ok(pub, msg, sig):
    x, r, s = (int.from_bytes(b, "big") for b in (pub, sig[:32], sig[32:]))
    y = pow(x**3 + 7, (P+1)//4, P)
    if len(sig) != 64 or x >= P or r >= P or s >= N or (y*y - x**3 - 7) % P:
        return False
    e = int.from_bytes(tagged("BIP0340/challenge", sig[:32], pub, msg), "big") % N
    R = plus(times(s), times(N - e, (x, P - y if y & 1 else y, 1)))
    if not R[2]:
        return False
    x, y = affine(R)
    return x == r and not y & 1

# --- NIP-44 v2. In a round, the round key is used as the conversation key ---
def expand(key, info):
    out = last = b""
    for i in (1, 2, 3):
        last = hmac.digest(key, last + info + bytes([i]), "sha256")
        out += last
    return out[:32], out[32:44], out[44:76]

def chacha(key, nonce, data):
    out = ct.create_string_buffer(len(data))
    poc.lib.crypto_stream_chacha20_ietf_xor(out, data, ct.c_ulonglong(len(data)), nonce, key)
    return out.raw

def encrypt(key, data):
    data = data if type(data) is bytes else data.encode()
    if not 0 < len(data) < 65536:
        raise ValueError("NIP-44 carries at most 65535 bytes")
    power = 1 << (len(data) - 1).bit_length()
    chunk = 32 if power <= 256 else power // 8
    size = 32 if len(data) <= 32 else chunk * ((len(data) - 1) // chunk + 1)
    nonce = secrets.token_bytes(32)
    ck, cn, mk = expand(key, nonce)
    body = chacha(ck, cn, struct.pack(">H", len(data)) + data.ljust(size, b"\0"))
    return b64(b"\x02" + nonce + body + hmac.digest(mk, nonce + body, "sha256"))

def decrypt(key, payload):
    raw = unb64(payload)
    nonce, body, mac = raw[1:33], raw[33:-32], raw[-32:]
    ck, cn, mk = expand(key, nonce)
    if raw[0] != 2 or not hmac.compare_digest(mac, hmac.digest(mk, nonce + body, "sha256")):
        raise ValueError("not for this round")
    data = chacha(ck, cn, body)
    return data[2:2 + struct.unpack(">H", data[:2])[0]]

def event_text(e):
    return json.dumps([0, e["pubkey"], e["created_at"], e["kind"], e["tags"], e["content"]],
                      separators=(",", ":"), ensure_ascii=False).encode()

def event_id(e):
    if type(e["created_at"]) is not int or not 0 <= e["created_at"] < 2**40:
        raise ValueError("not a time")
    return sha(event_text(e))

def mark(e):
    """What makes two copies of an event the same. Not the id it claims: a relay could pass on a
    damaged copy first, and the good one from another relay would then be taken for a repeat."""
    return event_id(e).hex() + e["sig"]

def make_event(key, kind, tags, content, past=0, bits=0):
    e = {"pubkey": key.pub.hex(), "created_at": int(time.time()) - past, "kind": kind, "tags": tags, "content": content}
    if bits:        # NIP-13: a nonce that makes the id start with this many zero bits
        e["tags"] = [*tags, ["nonce", "?", str(bits)]]
        head, tail = event_text(e).split(b'"nonce","?"')
        begin, limit = hashlib.sha256(head + b'"nonce","'), (1 << 256 - bits).to_bytes(32, "big")
        for n in itertools.count():
            h = begin.copy(); h.update(b'%d"' % n + tail)
            if h.digest() < limit:
                break
        e["tags"][-1][1] = str(n)
    return {**e, "id": event_id(e).hex(), "sig": key.sign(event_id(e)).hex()}

def zero_bits(h):
    return 256 - int.from_bytes(h, "big").bit_length()

def memory_work(*what):
    """Argon2id with 16 MiB. It takes some milliseconds, so it is only checked behind the work in the id."""
    out, text = ct.create_string_buffer(32), json.dumps(what).encode()
    if poc.lib.crypto_pwhash(out, ct.c_ulonglong(32), text, ct.c_ulonglong(len(text)), sha(text)[:16],
                             ct.c_ulonglong(2), ct.c_size_t(1 << 24), 2):
        raise MemoryError
    return zero_bits(out.raw)

def event_ok(e):
    eid = event_id(e)
    return eid.hex() == e["id"] and schnorr_ok(bytes.fromhex(e["pubkey"]), eid, bytes.fromhex(e["sig"]))

def wrap(key, to, body, kind=KIND, tags=(), days=0, bits=0):
    """NIP-59: a private message signed by key. Relays see only a new key and the receiver."""
    past = lambda: secrets.randbelow(days*86400 + 1)
    rumor = {"pubkey": key.pub.hex(), "created_at": int(time.time()), "kind": 14, "tags": [["p", to.hex()]],
             "content": json.dumps(body)}
    rumor["id"], once = event_id(rumor).hex(), Key()
    seal = make_event(key, 13, [], encrypt(key.shared(to), json.dumps(rumor)), past())
    return make_event(once, kind, [["p", to.hex()], *tags], encrypt(once.shared(to), json.dumps(seal)), past(), bits)

def unwrap(key, event):
    """Who signed it, when, and what it says."""
    if not event_ok(event):
        raise ValueError("bad signature")
    seal = json.loads(decrypt(key.shared(bytes.fromhex(event["pubkey"])), event["content"]))
    if seal["kind"] != 13 or not event_ok(seal):
        raise ValueError("bad signature")
    rumor = json.loads(decrypt(key.shared(bytes.fromhex(seal["pubkey"])), seal["content"]))
    if rumor["pubkey"] != seal["pubkey"] or not event_id(rumor):
        raise ValueError("signed by someone else")
    return seal["pubkey"], rumor["created_at"], json.loads(rumor["content"])

def first(names):
    """Who sends the round key. It depends on every key in the group."""
    group = "".join(sorted(names)).encode()
    return min(names, key=lambda n: sha(group + n.encode()))

# --- a small WebSocket, optionally through Tor ------------------------------
class Socket:
    def __init__(self, sock, client):
        self.sock, self.client, self.file = sock, client, sock.makefile("rb")
        self.out = queue.Queue()        # what drain() still has to send
        self.unsure = {}                # what the relay has not confirmed yet
        self.asked, self.fine = None, time.time()       # when the open ping was sent, and the last one with an answer
        self.moved = self.before = 0    # bytes in both directions, now and at that ping
        self.wire_in = self.last_at = 0
        self.deflate, self.unzip = False, None
        self.patience, self.replaced = 10, False

    @classmethod
    def connect(cls, url, tor, seconds=30):
        u = urlparse(url)
        port = u.port or (443 if u.scheme == "wss" else 80)
        if tor:     # a random login gives every connection its own circuit
            s = socket.create_connection(("127.0.0.1", tor), seconds)
            login, host = secrets.token_hex(8).encode(), u.hostname.encode()
            s.sendall(b"\x05\x01\x02"); s.recv(2)
            s.sendall(b"\x01\x10" + login + b"\x10" + login); s.recv(2)
            s.sendall(b"\x05\x01\x00\x03" + bytes([len(host)]) + host + struct.pack(">H", port))
            if s.recv(10)[1:2] != b"\0":
                raise OSError("Tor could not reach the relay")
        else:
            s = socket.create_connection((u.hostname, port), seconds)
        if u.scheme == "wss":
            s = ssl.create_default_context().wrap_socket(s, server_hostname=u.hostname)
        s.sendall((f"GET {u.path or '/'} HTTP/1.1\r\nHost: {u.hostname}\r\nUpgrade: websocket\r\n"
                   f"Connection: Upgrade\r\nSec-WebSocket-Key: {b64(secrets.token_bytes(16))}\r\n"
                   "Sec-WebSocket-Version: 13\r\n"
                   "Sec-WebSocket-Extensions: permessage-deflate; client_no_context_takeover; server_no_context_takeover\r\n\r\n").encode())
        ws = cls(s, True)
        if b" 101 " not in ws.file.readline():
            raise OSError("relay refused the connection")
        while line := ws.file.readline().strip():
            low = line.lower()
            if low.startswith(b"sec-websocket-extensions:") and b"permessage-deflate" in low:
                ws.deflate, ws.unzip = True, zlib.decompressobj(-15)
        return ws

    def frame(self, op, data, rsv=0):
        n, m = len(data), 128 if self.client else 0
        head = bytes([128 | rsv | op]) + (bytes([m | n]) if n < 126 else
               bytes([m | 126]) + struct.pack(">H", n) if n < 65536 else bytes([m | 127]) + struct.pack(">Q", n))
        if self.client:
            mask = secrets.token_bytes(4)
            pad = (mask * (n//4 + 1))[:n]
            data = mask + (int.from_bytes(data, "big") ^ int.from_bytes(pad, "big")).to_bytes(n, "big")
        self.sock.sendall(head + data)
        self.moved += n

    def send(self, obj):
        raw = json.dumps(obj, separators=(",", ":")).encode()
        if self.deflate:
            c = zlib.compressobj(6, zlib.DEFLATED, -15)
            payload = (c.compress(raw) + c.flush(zlib.Z_SYNC_FLUSH))[:-4]
            self.frame(1, payload, 0x40)
        else:
            self.frame(1, raw)

    def recv(self):
        whole, compressed = b"", False
        while True:
            head = self.file.read(2)
            if len(head) < 2 or head[0] & 15 == 8:
                raise OSError("closed")
            n, ext_len = head[1] & 127, 0
            if n > 125:
                ext_len = 2 if n == 126 else 8
                n = int.from_bytes(self.file.read(ext_len), "big")
            mask = self.file.read(4) if head[1] & 128 else None
            data = self.file.read(n)
            self.wire_in += len(head) + ext_len + (4 if mask else 0) + len(data)
            self.moved += n
            if mask:
                pad = (mask * (n//4 + 1))[:n]
                data = (int.from_bytes(data, "big") ^ int.from_bytes(pad, "big")).to_bytes(n, "big")
            op = head[0] & 15
            if op == 9:
                self.out.put(data)
            elif op == 10:
                self.asked, self.fine = None, self.asked or self.fine       # everything sent before it is here too
            else:
                if not whole:
                    compressed = bool(head[0] & 0x40)
                whole += data
                if head[0] & 128:
                    if compressed:
                        whole = self.unzip.decompress(whole + b"\x00\x00\xff\xff")
                    return json.loads(whole)

    def drain(self):
        """Sends what is put into out, in a thread of its own. If the other side stops reading, nothing else waits."""
        try:
            while True:
                what = self.out.get()
                if isinstance(what, bytes):
                    self.frame(10, what)        # the answer to a ping
                elif what:
                    self.send(what)
                else:
                    self.frame(9, b"")          # a ping
        except OSError:
            self.close()        # so recv() fails too, and the player dials again

    def close(self):
        for end in (lambda: self.sock.shutdown(socket.SHUT_RDWR), self.sock.close):
            try:
                end()
            except OSError:
                pass

def built_in_relay():
    """Enough of a relay to run offline, with the event size limit of strfry."""
    server, subs, kept, lock = socket.create_server(("127.0.0.1", 0)), {}, {}, threading.Lock()
    def wanted(e, q):
        tags = {(t[0], t[1]) for t in e["tags"]}
        return e["kind"] in q["kinds"] and e["created_at"] >= q.get("since", 0) and \
            all(any((k[1], v) in tags for v in q[k]) for k in q if k[0] == "#")
    def serve(sock):
        ws = Socket(sock, False)
        accept, want_deflate = "", False
        while line := ws.file.readline().strip():
            low = line.lower()
            if low.startswith(b"sec-websocket-key:"):
                accept = b64(hashlib.sha1(line.split(b":")[1].strip() + b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11").digest())
            elif low.startswith(b"sec-websocket-extensions:") and b"permessage-deflate" in low:
                want_deflate = True
        ext = "Sec-WebSocket-Extensions: permessage-deflate; client_no_context_takeover; server_no_context_takeover\r\n" if want_deflate else ""
        if want_deflate:
            ws.deflate, ws.unzip = True, zlib.decompressobj(-15)
        sock.sendall(("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                      f"Sec-WebSocket-Accept: {accept}\r\n{ext}\r\n").encode())
        threading.Thread(target=ws.drain, daemon=True).start()
        try:
            while True:
                msg = ws.recv()
                if msg[0] == "REQ":
                    with lock:
                        for k in [k for k, e in kept.items() if 20000 <= e["kind"] < 30000
                                  and e["created_at"] < time.time() - 300]:
                            del kept[k]     # strfry keeps these for 5 minutes too
                        subs[ws, msg[1]] = msg[2]; old = [e for e in kept.values() if wanted(e, msg[2])]
                    for e in old:
                        ws.out.put(["EVENT", msg[1], e])
                elif msg[0] == "CLOSE":
                    with lock:
                        subs.pop((ws, msg[1]), None)
                elif msg[0] == "EVENT":
                    e, size = msg[1], len(json.dumps(msg[1], separators=(",", ":")))
                    if size > EVENT_LIMIT:
                        ws.out.put(["OK", e["id"], False, f"invalid: event too large: {size}"]); continue
                    ws.out.put(["OK", e["id"], True, ""])
                    with lock:
                        name = e["pubkey"] if 10000 <= e["kind"] < 20000 else e["id"]
                        # strfry does not repeat either
                        now = [who for who, q in subs.items() if wanted(e, q)] if kept.get(name) != e else []
                        kept[name] = e
                    for other, sid in now:
                        other.out.put(["EVENT", sid, e])
        except (OSError, ValueError):
            ws.close(); ws.out.put(None)        # that ends drain() too
            with lock:
                for sub in [sub for sub in subs if sub[0] is ws]:
                    del subs[sub]
    def loop():
        while True:
            threading.Thread(target=serve, args=(server.accept()[0],), daemon=True).start()
    threading.Thread(target=loop, daemon=True).start()
    return f"ws://127.0.0.1:{server.getsockname()[1]}"

# --- one player -------------------------------------------------------------
pack, unpack = sp.pack, sp.unpack

def dump(m):
    """A message as bytes. A proof stands behind the rest as it is, because as text it would be a third longer. So a
    NIP-44 library has to hand out bytes here, and not text. The rest is filled up to HEAD, or the size of the event
    would show which components are inputs."""
    text = json.dumps({k: v for k, v in m.items() if k != "proof"}, separators=(",", ":")).encode()
    if "proof" not in m:
        return text
    if len(text) > HEAD:
        raise ValueError("too long")
    return text.ljust(HEAD) + b"\0" + m["proof"]

def load(data):
    text, zero, proof = data.partition(b"\0")       # there is no zero byte in JSON
    return {**json.loads(text), "proof": proof} if zero else json.loads(text)

class Late(Exception):
    """Somebody is not ready before the agreed start."""

class Player:
    rooms = ()          # the addresses for components, signatures and proofs, each with a connection of its own
    wire_bytes = 0
    def __init__(self, a):
        self.key, self.size, self.least, self.slots = Key(), a.players, min(3, a.players), a.slots
        self.me, self.pool, self.hidden = self.key.pub.hex(), "zk-fusion-demo-" + a.join, a.hidden
        self.wave, self.work, self.cutoff = a.wave, a.work, min(20, a.wave // 6)
        self.turn, self.group, self.invites, self.checked, self.missed, self.ahead = 0, [], {}, {}, 0, 0
        self.relays, self.tor, self.wait = a.relay, a.tor_port if a.tor else 0, a.wait
        self.margin, self.again = (20, 3) if a.tor else (6, 1)      # seconds before a start, and between two reports
        self.jitter, self.cheat = a.jitter, a.cheat
        self.late = a.jitter + 30 * a.tor       # what an anonymous message may need: its random delay, and a second circuit
        self.start, self.inbox, self.seen = time.time(), queue.Queue(), set()
        self.sent = self.bytes_in = self.wire_bytes = self.largest = 0
        self.notes, self.gone, self.names = {}, set(), []
        self.packets, self.sigs, self.proofs, self.refused, self.states = [], {}, [], {}, {}
        self.named, self.note, self.posts, self.over, self.awaited = {}, [], [], False, list
        self.subs = self.queries()
        dial = [threading.Thread(target=self.listen, args=(url,), daemon=True) for url in self.relays]
        for d in dial:
            d.start()
        while not self.named and any(d.is_alive() for d in dial):
            time.sleep(0.1)
        for d in dial:      # go on with one relay if the others are slow
            d.join(5)
        if not self.named:
            raise SystemExit("no relay could be reached" + f", is Tor running on port {self.tor}?" * bool(self.tor))
        threading.Thread(target=self.beat, daemon=True).start()

    def label(self, name):
        return f"player {self.names.index(name) + 1}"

    def say(self, text):
        print(f"{time.time() - self.start:6.1f}s  {text}", flush=True)

    def listen(self, url, lane=0):
        """Dial a relay. While another one is connected this goes on for as long as it takes. Lane 0 is for the short
        messages. The large ones have others, so that they do not hold up the reports, and come faster."""
        tries, line = 0, (url, lane) if lane else url
        while not self.over and (tries < 4 or self.named):
            try:
                ws = Socket.connect(url, self.tor, min(15 + 5*tries, 30))
                ws.sock.settimeout(QUIET)       # beat() asks for a sign of life every 5 seconds
                old, self.named[line] = self.named.get(line), ws
                for name, what in self.asks(lane):
                    # what may be missing. An anonymous message can say 20 seconds less
                    if old and name in ("round", "large"):
                        what = {**what, "since": int(max(old.fine, old.last_at) - 25 if name == "large" else time.time() - 20)}
                    ws.out.put(["REQ", name, what])
                for message in self.note if not lane else []:
                    ws.out.put(message)
                threading.Thread(target=self.reader, args=(url, ws, lane), daemon=True).start()
                threading.Thread(target=ws.drain, daemon=True).start()
                if old:
                    self.retire(old)
                    ws.patience = min(60, 2 * old.patience)
                return
            except OSError as why:
                self.refuse(url, f"no connection, {why}")
                tries += 1; time.sleep(min(tries, 10))

    def asks(self, lane):
        """What a connection listens to. The first one for the large messages brings the short ones too."""
        if not lane:
            return list(self.subs.items())
        return [("large", {"kinds": [KIND], "#p": [self.rooms[lane - 1]]})] + [("round", self.subs["round"])]*(lane == 1)

    def retire(self, old):
        """The old connection may still bring what is on its way, and ends when nothing comes any more. What the relay
        has not confirmed goes out again."""
        old.replaced = True
        try:
            while True:
                old.out.get_nowait()
        except queue.Empty:
            for name in ("round", "large"):
                old.out.put(["CLOSE", name])
        for body in list(old.unsure.values()):
            self.publish(body)

    def reader(self, url, ws, lane=0):
        begin = time.time()
        try:
            while True:
                before = ws.wire_in
                msg = ws.recv()
                self.wire_bytes += ws.wire_in - before
                if msg[0] == "EVENT":
                    created = msg[2].get("created_at") if isinstance(msg[2], dict) else None
                    if isinstance(created, int):
                        ws.last_at = max(ws.last_at, min(created, int(time.time()) + AHEAD))
                    self.inbox.put(msg[2])
                elif msg[0] == "OK" and msg[2] is True:
                    ws.unsure.pop(msg[1], None)
                elif msg[0] in ("OK", "CLOSED") and not msg[2] is True:
                    self.refuse(url, msg[-1])
        except (OSError, *UNREADABLE):
            ws.close(); ws.out.put(None)        # that ends drain() too
            if not self.over and not ws.replaced:
                self.refuse(url, "connection lost, dialing again")
                time.sleep(max(1, begin + 10 - time.time()))    # a relay may close every connection at once
                self.listen(url, lane)

    def refuse(self, url, reason):
        why = f"{urlparse(url).hostname}: {reason[:70]}"
        self.refused[why] = self.refused.get(why, 0) + 1

    def tell(self, message, lane=0, body=None):
        """For all relays. With a body it goes out again if the connection fails before the relay confirms it."""
        for url, ws in [(url, ws) for url, ws in list(self.named.items()) if type(url) is str]:
            ws = self.named.get((url, lane), ws)
            if body:
                ws.unsure[message[1]["id"]] = body
            ws.out.put(message)

    def news(self, seconds):
        """The next event that is not a repeat. With two relays every event comes twice, and both count as received."""
        event = self.inbox.get(timeout=seconds)
        self.bytes_in += len(json.dumps(event, separators=(",", ":")))
        if mark(event) in self.seen:
            raise queue.Empty
        self.seen.add(mark(event))
        return event

    def beat(self):
        """Connections can die without a word or become very slow, mostly over Tor. A ping makes reader() notice the first.
        When the answer has to wait behind other messages and those come slowly, a new circuit is often faster."""
        while not self.over:
            time.sleep(5)
            for line, ws in list(self.named.items()):
                if ws.asked is None:
                    ws.before, ws.asked = ws.moved, time.time(); ws.out.put(None)
                elif not ws.replaced and (took := time.time() - ws.asked) > ws.patience \
                        and ws.moved - ws.before < SLOW * took:
                    ws.replaced = True; url, lane = (line, 0) if type(line) is str else line
                    self.refuse(url, "slow connection, dialing a new one")
                    threading.Thread(target=self.listen, args=(url, lane), daemon=True).start()

    def lane(self, body):
        """The short messages of the players go one way, and everything else is spread over the other ones."""
        return 0 if body["t"] in ("registration", "state", "stop") or not self.rooms else random.randint(1, len(self.rooms))

    def sealed(self, key, body, past=0, lane=None):
        lane = self.lane(body) if lane is None else lane
        room = self.rooms[lane - 1] if lane else self.room
        return make_event(key, KIND, [["p", room]], encrypt(self.round, dump(body)), past)

    def nameless(self, body):
        """An anonymous event. Its time is one of a few that all players use, or it would show whose clock is a
        little off."""
        return self.sealed(Key(), body, int(time.time() - self.begin) % 20)

    def publish(self, body, event=None):
        lane = self.lane(body) if body else 0
        event = event or self.sealed(self.key, body, lane=lane)
        self.count(event)
        self.tell(["EVENT", event], lane, body if lane else None)
        if body and not lane:
            self.tell(["EVENT", event], 1)      # a short one goes two ways, because a connection can stand still for a while

    def count(self, event):
        self.largest = max(self.largest, len(json.dumps(event, separators=(",", ":"))))
        self.sent += 1

    def publish_anonymously(self, bodies):
        """Every message gets its own key, random moment and connections. None of them waits for the answer to
        another one, or a relay could find out which belong together by answering late."""
        random.SystemRandom().shuffle(bodies)
        def one(body):
            time.sleep(random.SystemRandom().uniform(0, self.jitter))
            event, got = self.nameless(body), []
            self.count(event)
            for url in self.relays:
                go(self.deliver, body, event, url, got)
        def go(what, *args):
            self.posts.append(threading.Thread(target=what, args=args, daemon=True))
            self.posts[-1].start()
        for body in bodies:
            go(one, body)

    def deliver(self, body, event, url, got):
        """Bring one message to one relay, on a new connection and, with Tor, a new circuit."""
        for n in range(8):
            try:
                ws = Socket.connect(url, self.tor, min(15 + 10*n, 30))      # a new circuit is often faster than a slow one
                try:
                    ws.sock.settimeout(30)
                    if time.time() - event["created_at"] > 30:      # relays refuse old ones, and a circuit can be slow
                        event = self.nameless(body)
                    ws.send(["EVENT", event]); until = time.time() + 30
                    while (reply := ws.recv())[0] != "OK":
                        if time.time() > until:
                            raise OSError("no answer")
                finally:
                    ws.close()
                if reply[2]:
                    return got.append(url)
                self.refuse(url, reply[3])
            except (OSError, *UNREADABLE) as why:
                self.refuse(url, f"no connection, {why}")
            if self.over or n > 1 and got:
                return      # three tries, and another relay has it
            time.sleep(1 + n)

    def leave(self):
        """Hang up. Anonymous messages that still wait for an answer end by themselves, so that no relay sees
        them stop together with this player."""
        self.over, until = True, time.time() + 60
        for ws in list(self.named.values()):
            ws.close()
        for post in self.posts:
            post.join(max(0, until - time.time()))

    # Meeting the others
    def boxes(self):
        """The keys that hidden notes are sent to, for this hour and the ones next to it."""
        hour = int(time.time()) // 3600
        return [Key(int.from_bytes(sha(f"{self.pool} {h}".encode()), "big") % N) for h in (hour, hour - 1, hour + 1)]

    def queries(self):
        since = int(time.time()) - max(FRESH, self.wave + self.cutoff)
        return {"mail": {"kinds": [KIND], "#p": [self.me]}, "notes":
                {"kinds": [WRAP], "#p": [k.pub.hex() for k in self.boxes()], "since": since - 2*86400}
                if self.hidden else {"kinds": [NOTE], "#t": [self.pool], "since": since}}

    def announce(self):
        note, now = {"players": self.size, "slots": self.slots}, int(time.time())
        self.notes[self.me] = now
        if self.hidden:
            event = wrap(self.key, self.boxes()[0].pub, note, WRAP, [["expiration", str(now + 3600)]], days=2)
        else:
            event = make_event(self.key, NOTE, [["t", self.pool], ["expiration", str(now + FRESH)]], json.dumps(note))
        self.publish(None, event=event)

    def opened(self, event):
        """Who posted this note, when, and what it says."""
        if event["kind"] == NOTE and event_ok(event):
            return event["pubkey"], event["created_at"], json.loads(event["content"])
        return unwrap(next(k for k in self.boxes() if ["p", k.pub.hex()] in event["tags"]), event)

    def timely(self, when):
        """Not signed in the future. Otherwise one of the two clocks is wrong, and a player with a wrong
        clock would send its components before or after all others."""
        self.ahead += when > time.time() + AHEAD
        return when <= time.time() + AHEAD

    def hint(self):
        return f" ({self.ahead} messages were signed in the future, so this clock may be slow)" * bool(self.ahead)

    def read(self, event):
        """A note from a player, or the round key from the one who was picked."""
        if event["kind"] == KIND:
            who, when, m = unwrap(self.key, event)
            names, key = list(map(str, m["players"])), bytes.fromhex(m["key"])
            if self.timely(when) and len(key) == 32 and names == sorted(set(names)) and \
                    (not self.wave or self.fair(who, names, m["notes"])):
                self.invites[who] = names, key
        elif self.wave:
            if time.time() < self.turn * self.wave and (who := self.counts(event)):
                self.notes.setdefault(who, event)
        else:
            who, when, note = self.opened(event)
            if note == {"players": self.size, "slots": self.slots} and self.timely(when):
                self.notes[who] = max(when, self.notes.get(who, 0))

    def meet(self):
        """Returns the names of the group and the round key."""
        begin, posted, since, group, self.invites = time.time(), 0, 0, [], {}
        while True:
            now = time.time()
            if now - posted > 15:
                posted = now; self.announce()
            if now - begin > 300:
                raise SystemExit("stopped: not enough players" + self.hint())
            live = {n for n, when in self.notes.items() if now - when < FRESH and n not in self.gone}
            fits = lambda n: n == self.size or bool(self.gone) and self.least <= n < self.size
            size = self.size if len(live) >= self.size else len(live)
            chosen = sorted(sorted(live, key=lambda n: sha(n.encode()))[:size]) if fits(size) else []
            if chosen != group:
                group, since = chosen, now
            for who, (names, key) in self.invites.items():
                if self.me in names and set(names) <= live and fits(len(names)) and who == first(names):
                    return names, key
            if self.me in group and now - since > self.margin / 2:
                if first(group) == self.me:
                    self.leave_if_silent(group)
                    return group, secrets.token_bytes(32)
                if now - since > self.margin / 2 + self.wait:
                    self.gone.add(first(group))
                    self.say(f"player {group.index(first(group)) + 1} was picked to send the key but is silent, "
                             "picking again")
            try:
                self.read(self.news(0.25))
            except (queue.Empty, *UNREADABLE):
                pass

    # Meeting at a fixed time, with --wave
    def turn_of(self, when):
        """The wave that a note belongs to. Its signed time decides, and not when it arrives."""
        return int(when + self.cutoff) // self.wave + 1

    def counts(self, event):
        """Who posted this note, if it counts for this wave. The cheapest check comes first."""
        if zero_bits(event_id(event)) < self.work or len(json.dumps(json.dumps(event))) > NOTE_LIMIT or \
                event["kind"] == NOTE and self.turn_of(event["created_at"]) != self.turn:
            return None
        if mark(event) not in self.checked:
            who, when, note = self.opened(event)
            memory = note.pop("memory", 0)
            good = self.turn_of(when) == self.turn and note == {"players": self.size, "slots": self.slots} and \
                (not self.work or type(memory) is int
                 and memory_work(self.pool, self.wave, self.turn, who, memory) >= MEMORY_BITS)
            self.checked[mark(event)] = who if good else None, when
        who, when = self.checked[mark(event)]
        return who if self.timely(when) else None

    def enter(self):
        """A new key, and a note for the next wave that can still be reached."""
        self.group, self.invites, self.checked, self.seen, self.gone, self.ahead = [], {}, {}, set(), set(), 0
        while True:
            self.key = Key(); self.me = self.key.pub.hex()
            self.turn, note = self.turn_of(time.time()), {"players": self.size, "slots": self.slots}
            start = self.turn * self.wave
            if self.work:
                note["memory"] = next(n for n in itertools.count()
                                      if memory_work(self.pool, self.wave, self.turn, self.me, n) >= MEMORY_BITS)
            if self.hidden:
                event = wrap(self.key, self.boxes()[0].pub, note, WRAP, [["expiration", str(start + 3600)]], 2, self.work)
            else:
                event = make_event(self.key, NOTE, [["t", self.pool], ["expiration", str(start + FRESH)]], json.dumps(note),
                                   0, self.work)
            if self.counts(event) and time.time() < start - self.cutoff / 2:
                break       # otherwise the work took too long for this wave
        self.notes, self.note = {self.me: event}, [["EVENT", event]]
        self.publish(None, event=event)
        self.subs.update(self.queries())
        for name in ("mail", "notes"):
            self.tell(["REQ", name, self.subs[name]])
        self.say(f"posted a note for the wave at {time.strftime('%H:%M:%S', time.gmtime(start))} UTC")

    def group_of(self, names):
        """The group of this player. A list that is too long is cut, so nobody can fill it to keep others out."""
        whole, many = "".join(sorted(names)).encode(), -(-len(names) // self.size)
        order = sorted(names, key=lambda n: sha(whole + n.encode()))
        return next(sorted(order[i::many]) for i in range(many) if self.me in order[i::many])

    def fair(self, who, names, notes):
        """Whether to accept a round key: from the right player, for a list in which every note counts."""
        if self.me not in names or who != first(names) or self.gone & set(names) \
                or not self.least <= len(names) <= self.size:
            return False
        if set(names) - self.notes.keys():      # a note that came late or not at all, so look at the copy
            for event in notes[:self.size]:
                if who := self.counts(event):
                    self.notes.setdefault(who, event)
        return set(names) <= self.notes.keys()

    def invite(self, names, key, to):
        body = {"key": key.hex(), "players": names}
        if self.wave:       # with the notes, for a player that missed one
            body["notes"] = [self.notes[n] for n in names]
        for n in to:
            self.publish(None, event=wrap(self.key, bytes.fromhex(n), body))

    def gather(self):
        """Everyone with a note for this wave plays together. Returns the names of the group and the round key."""
        since, self.invites = 0, {}
        if not self.turn:
            self.enter()
        while True:
            now = time.time()
            if now >= self.turn * self.wave:
                self.group = self.group or self.group_of(self.notes)
                group = [n for n in self.group if n not in self.gone]
                if len(group) < self.least:
                    self.missed += 1
                    if self.missed == 5:
                        raise SystemExit("stopped: not enough players in 5 waves" + self.hint())
                    self.say(f"{len(group)} of the {self.least} players needed, so waiting for the next wave" + self.hint())
                    self.enter(); since = 0
                    continue
                if not since:
                    since = now
                    if first(group) == self.me:
                        self.leave_if_silent(group)
                        self.invites[self.me] = group, secrets.token_bytes(32)
                        self.invite(*self.invites[self.me], [n for n in group if n != self.me])
                if now - since > self.margin / 2 and self.invites:      # the longest list, if some saw more notes
                    self.group, key = max(self.invites.values(), key=lambda i: (len(i[0]), i[0]))
                    return self.group, key
                if now - since > self.margin / 2 + self.wait:
                    self.gone.add(first(group)); since = 0
                    self.say(f"player {group.index(first(group)) + 1} was picked to send the key but is silent, "
                             "picking again")
            try:
                self.read(self.news(0.25))
            except (queue.Empty, *UNREADABLE):
                pass

    def leave_if_silent(self, group):
        if self.cheat == "silent" and not self.gone:
            self.names = group
            self.finish("LEFT", [])
            raise SystemExit

    def join(self):
        """Meet and register. Whoever is quiet is left out, and the rest pick again."""
        while True:
            self.names, self.round = self.gather() if self.wave else self.meet()
            self.rid, self.room = sha(b"round" + self.round), sha(b"room" + self.round).hex()
            self.regs, self.states, self.lists, self.mine, self.has, self.halted = {}, {}, {}, {}, {}, set()
            lead = first(self.names)
            self.subs["round"] = {"kinds": [KIND], "#p": [self.room]}
            self.tell(["REQ", "round", self.subs["round"]])
            self.rooms = [sha(b"room %d" % n + self.round).hex() for n in range(1, max(2, len(self.names) // 2))]
            for url in self.relays:
                for lane in range(1, len(self.rooms) + 1):
                    if ws := self.named.get((url, lane)):       # from a try before this one
                        for name, what in self.asks(lane):
                            ws.out.put(["REQ", name, what])
                    else:
                        threading.Thread(target=self.listen, args=(url, lane), daemon=True).start()
            self.say(f"found {len(self.names)} players, this is {self.label(self.me)}, the hash picks "
                     f"{self.label(lead)} to send the round key")
            secret = self.coins()
            rows = b"".join(r.C + r.A + r.image for r in (s.register(self.rid) for s in secret))
            clock = [0, time.time()]
            def send():
                if time.time() - clock[0] > 5:
                    clock[0] = time.time()
                    if lead == self.me:
                        self.invite(self.names, self.round, [n for n in self.names if n not in self.regs and n != self.me])
                    self.publish({"t": "registration", "rows": b64(rows), "blind": hex(sum(s.s for s in secret) % poc.Q)})
                if time.time() - clock[1] > 15 and not self.wave:
                    clock[1] = time.time(); self.announce()
            send()
            if self.pump(lambda: len(self.regs) == len(self.names), self.wait, send):
                return secret, send
            quiet = [n for n in self.names if n not in self.regs]
            self.gone.update(quiet)
            self.say(f"no registration from {', '.join(map(self.label, quiet))}, picking again")

    def together(self, step, what):
        """Everyone starts sending at the same moment: the latest time in the reports on the last step.
        That time is reported too, so nobody can give one player another time. If somebody gets the reports too
        late for it, because its connections stood still, then nobody sends, and all report again with a new time."""
        def others():
            for name, which in self.halted:
                if which == what:
                    raise SystemExit(f"stopped: {self.label(name)} is not ready for the {what}")
            if start in (which for _, which in self.halted):
                raise Late
        def ready():
            others()
            if time.time() > self.begin - self.margin / 4:
                self.halt(start, Late())
        def alone():
            others()
            if self.packets if what == "components" else self.sigs:     # from one that did not hear of the new time
                raise SystemExit(f"stopped: somebody sent {what} before the others were ready")
        for n in range(1, 5):
            start = f"start time for the {what}" + f", try {n}" * (n > 1)
            try:
                if n > 1:
                    step = "new " + start
                    self.same(step, b"", alone)
                times = [self.states[x][step][1] for x in self.names]
                self.begin = max(times)
                if not self.same(start, sha(json.dumps(times).encode()), ready):
                    self.halt(what, SystemExit(f"stopped: players do not agree on the start time for the {what}"))
                ready()
                if self.begin - time.time() > self.margin + AHEAD:
                    self.halt(what, SystemExit("stopped: the clocks of the players differ too much"))
                self.say(f"all {len(self.names)} players report the same {start}")
                self.keep(lambda: time.time() > self.begin - 0.5, LONGEST, others)
                time.sleep(max(0, self.begin - time.time()))
                if time.time() > self.begin + 1:
                    raise SystemExit("stopped: not ready at the agreed start")
                return
            except Late:
                self.say(f"somebody is not ready for the {what} in time, so nobody sends, and all take a new time")
        raise SystemExit("stopped: not ready before the agreed start")

    def halt(self, what, why):
        """Tell the others, while they still have time not to send either. Otherwise a player could be brought
        to send alone, and then everyone would know that all these components are from one player."""
        for _ in range(3):
            self.publish({"t": "stop", "what": what}); time.sleep(0.5)
        raise why

    # The round
    def pump(self, done, seconds, each=lambda: None):
        """Handle messages until done() or until nothing useful came for a while, and never for longer than LONGEST."""
        begin = last = time.time()
        while not done() and time.time() - last < seconds and time.time() - begin < LONGEST:
            try:
                event = self.news(0.5)
                if self.handle(event, load(decrypt(self.round, event["content"]))):
                    last = time.time()
            except (queue.Empty, *UNREADABLE):
                pass        # nothing, or not a message of this round
            each()
        return done()

    def handle(self, event, m):
        name, kind = event["pubkey"], m["t"]
        if kind in ("component", "signature", "proof"):
            mark = sha(dump(m))         # and what cannot be sent again is refused here
            if mark in self.seen:
                return False    # the same one in another event
            self.seen.add(mark)
        if kind == "component":
            self.packets.append((poc.Component(m["kind"], m["digits"], m["value"],
                                 bytes.fromhex(m["P"]), bytes.fromhex(m["spend"])), unpack(m["proof"]), m))
        elif kind == "proof":
            self.proofs.append((m["name"], m["phase"], m["row"], unpack(m["proof"]), m))
        elif kind == "signature":
            self.sigs.setdefault(m["digits"], set()).add(bytes.fromhex(m["sig"]))
        elif name not in self.names or not event_ok(event):
            return False
        elif kind == "registration":
            if name in self.regs:
                return False    # repeated, so not progress
            raw = unb64(m["rows"])
            rows = tuple(poc.Slot(raw[i:i+32], raw[i+32:i+64], raw[i+64:i+96]) for i in range(0, len(raw), 96))
            if not poc.check_regs(self.slots, {name: (rows, int(m["blind"], 16))}):
                return False
            self.regs[name] = (rows, int(m["blind"], 16))
        elif kind == "state":
            known = self.states.setdefault(name, {})
            fresh = {k: (str(digest), float(when)) for k, (digest, when) in m["hashes"].items() if k not in known}
            lists = {k: set(map(str, has)) for k, has in m["has"].items() if name not in self.lists.get(k, ())}
            known.update(fresh)
            for k, has in lists.items():
                self.lists.setdefault(k, {})[name] = has
            return bool(fresh or lists) or name in self.awaited()       # slow, but still there
        elif kind == "stop":
            self.halted.add((name, m["what"]))
        return True

    # Reports
    def report(self):
        """The hashes this player has come to so far, and what it has received, if that is needed."""
        self.publish({"t": "state", "hashes": self.mine, "has": self.has})

    def keep(self, done, seconds, each=lambda: None):
        """Like pump(), and repeat the own report, because somebody may have missed it."""
        clock = [time.time()]
        def repeat():
            each()
            if time.time() - clock[0] > self.again:
                clock[0] = time.time(); self.report()
        return self.pump(done, seconds, repeat)

    def everyone(self, what, reports, each=lambda: None):
        """Report, and wait for every other player to do the same. One that is slow gets more time, for as long as
        it repeats its last report."""
        self.report(); self.awaited = lambda: [n for n in self.names if n not in reports()]
        if not self.keep(lambda: not self.awaited(), self.wait * 3 + self.late, each):
            raise SystemExit(f"stopped: no report on {what} from {', '.join(map(self.label, self.awaited()))}")

    def same(self, step, digest, each=lambda: None):
        """Report a hash, and a time to go on, and see whether everyone else has the same hash."""
        self.mine[step] = [digest.hex(), time.time() + self.margin]
        self.everyone(step, lambda: [n for n, known in self.states.items() if step in known], each)
        return len({self.states[n][step][0] for n in self.names}) == 1

    def agree(self, step, digest, each=lambda: None):
        if not self.same(step, digest, each):
            raise SystemExit(f"stopped: players do not agree on {step}")
        self.say(f"all {len(self.names)} players "
                 + ("have their proofs ready" if step == "proofs ready" else f"report the same {step}"))

    def settle(self, what, digest, have, each=lambda: None):
        """Agree, although messages can get lost. If the reports differ, everyone says what it has, and two
        players that have a missing message send it again. That says nothing about who made it, because
        nobody lists its own component or signature unless it came back from a relay."""
        for n in itertools.count(1):
            step = what + f", try {n}" * (n > 1)
            if self.same(step, digest()):
                self.has = {}
                self.say(f"all {len(self.names)} players report the same {what}")
                return step
            if n == 4:
                raise SystemExit(f"stopped: players do not agree on {what}")
            each()      # what came in the meantime belongs on the list too
            self.has = {step: sorted(have())}
            self.everyone(f"the {what} it has", lambda: self.lists.get(step, ()), each)
            lists = self.lists[step]
            known = set().union(*lists.values())
            missed = {d: [x for x in self.names if d in lists[x]] for d in known - set.intersection(*lists.values())}
            self.say(f"not every player has all {what}, so {len(missed)} of them get sent again")
            for d, holders in missed.items():       # at each try two others
                if self.me in (sorted(holders, key=lambda x: sha(f"{d} {x}".encode())) * 6)[2*n - 2:2*n]:
                    self.publish(have()[d])
            self.keep(lambda: known <= have().keys(), self.wait, each)

    # What a coin and a signature is. Here they are the made up ones of the demo, regtest_round.py puts in real ones.
    def coins(self):
        return poc.make_player(self.slots, random.SystemRandom().randint(1, 3))

    def detail(self, item): return {}               # what else goes with a component
    def fits(self, item, m): return True            # and whether that belongs to it
    def look_up(self, items): return items          # the components with a coin that is what its owner says
    def sign(self, s, items, tx): return poc.sign(s.spend_secret, tx)
    def signed(self, item, sig, items, tx): return poc.signed(item.spend, tx, sig)
    def signable(self, items, tx, sigs): return poc.acceptable(items, tx, sigs)     # those that nobody keeps back
    def send(self, items, tx, sigs): return {}      # the finished transaction

    def ring(self, phase, tx, items, secret):
        """The honest players clear themselves. Returns who did not."""
        ring, me, kept = sp.Ring(self.rid, tx, phase.encode(), items), self.me, {}
        slot = lambda name, i: f"{self.names.index(name) + 1}.{i}"
        if all(s.item in items for s in secret):
            for i, (row, s) in enumerate(zip(self.regs[me][0], secret)):
                m = {"t": "proof", "name": me, "phase": phase, "row": i, "proof": pack(ring.prove(me, i, row, s))}
                kept[slot(me, i)] = m       # it says who it is from, so this player can send it again too
                self.publish(m)
        def check():
            while self.proofs:
                name, which, i, proof, m = self.proofs.pop()
                if which == phase and name in self.names and type(i) is int and 0 <= i < self.slots and \
                        slot(name, i) not in kept and ring.verify(name, i, self.regs[name][0][i], proof):
                    kept[slot(name, i)] = m
        self.keep(lambda: len(kept) == self.slots * len(self.names), self.wait, check)
        check()
        self.step = self.settle(f"{phase} proofs", lambda: sha(json.dumps(sorted(kept)).encode()), lambda: kept, check)
        return [n for n in self.names if any(slot(n, i) not in kept for i in range(self.slots))]

    def run(self):
        secret, send = self.join()
        total = self.slots * len(self.names)
        if not poc.check_regs(self.slots, self.regs):
            raise SystemExit("stopped: two players registered the same key image")
        pool = sp.Admission(self.rid, self.slots, self.regs)
        self.agree("registrations", pool.root, send)
        self.note = []
        for name in ("mail", "notes"):
            del self.subs[name]
            self.tell(["CLOSE", name])

        packets = []
        for n, s in enumerate(secret):
            if self.cheat == "omit" and n == 0:
                continue
            item, proof = pool.submit(s)
            packets.append({"t": "component", "kind": item.kind, "digits": item.digits, "value": item.value,
                            "P": item.P.hex(), "spend": item.spend.hex(), "proof": pack(proof), **self.detail(item)})
        self.pump(lambda: all(any((url, lane) in self.named for url in self.relays)
                              for lane in range(1, len(self.rooms) + 1)), 15)
        self.agree("proofs ready", pool.root)
        self.together("proofs ready", "components")
        self.publish_anonymously(packets)
        kept, rejected = {}, []
        def admit():
            while self.packets:
                item, proof, m = self.packets.pop()
                result = pool.receive(item, proof) if self.fits(item, m) else "invalid coin"
                if result == "accepted":
                    kept[item.encode().hex()[:16]] = m
                else:
                    rejected.append(result)
        self.pump(lambda: len(pool.accepted) == total, self.wait + self.late, admit)
        self.say(f"accepted {len(kept)}/{total} components, {len(rejected)} rejected, every proof checked here")
        transaction = lambda: poc.session(self.rid, pool.snapshot(), self.regs)
        self.step = self.settle("components", transaction, lambda: kept, admit)
        items, tx = pool.snapshot(), transaction()
        if len(items) < total:
            missing = self.ring("validation", tx, items, secret)
            return self.finish("STOP before signing", missing)
        if not poc.check_public(self.slots, items, self.regs):
            raise SystemExit("stopped: the round does not balance")
        if not all(s.item in items for s in secret):
            self.halt("signatures", SystemExit("stopped: own component missing from round"))
        good = self.look_up(items)
        if good != items:       # before anyone signs, because with all signatures anyone can send the transaction
            return self.finish("BLAME", self.ring("blame", tx, good, secret))

        spends = [{"t": "signature", "digits": s.item.digits, "sig": self.sign(s, items, tx).hex()}
                  for s in secret if s.item.kind == "input"]
        self.together(self.step, "signatures")
        self.publish_anonymously(spends[1:] if self.cheat == "withhold" else spends)
        inputs = [i for i in items if i.kind == "input"]
        valid = lambda: {i.digits: s for i in inputs for s in self.sigs.get(i.digits, ()) if self.signed(i, s, items, tx)}
        self.pump(lambda: len(valid()) == len(inputs), self.wait + self.late)
        self.say(f"{len(valid())}/{len(inputs)} signatures valid")
        eligible = [items]      # what was reported last, and not what arrives after that
        def signed():
            eligible[0] = self.signable(items, tx, valid())
            return sha(b"".join(i.encode() for i in eligible[0]))
        self.settle("signatures", signed,
                    lambda: {d: {"t": "signature", "digits": d, "sig": s.hex()} for d, s in valid().items()})
        if eligible[0] == items:
            return self.finish("COMPLETE, no blame needed", [], self.send(items, tx, valid()))
        return self.finish("BLAME", self.ring("blame", tx, eligible[0], secret))

    def troubles(self):
        for why, count in sorted(self.refused.items()):
            self.say(f"{count} times {why}")

    def finish(self, outcome, missing, facts={}):
        named = ", ".join(self.label(n) for n in missing)
        self.say(outcome + (f": no complete proof from {named}" if named else ""))
        self.troubles()
        print("RESULT " + json.dumps({"me": self.me, "players": self.names, "outcome": outcome, "missing": missing,
              "seconds": round(time.time() - (self.turn * self.wave or self.start)), "wave": self.turn, "sent": self.sent,
              "received_mib": round(self.bytes_in / 2**20, 2), "wire_mib": round(self.wire_bytes / 2**20, 2),
              "largest_event": self.largest, **facts}), flush=True)
        if self.states:     # somebody may have missed the last report, so wait until everyone is here
            self.mine["end"] = ["", 0]; self.report()
            self.keep(lambda: all("end" in self.states.get(n, ()) for n in self.names), self.wait)

def arrivals(a):
    """With --wave, when to start each player: half of them in time for one wave, the others just too late for it."""
    cutoff, now, pick = min(20, a.wave // 6), time.time(), random.SystemRandom().uniform
    left = a.wave - (now + cutoff) % a.wave
    left += a.wave * (left < a.wave / 3)
    early = a.players if a.players < 6 else (a.players + 1) // 2
    return [pick(0, left - a.wave / 6) if n < early else pick(left + 1, left + a.wave * 5 / 6) for n in range(a.players)]

def launch(a, script=__file__, after=lambda results: True):
    """Starts the players. They get the relays and a name for the pool, and nothing else."""
    relays = a.relay or [built_in_relay()]
    cheat = next((c for c in ("withhold", "omit", "lie") if getattr(a, c, False)), None)
    print(f"{a.players} players x {a.slots} slots, {f'a wave every {a.wave} s, ' if a.wave else ''}"
          f"{'over Tor, ' if a.tor else ''}relays: " + ", ".join(a.relay or ["built in"]), flush=True)
    if cheat:
        print(f"one player will {cheat} "
              f"{'about one coin' if cheat == 'lie' else 'one signature' if a.withhold else 'one component'}")
    command = [sys.executable, "-u", os.path.abspath(script), "--join", secrets.token_hex(8)]
    for name in ("slots", "wait", "jitter", "tor_port", "wave", "work"):
        command += ["--" + name.replace("_", "-"), str(getattr(a, name))]
    command += ["--players", str(10 if a.wave else a.players)]
    command += [x for url in relays for x in ("--relay", url)] + ["--tor"]*a.tor + ["--hidden"]*a.hidden
    delays = arrivals(a) if a.wave else [0]*a.players
    cheats = lambda n: ["--cheat", "silent"] if a.silent else ["--cheat", cheat] if cheat and n == a.players - 1 else []
    child = [subprocess.Popen(command + ["--arrive", str(delays[n])] + cheats(n), text=True, stdout=subprocess.PIPE,
                              stderr=subprocess.STDOUT) for n in range(a.players)]
    print("output of one player:")
    out, shown = [], False
    for c in child:
        out.append([])
        for line in map(str.rstrip, c.stdout):
            out[-1].append(line)
            if not shown and not line.startswith("RESULT "):
                print("  " + line)
        shown = shown or '"LEFT"' not in out[-1][-1]
    results = [json.loads(o[-1][7:]) if o and o[-1].startswith("RESULT ") else
               {"outcome": o[-1] if o else "no output", "missing": None} for o in out]
    left = [r for r in results if r["outcome"] == "LEFT"]
    accused = results[-1].get("me") if cheat else None
    for r in left:
        print(f"player {r['players'].index(r['me']) + 1} of the first group was picked and left")
    if accused:
        print(f"the one that cheated is player {results[-1]['players'].index(accused) + 1}")
    results, ok = [r for r in results if r not in left], len(left) == a.silent * (1 if not a.wave else len(left) or 1)
    for group in sorted({(r.get("wave", 0), tuple(r.get("players", ()))) for r in results}):
        members = [r for r in results if (r.get("wave", 0), tuple(r.get("players", ()))) == group]
        verdicts = {(r["outcome"], tuple(r["missing"] or ())) for r in members}
        if a.wave and group[0]:
            print(f"wave at {time.strftime('%H:%M:%S', time.gmtime(group[0] * a.wave))} UTC, {len(members)} players: ",
                  end="")
        print(f"{'every player reached the same result' if len(verdicts) == 1 else 'PLAYERS DISAGREE'}: "
              f"{sorted(v[0] for v in verdicts)}")
        if all("seconds" in r for r in members):
            wire = f" ({max(r['wire_mib'] for r in members)} MiB wire)" if all("wire_mib" in r for r in members) else ""
            print(f"{max(r['seconds'] for r in members)} seconds{' after the start' if a.wave else ''}, "
                  f"{sum(r['sent'] for r in members)} events, largest {max(r['largest_event'] for r in members)} bytes, "
                  f"{max(r['received_mib'] for r in members)} MiB received{wire} per player")
        ok = ok and len(verdicts) == 1 and members[0]["missing"] == [accused] * (accused in group[1]) \
            and len(members) == len(group[1])
    ok = after(results) and ok
    print("as expected" if ok else "NOT as expected")
    return 0 if ok else 1

def main(kind=Player, script=__file__, options=lambda p: None, start=launch):
    sys.stdout.reconfigure(line_buffering=True)
    p = argparse.ArgumentParser(description=sys.modules[kind.__module__].__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--players", type=int,
                   help="3 if not given. With --join and --wave: the most in one group, 10 if not given")
    p.add_argument("--slots", type=int, default=23, help="slots per player, 4 to 23")
    p.add_argument("--relay", action="append", help="ws:// or wss:// address, can be repeated")
    p.add_argument("--tor", action="store_true", help="use Tor, with a circuit per component")
    p.add_argument("--tor-port", type=int, default=9050)
    p.add_argument("--withhold", action="store_true", help="one player keeps back a signature")
    p.add_argument("--omit", action="store_true", help="one player keeps back a component")
    p.add_argument("--silent", action="store_true", help="the player picked to send the key leaves, needs 4 or more")
    p.add_argument("--hidden", action="store_true", help="post the notes as private messages")
    p.add_argument("--join", metavar="NAME", help="be one player, and meet the others under this name")
    p.add_argument("--wait", type=float, default=30,
                   help="seconds without progress before a phase ends, and with --tor 30 more for anonymous messages")
    p.add_argument("--jitter", type=float, default=5, help="random delay before each anonymous message")
    p.add_argument("--wave", type=int, default=0, metavar="SECONDS",
                   help="start rounds at fixed times, with everyone who is there")
    p.add_argument("--work", type=int, default=0, metavar="BITS", help="proof of work on each note, only with --wave")
    p.add_argument("--cheat", help=argparse.SUPPRESS)
    p.add_argument("--arrive", type=float, default=0, help=argparse.SUPPRESS)
    options(p); a = p.parse_args()
    a.players = a.players or (10 if a.join and a.wave else 3)
    if not 2 <= a.players <= (30 if a.wave and not a.join else 10) or not 4 <= a.slots <= 23 or a.silent and a.players < 4:
        p.error("choose 2 to 10 players and 4 to 23 slots, and at least 4 players with --silent")
    if a.wave and (a.wave < 20 or a.players < 3) or a.work and not a.wave or not 0 <= a.work <= 40:
        p.error("--wave takes 20 seconds or more and at least 3 players, and --work needs --wave and takes 1 to 40 bits")
    if a.join and not a.relay:
        p.error("--join needs a --relay that the other players use too")
    if a.join:
        time.sleep(a.arrive); player = kind(a)
        try:
            player.run()
        except SystemExit as why:
            if why.code:
                player.troubles()
            raise
        finally:
            player.leave()
    else:
        sys.exit(start(a))

if __name__ == "__main__":
    main()

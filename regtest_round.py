"""Runs a round with real coins on regtest. The finished fusion goes to a node and into a block.

Put this file next to nostr_round.py, amounts.py and cashfusion_poc2.py. It also needs bitcoind, for
example from Bitcoin Cash Node. It starts a regtest node of its own in a new folder, and removes it at the end.

  python3 regtest_round.py --bitcoind /path/to/bitcoind
  python3 regtest_round.py --bitcoind ... --withhold     one player keeps back a signature
  python3 regtest_round.py --bitcoind ... --lie          one says a coin holds 1000 satoshis more than it does
  python3 regtest_round.py --bitcoind ... --utxos        sign with SIGHASH_UTXOS (0x61) instead of 0x41
  python3 regtest_round.py --bitcoind ... --players 10
  python3 regtest_round.py --bitcoind ... --players 12 --wave 60 --tier 22000 --tier 2200000

The options of nostr_round.py work here too, also --tor and --relay.

What is real here: each player has 2 to 4 coins on keys of its own, and makes 7 to 21 outputs. These are
random amounts around the same size for all players, so that they do not show which coins belong together.
That part is in amounts.py. In the last example half of the players have small coins and the others large
ones. Each note says which sizes of outputs suit the player, and everybody works out the same groups from
the notes.

Every component is the same bytes as in Electron Cash, and the number that names it in cashfusion_poc2.py is
a hash of those bytes, so the proofs cover the coin. An input also brings a signature of its key, so
nobody can bring the coin of somebody else. Before anyone signs, every player looks up every coin. One
that is not there or holds another amount is left out, and the players prove that they are complete for
the rest. Then they sign one BCH transaction. Its first output has the hash of the round, like in
Electron Cash. An input pays 300 satoshis for its place in the transaction, and an output 100. When it is
complete, everybody waits for a random time and sends it only if the node does not have it by then. If all
sent it at once, that would show which nodes belong to the players.

The proofs are still the ones of the POC, on Ristretto255. Demo only, never use real keys.
"""
import decimal, hashlib, http.client, json, os, random, secrets, shutil, socket, subprocess, sys, tempfile, time

import amounts
import cashfusion_poc2 as poc
import nostr_round as r
from amounts import IN, OUT, DUST
from nostr_round import N, P, sha, times, plus, affine

TIER = 220_000
rnd = random.SystemRandom()
hash256 = lambda b: sha(sha(b))

# --- the bytes of a component in Electron Cash ---------------------------------
def varint(n):
    out = bytearray()
    while n > 0x7f:
        out.append(n & 0x7f | 0x80); n >>= 7
    return bytes(out + bytes([n]))

def number(field, n): return varint(field << 3) + varint(n)
def data(field, b): return varint(field << 3 | 2) + varint(len(b)) + b

def encode(kind, c):
    """c is a coin: salt, and txid (in wire order), n, key and amount, or script and amount."""
    raw = lambda name: bytes.fromhex(c[name])
    if kind == "input":
        coin = data(1, raw("txid")) + number(2, c["n"]) + data(3, raw("key")) + number(4, c["amount"])
        return data(1, raw("salt")) + data(2, coin)
    if kind == "output":
        return data(1, raw("salt")) + data(3, data(1, raw("script")) + number(2, c["amount"]))
    return data(1, raw("salt")) + data(4, b"")

def name_of(kind, c): return str(10**79 + int.from_bytes(sha(encode(kind, c)), "big"))      # 80 digits, as the POC wants
def worth(kind, c): return c["amount"] - IN if kind == "input" else -c["amount"] - OUT if kind == "output" else 0

# --- BCH: Schnorr signatures, and a transaction with P2PKH coins ---------------
def compressed(d):
    x, y = affine(times(d)); return bytes([2 + (y & 1)]) + x.to_bytes(32, "big")

def sign(d, msg):
    pub, k = compressed(d), int.from_bytes(sha(d.to_bytes(32, "big") + msg + secrets.token_bytes(32)), "big") % N
    x, y = affine(times(k))
    k = k if pow(y, (P - 1) // 2, P) == 1 else N - k
    e = int.from_bytes(sha(x.to_bytes(32, "big") + pub + msg), "big") % N
    return x.to_bytes(32, "big") + ((k + e*d) % N).to_bytes(32, "big")

def signed(pub, msg, sig):
    if len(sig) != 64 or len(pub) != 33 or pub[0] not in (2, 3):
        return False
    x, rx, s = (int.from_bytes(b, "big") for b in (pub[1:], sig[:32], sig[32:]))
    y = pow(x**3 + 7, (P + 1) // 4, P)
    if x >= P or rx >= P or s >= N or (y*y - x**3 - 7) % P:
        return False
    e = int.from_bytes(sha(sig[:32] + pub + msg), "big") % N
    R = plus(times(s), times(N - e, (x, y if y & 1 == pub[0] & 1 else P - y, 1)))
    return bool(R[2]) and affine(R)[0] == rx and pow(affine(R)[1], (P - 1) // 2, P) == 1

def ripemd160(b):
    """From Python, or worked out here where its OpenSSL does not have it, like on Ubuntu 22.04."""
    try: return hashlib.new("ripemd160", b).digest()
    except ValueError: return slow_ripemd160(b)

def slow_ripemd160(b):
    M = 0xffffffff
    roll = lambda x, n: (x << n | x >> 32 - n) & M
    mix = (lambda x, y, z: x ^ y ^ z, lambda x, y, z: x & y | ~x & z, lambda x, y, z: (x | ~y & M) ^ z,
           lambda x, y, z: x & z | y & ~z, lambda x, y, z: x ^ (y | ~z & M))
    sides = (("0123456789abcdef74d1a6f3c0952eb83ae49f812706db5c19ba08c4d37fe56240597c2ae138b6fd",
              "befc5879bdef6798768db97f7cf9b7dcbd67e9dfe8d65c75bcefef989e56865c9f5b68dc5cdeb856",
              (0, 0x5a827999, 0x6ed9eba1, 0x8f1bbcdc, 0xa953fd4e), mix),
             ("5e7092b4d6f81a3c6b370d5aef8c4912f5137e69b8c2a04d86413bf05c2d97aecfa4158762de039b",
              "899bdff5778beec69df7c89b77c76fdb97fb866ecd5edd75f58bee6e69c9c5f885c9c5e68d65fdbb",
              (0x50a28be6, 0x5c4dd124, 0x6d703ef3, 0x7a6d76e9, 0), mix[::-1]))
    H = [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0]
    b += b"\x80" + bytes(-(len(b) + 9) % 64) + le(len(b) * 8, 8)
    for at in range(0, len(b), 64):
        X, done = [int.from_bytes(b[at + i:at + i + 4], "little") for i in range(0, 64, 4)], []
        for words, turns, add, how in sides:
            a, b_, c, d, e = H
            for j in range(80):
                t = roll((a + how[j // 16](b_, c, d) + X[int(words[j], 16)] + add[j // 16]) & M, int(turns[j], 16)) + e & M
                a, b_, c, d, e = e, t, b_, roll(c, 10), d
            done.append((a, b_, c, d, e))
        H = [(H[(i + 1) % 5] + done[0][(i + 2) % 5] + done[1][(i + 3) % 5]) & M for i in range(5)]
    return b"".join(le(x, 4) for x in H)

def lock(pub): return b"\x76\xa9\x14" + ripemd160(sha(pub)) + b"\x88\xac"
def le(n, size): return n.to_bytes(size, "little")
def count(n): return bytes([n]) if n < 253 else b"\xfd" + le(n, 2)
def output(amount, script): return le(amount, 8) + count(len(script)) + script

def address(pub):       # the old format, which every node reads
    raw = b"\x6f" + lock(pub)[3:23]; n, out = int.from_bytes(raw + hash256(raw)[:4], "big"), ""
    while n:
        n, i = divmod(n, 58); out = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"[i] + out
    return out

class Transaction:
    """Everybody builds the same one: the components in the order of the round, and first the hash of the round."""
    def __init__(self, coins, outs, session):
        self.coins = coins
        self.spots = [bytes.fromhex(c["txid"]) + le(c["n"], 4) for c in coins]
        self.outs = [output(0, b"\x6a\x04FUZ\x00\x20" + sha(session))]
        self.outs += [output(c["amount"], bytes.fromhex(c["script"])) for c in outs]
        self.spent = [output(c["amount"], lock(bytes.fromhex(c["key"]))) for c in coins]
    def message(self, i, flag):
        """What the owner of input i signs. With 0x61 (SIGHASH_UTXOS) that includes all the coins that are spent."""
        script = self.spent[i][8:]
        return hash256(le(2, 4) + hash256(b"".join(self.spots)) + (hash256(b"".join(self.spent)) if flag & 0x20 else b"")
                       + hash256(b"\xff"*4 * len(self.spots)) + self.spots[i] + script + self.spent[i][:8] + b"\xff"*4
                       + hash256(b"".join(self.outs)) + le(0, 4) + le(flag, 4))
    def finished(self, sigs, flag):
        ins = [spot + b"\x64\x41" + sig + bytes([flag]) + b"\x21" + bytes.fromhex(c["key"]) + b"\xff"*4
               for spot, c, sig in zip(self.spots, self.coins, sigs)]
        return le(2, 4) + count(len(ins)) + b"".join(ins) + count(len(self.outs)) + b"".join(self.outs) + le(0, 4)

class Node:
    def __init__(self, port, auth): self.port, self.auth = port, auth
    def __call__(self, method, *params):
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=60)
        c.request("POST", "/", json.dumps({"id": 0, "method": method, "params": params}),
                  {"Authorization": "Basic " + r.b64(self.auth.encode())})
        answer = json.loads(c.getresponse().read(), parse_float=decimal.Decimal); c.close()
        if answer["error"]:
            raise RuntimeError(answer["error"]["message"])
        return answer["result"]

class Player(r.Player):
    def __init__(self, a):
        given = json.loads(os.environ["FUSION_NODE"])
        self.node, self.flag = Node(given["port"], given["auth"]), given["flag"]
        self.purse, self.known, self.tried, self.tier = [], {}, {}, a.tier[0] if a.tier else TIER
        self.fill(amounts.some_coins(self.tier, rnd.randint(2, min(4, a.slots - 1)), a.slots))
        self.tiers = amounts.fitting([c["amount"] for _, c in self.purse], a.slots) if a.wave else [self.tier]
        super().__init__(a)

    def fill(self, sizes):
        """New coins from the node."""
        for amount in sizes:
            d = rnd.randrange(1, N); pub = compressed(d)
            txid = self.node("sendtoaddress", address(pub), f"{decimal.Decimal(amount) / 10**8:.8f}")
            outs = self.node("decoderawtransaction", self.node("gettransaction", txid)["hex"])["vout"]
            n = next(o["n"] for o in outs if o["scriptPubKey"]["hex"] == lock(pub).hex())
            self.purse.append((d, {"txid": bytes.fromhex(txid)[::-1].hex(), "n": n, "key": pub.hex(), "amount": amount}))
        self.node("generatetoaddress", 1, self.node("getnewaddress"))

    def wish(self): return {**super().wish(), "tiers": self.tiers}

    def group_of(self, names):
        """Everybody works out the same groups from the tiers in the notes."""
        offers = {n: self.suits(self.notes[n]) & {*amounts.TIERS} for n in names}
        for tier, group in amounts.groups(offers, self.least):
            if self.me in group:
                self.tier = tier
                return super().group_of(group)
        return [self.me]

    def coins(self):
        """The coins, outputs around the size of the tier to new keys, and blanks for the rest."""
        have = [(d, dict(c)) for d, c in self.purse]
        sizes = amounts.split([c["amount"] for _, c in have], self.tier, self.slots)
        if self.cheat == "lie":
            have[0][1]["amount"] += 1000; sizes[0] += 1000
        fresh = lambda: lock(compressed(rnd.randrange(1, N))).hex()
        entries = [("input", d, c) for d, c in have]
        entries += [("output", None, {"script": fresh(), "amount": v}) for v in sizes]
        entries += [("blank", None, {})] * (self.slots - len(entries)); result = []
        for kind, d, c in entries:
            c, x = {"salt": secrets.token_hex(32), **c}, poc.rand()
            item = poc.Component(kind, name_of(kind, c), worth(kind, c), poc.mul(x),
                                 bytes.fromhex(c["key"])[1:] if d else b"")
            if d:
                c["own"] = sign(d, self.claim(item)).hex()
            self.known[item.digits] = c
            result.append(poc.Secret(item, poc.rand(), poc.rand(), x, d.to_bytes(32, "big") if d else b""))
        rnd.shuffle(result)
        return result

    def claim(self, item): return sha(b"my coin" + self.rid + item.digits.encode())
    def detail(self, item): return {"coin": self.known[item.digits]}

    def fits(self, item, m):
        """Whether the coin belongs to the component, and to whoever brings it."""
        try:
            c = m["coin"]
            ok = item.digits == name_of(item.kind, c) and item.value == worth(item.kind, c) and len(c["salt"]) == 64
            if item.kind == "input":
                pub = bytes.fromhex(c["key"])
                ok = ok and pub[1:] == item.spend and len(c["txid"]) == 64 and 0 <= c["n"] < 2**32 \
                    and signed(pub, self.claim(item), bytes.fromhex(c["own"]))
            elif item.kind == "output":
                script = bytes.fromhex(c["script"])
                ok = ok and c["amount"] >= DUST and len(script) == 25 \
                    and script[:3] == b"\x76\xa9\x14" and script[23:] == b"\x88\xac"
        except r.UNREADABLE:
            return False
        if ok:
            self.known[item.digits] = c
        return ok

    def look_up(self, items):
        """Asks the node for every coin, and agrees with the others on the ones that are right."""
        spot = lambda i: (bytes.fromhex(self.known[i.digits]["txid"]), self.known[i.digits]["n"])
        inputs = [i for i in items if i.kind == "input"]; spots = [spot(i) for i in inputs]
        def right(i):
            c = self.known[i.digits]
            try: there = self.node("gettxout", bytes.fromhex(c["txid"])[::-1].hex(), c["n"])
            except RuntimeError: return False       # nothing that the node takes for a coin
            return bool(there) and spots.count(spot(i)) == 1 and "tokenData" not in there and \
                (there["value"] * 10**8, there["scriptPubKey"]["hex"]) == (c["amount"], lock(bytes.fromhex(c["key"])).hex())
        good = tuple(i for i in items if i.kind != "input" or right(i))
        self.say(f"looked up {len(inputs)} coins, {len(items) - len(good)} of them not what the owner says")
        self.agree("coins", sha(b"".join(i.encode() for i in good))); self.step = "coins"
        return good

    def transaction(self, items, tx):
        inputs = [i for i in items if i.kind == "input"]
        outs = [self.known[i.digits] for i in items if i.kind == "output"]
        return {i.digits: n for n, i in enumerate(inputs)}, Transaction([self.known[i.digits] for i in inputs], outs, tx)

    def sign(self, s, items, tx):
        place, whole = self.transaction(items, tx)
        return sign(int.from_bytes(s.spend_secret, "big"), whole.message(place[s.item.digits], self.flag))

    def signed(self, item, sig, items, tx):
        if (item.digits, sig) not in self.tried:
            place, whole = self.transaction(items, tx)
            self.tried[item.digits, sig] = signed(bytes.fromhex(self.known[item.digits]["key"]),
                                                  whole.message(place[item.digits], self.flag), sig)
        return self.tried[item.digits, sig]

    def signable(self, items, tx, sigs): return tuple(i for i in items if i.kind != "input" or i.digits in sigs)

    def send(self, items, tx, sigs):
        place, whole = self.transaction(items, tx)
        raw = whole.finished([sigs[d] for d in place], self.flag)
        txid, at = hash256(raw)[::-1].hex(), time.time() + rnd.uniform(0, self.jitter)
        self.keep(lambda: time.time() > at, r.LONGEST)
        there = self.node("gettxout", txid, 1)
        try:
            if not there:
                self.node("sendrawtransaction", raw.hex())
        except RuntimeError as why:
            if "already" not in str(why):
                raise SystemExit(f"stopped: the node refused the transaction, {why}")
        self.say(f"the node {'already has' if there else 'accepted'} transaction {txid}")
        ins, outs = [c["amount"] for c in whole.coins], [int.from_bytes(o[:8], "little") for o in whole.outs[1:]]
        return {"txid": txid, "inputs": len(ins), "outputs": len(outs), "bytes": len(raw), "fee": sum(ins) - sum(outs),
                "amounts": [ins, outs]}

def start(a):
    """A new regtest node, a round, and a block. The block has the fusion if the round was complete, and nothing if not."""
    program, tiers = shutil.which(a.bitcoind), a.tier or [TIER]
    if not program:
        sys.exit("bitcoind not found, give its place with --bitcoind")
    if len(tiers) > 1 and not a.wave:
        sys.exit("players with different amounts only find each other with --wave")
    folder = tempfile.mkdtemp(prefix="fusion-regtest-")
    with socket.create_server(("127.0.0.1", 0)) as s: port = s.getsockname()[1]
    process = subprocess.Popen([program, "-regtest", f"-datadir={folder}", f"-rpcport={port}", "-server", "-listen=0",
                                "-printtoconsole=0"])
    try:
        for _ in range(120):
            time.sleep(0.5)
            try:
                auth = open(f"{folder}/regtest/.cookie").read(); node = Node(port, auth); node("getblockcount"); break
            except (OSError, RuntimeError, ValueError): pass
        else: sys.exit("the node did not start")
        mine = node("getnewaddress"); node("generatetoaddress", 101, mine)
        print(f"regtest node {node('getnetworkinfo')['subversion']}, block {node('getblockcount')}, "
              f"signing with 0x{0x61 if a.utxos else 0x41:x}", flush=True)
        os.environ["FUSION_NODE"] = json.dumps({"port": port, "auth": auth, "flag": 0x61 if a.utxos else 0x41})
        def after(results):
            block = node("getblock", node("generatetoaddress", 1, mine)[0])
            rounds = lambda *more: {(tuple(x.get("players", ())), *map(x.get, more)) for x in results}
            found = {x["txid"]: x for x in results if x.get("txid")}
            deep = {txid: (node("gettxout", txid, 1) or {"confirmations": 0})["confirmations"] for txid in found}
            for txid, x in found.items():
                print(f"block {block['height'] + 1 - deep[txid]} has the fusion {txid}: {x['inputs']} inputs, "
                      f"{x['outputs']} outputs, {x['bytes']} bytes, {x['fee']} satoshis fee"
                      if deep[txid] else f"the fusion {txid} is in NO block")
                if sum(x["amounts"][0]) < 5 * 10**8:        # more would take too much memory
                    fit, _, tried = amounts.divisions([x["amounts"]])
                    print(f"{fit} of {tried} ways to divide its inputs in two fit its amounts")
            if not found:
                print(f"block {block['height']} has no fusion, {len(block['tx']) - 1} transactions besides the reward")
            return all(deep.values()) and len(rounds("txid")) == len(rounds()) \
                and all(x["outcome"].startswith("COMPLETE") == bool(x.get("txid")) for x in results)
        return r.launch(a, __file__, after, lambda n: ["--tier", str(tiers[n % len(tiers)])])
    finally:
        try: node("stop")
        except Exception: process.terminate()
        process.wait(60); shutil.rmtree(folder, ignore_errors=True)

def options(p):
    p.add_argument("--bitcoind", default="bitcoind", help="the node program")
    p.add_argument("--lie", action="store_true", help="one player says a coin holds more than it does")
    p.add_argument("--utxos", action="store_true", help="sign with SIGHASH_UTXOS, 0x61")
    p.add_argument("--tier", type=int, action="append", choices=amounts.TIERS, metavar="SATOSHIS",
                   help="the players get coins for outputs of about this size, 220000 if not given. "
                        "With --wave there can be a few sizes, and the players take turns")

if __name__ == "__main__":
    r.main(Player, __file__, options, start)

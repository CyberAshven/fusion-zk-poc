"""Runs a round with real coins on regtest. The finished fusion goes to a node and into a block.

Put this file next to nostr_round.py and cashfusion_poc2.py. It also needs bitcoind, for example
from Bitcoin Cash Node. It starts a regtest node of its own in a new folder, and removes it at the end.

  python3 regtest_round.py --bitcoind /path/to/bitcoind
  python3 regtest_round.py --bitcoind ... --withhold     one player keeps back a signature
  python3 regtest_round.py --bitcoind ... --lie          one says a coin holds 1000 satoshis more than it does
  python3 regtest_round.py --bitcoind ... --utxos        sign with SIGHASH_UTXOS (0x61) instead of 0x41
  python3 regtest_round.py --bitcoind ... --players 10

The options of nostr_round.py work here too, also --tor and --relay.

What is real here: each player has 1 to 3 coins on keys of its own, and makes 1 to 3 outputs. Every
component is the same bytes as in Electron Cash, and the number that names it in cashfusion_poc2.py is
a hash of those bytes, so the proofs cover the coin. An input also brings a signature of its key, so
nobody can bring the coin of somebody else. Before anyone signs, every player looks up every coin. One
that is not there or holds another amount is left out, and the players prove that they are complete for
the rest. Then they sign one version-2 BCH transaction built by bch_tx.py, with no OP_RETURN marker.
An input pays 300 satoshis for its place in the transaction, and an output 100.

The proofs are still the ones of the POC, on Ristretto255. Demo only, never use real keys.
"""
import decimal, hashlib, http.client, json, os, random, secrets, shutil, socket, subprocess, sys, tempfile, time

import bch_tx
import cashfusion_poc2 as poc
import nostr_round as r
from bch_tx import Transaction, compressed, count, hash256, le, lock, output, ripemd160, sign, signed
from nostr_round import N, sha

IN, OUT, DUST = 300, 100, 546
rnd = random.SystemRandom()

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

# --- BCH address helper (transaction builder lives in bch_tx.py, no OP_RETURN) ---
def address(pub):       # the old format, which every node reads
    raw = b"\x6f" + lock(pub)[3:23]; n, out = int.from_bytes(raw + hash256(raw)[:4], "big"), ""
    while n:
        n, i = divmod(n, 58); out = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"[i] + out
    return out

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
        super().__init__(a); given = json.loads(os.environ["FUSION_NODE"])
        self.node, self.flag = Node(given["port"], given["auth"]), given["flag"]
        self.purse, self.known, self.tried = [], {}, {}

    def coins(self):
        """Coins from the node, outputs to new keys, and blanks for the rest."""
        if not self.purse:
            for _ in range(rnd.randint(1, 3)):
                d, amount = rnd.randrange(1, N), rnd.randint(100_000, 5_000_000); pub = compressed(d)
                txid = self.node("sendtoaddress", address(pub), f"{decimal.Decimal(amount) / 10**8:.8f}")
                outs = self.node("decoderawtransaction", self.node("gettransaction", txid)["hex"])["vout"]
                n = next(o["n"] for o in outs if o["scriptPubKey"]["hex"] == lock(pub).hex())
                self.purse.append((d, {"txid": bytes.fromhex(txid)[::-1].hex(), "n": n, "key": pub.hex(), "amount": amount}))
            self.node("generatetoaddress", 1, self.node("getnewaddress"))
        have = [(d, dict(c)) for d, c in self.purse]
        if self.cheat == "lie":
            have[0][1]["amount"] += 1000
        left, parts = sum(worth("input", c) for _, c in have), []
        for more in reversed(range(rnd.randint(1, min(3, self.slots - len(have))))):
            parts.append(rnd.randint(DUST + OUT, left - more * (DUST + OUT)) if more else left); left -= parts[-1]
        fresh = lambda: lock(compressed(rnd.randrange(1, N))).hex()
        entries = [("input", d, c) for d, c in have]
        entries += [("output", None, {"script": fresh(), "amount": v - OUT}) for v in parts]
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
        return {i.digits: n for n, i in enumerate(inputs)}, Transaction([self.known[i.digits] for i in inputs], outs)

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
        txid = hash256(raw)[::-1].hex()
        try:
            self.node("sendrawtransaction", raw.hex())
        except RuntimeError as why:
            if "already" not in str(why):
                raise SystemExit(f"stopped: the node refused the transaction, {why}")
        self.say(f"the node accepted transaction {txid}")
        return {"txid": txid, "inputs": len(place), "outputs": len(whole.outs), "bytes": len(raw),
                "fee": sum(c["amount"] for c in whole.coins) - sum(int.from_bytes(o[:8], "little") for o in whole.outs)}

def start(a):
    """A new regtest node, a round, and a block. The block has the fusion if the round was complete, and nothing if not."""
    program = shutil.which(a.bitcoind)
    if not program:
        sys.exit("bitcoind not found, give its place with --bitcoind")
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
            deep = {txid: (node("gettxout", txid, 0) or {"confirmations": 0})["confirmations"] for txid in found}
            no_op_return = True
            for txid, x in found.items():
                if deep[txid]:
                    bhash = node("getblockhash", block["height"] + 1 - deep[txid])
                    decoded = node("decoderawtransaction", node("getrawtransaction", txid, False, bhash))
                    op_ret = sum(1 for v in decoded["vout"] if v["scriptPubKey"]["hex"].startswith("6a"))
                    no_op_return = no_op_return and op_ret == 0
                    print(f"block {block['height'] + 1 - deep[txid]} has the fusion {txid}: {x['inputs']} inputs, "
                          f"{x['outputs']} outputs, {op_ret} OP_RETURN, {x['bytes']} bytes, {x['fee']} satoshis fee")
                else:
                    print(f"the fusion {txid} is in NO block")
            if not found:
                print(f"block {block['height']} has no fusion, {len(block['tx']) - 1} transactions besides the reward")
            return all(deep.values()) and no_op_return and len(rounds("txid")) == len(rounds()) \
                and all(x["outcome"].startswith("COMPLETE") == bool(x.get("txid")) for x in results)
        return r.launch(a, __file__, after)
    finally:
        try: node("stop")
        except Exception: process.terminate()
        process.wait(60); shutil.rmtree(folder, ignore_errors=True)

def options(p):
    p.add_argument("--bitcoind", default="bitcoind", help="the node program")
    p.add_argument("--lie", action="store_true", help="one player says a coin holds more than it does")
    p.add_argument("--utxos", action="store_true", help="sign with SIGHASH_UTXOS, 0x61")

if __name__ == "__main__":
    r.main(Player, __file__, options, start)

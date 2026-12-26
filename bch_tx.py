"""Bitcoin Cash version-2 transaction builder without an OP_RETURN marker.

Pure Python 3.10+ stdlib. Demo only: never use real keys.

  python3 bch_tx.py            20-input, 20-output sample fusion signed with 0x41 and 0x61
  python3 bch_tx.py --test     unit tests (BIP143, SIGHASH_UTXOS, +/-1 tamper, no OP_RETURN)

Electron Cash server CashFusion puts OP_RETURN 0x04 "FUZ\\0" 0x20 <session_hash> in output 0
so the BIP143 sighash binds the server session hash. When every player already agrees on the
round transcript off-chain before signing (and blame binds it directly), output 0 is not needed.
Omitting it removes the on-chain FUZ\\0 fingerprint and saves 48 bytes per transaction (8-byte
value, 1-byte length, 39-byte script). Wallets track fused coins locally by txid.
"""
import argparse
import hashlib
import secrets
import unittest

P = 2**256 - 2**32 - 977
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
G = (0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
     0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8, 1)

SIGHASH_ALL_FORKID = 0x41
SIGHASH_ALL_UTXOS_FORKID = 0x61
OP_RETURN_MARKER_BYTES = 48  # 8-byte value + 1-byte varint + 39-byte OP_RETURN FUZ\0 <32-byte hash>


def sha(b):
    return hashlib.sha256(b).digest()


def hash256(b):
    return sha(sha(b))


def le(n, size):
    return n.to_bytes(size, "little")


def count(n):
    return bytes([n]) if n < 253 else b"\xfd" + le(n, 2)


def output(amount, script):
    return le(amount, 8) + count(len(script)) + script


def dbl(p):
    x, y, z = p
    if not y:
        return (0, 1, 0)
    a, s = x * x % P, 4 * x * y * y % P
    m = 3 * a % P
    x2 = (m * m - 2 * s) % P
    return x2, (m * (s - x2) - 8 * pow(y, 4, P)) % P, 2 * y * z % P


def plus(p, q):
    if not p[2]:
        return q
    if not q[2]:
        return p
    z1, z2 = p[2] * p[2] % P, q[2] * q[2] % P
    u1, u2 = p[0] * z2 % P, q[0] * z1 % P
    s1, s2 = p[1] * z2 * q[2] % P, q[1] * z1 * p[2] % P
    if u1 == u2:
        return dbl(p) if s1 == s2 else (0, 1, 0)
    h, r = u2 - u1, s2 - s1
    h2 = h * h % P
    h3, v = h * h2 % P, u1 * h2 % P
    x = (r * r - h3 - 2 * v) % P
    return x, (r * (v - x) - s1 * h3) % P, h * p[2] * q[2] % P


def times(k, p=G):
    out = (0, 1, 0)
    for bit in bin(k)[2:]:
        out = dbl(out)
        if bit == "1":
            out = plus(out, p)
    return out


def affine(p):
    zi = pow(p[2], -1, P)
    return p[0] * zi * zi % P, p[1] * zi * zi * zi % P


def compressed(d):
    x, y = affine(times(d))
    return bytes([2 + (y & 1)]) + x.to_bytes(32, "big")


def sign(d, msg):
    pub = compressed(d)
    k = int.from_bytes(sha(d.to_bytes(32, "big") + msg + secrets.token_bytes(32)), "big") % N
    x, y = affine(times(k))
    k = k if pow(y, (P - 1) // 2, P) == 1 else N - k
    e = int.from_bytes(sha(x.to_bytes(32, "big") + pub + msg), "big") % N
    return x.to_bytes(32, "big") + ((k + e * d) % N).to_bytes(32, "big")


def signed(pub, msg, sig):
    if len(sig) != 64 or len(pub) != 33 or pub[0] not in (2, 3):
        return False
    x, rx, s = (int.from_bytes(b, "big") for b in (pub[1:], sig[:32], sig[32:]))
    y = pow(x**3 + 7, (P + 1) // 4, P)
    if x >= P or rx >= P or s >= N or (y * y - x**3 - 7) % P:
        return False
    e = int.from_bytes(sha(sig[:32] + pub + msg), "big") % N
    R = plus(times(s), times(N - e, (x, y if y & 1 == pub[0] & 1 else P - y, 1)))
    return bool(R[2]) and affine(R)[0] == rx and pow(affine(R)[1], (P - 1) // 2, P) == 1


def ripemd160(b):
    """Uses OpenSSL when available, with a pure-Python fallback."""
    try:
        return hashlib.new("ripemd160", b).digest()
    except ValueError:
        return slow_ripemd160(b)


def slow_ripemd160(b):
    M = 0xffffffff
    roll = lambda x, n: (x << n | x >> 32 - n) & M
    mix = (lambda x, y, z: x ^ y ^ z, lambda x, y, z: x & y | ~x & z,
           lambda x, y, z: (x | ~y & M) ^ z, lambda x, y, z: x & z | y & ~z,
           lambda x, y, z: x ^ (y | ~z & M))
    sides = (("0123456789abcdef74d1a6f3c0952eb83ae49f812706db5c19ba08c4d37fe56240597c2ae138b6fd",
              "befc5879bdef6798768db97f7cf9b7dcbd67e9dfe8d65c75bcefef989e56865c9f5b68dc5cdeb856",
              (0, 0x5a827999, 0x6ed9eba1, 0x8f1bbcdc, 0xa953fd4e), mix),
             ("5e7092b4d6f81a3c6b370d5aef8c4912f5137e69b8c2a04d86413bf05c2d97aecfa4158762de039b",
              "899bdff5778beec69df7c89b77c76fdb97fb866ecd5edd75f58bee6e69c9c5f885c9c5e68d65fdbb",
              (0x50a28be6, 0x5c4dd124, 0x6d703ef3, 0x7a6d76e9, 0), mix[::-1]))
    H = [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0]
    b += b"\x80" + bytes(-(len(b) + 9) % 64) + le(len(b) * 8, 8)
    for at in range(0, len(b), 64):
        X = [int.from_bytes(b[at + i:at + i + 4], "little") for i in range(0, 64, 4)]
        done = []
        for words, turns, add, how in sides:
            a, b_, c, d, e = H
            for j in range(80):
                t = roll((a + how[j // 16](b_, c, d) + X[int(words[j], 16)] + add[j // 16]) & M,
                         int(turns[j], 16)) + e & M
                a, b_, c, d, e = e, t, b_, roll(c, 10), d
            done.append((a, b_, c, d, e))
        H = [(H[(i + 1) % 5] + done[0][(i + 2) % 5] + done[1][(i + 3) % 5]) & M for i in range(5)]
    return b"".join(le(x, 4) for x in H)


def hash160(b):
    return ripemd160(sha(b))


def lock(pub):
    return b"\x76\xa9\x14" + hash160(pub) + b"\x88\xac"


class Transaction:
    """Version-2 BCH P2PKH transaction with no OP_RETURN marker.

    Each coin is {"txid": wire_hex, "n": int, "key": compressed_pub_hex, "amount": sats}.
    Each out is {"script": locking_script_hex, "amount": sats}.
    """

    def __init__(self, coins, outs):
        self.coins = list(coins)
        self.spots = [bytes.fromhex(c["txid"]) + le(c["n"], 4) for c in self.coins]
        self.outs = [output(c["amount"], bytes.fromhex(c["script"])) for c in outs]
        self.spent = [output(c["amount"], lock(bytes.fromhex(c["key"]))) for c in self.coins]

    def message(self, i, flag=SIGHASH_ALL_FORKID):
        """BIP143 BCH sighash. With 0x61 (SIGHASH_UTXOS), commits to all spent coins."""
        script_code = self.spent[i][8:]
        hash_utxos = hash256(b"".join(self.spent)) if flag & 0x20 else b""
        return hash256(
            le(2, 4)
            + hash256(b"".join(self.spots))
            + hash_utxos
            + hash256(b"\xff" * 4 * len(self.spots))
            + self.spots[i]
            + script_code
            + self.spent[i][:8]
            + b"\xff" * 4
            + hash256(b"".join(self.outs))
            + le(0, 4)
            + le(flag, 4)
        )

    def finished(self, sigs, flag=SIGHASH_ALL_FORKID):
        if len(sigs) != len(self.coins):
            raise ValueError("signature count does not match input count")
        ins = [
            spot + b"\x64\x41" + sig + bytes([flag]) + b"\x21" + bytes.fromhex(c["key"]) + b"\xff" * 4
            for spot, c, sig in zip(self.spots, self.coins, sigs)
        ]
        return le(2, 4) + count(len(ins)) + b"".join(ins) + count(len(self.outs)) + b"".join(self.outs) + le(0, 4)

    def txid(self, sigs, flag=SIGHASH_ALL_FORKID):
        return hash256(self.finished(sigs, flag))[::-1].hex()


def _read_varint(buf, pos):
    v = buf[pos]
    if v < 0xfd:
        return v, pos + 1
    if v == 0xfd:
        return int.from_bytes(buf[pos + 1:pos + 3], "little"), pos + 3
    if v == 0xfe:
        return int.from_bytes(buf[pos + 1:pos + 5], "little"), pos + 5
    return int.from_bytes(buf[pos + 1:pos + 9], "little"), pos + 9


def parse_tx(raw):
    """Minimal parser returning (version, n_inputs, [(amount, script_bytes), ...], locktime)."""
    version = int.from_bytes(raw[:4], "little")
    n_in, pos = _read_varint(raw, 4)
    for _ in range(n_in):
        pos += 36
        slen, pos = _read_varint(raw, pos)
        pos += slen + 4
    n_out, pos = _read_varint(raw, pos)
    outs = []
    for _ in range(n_out):
        amount = int.from_bytes(raw[pos:pos + 8], "little")
        pos += 8
        slen, pos = _read_varint(raw, pos)
        outs.append((amount, raw[pos:pos + slen]))
        pos += slen
    locktime = int.from_bytes(raw[pos:pos + 4], "little")
    if pos + 4 != len(raw):
        raise ValueError("trailing bytes in transaction")
    return version, n_in, outs, locktime


def _sample_round(n_inputs=20, n_outputs=20):
    keys = [secrets.randbelow(N - 1) + 1 for _ in range(n_inputs)]
    coins = [
        {"txid": secrets.token_hex(32), "n": i, "key": compressed(d).hex(), "amount": 250_000}
        for i, d in enumerate(keys)
    ]
    fee = 300 * n_inputs + 100 * n_outputs
    total_out = sum(c["amount"] for c in coins) - fee
    per_out = total_out // n_outputs
    rem = total_out - per_out * n_outputs
    outs = [
        {"script": lock(compressed(secrets.randbelow(N - 1) + 1)).hex(),
         "amount": per_out + (rem if i == 0 else 0)}
        for i in range(n_outputs)
    ]
    return keys, coins, outs


def demo():
    keys, coins, outs = _sample_round(20, 20)
    tx = Transaction(coins, outs)
    for flag, label in ((SIGHASH_ALL_FORKID, "0x41"), (SIGHASH_ALL_UTXOS_FORKID, "0x61 SIGHASH_UTXOS")):
        sigs = [sign(d, tx.message(i, flag)) for i, d in enumerate(keys)]
        assert all(signed(bytes.fromhex(c["key"]), tx.message(i, flag), s)
                   for i, (c, s) in enumerate(zip(coins, sigs)))
        raw = tx.finished(sigs, flag)
        version, n_in, parsed_outs, locktime = parse_tx(raw)
        op_ret = sum(1 for _, s in parsed_outs if s.startswith(b"\x6a"))
        print(f"flag {label}: version={version}, {n_in} inputs, {len(parsed_outs)} outputs, "
              f"{op_ret} OP_RETURN, locktime={locktime}, {len(raw)} bytes "
              f"({OP_RETURN_MARKER_BYTES} bytes smaller than with FUZ marker), txid={tx.txid(sigs, flag)}")


class Tests(unittest.TestCase):
    def test_version_two_and_no_op_return(self):
        keys, coins, outs = _sample_round(6, 5)
        tx = Transaction(coins, outs)
        sigs = [sign(d, tx.message(i, SIGHASH_ALL_FORKID)) for i, d in enumerate(keys)]
        raw = tx.finished(sigs, SIGHASH_ALL_FORKID)
        version, n_in, parsed_outs, locktime = parse_tx(raw)
        self.assertEqual((version, n_in, len(parsed_outs), locktime), (2, 6, 5, 0))
        self.assertFalse(any(script.startswith(b"\x6a") for _, script in parsed_outs))
        marker_out = output(0, b"\x6a\x04FUZ\x00\x20" + sha(b"round"))
        self.assertEqual(len(marker_out), OP_RETURN_MARKER_BYTES)

    def test_sign_and_verify_both_flags(self):
        keys, coins, outs = _sample_round(4, 3)
        tx = Transaction(coins, outs)
        for flag in (SIGHASH_ALL_FORKID, SIGHASH_ALL_UTXOS_FORKID):
            sigs = [sign(d, tx.message(i, flag)) for i, d in enumerate(keys)]
            for i, (c, s) in enumerate(zip(coins, sigs)):
                pub = bytes.fromhex(c["key"])
                self.assertTrue(signed(pub, tx.message(i, flag), s))
                other_flag = SIGHASH_ALL_UTXOS_FORKID if flag == SIGHASH_ALL_FORKID else SIGHASH_ALL_FORKID
                self.assertFalse(signed(pub, tx.message(i, other_flag), s))
                self.assertFalse(signed(pub, tx.message((i + 1) % len(coins), flag), s))
                other_pub = bytes.fromhex(coins[(i + 1) % len(coins)]["key"])
                self.assertFalse(signed(other_pub, tx.message(i, flag), s))

    def test_output_amount_tamper_boundaries(self):
        keys, coins, outs = _sample_round(3, 3)
        tx = Transaction(coins, outs)
        for flag in (SIGHASH_ALL_FORKID, SIGHASH_ALL_UTXOS_FORKID):
            msg = tx.message(0, flag)
            sig = sign(keys[0], msg)
            pub = bytes.fromhex(coins[0]["key"])
            for delta in (-1, 1):
                bad_outs = [dict(o) for o in outs]
                bad_outs[1]["amount"] += delta
                bad_tx = Transaction(coins, bad_outs)
                self.assertFalse(signed(pub, bad_tx.message(0, flag), sig))

    def test_sighash_utxos_binds_other_input_amount(self):
        keys, coins, outs = _sample_round(3, 2)
        tx = Transaction(coins, outs)
        pub = bytes.fromhex(coins[0]["key"])
        sig_41 = sign(keys[0], tx.message(0, SIGHASH_ALL_FORKID))
        sig_61 = sign(keys[0], tx.message(0, SIGHASH_ALL_UTXOS_FORKID))
        for delta in (-1, 1):
            bad_coins = [dict(c) for c in coins]
            bad_coins[1]["amount"] += delta
            bad_tx = Transaction(bad_coins, outs)
            self.assertTrue(signed(pub, bad_tx.message(0, SIGHASH_ALL_FORKID), sig_41))
            self.assertFalse(signed(pub, bad_tx.message(0, SIGHASH_ALL_UTXOS_FORKID), sig_61))

    def test_sig_count_mismatch(self):
        _, coins, outs = _sample_round(2, 2)
        tx = Transaction(coins, outs)
        with self.assertRaises(ValueError):
            tx.finished([bytes(64)])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--test", action="store_true")
    args = parser.parse_args()
    if args.test:
        unittest.main(argv=["bch_tx.py"], verbosity=2)
    else:
        demo()

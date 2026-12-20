"""Experimental CashFusion signing-blame demo. Python 3.10+ and libsodium >=1.0.18.
Run: python cashfusion_poc.py [--slots 23] [--test]
No wallet, funds, network, or BCH compatibility. Never use real keys.
Ristretto255 OR proof and separate synthetic Ed25519 spend signatures.
Assumes an agreed transcript and authenticated registration. Single-process
simulation: shuffling does not implement anonymous transport. No security audit.
"""
import argparse
import ctypes as ct
from ctypes.util import find_library
from dataclasses import dataclass, replace
from hashlib import sha512
import secrets
import unittest

libname = find_library("sodium")
if not libname:
    raise SystemExit("Install libsodium >=1.0.18 (Ubuntu: sudo apt install libsodium23; macOS: brew install libsodium).")
lib = ct.CDLL(libname)
if lib.sodium_init() < 0:
    raise RuntimeError("sodium_init failed")
Q = 2**252 + 27742317777372353535851937790883648493
ZERO = bytes(32)
rng = secrets.SystemRandom()

def digest(tag, *parts):
    h = sha512(b"FusionLab-v1")
    for p in (tag, *parts):
        h.update(len(p).to_bytes(8, "big"))
        h.update(p)
    return h.digest()

def scalar(tag, *parts):
    return int.from_bytes(digest(tag, *parts), "little") % Q

def rand():
    return secrets.randbelow(Q-1)+1

def enc(k):
    return k.to_bytes(32, "little")

def point(fn, *args):
    out = ct.create_string_buffer(32)
    if fn(out, *args) != 0:
        raise ValueError("invalid group operation")
    return out.raw

def hp(tag, data):
    return point(lib.crypto_core_ristretto255_from_hash, digest(tag, data))

def add(a,b):
    return point(lib.crypto_core_ristretto255_add, a,b)

def sub(a,b):
    return point(lib.crypto_core_ristretto255_sub, a,b)

def mul(k, p=None):
    k %= Q
    if k == 0 or p == ZERO:
        return ZERO
    if p is None:
        return point(lib.crypto_scalarmult_ristretto255_base, enc(k))
    return point(lib.crypto_scalarmult_ristretto255, enc(k),p)

def valid(p):
    return (isinstance(p,bytes) and len(p)==32 and p!=ZERO
            and lib.crypto_core_ristretto255_is_valid_point(p)==1)

H = hp(b"blinding", b"H")
def commit(m, r):
    return add(mul(m),mul(r,H))

def keypair():
    pk, sk = ct.create_string_buffer(32),ct.create_string_buffer(64)
    if lib.crypto_sign_keypair(pk,sk):
        raise RuntimeError("key generation failed")
    return pk.raw,sk.raw

def sign(sk, msg):
    if len(sk)!=64:
        raise ValueError("invalid secret key")
    sig = ct.create_string_buffer(64)
    if lib.crypto_sign_detached(sig,None,msg,ct.c_ulonglong(len(msg)),sk):
        raise RuntimeError("signing failed")
    return sig.raw

def signed(pk, msg, sig):
    return (isinstance(sig,bytes) and len(sig)==64 and len(pk)==32 and
            lib.crypto_sign_verify_detached(sig,msg,ct.c_ulonglong(len(msg)),pk)==0)

@dataclass(frozen=True)
class Component:
    kind: str
    digits: str
    value: int  # signed net contribution, zero fees for this demo
    P: bytes    # ephemeral component key
    spend: bytes  # independent Ed25519 public key for inputs
    def encode(self):
        return digest(b"component",self.kind.encode(),self.digits.encode(),
                      str(self.value).encode(),self.P,self.spend)

@dataclass(frozen=True)
class Slot:
    C: bytes
    A: bytes
    image: bytes

@dataclass(frozen=True)
class Secret:
    item: Component
    r: int
    s: int
    x: int
    spend_secret: bytes
    def register(self, rid):
        m = scalar(b"identifier",rid,self.item.encode())
        return Slot(commit(m,self.r),commit(self.item.value,self.s),
                    mul(self.x,hp(b"image",self.item.P)))

def make_player(count, inputs):
    amounts = [rng.randint(1000,50000) for _ in range(inputs)]
    entries = [("input",a) for a in amounts]+[("output",-sum(amounts))]
    entries += [("blank",0)]*(count-len(entries))
    result = []
    for kind,v in entries:
        pk,sk = keypair() if kind=="input" else (b"",b"")
        x = rand()
        item = Component(kind,str(rng.randrange(10**79,10**80)),v,mul(x),pk)
        result.append(Secret(item,rand(),rand(),x,sk))
    rng.shuffle(result)
    return result

def check_public(slots, items, registrations):
    """Public checks. Net amount for each player must be zero in this model."""
    if len(items)!=slots*len(registrations) or len(set(i.digits for i in items))!=len(items):
        return False
    if len(set(i.P for i in items))!=len(items):
        return False
    for i in items:
        if not (valid(i.P) and len(i.digits)==80 and i.digits.isascii() and i.digits.isdigit()
                and type(i.value) is int and abs(i.value)<2**60):
            return False
        if not ((i.kind=="input" and i.value>0 and len(i.spend)==32) or
                (i.kind=="output" and i.value<0 and not i.spend) or
                (i.kind=="blank" and i.value==0 and not i.spend)):
            return False
    images=set()
    for group,blind_sum in registrations.values():
        if len(group)!=slots or not 0<=blind_sum<Q:
            return False
        total=ZERO
        for row in group:
            if not all(map(valid,(row.C,row.A,row.image))) or row.image in images:
                return False
            images.add(row.image)
            total=add(total,row.A)
        if total!=mul(blind_sum,H):
            return False
    return True

def session(rid,items,regs):
    groups = [digest(b"group",name.encode(),enc(blind),
                     *(row.C+row.A+row.image for row in rows))
              for name,(rows,blind) in sorted(regs.items())]
    return digest(b"round",rid,*groups,*(i.encode() for i in items))

class Ring:
    """Ordered common set. All branches share one challenge per candidate."""
    def __init__(self,rid,tx,phase,items):
        self.items=tuple(items)
        self.context=digest(b"ring",rid,tx,phase,*(i.encode() for i in items))
        self.bases=[(mul(scalar(b"identifier",rid,i.encode())),mul(i.value),
                     i.P,hp(b"image",i.P)) for i in items]

    def challenge(self,name,index,row,T):
        return scalar(b"OR",self.context,name.encode(),enc(index),
                      row.C,row.A,row.image,*T)

    def reconstruct(self,row,j,branch):
        c,u,v,w=branch
        mG,aG,P,B=self.bases[j]
        return (sub(mul(u,H),mul(c,sub(row.C,mG)))+
                sub(mul(v,H),mul(c,sub(row.A,aG)))+
                sub(mul(w),mul(c,P))+
                sub(mul(w,B),mul(c,row.image)))

    def prove(self,name,index,row,secret):
        j=self.items.index(secret.item)
        T=[]
        proof=[]
        a,b,d=rand(),rand(),rand()
        for k in range(len(self.items)):
            if k==j:
                T.append(mul(a,H)+mul(b,H)+mul(d)+mul(d,self.bases[j][3]))
                proof.append((0,0,0,0))
            else:
                branch=(rand(),rand(),rand(),rand())
                proof.append(branch)
                T.append(self.reconstruct(row,k,branch))
        c=(self.challenge(name,index,row,T)-sum(z[0] for z in proof))%Q
        proof[j]=(c,(a+c*secret.r)%Q,(b+c*secret.s)%Q,(d+c*secret.x)%Q)
        return tuple(proof)

    def verify(self,name,index,row,proof):
        if not self.items or len(proof)!=len(self.items):
            return False
        if any(len(z)!=4 or any(type(k) is not int or not 0<=k<Q for k in z) for z in proof):
            return False
        T=[self.reconstruct(row,j,z) for j,z in enumerate(proof)]
        return sum(z[0] for z in proof)%Q==self.challenge(name,index,row,T)

    def bundle(self,name,rows,secrets_):
        if any(s.item not in self.items for s in secrets_):
            return ()
        return tuple(self.prove(name,i,row,s) for i,(row,s) in enumerate(zip(rows,secrets_)))

    def verify_bundle(self,name,rows,proofs):
        return len(rows)==len(proofs) and all(
            self.verify(name,i,row,p) for i,(row,p) in enumerate(zip(rows,proofs)))

def setup(n):
    rid=secrets.token_bytes(32)
    players={name:make_player(n,k) for name,k in zip(("Alice","Bob","Charlie"),(2,1,3))}
    regs={name:(tuple(s.register(rid) for s in group),sum(s.s for s in group)%Q)
          for name,group in players.items()}
    items=tuple(sorted((s.item for group in players.values() for s in group),key=Component.encode))
    tx=session(rid,items,regs)
    sigs={s.item.digits:sign(s.spend_secret,tx) for group in players.values()
          for s in group if s.item.kind=="input"}
    return rid,players,regs,items,tx,sigs

def acceptable(items,tx,sigs):
    return tuple(i for i in items if i.kind!="input" or signed(i.spend,tx,sigs.get(i.digits)))

def demo(n):
    rid,players,regs,items,tx,sigs=setup(n)
    print(f"Three players, {n} slots each. Example random component ID: {items[0].digits}")
    if not check_public(n,items,regs):
        raise RuntimeError("Registration failed")
    print(f"Public checks passed: {len(items)} unique images, zero net balances.")
    full=Ring(rid,tx,b"validation",items)
    for name,group in players.items():
        rows=regs[name][0]
        bundle=full.bundle(name,rows,group)
        if not full.verify_bundle(name,rows,bundle):
            raise RuntimeError("Invalid registration proof")
        print(f"  {name}: {len(bundle)} exclusive membership proofs verified")
    if acceptable(items,tx,sigs)!=items:
        raise RuntimeError("Expected all signatures")
    print(f"Success scenario: {len(sigs)}/{len(sigs)} signatures valid. No blame needed.")
    target=next(s.item for s in players["Charlie"] if s.item.kind=="input")
    del sigs[target.digits]
    subset=acceptable(items,tx,sigs)
    print(f"Failure scenario: {len(sigs)}/{len(sigs)+1} signatures valid. Eligible components: {len(subset)}.")
    blame=Ring(rid,tx,b"blame",subset)
    for name,group in players.items():
        rows=regs[name][0]
        bundle=blame.bundle(name,rows,group)
        ok=blame.verify_bundle(name,rows,bundle)
        print(f"  {name}: "+("complete proof verified" if ok else "no complete proof; exclusion candidate"))
        if ok!=(name!="Charlie"):
            raise RuntimeError("Unexpected blame outcome")

class Checks(unittest.TestCase):
    def setUp(self):
        self.rid,self.players,self.regs,self.items,self.tx,self.sigs=setup(5)
        self.ring=Ring(self.rid,self.tx,b"validation",self.items)
        self.s=next(s for s in self.players["Charlie"] if s.item.kind=="input")
        self.i=self.players["Charlie"].index(self.s)
        self.row=self.regs["Charlie"][0][self.i]
        self.args=("Charlie",self.i,self.row)

    def test_missing_and_corrupt_signatures(self):
        self.assertEqual(acceptable(self.items,self.tx,self.sigs),self.items)
        del self.sigs[self.s.item.digits]
        restricted=acceptable(self.items,self.tx,self.sigs)
        self.assertEqual(len(restricted),len(self.items)-1)
        self.sigs[self.s.item.digits]=bytes(64)
        self.assertEqual(acceptable(self.items,self.tx,self.sigs),restricted)
        self.assertNotIn(self.s.item,acceptable(self.items,b"other",self.sigs))

    def test_replay_and_tampering(self):
        proof=self.ring.prove(*self.args,self.s)
        self.assertTrue(self.ring.verify(*self.args,proof))
        self.assertFalse(self.ring.verify("Bob",self.i,self.row,proof))
        restricted=tuple(i for i in self.items if i!=self.s.item)
        blame=Ring(self.rid,self.tx,b"blame",restricted)
        self.assertFalse(blame.verify(*self.args,proof))
        self.assertFalse(blame.verify(*self.args,proof[:-1]))
        phase=Ring(self.rid,self.tx,b"blame",self.items)
        self.assertFalse(phase.verify(*self.args,proof))
        bad=((proof[0][0],proof[0][1]+1,*proof[0][2:]),)+proof[1:]
        self.assertFalse(self.ring.verify(*self.args,bad))

    def test_inconsistent_witness(self):
        # Force the prover to try a wrong amount, component or key image.
        for field in ("A","C","image"):
            row=replace(self.row,**{field:add(getattr(self.row,field),mul(1))})
            proof=self.ring.prove("Charlie",self.i,row,self.s)
            self.assertFalse(self.ring.verify("Charlie",self.i,row,proof))

    def test_duplicate_across_players(self):
        self.assertTrue(check_public(5,self.items,self.regs))
        # Two distinct commitments to one blank, with fresh blinding factors.
        blank=next(s for s in self.players["Alice"] if s.item.kind=="blank")
        bob=list(self.players["Bob"])
        i=next(k for k,s in enumerate(bob) if s.item.kind=="blank")
        bob[i]=replace(blank,r=rand(),s=rand())
        self.regs["Bob"]=(tuple(s.register(self.rid) for s in bob),sum(s.s for s in bob)%Q)
        self.assertFalse(check_public(5,self.items,self.regs))

    def test_balance_and_incomplete_bundle(self):
        rows,total=self.regs["Alice"]
        self.regs["Alice"]=(rows,(total+1)%Q)
        self.assertFalse(check_public(5,self.items,self.regs))
        self.assertFalse(self.ring.verify_bundle("Alice",rows,()))

if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--slots",type=int,default=23,help="slots per player, 4 to 23")
    parser.add_argument("--test",action="store_true")
    args=parser.parse_args()
    if args.test:
        unittest.main(argv=["cashfusion_poc.py"],verbosity=2)
    elif 4<=args.slots<=23:
        demo(args.slots)
    else:
        parser.error("choose 4 to 23 slots")

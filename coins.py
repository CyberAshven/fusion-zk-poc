"""A coin that is not what its owner says, found before anyone signs.

Put this file next to cashfusion_poc2.py, which is used unchanged. Every wallet looks up
each coin in the component list. A wrong coin is left out of the set, and the players
prove that they are complete for the rest, the same way as after a missing signature.

  python3 coins.py
"""
import cashfusion_poc2 as poc

SLOTS = 8

def play(title, change):
    rid, players, regs = poc.register(SLOTS)
    coins = {s.item.spend: s.item.value for group in players.values() for s in group if s.item.kind == "input"}
    false = next(s.item for s in players["Charlie"] if s.item.kind == "input")
    chain = change(dict(coins), false.spend)        # what a node says, Charlie says something else
    pool = poc.Admission(rid, SLOTS, regs)
    for group in players.values():
        for s in group:
            assert pool.receive(*pool.submit(s)) == "accepted"
    items = pool.snapshot(); tx = poc.session(rid, items, regs)
    print(f"\n{title}")
    print("  every component admitted, and the amounts balance:", poc.check_public(SLOTS, items, regs))

    sigs = {s.item.digits: poc.sign(s.spend_secret, tx) for group in players.values() for s in group if s.item.kind == "input"}
    print("  with signatures alone, inputs that look wrong:    ", len(items) - len(poc.acceptable(items, tx, sigs)))

    def named(view):
        """Who cannot prove a full set, for a wallet that sees the chain like this."""
        good = tuple(i for i in items if i.kind != "input" or view.get(i.spend) == i.value)
        ring = poc.Ring(rid, tx, b"coins", good)
        return good, [n for n, group in players.items() if not ring.verify_bundle(n, regs[n][0], ring.bundle(n, regs[n][0], group))]
    good, who = named(chain)
    print("  with a look at each coin, before signing:          left out", len(items) - len(good), "component, no full proof from", ", ".join(who) or "nobody")
    return who

lower = lambda chain, coin: {**chain, coin: chain[coin] - 1}
spent = lambda chain, coin: {k: v for k, v in chain.items() if k != coin}
got = [play("Everyone tells the truth", lambda chain, coin: chain),
       play("Charlie says the coin holds 1 satoshi more than it does", lower),
       play("Charlie uses a coin that is already spent", spent)]
assert got == [[], ["Charlie"], ["Charlie"]]

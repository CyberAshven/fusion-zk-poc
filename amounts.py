"""Amounts that do not show which coins belong together.

Everybody can see the amounts in a fusion, and the coins of each player pay exactly for its outputs and
fees. With one output per player, as in cashfusion_poc2.py, that alone shows which inputs belong together.
Electron Cash avoids this with tiers: the outputs of all players in a round are random amounts around the same
size, and every player has at least 11 inputs and outputs together. Its server offers the tiers, and starts
the one with the most players. Without a server every player says which tiers fit its coins, and everybody
works out the same groups.

  python3 amounts.py                  how many ways to divide the inputs fit the amounts, for 3 players
  python3 amounts.py --players 10
  python3 amounts.py --test

It needs nothing but Python 3.10+.
"""
import argparse, collections, itertools, math, random, sys, unittest

rnd = random.SystemRandom()
STEPS = 1.0, 1.5, 2.2, 3.3, 4.7, 6.8        # Electron Cash also has the ones between them
TIERS = [round(ten * step) for ten in (10**4, 10**5, 10**6, 10**7, 10**8) for step in STEPS]
SMALLEST = 10_000           # satoshis in an output, as in Electron Cash
IN, OUT = 300, 100          # satoshis that an input and an output pay for their place in the transaction
DUST = 546

def outputs(coins, slots=23):
    """How few and how many outputs go with so many coins. With 23 slots a player has at least 11 inputs and
    outputs together, as in Electron Cash."""
    return max(slots // 2 - coins, 1), slots - coins

def fitting(coins, slots=23):
    """The tiers that a player with these coins can take part in, mostly two or three."""
    left, (least, most) = sum(coins) - IN * len(coins), outputs(len(coins), slots)
    return [t for t in TIERS if least <= left // (t + SMALLEST + OUT) <= most]

def groups(offers, least=3):
    """Who plays together, from the tiers that everybody offers: first the tier that suits most players, then the
    next one for the others. Of two that suit equally many it is the smaller one, because it makes more outputs."""
    left, found = dict(offers), []
    while True:
        count = collections.Counter(t for tiers in left.values() for t in set(tiers))
        tier = max(count, key=lambda t: (count[t], -t), default=None)
        if count[tier] < least:
            return found
        found.append((tier, sorted(n for n in left if tier in left[n])))
        left = {n: tiers for n, tiers in left.items() if tier not in tiers}

def split(coins, tier, slots=23):
    """Random outputs that cost exactly what the coins bring. Their sizes are drawn around the tier as in Electron
    Cash (random_outputs_for_tier) until the coins are used up. Then all grow a little to fit exactly."""
    if tier not in fitting(coins, slots):
        raise ValueError("these coins do not fit this tier")
    left, (least, most) = sum(coins) - IN * len(coins), outputs(len(coins), slots)
    marks = []
    while not least <= len(marks) <= most:
        marks, size, cost = [], 0.0, 0
        while (cost := cost + math.ceil(more := rnd.expovariate(1 / tier)) + SMALLEST + OUT) <= left:
            size += more; marks.append(size)
    spread = left - (SMALLEST + OUT) * len(marks)
    marks = [0, *(round(m / size * spread) for m in marks)]     # rounded on the way, so that the sum is exact
    return [SMALLEST + b - a for a, b in itertools.pairwise(marks)]

def divisions(players, tries=5000):
    """In how many ways the inputs can be divided in two so that both parts pay exactly for some of the outputs.
    Returns that number, how many of them are real because they go between the players, and how many were tried."""
    coins = [(amount - IN, n) for n, (own, _) in enumerate(players) for amount in own]
    reach = 1                                           # bit n says that some of the outputs cost n satoshis together
    for amount in (a for _, outs in players for a in outs):
        reach |= reach << amount + OUT
    reach = reach.to_bytes(reach.bit_length() // 8 + 1, "little")
    ways = range(1, 2 ** (len(coins) - 1))              # the last one stays in the second part, or each would count twice
    if len(ways) > tries:
        ways = [rnd.randrange(1, 2 ** (len(coins) - 1)) for _ in range(tries)]
    fit = real = 0
    for way in ways:
        part = [coin for n, coin in enumerate(coins) if way >> n & 1]
        amount, owners = sum(a for a, _ in part), {n for _, n in part}
        if amount // 8 < len(reach) and reach[amount // 8] >> amount % 8 & 1:
            fit += 1; real += len(part) == sum(n in owners for _, n in coins)
    return fit, real, len(ways)

def pieces(total, count, smallest=DUST):
    """Cuts an amount into random pieces."""
    cuts = sorted(rnd.choices(range(total - count * smallest + 1), k=count - 1))
    return [smallest + b - a for a, b in itertools.pairwise([0, *cuts, total - count * smallest])]

def some_coins(tier, count, slots=23):
    """So many random coins that fit the tier together."""
    (least, most), unit = outputs(count, slots), tier + SMALLEST + OUT
    return pieces(rnd.randrange(least * unit, (most + 1) * unit) + IN * count, count)

def compare(players, rounds, tier=220_000):
    print(f"{rounds} rounds with {players} players, who have 2 to 4 coins each\n")
    line = "{:30}{:>17}{:>27}{:>26}".format
    print(line("outputs of each player", "inputs, outputs", "ways to divide the inputs", "only the real ones fit"))
    def few(most):
        def make(coins):
            n = rnd.randint(1, most); return pieces(sum(coins) - IN * len(coins) - OUT * n, n)
        return make
    for name, make in (("1, as in cashfusion_poc2.py", few(1)), ("1 to 3", few(3)),
                       ("7 to 21, by tier", lambda coins: split(coins, tier))):
        ins = outs = fits = tried = shown = every = 0
        for _ in range(rounds):
            group = [(coins, make(coins)) for coins in (some_coins(tier, rnd.randint(2, 4)) for _ in range(players))]
            fit, real, ways = divisions(group); n = sum(len(c) for c, _ in group)
            ins += n; outs += sum(len(o) for _, o in group); fits += fit; tried += ways
            shown += fit == real; every += ways == 2 ** (n - 1) - 1
        print(line(name, f"{ins / rounds:.0f}, {outs / rounds:.0f}", f"{100 * fits / tried:.1f} % fit",
                   f"in {shown} of {rounds} rounds" if every == rounds else "too many to try all"))

class Tests(unittest.TestCase):
    def test_split(self):
        for _ in range(3000):
            slots, tier = rnd.choice((4, 5, 12, 23)), rnd.choice(TIERS)
            coins = some_coins(tier, rnd.randint(1, 3), slots); outs = split(coins, tier, slots)
            self.assertEqual(sum(coins) - IN * len(coins), sum(outs) + OUT * len(outs))
            self.assertGreaterEqual(min(outs), SMALLEST)
            self.assertTrue(outputs(len(coins), slots)[0] <= len(outs) <= outputs(len(coins), slots)[1])

    def test_limits(self):
        self.assertEqual([outputs(n) for n in (1, 3, 10, 11, 22)], [(10, 22), (8, 20), (1, 13), (1, 12), (1, 1)])
        for tier in TIERS:
            for count in (1, 3):
                (least, most), unit = outputs(count), tier + SMALLEST + OUT
                for left, fits in ((least * unit - 1, False), (least * unit, True),
                                   ((most + 1) * unit - 1, True), ((most + 1) * unit, False)):
                    coins = [left + IN * count - count + 1] + [1] * (count - 1)
                    self.assertEqual(tier in fitting(coins), fits, (tier, left))
                    if fits:
                        self.assertEqual(left, sum(a + OUT for a in split(coins, tier)))
        with self.assertRaises(ValueError):
            split([1000], TIERS[0])

    def test_every_amount_has_a_tier(self):
        amount, last = 10 * (TIERS[0] + SMALLEST + OUT) + IN, 23 * (TIERS[-1] + SMALLEST + OUT) + IN
        self.assertFalse(fitting([amount - 1]) or fitting([last]))
        while amount < last:
            self.assertTrue(fitting([amount]), amount); amount = amount * 1001 // 1000

    def test_groups(self):
        offers = {"a": [10, 20], "b": [20, 30], "c": [20], "d": [30, 40], "e": [40], "f": [30, 40], "g": [50]}
        self.assertEqual(groups(offers), [(20, ["a", "b", "c"]), (40, ["d", "e", "f"])])
        self.assertEqual(groups(dict(reversed(offers.items()))), groups(offers))
        self.assertEqual(groups(offers, 4), [])
        self.assertEqual(groups({**offers, "h": [40]}), [(40, ["d", "e", "f", "h"]), (20, ["a", "b", "c"])])
        self.assertEqual(groups({"a": [20, 10], "b": [10, 20], "c": [10, 10, 20]}), [(10, ["a", "b", "c"])])
        self.assertEqual(groups({"a": [10, 10, 10], "b": [10]}), [])
        self.assertEqual(groups({}), [])

    def test_divisions(self):
        a, b = [1000 + IN, 2000 + IN], [4000 + IN, 8000 + IN]
        self.assertEqual(divisions([(a, [3000 - OUT]), (b, [12000 - OUT])]), (1, 1, 7))
        # with outputs that cost 1000, 2000, 4000 and 8000 every way fits, and one satoshi in another coin changes that
        four = [1000 - OUT, 2000 - OUT], [4000 - OUT, 8000 - OUT]
        self.assertEqual(divisions([(a, four[0]), (b, four[1])]), (7, 1, 7))
        self.assertEqual(divisions([([999 + IN, 2001 + IN], four[0]), (b, four[1])]), (3, 1, 7))

    def test_tiers_hide_what_one_output_shows(self):
        for _ in range(20):
            coins = [some_coins(220_000, 3) for _ in range(3)]
            fit, real, ways = divisions([(c, [sum(c) - IN * 3 - OUT]) for c in coins])
            self.assertEqual((real, ways), (3, 255)); self.assertLess(fit, 6)
            fit, real, ways = divisions([(c, split(c, 220_000)) for c in coins])
            self.assertEqual((real, ways), (3, 255)); self.assertGreater(fit, 128)

if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--players", type=int, default=3); p.add_argument("--rounds", type=int, default=100)
    p.add_argument("--test", action="store_true"); a = p.parse_args()
    if a.test:
        unittest.main(argv=sys.argv[:1])
    compare(a.players, a.rounds)

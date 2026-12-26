"""Realistic staggered-arrival lobby simulations for nostr_round.py and regtest_round.py.

Start it in the folder of nostr_round.py. Without --bitcoind it uses the made-up coins of
nostr_round.py; with --bitcoind it starts a regtest node and verifies every fusion lands in a block.

  python3 nostr_tests/lobby.py
  python3 nostr_tests/lobby.py --bitcoind /path/to/bitcoind
  python3 nostr_tests/lobby.py --scenario rollover --bitcoind /path/to/bitcoind
"""
import argparse
import json
import os
import pathlib
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
import nostr_round as r


def fusion_txids(node, start_height, end_height):
    found = {}
    for height in range(start_height + 1, end_height + 1):
        block = node("getblock", node("getblockhash", height))
        for txid in block["tx"][1:]:
            tx = node("decoderawtransaction", node("getrawtransaction", txid, False, block["hash"]))
            op_ret = sum(1 for v in tx["vout"] if v["scriptPubKey"]["hex"].startswith("6a"))
            found[txid] = (height, len(tx["vin"]), len(tx["vout"]), op_ret)
    return found


def run_players(script, relay, specs, env, slots, wait, wave=0, max_players=10):
    """Launch player processes at staggered wall-clock times.

    Each spec is (label, start_at, kill_at_or_none).
    """
    pool = secrets.token_hex(8)
    out = {label: [] for label, _, _ in specs}
    procs = {}
    lock = threading.Lock()

    def worker(label, start_at, kill_at):
        delay = start_at - time.time()
        if delay > 0:
            time.sleep(delay)
        cmd = [
            sys.executable, "-u", script,
            "--join", pool,
            "--slots", str(slots),
            "--wait", str(wait),
            "--players", str(max_players),
            "--relay", relay,
        ]
        if wave:
            cmd += ["--wave", str(wave)]
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, env=env)
        with lock:
            procs[label] = proc
        timer = None
        if kill_at is not None:
            def drop():
                if proc.poll() is None:
                    proc.terminate()
            timer = threading.Timer(max(0.05, kill_at - time.time()), drop)
            timer.start()
        for line in proc.stdout:
            out[label].append(line.rstrip())
        proc.wait()
        if timer is not None:
            timer.cancel()

    threads = [threading.Thread(target=worker, args=s) for s in specs]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    results = {}
    for label, _, kill_at in specs:
        res = next((json.loads(l[7:]) for l in reversed(out[label]) if l.startswith("RESULT ")), None)
        results[label] = res
        if kill_at is not None:
            print(f"  {label}: dropped in lobby as planned")
        elif res:
            print(f"  {label}: wave {res['wave']}, {len(res['players'])} players, {res['outcome']}, "
                  f"{res['seconds']} s, {res['received_mib']} MiB recv ({res.get('wire_mib', '?')} MiB wire)")
        else:
            tail = out[label][-1] if out[label] else "no output"
            print(f"  {label}: NO RESULT ({tail})")
    return results, out


def check_mined(node, mine, start_height, results, expected_groups):
    end_height = node("generatetoaddress", 1, mine) and node("getblockcount")
    mined = fusion_txids(node, start_height, end_height)
    want = {res["txid"] for res in results.values() if res and res.get("txid")}
    ok = len(want) == expected_groups and want <= mined.keys() and all(mined[t][3] == 0 for t in want)
    for txid in sorted(want):
        if txid in mined:
            h, ins, outs, op_ret = mined[txid]
            print(f"  mined in block {h}: {txid} ({ins} inputs, {outs} outputs, {op_ret} OP_RETURN)")
        else:
            print(f"  MISSING from blocks {start_height + 1}..{end_height}: {txid}")
    return ok


def scenario_rollover(script, relay, env, node, mine, slots):
    print("== scenario rollover (wave 30 s, under-filled wave 1 -> wave 2 with dropout + wave 3) ==")
    wave, cutoff = 30, 5
    first = (int(time.time() + 28 + cutoff) // wave + 1) * wave
    w2 = first // wave + 1
    w3 = w2 + 1
    specs = [
        ("p1", first - 22, None),
        ("p2", first - 11, None),
        ("p3", first - 2, None),
        ("p4", first + 6, first + 20),
        ("p5", first + 12, None),
        ("p6", first + 19, None),
        ("p7", first + 28, None),
        ("p8", first + 39, None),
        ("p9", first + 49, None),
    ]
    start_height = node("getblockcount") if node else 0
    results, out = run_players(script, relay, specs, env, slots, wait=15, wave=wave, max_players=10)
    rolled = all(any("waiting for the next wave" in l for l in out[p]) for p in ("p1", "p2"))
    g2 = [results[p] for p in ("p1", "p2", "p3", "p5", "p6")]
    g3 = [results[p] for p in ("p7", "p8", "p9")]
    ok2 = all(x and x["wave"] == w2 and len(x["players"]) == 5 and x["outcome"] == "COMPLETE, no blame needed" for x in g2)
    ok3 = all(x and x["wave"] == w3 and len(x["players"]) == 3 and x["outcome"] == "COMPLETE, no blame needed" for x in g3)
    same2 = ok2 and len({tuple(x["players"]) for x in g2}) == 1
    same3 = ok3 and len({tuple(x["players"]) for x in g3}) == 1
    no_p4 = ok2 and results["p4"] is None
    mined_ok = check_mined(node, mine, start_height, results, 2) if node else True
    ok = rolled and same2 and same3 and no_p4 and mined_ok
    print(f"rollover: {'PASS' if ok else 'FAIL'} (rolled={rolled}, w2_5p={same2}, w3_3p={same3}, dropped_p4={no_p4}, mined={mined_ok})")
    return ok


def scenario_stagger(script, relay, env, node, mine, slots):
    print("== scenario stagger (non-wave meet(), 4 wallets arriving 0, 14, 29, 44 s) ==")
    t0 = time.time() + 1
    specs = [("p1", t0, None), ("p2", t0 + 14, None), ("p3", t0 + 29, None), ("p4", t0 + 44, None)]
    start_height = node("getblockcount") if node else 0
    results, _ = run_players(script, relay, specs, env, slots, wait=30, wave=0, max_players=4)
    all_ok = all(res and len(res["players"]) == 4 and res["outcome"] == "COMPLETE, no blame needed" for res in results.values())
    same = all_ok and len({tuple(res["players"]) for res in results.values()}) == 1
    mined_ok = check_mined(node, mine, start_height, results, 1) if node else True
    ok = same and mined_ok
    print(f"stagger: {'PASS' if ok else 'FAIL'} (4p_complete={same}, mined={mined_ok})")
    return ok


def scenario_split(script, relay, env, node, mine, slots):
    print("== scenario split (wave 30 s, 11 wallets arriving staggered from -24 s to -8 s) ==")
    wave, cutoff = 30, 5
    first = (int(time.time() + 28 + cutoff) // wave + 1) * wave
    w1 = first // wave
    specs = [(f"p{i + 1}", first - 24 + i * 1.6, None) for i in range(11)]
    start_height = node("getblockcount") if node else 0
    results, _ = run_players(script, relay, specs, env, slots, wait=20, wave=wave, max_players=10)
    all_ok = all(res and res["wave"] == w1 and res["outcome"] == "COMPLETE, no blame needed" for res in results.values())
    groups = sorted(len(g) for g in ({tuple(res["players"]) for res in results.values()} if all_ok else ()))
    mined_ok = check_mined(node, mine, start_height, results, 2) if node else True
    ok = all_ok and groups == [5, 6] and mined_ok
    print(f"split: {'PASS' if ok else 'FAIL'} (groups={groups}, mined={mined_ok})")
    return ok


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--bitcoind", help="path to bitcoind for real regtest coins")
    p.add_argument("--scenario", choices=("rollover", "stagger", "split", "all"), default="all")
    p.add_argument("--slots", type=int, default=23)
    a = p.parse_args()

    root = pathlib.Path(__file__).resolve().parent.parent
    relay = r.built_in_relay()
    env = dict(os.environ)
    node = mine = proc = folder = None
    try:
        if a.bitcoind:
            import regtest_round as g
            program = shutil.which(a.bitcoind)
            if not program:
                sys.exit("bitcoind not found")
            folder = tempfile.mkdtemp(prefix="fusion-lobby-")
            with socket.create_server(("127.0.0.1", 0)) as s:
                port = s.getsockname()[1]
            proc = subprocess.Popen([program, "-regtest", f"-datadir={folder}", f"-rpcport={port}",
                                     "-server", "-listen=0", "-printtoconsole=0"])
            for _ in range(120):
                time.sleep(0.5)
                try:
                    auth = open(f"{folder}/regtest/.cookie").read()
                    node = g.Node(port, auth)
                    node("getblockcount")
                    break
                except (OSError, RuntimeError, ValueError):
                    pass
            mine = node("getnewaddress")
            node("generatetoaddress", 101, mine)
            env["FUSION_NODE"] = json.dumps({"port": port, "auth": auth, "flag": 0x41})
            script = str(root / "regtest_round.py")
        elif "FUSION_NODE" in env:
            import regtest_round as g
            cfg = json.loads(env["FUSION_NODE"])
            node = g.Node(cfg["port"], cfg["auth"])
            mine = node("getnewaddress")
            script = str(root / "regtest_round.py")
        else:
            script = str(root / "nostr_round.py")

        chosen = ("rollover", "stagger", "split") if a.scenario == "all" else (a.scenario,)
        fns = {"rollover": scenario_rollover, "stagger": scenario_stagger, "split": scenario_split}
        outcomes = [fns[name](script, relay, env, node, mine, a.slots) for name in chosen]
        print("as expected" if all(outcomes) else "NOT as expected")
        sys.exit(0 if all(outcomes) else 1)
    finally:
        if node and proc:
            try:
                node("stop")
                proc.wait(60)
            except Exception:
                proc.terminate()
        if folder:
            shutil.rmtree(folder, ignore_errors=True)


if __name__ == "__main__":
    main()

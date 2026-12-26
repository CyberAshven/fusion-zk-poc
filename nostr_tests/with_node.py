"""Runs a command with a regtest node next to it, so that a test uses real coins. At the end it mines a block, and says
which fusions are in it. Start it in the folder of nostr_round.py.

  python3 nostr_tests/with_node.py /path/to/bitcoind python3 nostr_tests/badrelay.py lossy"""
import json, os, pathlib, shutil, socket, subprocess, sys, tempfile, time
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
import regtest_round as g
folder = tempfile.mkdtemp(prefix="fusion-regtest-")
with socket.create_server(("127.0.0.1", 0)) as s: port = s.getsockname()[1]
process = subprocess.Popen([sys.argv[1], "-regtest", f"-datadir={folder}", f"-rpcport={port}", "-server", "-listen=0",
                            "-printtoconsole=0"])
try:
    for _ in range(120):
        time.sleep(0.5)
        try: auth = open(f"{folder}/regtest/.cookie").read(); node = g.Node(port, auth); node("getblockcount"); break
        except (OSError, RuntimeError, ValueError): pass
    mine = node("getnewaddress"); node("generatetoaddress", 101, mine)
    start_height = node("getblockcount")
    env = {**os.environ, "SCRIPT": "regtest_round.py",
           "FUSION_NODE": json.dumps({"port": port, "auth": auth, "flag": 0x41})}
    code = subprocess.run(sys.argv[2:], env=env).returncode
    last_height, fusions = node("generatetoaddress", 1, mine) and node("getblockcount"), 0
    for height in range(start_height + 1, last_height + 1):
        block = node("getblock", node("getblockhash", height))
        for t in block["tx"][1:]:
            tx = node("decoderawtransaction", node("getrawtransaction", t, False, block["hash"]))
            op_ret = sum(1 for v in tx["vout"] if v["scriptPubKey"]["hex"].startswith("6a"))
            if len(tx["vin"]) >= 3 and len(tx["vout"]) >= 3 and op_ret == 0:
                fusions += 1
                print(f"block {block['height']} has the fusion {t}: {len(tx['vin'])} inputs, "
                      f"{len(tx['vout'])} outputs, 0 OP_RETURN")
    print(f"{fusions} fusions in blocks {start_height + 1}..{last_height}")
finally:
    try: node("stop"); process.wait(60)
    except Exception: process.terminate()
    shutil.rmtree(folder, ignore_errors=True)
sys.exit(code)

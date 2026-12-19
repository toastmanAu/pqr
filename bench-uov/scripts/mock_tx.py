#!/usr/bin/env python3
"""Write a ckb-debugger mock transaction: one input whose lock is <binary> (found by data
hash, hash_type data2) with <scenario> as script args; cell dep 0 holds the public key as
cell data, cell dep 1 holds the binary. Usage: mock_tx.py <binary> <pubkey> <scenario> <out.json>"""
import hashlib, json, sys

binary = open(sys.argv[1], "rb").read()
pubkey = open(sys.argv[2], "rb").read()
scenario = sys.argv[3].encode()
hx = lambda b: "0x" + b.hex()
ckb_hash = lambda b: hashlib.blake2b(b, digest_size=32, person=b"ckb-default-hash").digest()
always = {"code_hash": hx(b"\0" * 32), "hash_type": "data", "args": "0x"}  # never run: dep cells only
lock = {"code_hash": hx(ckb_hash(binary)), "hash_type": "data2", "args": hx(scenario)}
out_point = lambda n: {"tx_hash": hx(bytes([n]) * 32), "index": "0x0"}
dep = lambda n, data: {
    "cell_dep": {"out_point": out_point(n), "dep_type": "code"},
    "output": {"capacity": hex((len(data) + 61) * 10**8), "lock": always, "type": None},
    "data": hx(data), "header": None}
deps = [dep(1, pubkey), dep(2, binary)]
inp = {"previous_output": out_point(3), "since": "0x0"}
tx = {
    "mock_info": {
        "inputs": [{"input": inp, "output": {"capacity": hex(200 * 10**8), "lock": lock, "type": None},
                    "data": "0x", "header": None}],
        "cell_deps": deps, "header_deps": []},
    "tx": {"version": "0x0", "cell_deps": [d["cell_dep"] for d in deps], "header_deps": [],
           "inputs": [inp], "outputs": [{"capacity": hex(199 * 10**8), "lock": always, "type": None}],
           "outputs_data": ["0x"], "witnesses": []}}
json.dump(tx, open(sys.argv[4], "w"))

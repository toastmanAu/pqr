#!/usr/bin/env python3
"""Cut the first test vector (count = 0) out of the official uov-Ip KAT response files and
write the PUBLIC parts to <out_dir>: message, public key, 96-byte signature. The KAT files
also hold the secret key; it is never read into a variable nor written anywhere.
Usage: gen_vectors.py <classic.rsp> <pkc.rsp> <out_dir> <classic_pk_bytes> <pkc_pk_bytes> <sig_bytes>"""
import pathlib, sys

def first_vector(path):
    got = {}
    with open(path) as f:
        for line in f:
            key, _, val = line.partition(" = ")
            if key == "sk":
                continue
            if key in ("mlen", "smlen"):
                got[key] = int(val)
            elif key in ("msg", "pk", "sm"):
                got[key] = bytes.fromhex(val.strip())
            if key == "sm":
                break
    return got

SIG = int(sys.argv[6])
out = pathlib.Path(sys.argv[3])
out.mkdir(parents=True, exist_ok=True)
for name, path, pk_len in (("classic", sys.argv[1], int(sys.argv[4])), ("pkc", sys.argv[2], int(sys.argv[5]))):
    v = first_vector(path)
    msg, sm = v["msg"], v["sm"]
    assert len(msg) == v["mlen"] and len(sm) == v["smlen"] == len(msg) + SIG, name
    assert sm[:len(msg)] == msg, name  # pqov: signed message = message || signature
    assert len(v["pk"]) == pk_len, (name, len(v["pk"]))
    (out / f"ip_{name}_msg.bin").write_bytes(msg)
    (out / f"ip_{name}_sig.bin").write_bytes(sm[len(msg):])
    (out / f"ip_{name}_pk.bin").write_bytes(v["pk"])
    print(f"{name}: msg {len(msg)} B, pk {pk_len} B, sig {SIG} B", file=sys.stderr)

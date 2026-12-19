#!/usr/bin/env python3.11
"""Write src/vectors_<scheme>.rs for bench-pq. Usage: gen_vectors.py <src_dir> <third_party_dir>

Sources, none of which is the Rust verifier under test:
  SLH-DSA, ML-DSA : NIST ACVP sigVer vectors (external interface, pure, with the vector's
                    own context string); the passing case with the shortest message.
  lms_m24_h10_w2  : NIST ACVP LMS sigVer vector (the passing case).
  hss_rfc8554_tc* : RFC 8554 Appendix F test cases, parsed from the RFC text.
  lms_*_h10_w8    : no public vector exists for H10/W8, so they are signed here by the
                    RFC 8554 implementation below. That implementation is checked first
                    against every ACVP LMS case (pass and fail) and both RFC test cases.
                    The key is derived from os.urandom in memory and never written.

SIG_BAD is SIG with one bit flipped (first byte for SLH-DSA/ML-DSA, last byte for LMS, so
the flip always lands in hash material and never in a length or type field).
"""
import hashlib, json, os, pathlib, re, struct, sys

src, third = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2])
ACVP = third / "acvp"
u32 = lambda v: struct.pack(">I", v)
u16 = lambda v: struct.pack(">H", v)

# ---------------------------------------------------------------- RFC 8554 / SP 800-208
D_PBLC, D_MESG, D_LEAF, D_INTR = u16(0x8080), u16(0x8181), u16(0x8282), u16(0x8383)
OTS = {1: (32, 1, 265, 7), 2: (32, 2, 133, 6), 3: (32, 4, 67, 4), 4: (32, 8, 34, 0),
       5: (24, 1, 200, 8), 6: (24, 2, 101, 6), 7: (24, 4, 51, 4), 8: (24, 8, 26, 0)}  # n,w,p,ls
LMS = {5: (32, 5), 6: (32, 10), 7: (32, 15), 0x0A: (24, 5), 0x0B: (24, 10), 0x0C: (24, 15)}  # m,h

def H(n, *parts):
    return hashlib.sha256(b"".join(parts)).digest()[:n]

def coefs(S, w, p):
    bits = int.from_bytes(S, "big")
    total = len(S) * 8
    return [(bits >> (total - w * (i + 1))) & ((1 << w) - 1) for i in range(p)]

def digits(Q, w, p, ls):
    n = len(Q)
    cks = sum(((1 << w) - 1) - c for c in coefs(Q, w, n * 8 // w)) << ls
    return coefs(Q + u16(cks & 0xFFFF), w, p)

def chain(n, I, q, i, tmp, start, end):
    prefix = I + u32(q) + u16(i)
    for j in range(start, end):
        tmp = hashlib.sha256(prefix + bytes([j]) + tmp).digest()[:n]
    return tmp

def ots_candidate(otstype, I, q, msg, ots_sig):
    """RFC 8554 Algorithm 4b. Returns Kc or None."""
    if len(ots_sig) < 4 or struct.unpack(">I", ots_sig[:4])[0] != otstype:
        return None
    n, w, p, ls = OTS[otstype]
    if len(ots_sig) != 4 + n * (p + 1):
        return None
    C, y = ots_sig[4:4 + n], ots_sig[4 + n:]
    Q = H(n, I, u32(q), D_MESG, C, msg)
    z = [chain(n, I, q, i, y[i * n:(i + 1) * n], a, (1 << w) - 1)
         for i, a in enumerate(digits(Q, w, p, ls))]
    return H(n, I, u32(q), D_PBLC, *z)

def lms_verify(pub, msg, sig):
    """RFC 8554 Algorithm 6."""
    if len(pub) < 8:
        return False
    lmstype, otstype = struct.unpack(">II", pub[:8])
    if lmstype not in LMS or otstype not in OTS:
        return False
    m, h = LMS[lmstype]
    n, w, p, ls = OTS[otstype]
    if len(pub) != 24 + m or len(sig) != 12 + n * (p + 1) + m * h:
        return False
    I, T1 = pub[8:24], pub[24:]
    q = struct.unpack(">I", sig[:4])[0]
    ots_sig = sig[4:8 + n * (p + 1)]
    rest = sig[8 + n * (p + 1):]
    if struct.unpack(">I", rest[:4])[0] != lmstype or q >= (1 << h):
        return False
    Kc = ots_candidate(otstype, I, q, msg, ots_sig)
    if Kc is None:
        return False
    node = (1 << h) + q
    tmp = H(m, I, u32(node), D_LEAF, Kc)
    for i in range(h):
        sib = rest[4 + i * m:4 + (i + 1) * m]
        tmp = H(m, I, u32(node >> 1), D_INTR, *((sib, tmp) if node & 1 else (tmp, sib)))
        node >>= 1
    return tmp == T1

def lms_sig_len(pub):
    lmstype, otstype = struct.unpack(">II", pub[:8])
    m, h = LMS[lmstype]
    n, w, p, ls = OTS[otstype]
    return 12 + n * (p + 1) + m * h

def hss_verify(pub, msg, sig):
    """RFC 8554 Algorithm 9."""
    L = struct.unpack(">I", pub[:4])[0]
    if struct.unpack(">I", sig[:4])[0] != L - 1:
        return False
    key, off = pub[4:], 4
    for _ in range(L - 1):
        n_sig = lms_sig_len(key)
        s = sig[off:off + n_sig]; off += n_sig
        nxt = sig[off:off + 24 + LMS[struct.unpack(">I", sig[off:off + 4])[0]][0]]; off += len(nxt)
        if not lms_verify(key, nxt, s):
            return False
        key = nxt
    return off + lms_sig_len(key) == len(sig) and lms_verify(key, msg, sig[off:])

def lms_keygen_sign(lmstype, otstype, q, msg):
    """One-shot: make a tree from an in-memory seed, sign msg with leaf q, forget the seed."""
    m, h = LMS[lmstype]
    n, w, p, ls = OTS[otstype]
    seed, I = os.urandom(n), os.urandom(16)
    x = lambda leaf, i: H(n, I, u32(leaf), u16(i), b"\xff", seed)  # RFC 8554 Appendix A
    T = [b""] * (2 << h)
    for leaf in range(1 << h):
        z = [chain(n, I, leaf, i, x(leaf, i), 0, (1 << w) - 1) for i in range(p)]
        T[(1 << h) + leaf] = H(m, I, u32((1 << h) + leaf), D_LEAF, H(n, I, u32(leaf), D_PBLC, *z))
    for r in range((1 << h) - 1, 0, -1):
        T[r] = H(m, I, u32(r), D_INTR, T[2 * r], T[2 * r + 1])
    C = os.urandom(n)
    Q = H(n, I, u32(q), D_MESG, C, msg)
    y = [chain(n, I, q, i, x(q, i), 0, a) for i, a in enumerate(digits(Q, w, p, ls))]
    node, path = (1 << h) + q, []
    for _ in range(h):
        path.append(T[node ^ 1]); node >>= 1
    pub = u32(lmstype) + u32(otstype) + I + T[1]
    sig = u32(q) + u32(otstype) + C + b"".join(y) + u32(lmstype) + b"".join(path)
    del seed
    return pub, sig

def to_hbs(pub, sig):
    """hbs-lms 0.1.1 only exposes HSS, and predates the SP 800-208 type codes: it picks
    the hash from a type parameter and expects the RFC 8554 codes (W1..W8 = 1..4,
    H5/H10 = 5/6) even for SHA-256/192. Type codes are not hashed, so wrapping a single
    tree as a one-level HSS key and rewriting the codes changes no hash input."""
    lmstype, otstype = struct.unpack(">II", pub[:8])
    n, w, p, ls = OTS[otstype]
    lt, ot = {0x0A: 5, 0x0B: 6, 0x0C: 7}.get(lmstype, lmstype), (otstype - 4 if otstype > 4 else otstype)
    cut = 8 + n * (p + 1)
    return (u32(1) + u32(lt) + u32(ot) + pub[8:],
            u32(0) + sig[:4] + u32(ot) + sig[8:cut] + u32(lt) + sig[cut + 4:])

# ---------------------------------------------------------------- vector sources
def acvp(name):
    p = json.load(open(ACVP / name / "prompt.json"))
    e = json.load(open(ACVP / name / "expectedResults.json"))
    ok = {t["tcId"]: t["testPassed"] for g in e["testGroups"] for t in g["tests"]}
    return p["testGroups"], ok

def acvp_pick(name, param):
    groups, ok = acvp(name)
    cands = [t for g in groups for t in g["tests"]
             if g["parameterSet"] == param and g["signatureInterface"] == "external"
             and g.get("preHash") == "pure" and ok[t["tcId"]]]
    t = min(cands, key=lambda t: len(t["message"]))
    f = bytes.fromhex
    return dict(pk=f(t["pk"]), msg=f(t["message"]), ctx=f(t["context"]), sig=f(t["signature"]),
                source=f"NIST ACVP {name} tcId {t['tcId']} ({param}, external, pure)")

def rfc_case(n):
    text = (third / "rfc8554" / "rfc8554.txt").read_text()
    def section(title, end):
        body = text[text.index(f"Test Case {n} {title}"):]
        body = body[:body.index(end)] if end in body else body
        out = b""
        for line in body.splitlines():
            line = line.split("#")[0].split("|")[0]
            if "RFC 8554" in line or "[Page" in line:
                continue
            for tok in line.split():
                if re.fullmatch(r"[0-9a-f]{2,}", tok) and len(tok) % 2 == 0:
                    out += bytes.fromhex(tok)
        return out
    nxt = f"Test Case {n + 1} Private Key" if n == 1 else "Authors' Addresses"
    return dict(pk=section("Public Key", f"Test Case {n} Message"),
                msg=section("Message", f"Test Case {n} Signature"),
                sig=section("Signature", nxt), ctx=b"",
                source=f"RFC 8554 Appendix F Test Case {n} (HSS, unmodified bytes)")

def self_check():
    groups, ok = acvp("LMS-sigVer-1.0")
    count = 0
    for g in groups:
        pub = bytes.fromhex(g["publicKey"])
        for t in g["tests"]:
            got = lms_verify(pub, bytes.fromhex(t["message"]), bytes.fromhex(t["signature"]))
            assert got == ok[t["tcId"]], f"python LMS disagrees with ACVP tcId {t['tcId']}"
            count += 1
    for n in (1, 2):
        c = rfc_case(n)
        assert hss_verify(c["pk"], c["msg"], c["sig"]), f"RFC 8554 test case {n} does not verify"
        bad = bytearray(c["sig"]); bad[-1] ^= 1
        assert not hss_verify(c["pk"], c["msg"], bytes(bad))
    print(f"python LMS agrees with {count} ACVP cases and RFC 8554 test cases 1-2", file=sys.stderr)

def acvp_lms(mode, ots):
    groups, ok = acvp("LMS-sigVer-1.0")
    g = next(g for g in groups if g["lmsMode"] == mode and g["lmOtsMode"] == ots)
    t = next(t for t in g["tests"] if ok[t["tcId"]])
    pub, sig, msg = bytes.fromhex(g["publicKey"]), bytes.fromhex(t["signature"]), bytes.fromhex(t["message"])
    hp, hs = to_hbs(pub, sig)
    return dict(pk=hp, sig=hs, msg=msg, ctx=b"", pk_len=len(pub), sig_len=len(sig),
                source=f"NIST ACVP LMS-sigVer-1.0 tcId {t['tcId']} ({mode}/{ots}); "
                       "wrapped as 1-level HSS, type codes rewritten for hbs-lms")

def own_lms(lmstype, otstype, label):
    msg = hashlib.sha256(b"pqr bench-pq vector 1").digest()
    pub, sig = lms_keygen_sign(lmstype, otstype, 5, msg)
    assert lms_verify(pub, msg, sig)
    hp, hs = to_hbs(pub, sig)
    return dict(pk=hp, sig=hs, msg=msg, ctx=b"", pk_len=len(pub), sig_len=len(sig),
                source=f"signed by scripts/gen_vectors.py (own RFC 8554 Python, {label}); "
                       "wrapped as 1-level HSS" + (", type codes rewritten for hbs-lms" if lmstype > 9 else ""))

def rs(name, data):
    body = ",".join(str(b) for b in data)
    return f"pub static {name}: [u8; {len(data)}] = [{body}];\n"

def emit(scheme, v, flip_last):
    bad = bytearray(v["sig"])
    bad[-1 if flip_last else 0] ^= 1
    head = (f"// {v['source']}\n"
            f"// pubkey_bytes={v.get('pk_len', len(v['pk']))} sig_bytes={v.get('sig_len', len(v['sig']))} "
            f"msg_bytes={len(v['msg'])} ctx_bytes={len(v['ctx'])}\n")
    (src / f"vectors_{scheme}.rs").write_text(
        head + rs("PUBKEY", v["pk"]) + rs("MESSAGE", v["msg"]) + rs("CONTEXT", v["ctx"])
        + rs("SIG", v["sig"]) + rs("SIG_BAD", bad))
    print(f"wrote vectors_{scheme}.rs: {v['source']}", file=sys.stderr)

self_check()
for scheme, param in [("slh_sha2_128s", "SLH-DSA-SHA2-128s"), ("slh_sha2_128f", "SLH-DSA-SHA2-128f"),
                      ("slh_shake_128s", "SLH-DSA-SHAKE-128s"), ("slh_sha2_192s", "SLH-DSA-SHA2-192s")]:
    emit(scheme, acvp_pick("SLH-DSA-sigVer-FIPS205", param), False)
for scheme, param in [("mldsa44", "ML-DSA-44"), ("mldsa65", "ML-DSA-65")]:
    emit(scheme, acvp_pick("ML-DSA-sigVer-FIPS204", param), False)
emit("hss_rfc8554_tc1", rfc_case(1), True)
emit("hss_rfc8554_tc2", rfc_case(2), True)
emit("lms_m24_h10_w2", acvp_lms("LMS_SHA256_M24_H10", "LMOTS_SHA256_N24_W2"), True)
emit("lms_m32_h10_w8", own_lms(6, 4, "LMS_SHA256_M32_H10 / LMOTS_SHA256_N32_W8"), True)
emit("lms_m24_h10_w8", own_lms(0x0B, 8, "LMS_SHA256_M24_H10 / LMOTS_SHA256_N24_W8"), True)

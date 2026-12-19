#!/usr/bin/env python3
"""Derives the Tripwire's P-521 point, to which nobody knows the private key.

Rule (this project's own; the Delving Bitcoin thread does not specify one):
  for counter = 0, 1, 2, ...:
    wide = SHA-512(TAG || counter || 0x00) || SHA-512(TAG || counter || 0x01)
    x    = the low 521 bits of the first 66 bytes of wide, read big-endian
    accept the first x that is below p and on the curve; take the even y.

P-521 has cofactor 1, so every point on the curve is in the prime-order group.
Pure integer arithmetic: this is an independent check of the constant compiled
into `src/tripwire.rs`, whose own test repeats the derivation with RustCrypto.
"""
import hashlib

TAG = b"pqr/tripwire/nums/v0"
P = 2**521 - 1
B = 0x0051953EB9618E1C9A1F929A21A0B68540EEA2DA725B99B315F3B8B489918EF109E156193951EC7E937B1652C0BD3BB1BF073573DF883D2C34F1EF451FD46B503F00


def candidate(counter: int) -> int:
    wide = b"".join(hashlib.sha512(TAG + bytes([counter, half])).digest() for half in (0, 1))
    return int.from_bytes(wide[:66], "big") & (2**521 - 1)


def lift(x: int) -> int | None:
    if x >= P:
        return None
    rhs = (pow(x, 3, P) - 3 * x + B) % P
    y = pow(rhs, (P + 1) // 4, P)  # p = 3 mod 4
    if y * y % P != rhs:
        return None
    return y if y % 2 == 0 else P - y


def derive() -> tuple[int, int, int]:
    for counter in range(256):
        x = candidate(counter)
        y = lift(x)
        if y is not None:
            return counter, x, y
    raise SystemExit("no point found")


if __name__ == "__main__":
    counter, x, y = derive()
    sec1 = b"\x04" + x.to_bytes(66, "big") + y.to_bytes(66, "big")
    print(f"counter = {counter}")
    print(sec1.hex())

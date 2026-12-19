#!/usr/bin/env python3
"""Derives the Tripwire's secp256k1 point, to which nobody knows the private key, and
the public key of the published test scalar.

Rule (this project's own; the Delving Bitcoin thread does not specify one):
  for counter = 0, 1, 2, ...:
    x = SHA-256(TAG || counter), read big-endian
    accept the first x that is below p and on the curve; take the even y.

secp256k1 has cofactor 1, so every point on the curve is in the prime-order group.
Pure integer arithmetic: this is an independent check of the constants compiled into
`src/tripwire.rs`, whose own tests repeat both derivations with RustCrypto.
"""
import hashlib

TAG = b"pqr/tripwire/nums/v0"
TEST_SCALAR_TAG = b"pqr/tripwire/test-key/v0"
P = 2**256 - 2**32 - 977
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
G = (0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
     0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8)


def lift(x: int) -> int | None:
    if x >= P:
        return None
    rhs = (pow(x, 3, P) + 7) % P
    y = pow(rhs, (P + 1) // 4, P)  # p = 3 mod 4
    if y * y % P != rhs:
        return None
    return y if y % 2 == 0 else P - y


def derive() -> tuple[int, int, int]:
    for counter in range(256):
        x = int.from_bytes(hashlib.sha256(TAG + bytes([counter])).digest(), "big")
        y = lift(x)
        if y is not None:
            return counter, x, y
    raise SystemExit("no point found")


def add(a, b):
    if a is None:
        return b
    if b is None:
        return a
    if a[0] == b[0] and (a[1] + b[1]) % P == 0:
        return None
    if a == b:
        m = 3 * a[0] * a[0] * pow(2 * a[1], -1, P) % P
    else:
        m = (b[1] - a[1]) * pow(b[0] - a[0], -1, P) % P
    x = (m * m - a[0] - b[0]) % P
    return x, (m * (a[0] - x) - a[1]) % P


def multiply(k: int, point):
    result = None
    while k:
        if k & 1:
            result = add(result, point)
        point = add(point, point)
        k >>= 1
    return result


def compressed(x: int, y: int) -> bytes:
    return bytes([2 + (y & 1)]) + x.to_bytes(32, "big")


if __name__ == "__main__":
    counter, x, y = derive()
    print(f"counter = {counter}")
    print("NUMS_KEY", compressed(x, y).hex())
    scalar = int.from_bytes(hashlib.sha256(TEST_SCALAR_TAG).digest(), "big")
    assert 0 < scalar < N
    print("TEST_KEY", compressed(*multiply(scalar, G)).hex())

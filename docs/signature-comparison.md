# Signature schemes on CKB-VM: a measured comparison

What it costs to verify one signature inside a CKB lock script, for 30-odd schemes and
parameter choices, measured on the same machine with the same tools. It exists to answer
two questions for this lock: is SHRINCS still the right post-quantum leg, and are its
parameters the right ones for CKB?

Short answers:

- **SHRINCS stays.** No other scheme measured here has a smaller spend with a
  hash-only security assumption. The one scheme that beats it on spend size (UOV with its
  key in a cell dep) needs about 278,000 CKB locked per key.
- **Its parameters are not the best for CKB.** The draft's 4-bit digits give a 548-byte
  signature that costs 1.2M cycles. CKB prices that spend by its bytes and leaves the
  cycles almost unused. Moving to 7-bit digits gives 340 bytes at 4.0M cycles and a spend
  21% lighter. That would be a departure from the draft, so it is a decision, not a fix.
- **The stateless fallback is the weak part.** Ours is 5,777 bytes. Blockstream's two
  parameter sets, as built by xjd, are 2,568 and 4,104 bytes.
- **SQIsign does not fit.** One verification is 98.9M cycles against a limit of 70M.

## How to read the numbers

Every cycle figure is one `ckb-debugger` 1.1.1 run of a verifier compiled for
`riscv64imac-unknown-none-elf` with the B extension on. A figure is only reported if, in
the same script run, the same binary accepted a good signature and refused a damaged one.
I re-ran every benchmark below after it was written; the figures are from those runs.

CKB charges a transaction for whichever is larger: its size in bytes, or its cycles
times 0.0001705714 (the ratio of the block's byte limit, 597,000, to its cycle limit,
3.5 billion; `DEFAULT_BYTES_PER_CYCLES` in the node source). The table calls that the
**weight**. To put bare verifiers on one axis, each row is modelled as a spend through
this repo's lock:

    spend bytes = public key + signature + 383
    cycles      = verification + 134,125
    weight      = max(spend bytes, cycles x 0.0001705714)

The two constants come from the real lock: its stateful SHRINCS spend is 1,007 bytes
with a 580-byte signature and 48-byte key, and costs 1,311,092 cycles where the bare
verifier with the same parameters costs 1,176,967. `scripts/compare.py` holds the rows
and prints the table.

Weight is not the only limit. A transaction may use at most 70,000,000 cycles in total,
shared by every script in it.

## The table

| Family | Scheme | Key B | Sig B | Verify cycles | Spend B | Cycles as B | Weight | Bound by |
|---|---|--:|--:|--:|--:|--:|--:|---|
| classical | secp256k1 ECDSA | 33 | 64 | 2,027,948 | 480 | 369 | 480 | bytes |
| classical | Ed25519 | 32 | 64 | 2,019,049 | 479 | 367 | 479 | bytes |
| classical | P-256 ECDSA | 33 | 64 | 3,757,234 | 480 | 664 | 664 | cycles |
| hash, stateful | SHRINCS draft (this repo), 4-bit digits | 48 | 548 | 1,217,975 | 979 | 231 | 979 | bytes |
| hash, stateful | same, 5-bit digits, 2^12 tries | 48 | 452 | 1,341,153 | 883 | 252 | 883 | bytes |
| hash, stateful | same, 6-bit digits | 48 | 386 | 3,216,277 | 817 | 571 | 817 | bytes |
| hash, stateful | same, 6-bit digits, 2^12 tries | 48 | 388 | 2,269,978 | 819 | 410 | 819 | bytes |
| hash, stateful | same, 7-bit digits, 2^12 tries | 48 | 340 | 3,971,188 | 771 | 700 | 771 | bytes |
| hash, stateful | same, 8-bit digits, 2^20 tries | 48 | 292 | 4,361,547 | 723 | 767 | 767 | cycles |
| hash, stateful | SHRINCS-B (Blockstream; xjd) | 32 | 324 | 7,648,262 | 739 | 1,327 | 1,327 | cycles |
| hash, stateful | SHRINCS-L (Blockstream; xjd) | 32 | 1,092 | 415,869 | 1,507 | 94 | 1,507 | bytes |
| hash, stateful | LMS SHA-256/192 H10 W8 | 48 | 900 | 16,474,240 | 1,331 | 2,833 | 2,833 | cycles |
| hash, stateful | LMS SHA-256 H10 W8 | 56 | 1,452 | 17,898,696 | 1,891 | 3,076 | 3,076 | cycles |
| hash, stateful | LMS SHA-256/192 H10 W2 | 48 | 2,700 | 1,066,318 | 3,131 | 205 | 3,131 | bytes |
| hash, stateless | SHRINCS-B fallback (xjd) | 32 | 2,568 | 16,316,536 | 2,983 | 2,806 | 2,983 | bytes |
| hash, stateless | SLH-DSA-SHA2-128-24 (SP 800-230 draft) | 32 | 3,856 | not measured | 4,271 | | | |
| hash, stateless | SHRINCS-L fallback (xjd) | 32 | 4,104 | 1,847,555 | 4,519 | 338 | 4,519 | bytes |
| hash, stateless | SHRINCS draft fallback (this repo) | 48 | 5,777 | 7,974,162 | 6,208 | 1,383 | 6,208 | bytes |
| hash, stateless | SLH-DSA-SHA2-128s | 32 | 7,856 | 10,562,784 | 8,271 | 1,825 | 8,271 | bytes |
| hash, stateless | SLH-DSA-SHAKE-128s | 32 | 7,856 | 16,740,763 | 8,271 | 2,878 | 8,271 | bytes |
| hash, stateless | SLH-DSA-SHA2-192s | 48 | 16,224 | 16,008,616 | 16,655 | 2,753 | 16,655 | bytes |
| hash, stateless | SLH-DSA-SHA2-128f | 32 | 17,088 | 31,055,178 | 17,503 | 5,320 | 17,503 | bytes |
| lattice | FN-DSA-512 (draft, fn-dsa 0.4.0) | 897 | 666 | 659,684 | 1,946 | 135 | 1,946 | bytes |
| lattice | FN-DSA-1024 (draft) | 1,793 | 1,280 | 1,349,959 | 3,456 | 253 | 3,456 | bytes |
| lattice | ML-DSA-44 | 1,312 | 2,420 | 3,304,008 | 4,115 | 586 | 4,115 | bytes |
| lattice | ML-DSA-65 | 1,952 | 3,309 | 4,956,488 | 5,644 | 868 | 5,644 | bytes |
| isogeny | SQIsign level 1 (round 2) | 65 | 148 | 98,907,849 | 596 | 16,894 | 16,894 | over the 70M limit |
| multivariate | UOV-Ip round 2, key in a cell dep | 278,432 | 128 | 1,707,875 | 548 | 314 | 548 | bytes |
| multivariate | UOV-Ip round 3, key in a cell dep | 321,300 | 135 | 1,301,730 | 555 | 245 | 555 | bytes |
| multivariate | UOV-Ip round 2, compressed key in witness | 43,576 | 128 | 38,681,201 | 44,087 | 6,621 | 44,087 | bytes |
| multivariate | UOV-Ip round 2, full key in witness | 278,432 | 128 | 1,496,837 | 278,943 | 278 | 278,943 | bytes |

Notes on rows:

- **Classical rows** are there for scale. They are not post-quantum.
- **"same, n-bit digits"** rows are this repo's stateful signature with a different
  chain length, from the sweep below. They are not in any specification.
- **SHRINCS-B and SHRINCS-L** are the Blockstream parameter sets as implemented in
  xjd's `shrincs-rs`, built here from commit `f597f79`. His verifier uses a faster
  SHA-256 than ours (about 3,700 cycles per chain step against about 4,500), so his rows
  are not directly comparable with the sweep rows step for step.
- **Stateless rows allow different numbers of signatures per key.** FIPS 205 sets allow
  2^64, the SP 800-230 draft sets 2^24, and the SHRINCS fallbacks far fewer. I have not
  checked the exact limit of each SHRINCS fallback, so do not read the stateless rows as
  like for like.
- **SLH-DSA-SHA2-128-24** is from NIST's April 2026 draft SP 800-230 (3,856-byte
  signature, read from the draft's Table 1). No library I found implements it, so it is
  not measured. Its structure (one tree, 2-bit digits) is close to SHRINCS-L's fallback,
  which measured 1.85M cycles.
- **FN-DSA** is the draft as implemented by `fn-dsa` 0.4.0. It is not byte-compatible
  with round-3 Falcon, and the final standard may differ again. PQClean's Falcon
  verifier measured within 2% of it.
- **LMS** cost depends on the message: the number of chain steps varies by about 10%
  from one signature to the next.
- **SLH-DSA and ML-DSA** rows used NIST's own test vectors, whose messages are up to
  6 KB. A 32-byte message would be a few percent cheaper.
- **MAYO** was on the list and was not measured.

## Chain length: where SHRINCS is cheapest on CKB

A stateful SHRINCS signature is mostly one WOTS+C one-time signature: a row of hash
chains, one per digit of the message hash. Longer chains mean fewer of them, so a
smaller signature, and more hashing to verify. The signer must also search for a
counter that makes the digits add up to a fixed sum; choosing a higher sum makes
verification cheaper and the search longer.

`bench-wots` measures 35 choices of digit width and sum, each signed by a separate
Python signer and verified in CKB-VM. The verifier does exactly
`chains x (2^bits - 1) - sum` chain steps, so cost is fixed per choice, not per message.
The table below is each choice as a spend through this lock (`bench-wots/scripts/weigh.py`),
cut to the useful rows.

| Digits | Chains | Chain steps | Signer tries | Signature B | Spend B | Cycles | Cycles as B | Weight |
|---|--:|--:|--:|--:|--:|--:|--:|--:|
| 2-bit | 64 | 96 | 2^4.5 | 1,058 | 1,521 | 694,011 | 118 | 1,521 |
| 3-bit | 43 | 151 | 2^5.2 | 722 | 1,185 | 920,806 | 157 | 1,185 |
| 4-bit (the draft) | 32 | 240 | 2^6.0 | 546 | 1,009 | 1,311,092 | 224 | 1,009 |
| 5-bit | 26 | 278 | 2^12 | 452 | 915 | 1,475,278 | 252 | 915 |
| 6-bit | 22 | 693 | 2^7.8 | 386 | 849 | 3,350,402 | 571 | 849 |
| 6-bit | 22 | 484 | 2^12 | 388 | 851 | 2,404,103 | 410 | 851 |
| 7-bit | 19 | 860 | 2^12 | 340 | 803 | 4,105,313 | 700 | 803 |
| 7-bit | 19 | 699 | 2^16 | 340 | 803 | 3,376,341 | 576 | 803 |
| 8-bit (as SHRINCS-B) | 16 | 2,040 | 2^9.5 | 290 | 753 | 9,445,539 | 1,611 | 1,611 |
| 8-bit | 16 | 947 | 2^20 | 292 | 755 | 4,495,672 | 767 | 767 |

Spend bytes here are for a signature under a depth-3 tree, to match the lock's own cost
report, so they are 32 bytes higher than the main table's.

What it shows:

- **The draft's 4-bit digits waste cycles.** The spend weighs 1,009 and uses 224 of that
  in cycles. Everything up to 7-bit digits is still bound by bytes.
- **7-bit digits with a 2^12 search is the balance point**: 803 against 1,009, which is
  20% lighter, for 2.8M more cycles. The signer's search is about 4,000 hashes on
  average. I have not timed that on a hardware wallet.
- **8-bit digits only pay off with a 2^20 search.** At the usual sum they are the
  heaviest choice in the table, because cycles take over. That is the cost of SHRINCS-B
  on CKB: on Bitcoin, where only bytes are priced, it is the right choice.
- **The gain is modest.** 200 bytes per spend is 0.000002 CKB at the minimum fee rate.
  The stronger argument for the draft's parameters is that they match a published
  specification with test vectors.

## Family by family

**Hash-based, stateful.** SHRINCS-style signatures are far ahead of LMS, the only
standardised stateful scheme: LMS with 8-bit digits costs 16M to 18M cycles for a
signature three to five times the size. LMS with 2-bit digits is cheap (1.07M) but
2,700 bytes.

**Hash-based, stateless.** The standard SLH-DSA sets are too big to be attractive:
7,856 bytes at best. Cutting the signature limit is what makes stateless signatures
small, and both NIST (3,856 bytes at 2^24) and Blockstream are going that way.
SHRINCS-L's fallback is the standout: 4,104 bytes at 1.85M cycles, smaller and four
times cheaper than ours.

**Lattices.** FN-DSA-512 is the cheapest post-quantum verification measured, 0.66M
cycles, a third of secp256k1. Its 897-byte key travels with every spend, so its weight
is 1,946, twice SHRINCS stateful but below every stateless hash-based option. ML-DSA-44
weighs 4,115. Both rest on lattice assumptions, not on hash functions alone.

**Multivariate.** UOV verification is cheap, 1.0M to 1.5M cycles, and the signature is
128 bytes. The public key is 278,432 bytes. On CKB the key can sit in its own cell and
be named as a cell dep, and that works: reading it costs 282,417 cycles, the whole
check 1,707,875, and the spend weighs 548, close to secp256k1's 480. The catch is
capacity: a cell holding the key locks about 278,500 CKB for as long as the key is in
use. The compressed key (43,576 bytes) cuts that to about 43,600 CKB but costs 38.7M
cycles to expand. Round-3 UOV has slightly larger keys and is cheaper to verify.

**Isogenies.** SQIsign level 1 has the smallest key and signature of any scheme here,
213 bytes together. Verification costs 98,907,849 cycles, 1.4 times the transaction
limit, so it cannot be used on CKB today. Compiler flags move that by a few percent
only. Two caveats: the round-2 reference accepted four single-bit changes to a valid
signature (so signatures are malleable in that code), and round-3 parameters exist
(83-byte key, 200-byte signature) and were not measured.

## What this means for the lock

1. **Keep SHRINCS for the stateful leg.** Nothing hash-based comes close.
2. **Decide whether to leave the draft's chain length.** 5-bit digits (452 bytes,
   1.3M cycles) or 7-bit digits (340 bytes, 4.0M cycles) are both lighter. Either breaks
   compatibility with the draft's test vectors.
3. **Look hard at the stateless fallback.** It is ten times the size of the stateful
   signature and the alternatives are much smaller. This needs the signature limits
   compared first.
4. **A faster SHA-256 is worth about 18%** of every hash-based row. xjd's verifier
   already has one.
5. **FN-DSA is the candidate for a third leg**, if a non-hash assumption is ever wanted
   alongside: cheap to verify, moderate size, soon to be a standard.

## Reproducing

| Benchmark | Covers | Needs |
|---|---|---|
| `bench-shrincs/scripts/bench.sh` | SHRINCS draft verifier | `third_party/shrincs-bip` |
| `bench-wots/scripts/bench.sh` then `weigh.py` | chain-length sweep | nothing |
| `bench-curves/scripts/bench.sh` | secp256k1, P-256, P-384, P-521, Ed25519 | OpenSSL |
| `bench-pq/scripts/bench.sh` | SLH-DSA, ML-DSA, LMS | NIST ACVP vectors, RFC 8554 text |
| `bench-fndsa/scripts/bench.sh` | FN-DSA, Falcon | `c-fn-dsa`, PQClean |
| `bench-uov/scripts/bench.sh` | UOV | `pqov` (two tags) |
| `bench-sqisign/scripts/bench.sh` | SQIsign | `the-sqisign` at `nist-v2` |

The C-based ones need `TARGET_CC=clang-17 TARGET_AR=llvm-ar-17`. Third-party sources go
under `third_party/`, which is not committed; each benchmark's own notes give the
commits.

Vector sources: NIST's ACVP vectors for SLH-DSA, ML-DSA and one LMS row; RFC 8554's
test cases for HSS; the official KAT files for UOV and SQIsign. The FN-DSA vectors were
signed by a C implementation from the same author as the Rust verifier. The Falcon
vectors were signed by PQClean itself. Two LMS rows and the whole chain-length sweep
were signed by Python written for this comparison.

One build trap to know about: freestanding C can turn every small `memcpy` into a real
function call. UOV round 3 measured 28.4M cycles that way and 1.06M once fixed. SQIsign
was checked for the same problem and is not affected.

## Sources

- SHRINCS draft: `SHRINCS/shrincs-bip` at `f6ec72b`.
- xjd's implementation: `shrincs-rs` at `f597f79`, and the forum thread
  <https://talk.nervos.org/t/shrincs-324-byte-stateful-post-quantum-signatures/10740>.
- Kudinov and Nick, "Hash-based Signature Schemes for Bitcoin",
  <https://eprint.iacr.org/2025/2203>. I could not fetch the paper itself; nothing here
  is taken from its tables.
- NIST SP 800-230 initial public draft, April 2026,
  <https://csrc.nist.gov/pubs/sp/800/230/ipd>.
- CKB fee weight: `util/types/src/core/tx_pool.rs` in `nervosnetwork/ckb`.

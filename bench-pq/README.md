# bench-pq

CKB-VM verification cost of standardised post-quantum signatures: SLH-DSA (FIPS 205),
ML-DSA (FIPS 204) and LMS/HSS (RFC 8554, SP 800-208). One binary per scheme.

    scripts/bench.sh

Libraries: RustCrypto `slh-dsa` 0.2.0 and `ml-dsa` 0.1.3; `hbs-lms` 0.1.1 for LMS.

Vectors: NIST ACVP sigVer files for SLH-DSA, ML-DSA and `lms_m24_h10_w2`; RFC 8554
Appendix F for the two HSS rows. `lms_m32_h10_w8` and `lms_m24_h10_w8` are signed by the
RFC 8554 implementation in `scripts/gen_vectors.py`, which first checks itself against
every ACVP and RFC case. The generator expects `../third_party/acvp` (NIST's
`ACVP-Server` vector files) and `../third_party/rfc8554/rfc8554.txt`.

`hbs-lms` predates SP 800-208 and expects RFC 8554 type codes even for SHA-256/192, so
the generator rewrites them. Type codes are not hashed, so the cycle count is unaffected,
but those rows are not byte-compatible with the standard encoding.

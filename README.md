# Reduced-round MD5 verifier

Recompute the first *n* steps of one MD5 compression and compare the result with a digest. The block is 64 bytes (512 bits). The initial value is the standard one from RFC 1321:

```
A = 0x67452301
B = 0xefcdab89
C = 0x98badcfe
D = 0x10325476
```

This program checks a block you already have. It does not search for one.

## Register order

Run the RFC 1321 step schedule (`T[i] = floor(2^32 |sin i|)`, the FF/GG/HH/II order) for *n* steps. Rotate the live registers right by `n mod 4`, then add the initial value to each register. When *n* is a multiple of 4, that rotation leaves them in the RFC named order A, B, C, D.

A 64-step compression of a padded message matches `hashlib.md5`.

## Run

Python 3 is enough. No packages.

```bash
python3 verify.py selftest
python3 verify.py check 31 3b1320f10030b72ada601bc65a694c7c \
  e70a60a52513f18c914ed6519aa50c4f721576989b5059d74fd6b3abba656981bf4a2956fd8b31a0546ffdff5ea7b11d49b7f7976bc7da0056e0311201cb0141
```

`match=1` means the *n*-step compression of that block equals the digest. `examples/standard-iv.txt` lists published blocks at 29, 30, and 31 steps. `examples/proof100.txt` lists 100 random digests and the 31-step block for each.

```bash
python3 -m unittest tests/test_verify.py
```

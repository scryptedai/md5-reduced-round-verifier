"""Check a 512-bit block against an MD5 digest after n compression steps.

Usage:
  python3 verify.py selftest
  python3 verify.py compress <steps> <64-byte-block-hex>
  python3 verify.py check <steps> <32-hex-digest> <64-byte-block-hex>
"""

from __future__ import annotations

import sys

from md5_reduced import compress_hex, selftest


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if not args or args[0] in ("-h", "--help"):
        print(__doc__.strip())
        return 0 if args and args[0] in ("-h", "--help") else 2
    cmd = args[0]
    if cmd == "selftest":
        selftest()
        print("selftest ok")
        return 0
    if cmd == "compress" and len(args) == 3:
        print(compress_hex(args[2], int(args[1])))
        return 0
    if cmd == "check" and len(args) == 4:
        steps = int(args[1])
        target = "".join(args[2].strip().lower().split())
        if target.startswith("0x"):
            target = target[2:]
        got = compress_hex(args[3], steps)
        ok = got == target
        print(f"steps={steps} digest={got} target={target} match={int(ok)}")
        return 0 if ok else 1
    print(__doc__.strip(), file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())

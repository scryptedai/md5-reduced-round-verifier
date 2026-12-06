import hashlib
import pathlib
import unittest

from md5_reduced import compress_hex, md5_rfc
from verify import main

ROOT = pathlib.Path(__file__).resolve().parents[1]
PROOFS = sorted((ROOT / "examples").glob("*.txt"))


class SelfTest(unittest.TestCase):
    def test_padded_messages_match_hashlib(self) -> None:
        for msg in ("", "a", "abc", "message digest"):
            self.assertEqual(md5_rfc(msg.encode()).hex(), hashlib.md5(msg.encode()).hexdigest())

    def test_cli_selftest(self) -> None:
        self.assertEqual(main(["selftest"]), 0)


class Proofs(unittest.TestCase):
    def test_published_blocks(self) -> None:
        rows = []
        for path in PROOFS:
            for line in path.read_text().splitlines():
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                steps, digest, block = line.split()
                rows.append((int(steps), digest, block))
        self.assertGreaterEqual(len(rows), 100)
        for steps, digest, block in rows:
            self.assertEqual(compress_hex(block, steps), digest)
            self.assertEqual(main(["check", str(steps), digest, block]), 0)

    def test_a_wrong_digest_fails(self) -> None:
        block = "00" * 64
        self.assertEqual(main(["check", "31", "00" * 16, block]), 1)


if __name__ == "__main__":
    unittest.main()

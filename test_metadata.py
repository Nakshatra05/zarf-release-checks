"""Negative controls run with temporary copies. Altered payloads are never trusted."""

import base64
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import check_metadata as m


class ReleaseChecks(unittest.TestCase):
    def setUp(self):
        self.checks = (m.HERE / m.CHECKS).read_bytes()
        self.proof = (m.HERE / m.PROOF).read_bytes()
        self.bundle = json.loads(self.proof)
        payload = self.bundle["dsseEnvelope"]["payload"]
        self.statement = json.loads(base64.b64decode(payload))
        self.files = self.statement["subject"]

    def repack(self):
        raw = json.dumps(self.statement).encode()
        self.bundle["dsseEnvelope"]["payload"] = base64.b64encode(raw).decode()
        self.proof = json.dumps(self.bundle).encode()

    def expect_exit(self, status):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder)
            (path / m.CHECKS).write_bytes(self.checks)
            (path / m.PROOF).write_bytes(self.proof)
            result = subprocess.run(
                [sys.executable, str(m.HERE / "check_metadata.py"), folder],
                capture_output=True,
                check=False,
                text=True,
                timeout=15,
            )
            self.assertEqual(result.returncode, status, result.stderr)
            if status:
                self.assertIn("Metadata check failed", result.stderr)
            else:
                self.assertIn("Matched 6", result.stdout)

    def test_release(self):
        self.expect_exit(0)

    def test_order_does_not_matter(self):
        self.files.reverse()
        self.repack()
        self.expect_exit(0)

    def test_changed_checksum(self):
        self.checks = b"0" * 64 + self.checks[64:]
        self.expect_exit(1)

    def test_wrong_architecture_digest(self):
        digests = {item["name"]: item["digest"] for item in self.files}
        digests[m.EXPECTED]["sha256"] = digests[m.OTHER]["sha256"]
        self.repack()
        self.expect_exit(1)

    def test_missing_subject(self):
        self.files.pop()
        self.repack()
        self.expect_exit(1)

    def test_duplicate_subject(self):
        self.files.append(self.files[0])
        self.repack()
        self.expect_exit(1)

    def test_duplicate_checksum(self):
        self.checks = self.checks.rstrip() + b"\n" + self.checks.splitlines()[0]
        self.expect_exit(1)

    def test_target_selection(self):
        records = m.compare(self.checks, self.proof)
        for name, digest, expected in [
            (m.EXPECTED, records[m.EXPECTED], True),
            (m.OTHER, records[m.OTHER], False),
            (m.EXPECTED, records[m.OTHER], False),
        ]:
            with self.subTest(name=name, sha256=digest):
                self.assertEqual(
                    m.check_target(name, digest, self.checks, self.proof), expected
                )


if __name__ == "__main__":
    unittest.main()

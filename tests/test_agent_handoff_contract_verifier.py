import hashlib
import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from agent_handoff_contract_verifier import (
    HandoffContractError,
    parse_semver,
    verify_handoff_contract,
)
from agent_handoff_contract_verifier.cli import main


class TestAgentHandoffContractVerifier(unittest.TestCase):
    def _valid_pair(self):
        body = "diff --git a/x b/x"
        digest = hashlib.sha256(body.encode("utf-8")).hexdigest()
        contract = {
            "expected_schema_version": "1.2.0",
            "required_preconditions": ["tests_passed"],
            "required_artifacts": ["patch"],
            "require_rollback_on_mutation": True,
            "max_ttl_seconds": 120,
        }
        payload = {
            "from_agent": "coder",
            "to_agent": "verifier",
            "schema_version": "1.3.0",
            "issued_at": 500.0,
            "preconditions": {"tests_passed": True},
            "mutated_state": True,
            "rollback_pointer": {"checkpoint_id": "c1", "restore_action": "git reset --hard c1"},
            "artifacts": [{"artifact_id": "patch", "sha256": digest, "size_bytes": len(body), "content": body}],
        }
        return payload, contract

    def test_valid_handoff_passes(self):
        payload, contract = self._valid_pair()
        rep = verify_handoff_contract(payload, contract, now=550.0)
        self.assertTrue(rep.valid)
        self.assertTrue(rep.schema_compatible)
        self.assertEqual(rep.verified_artifacts, 1)

    def test_incompatible_semver_and_expired_ttl(self):
        payload, contract = self._valid_pair()
        payload["schema_version"] = "2.0.0"
        rep = verify_handoff_contract(payload, contract, now=900.0)
        self.assertFalse(rep.valid)
        self.assertFalse(rep.schema_compatible)
        codes = {f.code for f in rep.findings}
        self.assertIn("INCOMPATIBLE_SCHEMA_VERSION", codes)
        self.assertIn("EXPIRED_HANDOFF_TTL", codes)

    def test_checksum_mismatch_and_missing_rollback(self):
        payload, contract = self._valid_pair()
        payload["artifacts"][0]["sha256"] = "0" * 64
        payload["rollback_pointer"] = None
        rep = verify_handoff_contract(payload, contract, now=510.0)
        codes = {f.code for f in rep.findings}
        self.assertIn("ARTIFACT_CHECKSUM_MISMATCH", codes)
        self.assertIn("MISSING_ROLLBACK_POINTER", codes)

    def test_disk_artifact_verification_with_root(self):
        with tempfile.TemporaryDirectory() as tmp:
            art_file = Path(tmp) / "out.txt"
            art_file.write_bytes(b"hello-handoff")
            digest = hashlib.sha256(b"hello-handoff").hexdigest()
            payload, contract = self._valid_pair()
            payload["artifacts"] = [{"artifact_id": "patch", "sha256": digest, "size_bytes": 13, "path": "out.txt"}]
            rep = verify_handoff_contract(payload, contract, artifact_root=tmp, now=510.0)
            self.assertTrue(rep.valid)

    def test_invalid_semver_raises(self):
        with self.assertRaises(HandoffContractError):
            parse_semver("v1.2")

    def test_cli_demo_and_input(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = main(["--demo", "--json"])
        self.assertEqual(rc, 0)
        self.assertTrue(json.loads(buf.getvalue())["valid"])

        payload, contract = self._valid_pair()
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "handoff.json"
            p.write_text(json.dumps({"payload": payload, "contract": contract, "now": 510.0}), encoding="utf-8")
            buf2 = io.StringIO()
            with redirect_stdout(buf2):
                rc2 = main(["--input", str(p), "--json"])
            self.assertEqual(rc2, 0)
            self.assertTrue(json.loads(buf2.getvalue())["valid"])


if __name__ == "__main__":
    unittest.main()

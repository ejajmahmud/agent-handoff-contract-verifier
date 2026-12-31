"""CLI entrypoint for agent-handoff-contract-verifier."""
import argparse
import hashlib
import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

from .core import HandoffContractError, verify_handoff_contract


def _demo_data() -> Dict[str, Any]:
    content = "def patched():\n    return True\n"
    return {
        "contract": {
            "expected_schema_version": "2.1.0",
            "required_preconditions": ["tests_passed", "lint_clean"],
            "required_artifacts": ["patch_file"],
            "require_rollback_on_mutation": True,
            "max_ttl_seconds": 300,
        },
        "payload": {
            "from_agent": "implementer",
            "to_agent": "reviewer",
            "schema_version": "2.2.0",
            "issued_at": 1000.0,
            "preconditions": {"tests_passed": True, "lint_clean": True},
            "mutated_state": True,
            "rollback_pointer": {"checkpoint_id": "chk-42", "restore_action": "git checkout -- app.py"},
            "artifacts": [
                {
                    "artifact_id": "patch_file",
                    "sha256": hashlib.sha256(content.encode("utf-8")).hexdigest(),
                    "size_bytes": len(content.encode("utf-8")),
                    "content": content,
                }
            ],
        },
        "now": 1050.0,
    }


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Verify structured multi-agent handoff payloads.")
    parser.add_argument("--demo", action="store_true", help="Run built-in handoff verification demo.")
    parser.add_argument("--input", type=str, help="Path to JSON file with 'contract' and 'payload'.")
    parser.add_argument("--json", action="store_true", help="Output JSON.")
    args = parser.parse_args(argv)

    if not args.demo and not args.input:
        parser.error("Provide --demo or --input <path>.")

    try:
        data = _demo_data() if args.demo else json.loads(Path(args.input).read_text(encoding="utf-8"))
        rep = verify_handoff_contract(
            data["payload"],
            data["contract"],
            artifact_root=data.get("artifact_root"),
            now=data.get("now"),
        ).to_dict()
    except (OSError, KeyError, json.JSONDecodeError, HandoffContractError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    if args.json:
        print(json.dumps(rep, indent=2))
    else:
        print(
            f"valid={rep['valid']} schema_ok={rep['schema_compatible']} "
            f"verified_artifacts={rep['verified_artifacts']}/{rep['total_artifacts']} findings={len(rep['findings'])}"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

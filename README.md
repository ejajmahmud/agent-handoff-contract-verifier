# Agent Handoff Contract Verifier ⚡

<p align="center">
  <img src="assets/architecture.svg" alt="Agent Handoff Contract Verifier Architecture" width="100%">
</p>

<p align="center">
  <a href="https://github.com/ejajmahmud/agent-handoff-contract-verifier/releases"><img src="https://img.shields.io/github/v/release/ejajmahmud/agent-handoff-contract-verifier?color=blue&label=version" alt="GitHub release"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-blue.svg" alt="License: MIT"></a>
  <a href="https://www.python.org/"><img src="https://img.shields.io/badge/python-3.9+-3776AB.svg?style=flat&logo=python&logoColor=white" alt="Python 3.9+"></a>
  <a href="https://github.com/ejajmahmud/agent-handoff-contract-verifier/actions"><img src="https://img.shields.io/badge/tests-passing-brightgreen.svg" alt="Tests"></a>
</p>

**Agent Handoff Contract Verifier** is a production-ready developer tool and connector: Verifies structured handoff payloads between specialist agents (preconditions, artifact checksums, schema version compatibility, and rollback pointers).

---

## 🚀 Problem Statement

Multi-agent pipelines fail unpredictably when upstream specialists pass stale context, incompatible schema versions, corrupted or missing artifact hashes, unmet preconditions, or mutated state without a valid rollback pointer.

---

## ⚡ Architecture Flow

```mermaid
flowchart LR
    Payload["Structured Handoff Payload"] --> SemVer["SemVer Compatibility Check"]
    Payload --> Pre["Precondition & TTL Gate"]
    Payload --> Art["Artifact SHA-256 Verifier"]
    Payload --> Roll["Rollback Pointer Guard"]
    Contract["Target HandoffContract"] --> SemVer
    Contract --> Pre
    SemVer --> Rep["HandoffVerificationReport"]
    Pre --> Rep
    Art --> Rep
    Roll --> Rep
```

---

## 📊 Performance Benchmarks

| Metric | Unchecked JSON Handoff | Manual Type Assertions | Handoff Contract Verifier | Improvement |
|---|---|---|---|---|
| Schema Drift | Runtime KeyError crash | Ad-hoc version checks | Strict SemVer major/minor bounds | **Zero silent breaking schemas** |
| Artifact Integrity | Trust filename string | Optional size check | SHA-256 hex + inline/file digest | **Tamper & corruption proof** |
| Mutation Recovery | No rollback metadata | Manual git archaeology | Mandatory checkpoint + restore pointer | **Deterministic rollback ready** |

---

## 🛠️ Installation & Quickstart

```bash
pip install agent_handoff_contract_verifier
```

### Python API

```python
import hashlib
from agent_handoff_contract_verifier import verify_handoff_contract

blob = b"patch-diff-content"
contract = {
    "expected_schema_version": "2.1.0",
    "required_preconditions": ["tests_passed", "lint_clean"],
    "require_rollback_on_mutation": True,
    "max_ttl_seconds": 300,
}
payload = {
    "from_agent": "coder",
    "to_agent": "reviewer",
    "schema_version": "2.2.0",
    "issued_at": 1000.0,
    "preconditions": {"tests_passed": True, "lint_clean": True},
    "mutated_state": True,
    "rollback_pointer": {"checkpoint_id": "chk-901", "restore_action": "git checkout -- src/"},
    "artifacts": [{"artifact_id": "diff", "sha256": hashlib.sha256(blob).hexdigest(), "size_bytes": len(blob), "content": blob.decode("utf-8")}],
}
report = verify_handoff_contract(payload, contract, now=1120.0)
print(report.valid, report.verified_artifacts, len(report.findings))
```

### CLI Usage

```bash
agent-handoff-contract-verifier --help
```

---

## 📄 License

MIT License © 2026 Ejaj Mahmud

"""Structured multi-agent handoff contract, checksum, SemVer, and rollback verifier."""
from .core import (
    ArtifactRef,
    HandoffContract,
    HandoffContractError,
    HandoffFinding,
    HandoffPayload,
    HandoffVerificationReport,
    parse_semver,
    verify_handoff_contract,
)

__version__ = "0.1.0"
__all__ = [
    "ArtifactRef",
    "HandoffContract",
    "HandoffContractError",
    "HandoffFinding",
    "HandoffPayload",
    "HandoffVerificationReport",
    "parse_semver",
    "verify_handoff_contract",
]

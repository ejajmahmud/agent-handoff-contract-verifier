"""Verification logic for multi-agent handoff contracts, SemVer compatibility, checksums, and rollback."""
import hashlib
import re
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple


SEMVER_RE = re.compile(r"^(\d+)\.(\d+)\.(\d+)$")
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


class HandoffContractError(ValueError):
    """Raised when a handoff payload or contract definition is structurally malformed."""


def parse_semver(version: str) -> Tuple[int, int, int]:
    """Parse a strict X.Y.Z semantic version string into an integer tuple."""
    match = SEMVER_RE.match(str(version).strip())
    if not match:
        raise HandoffContractError(f"Invalid SemVer string '{version}'; expected MAJOR.MINOR.PATCH.")
    return int(match.group(1)), int(match.group(2)), int(match.group(3))


@dataclass(frozen=True)
class ArtifactRef:
    """Artifact descriptor carried in an agent handoff payload."""

    artifact_id: str
    sha256: str
    size_bytes: Optional[int] = None
    content: Optional[str] = None
    path: Optional[str] = None

    @classmethod
    def from_dict(cls, raw: Dict[str, Any], idx: int) -> "ArtifactRef":
        if not isinstance(raw, dict):
            raise HandoffContractError(f"Artifact at index {idx} must be a dict.")
        aid = str(raw.get("artifact_id") or raw.get("id") or f"artifact_{idx + 1}").strip()
        digest = str(raw.get("sha256") or "").strip().lower()
        size = raw.get("size_bytes")
        if size is not None:
            size = int(size)
            if size < 0:
                raise HandoffContractError(f"Artifact '{aid}' size_bytes cannot be negative.")
        content = raw.get("content")
        path = raw.get("path")
        return cls(
            artifact_id=aid,
            sha256=digest,
            size_bytes=size,
            content=str(content) if content is not None else None,
            path=str(path) if path is not None else None,
        )


@dataclass(frozen=True)
class HandoffContract:
    """Target receiver contract specifying version, preconditions, and rollback rules."""

    expected_schema_version: str
    required_preconditions: Tuple[str, ...] = ()
    required_artifacts: Tuple[str, ...] = ()
    require_rollback_on_mutation: bool = True
    max_ttl_seconds: Optional[float] = None
    allowed_senders: Tuple[str, ...] = ()

    @classmethod
    def from_dict(cls, raw: Dict[str, Any]) -> "HandoffContract":
        if not isinstance(raw, dict):
            raise HandoffContractError("Contract must be a dict.")
        ver = str(raw.get("expected_schema_version") or "").strip()
        if not ver:
            raise HandoffContractError("Contract missing 'expected_schema_version'.")
        parse_semver(ver)
        ttl = raw.get("max_ttl_seconds")
        ttl_val = float(ttl) if ttl is not None else None
        if ttl_val is not None and ttl_val <= 0:
            raise HandoffContractError("max_ttl_seconds must be positive.")
        return cls(
            expected_schema_version=ver,
            required_preconditions=tuple(str(p) for p in raw.get("required_preconditions", []) if str(p).strip()),
            required_artifacts=tuple(str(a) for a in raw.get("required_artifacts", []) if str(a).strip()),
            require_rollback_on_mutation=bool(raw.get("require_rollback_on_mutation", True)),
            max_ttl_seconds=ttl_val,
            allowed_senders=tuple(str(s) for s in raw.get("allowed_senders", []) if str(s).strip()),
        )


@dataclass(frozen=True)
class HandoffPayload:
    """Structured handoff envelope emitted by an upstream specialist agent."""

    from_agent: str
    to_agent: str
    schema_version: str
    issued_at: Optional[float]
    preconditions: Dict[str, Any]
    artifacts: Tuple[ArtifactRef, ...]
    mutated_state: bool
    rollback_pointer: Optional[Dict[str, Any]]

    @classmethod
    def from_dict(cls, raw: Dict[str, Any]) -> "HandoffPayload":
        if not isinstance(raw, dict):
            raise HandoffContractError("Payload must be a dict.")
        from_ag = str(raw.get("from_agent") or "").strip()
        to_ag = str(raw.get("to_agent") or "").strip()
        ver = str(raw.get("schema_version") or "").strip()
        if not from_ag or not to_ag or not ver:
            raise HandoffContractError("Payload requires 'from_agent', 'to_agent', and 'schema_version'.")
        pre = raw.get("preconditions", {})
        if not isinstance(pre, dict):
            raise HandoffContractError("Payload 'preconditions' must be a dict.")
        arts_raw = raw.get("artifacts", [])
        if not isinstance(arts_raw, list):
            raise HandoffContractError("Payload 'artifacts' must be a list.")
        arts = tuple(ArtifactRef.from_dict(a, i) for i, a in enumerate(arts_raw))
        rb = raw.get("rollback_pointer")
        if rb is not None and not isinstance(rb, dict):
            raise HandoffContractError("Payload 'rollback_pointer' must be a dict when present.")
        issued = raw.get("issued_at")
        return cls(
            from_agent=from_ag,
            to_agent=to_ag,
            schema_version=ver,
            issued_at=float(issued) if issued is not None else None,
            preconditions={str(k): v for k, v in pre.items()},
            artifacts=arts,
            mutated_state=bool(raw.get("mutated_state", False)),
            rollback_pointer=rb,
        )


@dataclass(frozen=True)
class HandoffFinding:
    """Single contract verification failure or warning."""

    code: str
    severity: str
    field: str
    message: str

    def to_dict(self) -> Dict[str, str]:
        return {
            "code": self.code,
            "severity": self.severity,
            "field": self.field,
            "message": self.message,
        }


@dataclass(frozen=True)
class HandoffVerificationReport:
    """Result of verifying a specialist agent handoff payload against a contract."""

    valid: bool
    schema_compatible: bool
    verified_artifacts: int
    total_artifacts: int
    findings: Tuple[HandoffFinding, ...]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "valid": self.valid,
            "schema_compatible": self.schema_compatible,
            "verified_artifacts": self.verified_artifacts,
            "total_artifacts": self.total_artifacts,
            "findings": [f.to_dict() for f in self.findings],
        }


def verify_handoff_contract(
    payload_dict: Dict[str, Any],
    contract_dict: Dict[str, Any],
    artifact_root: Optional[str] = None,
    now: Optional[float] = None,
) -> HandoffVerificationReport:
    """Verify handoff schema SemVer, preconditions, artifact SHA-256 digests, TTL, and rollback."""
    contract = HandoffContract.from_dict(contract_dict)
    payload = HandoffPayload.from_dict(payload_dict)
    findings: List[HandoffFinding] = []

    # 1. Allowed sender check
    if contract.allowed_senders and payload.from_agent not in contract.allowed_senders:
        findings.append(
            HandoffFinding(
                code="UNAUTHORIZED_SENDER",
                severity="high",
                field="from_agent",
                message=f"Sender '{payload.from_agent}' is not in allowed_senders {list(contract.allowed_senders)}.",
            )
        )

    # 2. SemVer compatibility: major must match, payload minor >= contract minor
    exp_maj, exp_min, _ = parse_semver(contract.expected_schema_version)
    pay_maj, pay_min, _ = parse_semver(payload.schema_version)
    schema_ok = (pay_maj == exp_maj) and (pay_min >= exp_min)
    if not schema_ok:
        findings.append(
            HandoffFinding(
                code="INCOMPATIBLE_SCHEMA_VERSION",
                severity="critical",
                field="schema_version",
                message=f"Payload schema '{payload.schema_version}' incompatible with contract '{contract.expected_schema_version}'.",
            )
        )

    # 3. TTL freshness check
    if contract.max_ttl_seconds is not None:
        if payload.issued_at is None:
            findings.append(
                HandoffFinding(
                    code="MISSING_ISSUED_AT",
                    severity="high",
                    field="issued_at",
                    message="Contract enforces max_ttl_seconds but payload omitted 'issued_at'.",
                )
            )
        else:
            cur_ts = time.time() if now is None else float(now)
            age = cur_ts - payload.issued_at
            if age > contract.max_ttl_seconds or age < -60.0:
                findings.append(
                    HandoffFinding(
                        code="EXPIRED_HANDOFF_TTL",
                        severity="high",
                        field="issued_at",
                        message=f"Handoff age {age:.1f}s exceeds TTL {contract.max_ttl_seconds:.1f}s.",
                    )
                )

    # 4. Preconditions check
    for req_key in contract.required_preconditions:
        if req_key not in payload.preconditions:
            findings.append(
                HandoffFinding(
                    code="MISSING_PRECONDITION",
                    severity="high",
                    field=f"preconditions.{req_key}",
                    message=f"Required precondition '{req_key}' missing.",
                )
            )
        else:
            val = payload.preconditions[req_key]
            if val is False or val is None or (isinstance(val, str) and not val.strip()):
                findings.append(
                    HandoffFinding(
                        code="UNMET_PRECONDITION",
                        severity="high",
                        field=f"preconditions.{req_key}",
                        message=f"Precondition '{req_key}' evaluated falsy/empty ({val!r}).",
                    )
                )

    # 5. Artifacts checksum & presence verification
    seen_ids = {a.artifact_id for a in payload.artifacts}
    for req_art in contract.required_artifacts:
        if req_art not in seen_ids:
            findings.append(
                HandoffFinding(
                    code="MISSING_REQUIRED_ARTIFACT",
                    severity="high",
                    field="artifacts",
                    message=f"Required artifact '{req_art}' not attached to handoff.",
                )
            )

    verified_count = 0
    base_dir = Path(artifact_root).resolve() if artifact_root else None
    for art in payload.artifacts:
        art_ok = True
        if not SHA256_RE.match(art.sha256):
            art_ok = False
            findings.append(
                HandoffFinding(
                    code="INVALID_SHA256_FORMAT",
                    severity="high",
                    field=f"artifacts.{art.artifact_id}.sha256",
                    message=f"Artifact '{art.artifact_id}' sha256 '{art.sha256}' is not 64 lowercase hex chars.",
                )
            )
        raw_bytes: Optional[bytes] = None
        if art.content is not None:
            raw_bytes = art.content.encode("utf-8")
        elif art.path is not None and base_dir is not None:
            candidate = (base_dir / art.path).resolve()
            if not str(candidate).startswith(str(base_dir)) or not candidate.is_file():
                art_ok = False
                findings.append(
                    HandoffFinding(
                        code="UNRESOLVED_ARTIFACT_PATH",
                        severity="high",
                        field=f"artifacts.{art.artifact_id}.path",
                        message=f"Artifact path '{art.path}' missing or escapes artifact_root.",
                    )
                )
            else:
                raw_bytes = candidate.read_bytes()

        if raw_bytes is not None:
            actual_hash = hashlib.sha256(raw_bytes).hexdigest()
            if actual_hash != art.sha256:
                art_ok = False
                findings.append(
                    HandoffFinding(
                        code="ARTIFACT_CHECKSUM_MISMATCH",
                        severity="critical",
                        field=f"artifacts.{art.artifact_id}.sha256",
                        message=f"Artifact '{art.artifact_id}' SHA-256 mismatch: expected {art.sha256}, got {actual_hash}.",
                    )
                )
            if art.size_bytes is not None and len(raw_bytes) != art.size_bytes:
                art_ok = False
                findings.append(
                    HandoffFinding(
                        code="ARTIFACT_SIZE_MISMATCH",
                        severity="medium",
                        field=f"artifacts.{art.artifact_id}.size_bytes",
                        message=f"Artifact '{art.artifact_id}' byte size {len(raw_bytes)} != declared {art.size_bytes}.",
                    )
                )
        if art_ok:
            verified_count += 1

    # 6. Rollback pointer check when state was mutated
    if payload.mutated_state and contract.require_rollback_on_mutation:
        rb = payload.rollback_pointer
        if not rb or not str(rb.get("checkpoint_id") or "").strip() or not str(rb.get("restore_action") or "").strip():
            findings.append(
                HandoffFinding(
                    code="MISSING_ROLLBACK_POINTER",
                    severity="critical",
                    field="rollback_pointer",
                    message="Mutating handoff requires 'rollback_pointer' with 'checkpoint_id' and 'restore_action'.",
                )
            )

    return HandoffVerificationReport(
        valid=len(findings) == 0,
        schema_compatible=schema_ok,
        verified_artifacts=verified_count,
        total_artifacts=len(payload.artifacts),
        findings=tuple(findings),
    )

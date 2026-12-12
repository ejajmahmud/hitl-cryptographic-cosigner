"""Core OWASP ASI09 out-of-band HITL HMAC-SHA256 cosigner and replay-nonce verifier."""
import hashlib
import hmac
import json
import secrets
import time
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, Optional, Set


class CosignError(ValueError):
    """Raised when cosigner configuration, proposal, or TTL parameters are invalid."""


class ApprovalStatus(str, Enum):
    APPROVED = "approved"
    INVALID_SIGNATURE = "invalid_signature"
    DIGEST_MISMATCH = "digest_mismatch"
    EXPIRED = "expired"
    REPLAY_DETECTED = "replay_detected"
    REVOKED = "revoked"


@dataclass
class ActionProposal:
    """High-risk agent tool action requiring human out-of-band cryptographic cosignature."""

    action_id: str
    agent_id: str
    tool_name: str
    arguments: Dict[str, Any]
    risk_level: str = "high"

    def canonical_digest(self) -> str:
        """Compute deterministic SHA-256 digest binding action identity, tool, and arguments."""
        if not self.action_id.strip() or not self.agent_id.strip() or not self.tool_name.strip():
            raise CosignError("action_id, agent_id, and tool_name must be non-empty")
        canonical = json.dumps(
            {
                "action_id": self.action_id,
                "agent_id": self.agent_id,
                "tool_name": self.tool_name,
                "arguments": self.arguments,
                "risk_level": self.risk_level,
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        return hashlib.sha256(canonical).hexdigest()


@dataclass
class ApprovalToken:
    """Out-of-band signed human approval token bound to an action digest, TTL, and nonce."""

    action_id: str
    action_digest: str
    approver_id: str
    issued_at: int
    expires_at: int
    nonce: str
    signature: str

    def signing_payload(self) -> bytes:
        return json.dumps(
            {
                "action_id": self.action_id,
                "action_digest": self.action_digest,
                "approver_id": self.approver_id,
                "issued_at": self.issued_at,
                "expires_at": self.expires_at,
                "nonce": self.nonce,
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")

    def to_dict(self) -> Dict[str, Any]:
        return {
            "action_id": self.action_id,
            "action_digest": self.action_digest,
            "approver_id": self.approver_id,
            "issued_at": self.issued_at,
            "expires_at": self.expires_at,
            "nonce": self.nonce,
            "signature": self.signature,
        }


@dataclass
class VerificationResult:
    """Verification verdict emitted by HITLCosigner."""

    approved: bool
    status: ApprovalStatus
    action_id: str
    action_digest: str
    approver_id: str
    reason: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "approved": self.approved,
            "status": self.status.value,
            "action_id": self.action_id,
            "action_digest": self.action_digest,
            "approver_id": self.approver_id,
            "reason": self.reason,
        }


class NonceStore:
    """In-memory single-use nonce registry with expiry pruning and revocation tracking."""

    def __init__(self) -> None:
        self._used: Dict[str, int] = {}
        self._revoked: Set[str] = set()

    def is_used(self, nonce: str) -> bool:
        return nonce in self._used

    def mark_used(self, nonce: str, expires_at: int) -> None:
        self._used[nonce] = expires_at

    def revoke(self, nonce: str) -> None:
        self._revoked.add(nonce)

    def is_revoked(self, nonce: str) -> bool:
        return nonce in self._revoked

    def prune_expired(self, now: Optional[int] = None) -> int:
        ts = int(time.time()) if now is None else int(now)
        expired_keys = [k for k, exp in self._used.items() if exp < ts]
        for k in expired_keys:
            del self._used[k]
        return len(expired_keys)


class HITLCosigner:
    """Out-of-band HMAC-SHA256 cosigner and single-use verifier for high-risk agent actions."""

    def __init__(
        self,
        signing_secret: str,
        max_ttl_seconds: int = 900,
        nonce_store: Optional[NonceStore] = None,
    ) -> None:
        if not signing_secret or len(signing_secret) < 8:
            raise CosignError("signing_secret must be at least 8 characters")
        if max_ttl_seconds <= 0:
            raise CosignError("max_ttl_seconds must be positive")
        self._secret = signing_secret.encode("utf-8")
        self.max_ttl_seconds = max_ttl_seconds
        self.nonce_store = nonce_store or NonceStore()

    def cosign(
        self,
        proposal: ActionProposal,
        approver_id: str,
        ttl_seconds: int = 300,
        now: Optional[int] = None,
        nonce: Optional[str] = None,
    ) -> ApprovalToken:
        """Mint a signed ApprovalToken for `proposal` bound to `approver_id` and `ttl_seconds`."""
        if not approver_id or not approver_id.strip():
            raise CosignError("approver_id must be non-empty")
        if ttl_seconds <= 0 or ttl_seconds > self.max_ttl_seconds:
            raise CosignError(f"ttl_seconds must be in 1..{self.max_ttl_seconds}")

        issued_at = int(time.time()) if now is None else int(now)
        expires_at = issued_at + ttl_seconds
        action_digest = proposal.canonical_digest()
        token_nonce = nonce or secrets.token_hex(16)

        token = ApprovalToken(
            action_id=proposal.action_id,
            action_digest=action_digest,
            approver_id=approver_id.strip(),
            issued_at=issued_at,
            expires_at=expires_at,
            nonce=token_nonce,
            signature="",
        )
        token.signature = hmac.new(self._secret, token.signing_payload(), hashlib.sha256).hexdigest()
        return token

    def revoke(self, token: ApprovalToken) -> None:
        """Revoke an issued ApprovalToken by its unique nonce."""
        self.nonce_store.revoke(token.nonce)

    def verify(
        self,
        proposal: ActionProposal,
        token: ApprovalToken,
        now: Optional[int] = None,
        consume_nonce: bool = True,
    ) -> VerificationResult:
        """Verify HMAC signature, canonical action digest, revocation, TTL, and single-use nonce."""
        computed_digest = proposal.canonical_digest()

        expected_sig = hmac.new(self._secret, token.signing_payload(), hashlib.sha256).hexdigest()
        if not token.signature or not hmac.compare_digest(expected_sig, token.signature):
            return VerificationResult(
                False,
                ApprovalStatus.INVALID_SIGNATURE,
                proposal.action_id,
                computed_digest,
                token.approver_id,
                "HMAC-SHA256 signature verification failed",
            )

        if token.action_id != proposal.action_id or not hmac.compare_digest(
            computed_digest, token.action_digest
        ):
            return VerificationResult(
                False,
                ApprovalStatus.DIGEST_MISMATCH,
                proposal.action_id,
                computed_digest,
                token.approver_id,
                "Action payload digest mismatches signed approval token",
            )

        if self.nonce_store.is_revoked(token.nonce):
            return VerificationResult(
                False,
                ApprovalStatus.REVOKED,
                proposal.action_id,
                computed_digest,
                token.approver_id,
                "Approval token nonce has been revoked",
            )

        ts = int(time.time()) if now is None else int(now)
        if ts < token.issued_at or ts > token.expires_at:
            return VerificationResult(
                False,
                ApprovalStatus.EXPIRED,
                proposal.action_id,
                computed_digest,
                token.approver_id,
                f"Token expired (now={ts}, expires_at={token.expires_at})",
            )

        if self.nonce_store.is_used(token.nonce):
            return VerificationResult(
                False,
                ApprovalStatus.REPLAY_DETECTED,
                proposal.action_id,
                computed_digest,
                token.approver_id,
                "Single-use approval nonce already consumed",
            )

        if consume_nonce:
            self.nonce_store.mark_used(token.nonce, token.expires_at)

        return VerificationResult(
            True,
            ApprovalStatus.APPROVED,
            proposal.action_id,
            computed_digest,
            token.approver_id,
            "Cryptographic cosignature, digest, TTL, and nonce verified",
        )

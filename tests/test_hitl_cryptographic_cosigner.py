import contextlib
import io
import json
import unittest
from hitl_cryptographic_cosigner import (
    ActionProposal,
    ApprovalStatus,
    CosignError,
    HITLCosigner,
    NonceStore,
)
from hitl_cryptographic_cosigner.cli import main


class TestHITLCryptographicCosigner(unittest.TestCase):
    def setUp(self):
        self.cosigner = HITLCosigner(signing_secret="enterprise-secret-key", max_ttl_seconds=600)
        self.proposal = ActionProposal(
            action_id="act-101",
            agent_id="db-ops-agent",
            tool_name="execute_migration",
            arguments={"db": "prod", "script": "0042_add_idx.sql"},
            risk_level="critical",
        )

    def test_valid_cosign_and_verify_succeeds(self):
        token = self.cosigner.cosign(self.proposal, approver_id="alice@corp", ttl_seconds=120, now=5000)
        res = self.cosigner.verify(self.proposal, token, now=5060)
        self.assertTrue(res.approved)
        self.assertEqual(res.status, ApprovalStatus.APPROVED)

    def test_argument_tampering_triggers_digest_mismatch(self):
        token = self.cosigner.cosign(self.proposal, approver_id="alice@corp", ttl_seconds=120, now=5000)
        tampered = ActionProposal(
            action_id="act-101",
            agent_id="db-ops-agent",
            tool_name="execute_migration",
            arguments={"db": "prod", "script": "DROP TABLE users;"},
            risk_level="critical",
        )
        res = self.cosigner.verify(tampered, token, now=5010)
        self.assertFalse(res.approved)
        self.assertEqual(res.status, ApprovalStatus.DIGEST_MISMATCH)

    def test_forged_signature_rejected(self):
        token = self.cosigner.cosign(self.proposal, approver_id="alice@corp", ttl_seconds=120, now=5000)
        token.signature = "0" * 64
        res = self.cosigner.verify(self.proposal, token, now=5010)
        self.assertFalse(res.approved)
        self.assertEqual(res.status, ApprovalStatus.INVALID_SIGNATURE)

    def test_expired_token_rejected(self):
        token = self.cosigner.cosign(self.proposal, approver_id="alice@corp", ttl_seconds=60, now=5000)
        res = self.cosigner.verify(self.proposal, token, now=5061)
        self.assertFalse(res.approved)
        self.assertEqual(res.status, ApprovalStatus.EXPIRED)

    def test_single_use_replay_detection_and_nonce_pruning(self):
        store = NonceStore()
        cosigner = HITLCosigner(signing_secret="enterprise-secret-key", nonce_store=store)
        token = cosigner.cosign(self.proposal, approver_id="alice@corp", ttl_seconds=60, now=5000)
        first = cosigner.verify(self.proposal, token, now=5010)
        second = cosigner.verify(self.proposal, token, now=5015)
        self.assertTrue(first.approved)
        self.assertFalse(second.approved)
        self.assertEqual(second.status, ApprovalStatus.REPLAY_DETECTED)
        pruned = store.prune_expired(now=5100)
        self.assertEqual(pruned, 1)

    def test_revoked_token_and_invalid_inputs_raise(self):
        token = self.cosigner.cosign(self.proposal, approver_id="alice@corp", ttl_seconds=120, now=5000)
        self.cosigner.revoke(token)
        res = self.cosigner.verify(self.proposal, token, now=5010)
        self.assertEqual(res.status, ApprovalStatus.REVOKED)

        with self.assertRaises(CosignError):
            HITLCosigner(signing_secret="short")
        with self.assertRaises(CosignError):
            self.cosigner.cosign(self.proposal, approver_id="alice@corp", ttl_seconds=9999)

    def test_cli_demo_mode(self):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = main([])
        self.assertEqual(rc, 0)
        data = json.loads(buf.getvalue())
        self.assertTrue(data["first_verify"]["approved"])
        self.assertEqual(data["replay_verify"]["status"], "replay_detected")

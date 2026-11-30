#!/usr/bin/env python3
"""RUST-192: real signed succession ballots plus adversarial epoch history tests."""
import copy
import unittest
from test_succession_quorum_rust191 import QuorumCases
from succession_epoch_rust192 import ZERO,make_receipt,audit_history,propose_epoch

class EpochCases(unittest.TestCase):
    @classmethod
    def setUpClass(cls):QuorumCases.setUpClass()
    @classmethod
    def tearDownClass(cls):QuorumCases.tearDownClass()
    def setUp(self):
        self.base=QuorumCases("test_three_historical_signers_hold")
        self.base.setUp()
        self.history=[]
    def tearDown(self):self.base.tearDown()
    def proposal(self,claim=None,ballots=None):
        return {"claim":claim or self.base.claim,"ballots":ballots or self.base.ballots}
    def qualify(self,proposals=None,pin=None,revoked=()):
        f=self.base.fixture.fixture
        return propose_epoch(self.history,
           pin if pin is not None else (self.history[-1]["receipt_sha256"] if self.history else ZERO),
           proposals if proposals is not None else [self.proposal()],
           f.prior,f.absence,f.registry,"id-0",f.pin,revoked)
    def test_valid_signed_quorum_prepares_not_final(self):
        result=self.qualify()
        self.assertEqual(result["status"],"HOLD_EPOCH_PREPARED_NOT_FINAL")
        self.assertFalse(result["succession_finality_verified"])
        self.assertEqual(result["candidate_receipt"]["epoch"],1)
    def test_history_input_not_mutated(self):
        result=self.qualify()
        self.assertEqual(self.history,[])
        self.assertEqual(len(result["history"]),1)
    def test_one_vote_per_historical_seat(self):
        self.assertEqual(self.qualify()["historical_identity_votes"],1)
    def test_prior_pinned_head_required(self):
        with self.assertRaisesRegex(ValueError,"EXTERNALLY_PINNED_HEAD_CONFLICT"):
            self.qualify(pin="f"*64)
    def test_earlier_receipt_tamper_rejected(self):
        receipt=self.qualify()["candidate_receipt"]
        self.history=[dict(receipt)]
        self.history[0]["successor_key_sha256"]="f"*64
        with self.assertRaisesRegex(ValueError,"REWRITTEN_EPOCH_ANCESTRY"):
            self.qualify(pin=receipt["receipt_sha256"])
    def test_history_deleted_but_prior_pin_retained(self):
        receipt=self.qualify()["candidate_receipt"]
        with self.assertRaisesRegex(ValueError,"EXTERNALLY_PINNED_HEAD_CONFLICT"):
            audit_history([],receipt["receipt_sha256"])
    def test_conflicting_authorizations_retained(self):
        second=self.base.fixture.make_claim(nonce="f"*64)
        votes=self.base.make_ballots(second)
        out=self.qualify(proposals=[self.proposal(),self.proposal(second,votes)])
        self.assertEqual(out["status"],"HOLD_CONTESTED_EPOCH")
        self.assertEqual(len(out["branches"]),2)
        self.assertIsNone(out["candidate_receipt"])
    def test_missing_historical_quorum_holds(self):
        proposal=self.proposal(ballots=self.base.ballots[:2])
        out=self.qualify(proposals=[proposal])
        self.assertEqual(out["status"],"HOLD_INSUFFICIENT_EPOCH_QUORUM")
    def test_revoked_successor_rejected(self):
        successor=self.base.fixture.fixture.base.keys[3][2]
        with self.assertRaisesRegex(ValueError,"REVOKED_SUCCESSOR_KEY"):
            self.qualify(revoked=[successor])
    def test_retired_key_revival_in_history(self):
        first=self.qualify()["candidate_receipt"]
        second=make_receipt(2,"id-0","f"*64,first["receipt_sha256"],
                            first["successor_key_sha256"],first["retired_key_sha256"])
        with self.assertRaisesRegex(ValueError,"RETIRED_KEY_RESURRECTION"):
            audit_history([first,second],second["receipt_sha256"])
    def test_epoch_gap_detected(self):
        first=self.qualify()["candidate_receipt"]
        second=make_receipt(3,"id-1","f"*64,first["receipt_sha256"],
                            "a"*64,"b"*64)
        with self.assertRaisesRegex(ValueError,"EPOCH_GAP_OR_REPLAY"):
            audit_history([first,second],second["receipt_sha256"])
    def test_stale_historical_incumbent_rejected(self):
        first=self.qualify()["candidate_receipt"]
        second=make_receipt(2,"id-0","f"*64,first["receipt_sha256"],
                            "a"*64,"b"*64)
        with self.assertRaisesRegex(ValueError,"STALE_EPOCH_INCUMBENT"):
            audit_history([first,second],second["receipt_sha256"])
    def test_prepared_receipt_blocks_unadvanced_registry(self):
        first=self.qualify()["candidate_receipt"]
        self.history=[first]
        with self.assertRaisesRegex(ValueError,"REGISTRY_NOT_ADVANCED_TO_PRIOR_EPOCH"):
            self.qualify(pin=first["receipt_sha256"])
    def test_replayed_intent_detected(self):
        first=self.qualify()["candidate_receipt"]
        second=make_receipt(2,"id-1",first["intent_sha256"],
                            first["receipt_sha256"],"a"*64,"b"*64)
        with self.assertRaisesRegex(ValueError,"REPLAYED_SUCCESSION_INTENT"):
            audit_history([first,second],second["receipt_sha256"])
    def test_duplicate_receipt_detected(self):
        first=self.qualify()["candidate_receipt"]
        with self.assertRaises(ValueError):
            audit_history([first,first],first["receipt_sha256"])
    def test_revoked_voter_insufficient(self):
        voter=self.base.fixture.fixture.base.keys[1][2]
        out=self.qualify(revoked=[voter])
        self.assertEqual(out["status"],"HOLD_INSUFFICIENT_EPOCH_QUORUM")

if __name__=="__main__":
    unittest.main()

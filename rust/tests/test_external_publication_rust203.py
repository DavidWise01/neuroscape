#!/usr/bin/env python3
"""RUST-203 pinned publication transcript and coordinated repinning tests."""
import copy
import unittest
from test_consumption_checkpoint_rust202 import CheckpointCases
from external_publication_rust203 import publication,verify_publications,observe_publications

class PublicationCases(unittest.TestCase):
    @classmethod
    def setUpClass(cls):CheckpointCases.setUpClass()
    @classmethod
    def tearDownClass(cls):CheckpointCases.tearDownClass()
    def setUp(self):
        self.base=CheckpointCases("test_three_signed_checkpoint_claims_match")
        self.base.setUp()
        self.transcripts={}
        self.pins={}
        for i in range(3):
            pid=f"publisher-{i}"
            item=publication(pid,self.base.pin,"0"*64,1)
            self.transcripts[pid]=[item]
            self.pins[pid]=item["publication_sha256"]
    def tearDown(self):self.base.tearDown()
    def check(self,transcripts=None,pins=None,claims=None,external=None):
        return verify_publications(self.transcripts if transcripts is None else transcripts,
             self.pins if pins is None else pins,
             self.base.claims if claims is None else claims,
             self.base.trusted,self.base.pin if external is None else external,self.base.prior)
    def replay(self):
        return observe_publications(self.base.fixture.path,self.transcripts,self.pins,
               self.base.claims,self.base.trusted,self.base.pin,self.base.prior)
    def test_three_pinned_transcripts_agree_hold(self):
        r=self.check()
        self.assertEqual(r["status"],"HOLD_PUBLICATION_PARITY_CONTROL_UNVERIFIED")
        self.assertFalse(r["recovery_authorized"])
    def test_recovery_replays_all_signed_history(self):
        r=self.replay()
        self.assertTrue(r["archive_verified"])
        self.assertTrue(r["historical_signatures_reverified"])
    def test_external_publication_not_claimed_as_observed(self):
        self.assertFalse(self.check()["independently_fetched_publications"])
    def test_missing_publication_source_rejected(self):
        del self.transcripts["publisher-2"]
        with self.assertRaisesRegex(ValueError,"MISSING_PINNED_PUBLICATION_SOURCES"):self.check()
    def test_rewritten_local_entry_rejected(self):
        self.transcripts["publisher-0"][0]["checkpoint_sha256"]="f"*64
        with self.assertRaisesRegex(ValueError,"PUBLICATION_HISTORY_REWRITE"):self.check()
    def test_recomputed_entry_detected_against_fixed_outside_pin(self):
        self.transcripts["publisher-0"]=[publication("publisher-0","f"*64,"0"*64,1)]
        with self.assertRaisesRegex(ValueError,"FIXED_PUBLICATION_HEAD_CONFLICT"):self.check()
    def test_signed_minority_publication_fork_retained(self):
        pid="publisher-2"
        fork=publication(pid,"f"*64,"0"*64,1)
        self.transcripts[pid]=[fork]
        self.pins[pid]=fork["publication_sha256"]
        r=self.check()
        self.assertEqual(r["status"],"HOLD_PUBLICATION_SPLIT_BRAIN")
        self.assertEqual(len(r["branches"]),2)
        self.assertIsNone(r["candidate"])
    def test_coordinated_repinning_of_all_publications_still_hold(self):
        # Signers and fixed outside checkpoint are not repinned.
        for pid in self.transcripts:
            record=publication(pid,"f"*64,"0"*64,1)
            self.transcripts[pid]=[record];self.pins[pid]=record["publication_sha256"]
        r=self.check()
        self.assertEqual(r["status"],"HOLD_PUBLICATION_CHECKPOINT_CONFLICT")
    def test_unpinned_checkpoint_cannot_promote_fake_majority(self):
        r=self.check(external="f"*64)
        self.assertEqual(r["status"],"HOLD_SIGNED_CHECKPOINT_UNQUALIFIED")
    def test_sequence_gap_rejected(self):
        pid="publisher-1"
        self.transcripts[pid][0]["sequence"]=2
        with self.assertRaisesRegex(ValueError,"PUBLICATION_HISTORY_REWRITE"):self.check()
    def test_parent_ancestry_rejected(self):
        pid="publisher-1"
        self.transcripts[pid][0]["previous_sha256"]="f"*64
        with self.assertRaisesRegex(ValueError,"PUBLICATION_HISTORY_REWRITE"):self.check()
    def test_added_entry_requires_new_external_pin(self):
        pid="publisher-1"
        old=self.transcripts[pid][0]
        self.transcripts[pid].append(publication(pid,self.base.pin,old["publication_sha256"],2))
        with self.assertRaisesRegex(ValueError,"FIXED_PUBLICATION_HEAD_CONFLICT"):self.check()
    def test_signature_forgery_rejected(self):
        self.base.claims[0]["signature_b64"]="forged"
        with self.assertRaises(ValueError):self.check()
    def test_missing_archive_detected_after_signed_publication_match(self):
        self.base.fixture.path.unlink()
        with self.assertRaises(ValueError):self.replay()
    def test_identical_transcripts_can_still_share_controller(self):
        r=self.check()
        self.assertFalse(r["independent_custody_verified"])
        self.assertFalse(r["recovery_authorized"])
if __name__=="__main__":unittest.main()

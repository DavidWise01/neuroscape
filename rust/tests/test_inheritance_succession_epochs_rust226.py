#!/usr/bin/env python3
"""RUST-226 signed multi-epoch inheritance witness replay and finality HOLD."""
import copy
import unittest
from test_inheritance_succession_rust225 import InheritanceSuccessionCases
from inheritance_succession_epochs_rust226 import GENESIS,epoch_record,replay_epochs

class InheritanceEpochCases(unittest.TestCase):
    @classmethod
    def setUpClass(cls):InheritanceSuccessionCases.setUpClass()
    @classmethod
    def tearDownClass(cls):InheritanceSuccessionCases.tearDownClass()
    def setUp(self):
        self.base=InheritanceSuccessionCases("test_dual_signed_candidate_stays_hold")
        self.base.setUp()
        self.first=self.record(1,GENESIS,[self.base.make(0,0)])
        self.second=self.record(2,self.first["epoch_sha256"],[
            self.base.make(1,1,prior_succession_sha256=self.first["epoch_sha256"],epoch=2)])
        self.epochs=[self.first,self.second]
        self.pin=self.second["epoch_sha256"]
    def tearDown(self):self.base.tearDown()
    def record(self,n,parent,claims,roots=None):
        return epoch_record(n,parent,copy.deepcopy(claims),
             copy.deepcopy(self.base.roots if roots is None else roots))
    def check(self,head=None):
        return replay_epochs(self.base.base.sessions,self.base.base.fixed,
             self.base.base.base.base.external_pin,self.epochs,
             self.pin if head is None else head)
    def test_two_epochs_signature_replay_stays_hold(self):
        r=self.check()
        self.assertEqual(r["status"],"HOLD_MULTI_EPOCH_INHERITANCE_AUTHORITY_UNVERIFIED")
        self.assertEqual(len(r["epochs"]),2)
        self.assertTrue(r["historical_dual_signatures_reverified"])
    def test_no_active_successor(self):
        self.assertEqual(self.check()["active_successors"],[])
    def test_recovery_not_authorized(self):
        self.assertFalse(self.check()["recovery_authorized"])
    def test_first_epoch_predecessor_forgery_rejected(self):
        self.epochs[0]["claims"][0]["predecessor_signature_b64"]="forged"
        with self.assertRaises(ValueError):self.check()
    def test_later_epoch_successor_forgery_rejected(self):
        self.epochs[1]["claims"][0]["successor_signature_b64"]="forged"
        with self.assertRaises(ValueError):self.check()
    def test_epoch_order_reversal_rejected(self):
        self.epochs.reverse()
        with self.assertRaisesRegex(ValueError,"INHERITANCE_SUCCESSION_EPOCH_ANCESTRY_CONFLICT"):self.check()
    def test_missing_epoch_detected_by_fixed_head(self):
        self.epochs.pop()
        with self.assertRaisesRegex(ValueError,"FIXED_INHERITANCE_SUCCESSION_EPOCH_HEAD_CONFLICT"):self.check()
    def test_changed_ancestral_epoch_link_rejected(self):
        self.epochs[1]["prior_epoch_sha256"]="f"*64
        with self.assertRaisesRegex(ValueError,"INHERITANCE_SUCCESSION_EPOCH_ANCESTRY_CONFLICT"):self.check()
    def test_old_external_pin_detects_rebuilt_history(self):
        old=self.pin
        self.epochs[1]=self.record(2,self.first["epoch_sha256"],[
            self.base.make(1,2,prior_succession_sha256=self.first["epoch_sha256"],epoch=2)])
        self.pin=old
        with self.assertRaisesRegex(ValueError,"FIXED_INHERITANCE_SUCCESSION_EPOCH_HEAD_CONFLICT"):self.check()
    def test_consumed_challenge_cannot_recur(self):
        repeated=self.first["claims"][0]["statement"]["challenge_sha256"]
        self.epochs[1]=self.record(2,self.first["epoch_sha256"],[
          self.base.make(1,1,prior_succession_sha256=self.first["epoch_sha256"],
                         challenge_sha256=repeated,epoch=2)])
        self.pin=self.epochs[1]["epoch_sha256"]
        with self.assertRaisesRegex(ValueError,"REPLAYED_INHERITANCE_SUCCESSION_CHALLENGE"):self.check()
    def test_successor_identity_reuse_across_epochs_rejected(self):
        self.epochs[1]=self.record(2,self.first["epoch_sha256"],[
          self.base.make(1,0,prior_succession_sha256=self.first["epoch_sha256"],epoch=2)])
        self.pin=self.epochs[1]["epoch_sha256"]
        with self.assertRaisesRegex(ValueError,"REUSED_INHERITANCE_SUCCESSOR_ACROSS_EPOCHS"):self.check()
    def test_key_policy_repin_rejected(self):
        roots=copy.deepcopy(self.base.roots)
        roots["candidate-0"]="f"*64
        self.epochs[1]=self.record(2,self.first["epoch_sha256"],self.second["claims"],roots)
        self.pin=self.epochs[1]["epoch_sha256"]
        with self.assertRaisesRegex(ValueError,"INHERITANCE_SUCCESSOR_KEY_POLICY_REPIN"):self.check()
    def test_stale_signed_parent_rejected(self):
        self.epochs[1]=self.record(2,self.first["epoch_sha256"],[
          self.base.make(1,1,prior_succession_sha256=GENESIS,epoch=2)])
        self.pin=self.epochs[1]["epoch_sha256"]
        with self.assertRaisesRegex(ValueError,"INHERITANCE_SUCCESSION_STALE_PARENT_OR_EPOCH"):self.check()
    def test_competing_successors_retained_as_dispute(self):
        self.first=self.record(1,GENESIS,[self.base.make(0,0),self.base.make(0,1)])
        self.second=self.record(2,self.first["epoch_sha256"],[
          self.base.make(1,2,prior_succession_sha256=self.first["epoch_sha256"],epoch=2)])
        self.epochs=[self.first,self.second];self.pin=self.second["epoch_sha256"]
        r=self.check()
        self.assertEqual(r["status"],"HOLD_CONTESTED_MULTI_EPOCH_INHERITANCE_SUCCESSION")
        self.assertEqual(len(r["contested"][0]["branches"]["external-0"]),2)
    def test_fixed_historical_acquisition_head_rejected(self):
        with self.assertRaises(ValueError):
            replay_epochs(self.base.base.sessions,"f"*64,
                          self.base.base.base.base.external_pin,self.epochs,self.pin)
    def test_corrupted_old_acquisition_receipt_rejected(self):
        self.base.base.sessions[0]["observations"][0]["retrieved_bytes"]=0
        with self.assertRaises(ValueError):self.check()
    def test_independent_custody_unverified(self):
        self.assertFalse(self.check()["independent_custody_verified"])

if __name__=="__main__":unittest.main()

#!/usr/bin/env python3
"""RUST-220 signed multi-epoch witness succession, contested inheritance and HOLD."""
import copy
import unittest
from test_finality_succession_rust219 import WitnessSuccessionCases
from finality_succession_epochs_rust220 import GENESIS,epoch_record,replay_epochs

class WitnessEpochCases(unittest.TestCase):
    @classmethod
    def setUpClass(cls):WitnessSuccessionCases.setUpClass()
    @classmethod
    def tearDownClass(cls):WitnessSuccessionCases.tearDownClass()
    def setUp(self):
        self.base=WitnessSuccessionCases("test_dual_signed_candidate_remains_hold")
        self.base.setUp()
        self.first=self.record(1,GENESIS,[self.base.make(0,0)])
        self.second=self.record(2,self.first["epoch_sha256"],[
            self.base.make(1,1,previous_succession_sha256=self.first["epoch_sha256"],epoch=2)])
        self.history=[self.first,self.second]
        self.pin=self.second["epoch_sha256"]
    def tearDown(self):self.base.tearDown()
    def record(self,n,parent,claims,roots=None):
        return epoch_record(n,parent,copy.deepcopy(claims),
                  copy.deepcopy(self.base.roots if roots is None else roots))
    def audit(self):
        return replay_epochs(self.base.base.history,self.base.base.fixed,
             self.base.base.base.base.pin,self.history,self.pin)
    def test_two_epochs_verified_still_hold(self):
        result=self.audit()
        self.assertEqual(len(result["epochs"]),2)
        self.assertTrue(result["all_historical_signatures_reverified"])
    def test_never_promotes_witness(self):
        self.assertEqual(self.audit()["active_successors"],[])
    def test_recovery_never_authorized(self):
        self.assertFalse(self.audit()["recovery_authorized"])
    def test_epoch_one_forged_predecessor_signature_rejected(self):
        self.history[0]["claims"][0]["predecessor_signature_b64"]="forged"
        with self.assertRaises(ValueError):self.audit()
    def test_epoch_two_forged_successor_signature_rejected(self):
        self.history[1]["claims"][0]["successor_signature_b64"]="forged"
        with self.assertRaises(ValueError):self.audit()
    def test_missing_epoch_rejected_against_external_pin(self):
        self.history.pop()
        with self.assertRaisesRegex(ValueError,"FIXED_FINALITY_WITNESS_EPOCH_HEAD_CONFLICT"):self.audit()
    def test_swapped_epoch_order_rejected(self):
        self.history.reverse()
        with self.assertRaisesRegex(ValueError,"FINALITY_WITNESS_EPOCH_ANCESTRY_CONFLICT"):self.audit()
    def test_replaced_parent_link_rejected(self):
        self.history[1]["prior_epoch_sha256"]="f"*64
        with self.assertRaisesRegex(ValueError,"FINALITY_WITNESS_EPOCH_ANCESTRY_CONFLICT"):self.audit()
    def test_old_external_pin_detects_mutation(self):
        self.history[1]=self.record(2,self.first["epoch_sha256"],[
          self.base.make(1,2,previous_succession_sha256=self.first["epoch_sha256"],epoch=2)])
        with self.assertRaisesRegex(ValueError,"FIXED_FINALITY_WITNESS_EPOCH_HEAD_CONFLICT"):self.audit()
    def test_consumed_challenge_cannot_reappear(self):
        repeated=self.first["claims"][0]["statement"]["challenge_sha256"]
        self.history[1]=self.record(2,self.first["epoch_sha256"],[
          self.base.make(1,1,previous_succession_sha256=self.first["epoch_sha256"],
                         challenge_sha256=repeated,epoch=2)])
        self.pin=self.history[1]["epoch_sha256"]
        with self.assertRaisesRegex(ValueError,"FINALITY_SUCCESSION_REPLAYED_CHALLENGE"):self.audit()
    def test_repeated_successor_identity_rejected(self):
        self.history[1]=self.record(2,self.first["epoch_sha256"],[
          self.base.make(1,0,previous_succession_sha256=self.first["epoch_sha256"],epoch=2)])
        self.pin=self.history[1]["epoch_sha256"]
        with self.assertRaisesRegex(ValueError,"REUSED_FINALITY_WITNESS_SUCCESSOR_ACROSS_EPOCHS"):self.audit()
    def test_successor_policy_repin_rejected(self):
        roots=copy.deepcopy(self.base.roots)
        roots["candidate-0"]="f"*64
        self.history[1]=self.record(2,self.first["epoch_sha256"],
                                     self.second["claims"],roots)
        self.pin=self.history[1]["epoch_sha256"]
        with self.assertRaisesRegex(ValueError,"FINALITY_WITNESS_SUCCESSOR_POLICY_REPIN"):self.audit()
    def test_competing_historical_successors_preserved(self):
        self.first=self.record(1,GENESIS,[self.base.make(0,0),self.base.make(0,1)])
        self.second=self.record(2,self.first["epoch_sha256"],[
          self.base.make(1,2,previous_succession_sha256=self.first["epoch_sha256"],epoch=2)])
        self.history=[self.first,self.second];self.pin=self.second["epoch_sha256"]
        result=self.audit()
        self.assertEqual(result["status"],"HOLD_CONTESTED_FINALITY_WITNESS_INHERITANCE")
        self.assertEqual(len(result["contested"][0]["branches"]["witness-0"]),2)
    def test_frozen_acquisition_ancestry_rejected(self):
        with self.assertRaises(ValueError):
            replay_epochs(self.base.base.history,"f"*64,
                          self.base.base.base.base.pin,self.history,self.pin)
    def test_epoch_two_stale_signature_parent_rejected(self):
        self.history[1]=self.record(2,self.first["epoch_sha256"],[
          self.base.make(1,1,previous_succession_sha256=GENESIS,epoch=2)])
        self.pin=self.history[1]["epoch_sha256"]
        with self.assertRaisesRegex(ValueError,"FINALITY_SUCCESSION_STALE_EPOCH_OR_PARENT"):self.audit()
    def test_independent_custody_not_established(self):
        self.assertFalse(self.audit()["independent_custody_verified"])
if __name__=="__main__":unittest.main()

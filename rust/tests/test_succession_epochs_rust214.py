#!/usr/bin/env python3
"""RUST-214 historical succession epoch replay and finality HOLD regressions."""
import copy
import unittest
from test_custody_succession_rust213 import SuccessionCases
from succession_epochs_rust214 import GENESIS,epoch_record,replay_epochs

class EpochCases(unittest.TestCase):
    @classmethod
    def setUpClass(cls):SuccessionCases.setUpClass()
    @classmethod
    def tearDownClass(cls):SuccessionCases.tearDownClass()
    def setUp(self):
        self.base=SuccessionCases("test_dual_signed_succession_remains_hold")
        self.base.setUp()
        self.first=self.record(1,GENESIS,[self.base.make(0,0)])
        self.second=self.record(2,self.first["epoch_sha256"],[
            self.base.make(1,1,previous_succession_sha256=self.first["epoch_sha256"],epoch=2)])
        self.epochs=[self.first,self.second]
        self.fixed=self.second["epoch_sha256"]
    def tearDown(self):self.base.tearDown()
    def record(self,n,parent,claims=None,old=None,new=None):
        return epoch_record(n,parent,copy.deepcopy(claims if claims is not None else [self.base.make()]),
           copy.deepcopy(self.base.oldpins if old is None else old),
           copy.deepcopy(self.base.newpins if new is None else new))
    def check(self):
        return replay_epochs(self.base.base.sessions,self.base.base.fixed,
           self.base.base.base.base.pin,self.epochs,self.fixed)
    def test_two_epochs_signatures_reverified_hold(self):
        r=self.check()
        self.assertEqual(len(r["epochs"]),2)
        self.assertTrue(r["historical_signatures_reverified"])
        self.assertFalse(r["succession_finality_verified"])
    def test_no_automatic_active_successors(self):
        self.assertEqual(self.check()["active_successors"],[])
    def test_ancient_epoch_tamper_fails(self):
        self.epochs[0]["claim_set"][0]["predecessor_signature_b64"]="forged"
        with self.assertRaises(ValueError):self.check()
    def test_later_epoch_successor_signature_tamper_fails(self):
        self.epochs[1]["claim_set"][0]["successor_signature_b64"]="forged"
        with self.assertRaises(ValueError):self.check()
    def test_changed_prior_epoch_link_rejected(self):
        self.epochs[1]["prior_epoch_sha256"]="f"*64
        with self.assertRaisesRegex(ValueError,"SUCCESSION_EPOCH_REWRITE"):self.check()
    def test_epoch_order_swap_rejected(self):
        self.epochs.reverse()
        with self.assertRaisesRegex(ValueError,"SUCCESSION_EPOCH_REWRITE"):self.check()
    def test_missing_epoch_cannot_match_fixed_pin(self):
        self.epochs.pop()
        with self.assertRaisesRegex(ValueError,"FIXED_SUCCESSION_EPOCH_HEAD_CONFLICT"):self.check()
    def test_old_fixed_head_rejects_new_epoch(self):
        self.fixed=self.first["epoch_sha256"]
        with self.assertRaisesRegex(ValueError,"FIXED_SUCCESSION_EPOCH_HEAD_CONFLICT"):self.check()
    def test_replay_challenge_across_epochs_rejected(self):
        old_challenge=self.first["claim_set"][0]["statement"]["challenge_sha256"]
        self.epochs[1]=self.record(2,self.first["epoch_sha256"],[
            self.base.make(1,1,previous_succession_sha256=self.first["epoch_sha256"],
                           epoch=2,challenge_sha256=old_challenge)])
        self.fixed=self.epochs[1]["epoch_sha256"]
        with self.assertRaisesRegex(ValueError,"REPLAYED_SUCCESSION_CHALLENGE"):self.check()
    def test_reused_successor_across_epochs_rejected(self):
        self.epochs[1]=self.record(2,self.first["epoch_sha256"],[
            self.base.make(1,0,previous_succession_sha256=self.first["epoch_sha256"],epoch=2)])
        self.fixed=self.epochs[1]["epoch_sha256"]
        with self.assertRaisesRegex(ValueError,"REUSED_SUCCESSOR_ACROSS_EPOCHS"):self.check()
    def test_historical_predecessor_key_repin_rejected(self):
        altered=copy.deepcopy(self.base.oldpins)
        altered["custodian-0"]="f"*64
        self.epochs[1]=self.record(2,self.first["epoch_sha256"],
                          self.second["claim_set"],old=altered)
        self.fixed=self.epochs[1]["epoch_sha256"]
        with self.assertRaisesRegex(ValueError,"HISTORICAL_PREDECESSOR_POLICY_REPIN"):self.check()
    def test_contested_first_epoch_kept_on_hold(self):
        self.first=self.record(1,GENESIS,[self.base.make(0,0),self.base.make(0,1)])
        self.second=self.record(2,self.first["epoch_sha256"],[
            self.base.make(1,2,previous_succession_sha256=self.first["epoch_sha256"],epoch=2)])
        self.epochs=[self.first,self.second];self.fixed=self.second["epoch_sha256"]
        r=self.check()
        self.assertEqual(r["status"],"HOLD_CONTESTED_MULTI_EPOCH_SUCCESSION")
        self.assertEqual(len(r["contested"]),1)
    def test_old_session_head_substitution_fails(self):
        with self.assertRaises(ValueError):
            replay_epochs(self.base.base.sessions,"f"*64,
                self.base.base.base.base.pin,self.epochs,self.fixed)
    def test_second_epoch_is_not_activation(self):
        self.assertFalse(self.check()["replacement_authorized"])
        self.assertFalse(self.check()["recovery_authorized"])
    def test_control_independence_not_proven(self):
        self.assertFalse(self.check()["independent_custody_verified"])
if __name__=="__main__":unittest.main()

#!/usr/bin/env python3
"""RUST-246 return-from-outage, original testimony, and fork regressions."""
import copy
import unittest
from historical_custodian_rejoin_rust246 import rejoin,qualify
from pinned_endpoint_identity_rust239 import canonical
from external_receipt_acquisition_rust238 import sha
from test_external_revocation_highwater_rust244 import HighwaterCases

class HistoricalRejoinCases(unittest.TestCase):
    def setUp(self):
        self.base=HighwaterCases("test_signed_historical_pins_still_hold")
        self.base.setUp()
        b=self.base
        self.rust245=dict(local_path=b.path,
                          available_signed_checkpoints=b.signed[:2],
                          witness_key_pins=b.roots,
                          frozen_historical_pins=b.pins,
                          unavailable_custodians=["outside-2"],
                          expected_generation=1,
                          expected_head_sha256=b.head,
                          prior_external_sha256=b.parent)
        self.parent="0"*64
        self.docs=[rejoin("outside-2",b.pins["outside-2"],b.head,1,
                          self.parent,"e"*64)]
        self.signed=[b.sign(2,self.docs[0])]
        self.rejoin_pins={"outside-2":sha(canonical(self.docs[0]))}
    def tearDown(self):self.base.tearDown()
    def check(self,consumed=()):
        return qualify(self.rust245,self.signed,self.rejoin_pins,
                       self.parent,consumed)
    def resign(self,doc,update_pin=True):
        self.signed=[self.base.sign(2,doc)]
        if update_pin:self.rejoin_pins["outside-2"]=sha(canonical(doc))
    def test_original_rejoin_matches_but_still_holds(self):
        x=self.check()
        self.assertEqual(x["status"],"HOLD_RUST246_INDEPENDENT_REJOIN_CUSTODY_UNPROVEN")
        self.assertEqual(x["original_missing_custodians"],["outside-2"])
    def test_no_rejoin_recovery_or_successor_permission(self):
        x=self.check()
        self.assertFalse(x["rejoin_authorized"])
        self.assertFalse(x["recovery_authorized"])
        self.assertFalse(x["successor_authorized"])
        self.assertEqual(x["active_successors"],[])
    def test_absent_rejoin_claim_holds(self):
        self.signed=[]
        self.assertEqual(self.check()["status"],"HOLD_RUST246_REJOIN_EVIDENCE_INCOMPLETE")
    def test_original_minority_receipt_substitution(self):
        d=copy.deepcopy(self.docs[0])
        d["original_checkpoint_sha256"]="f"*64
        self.resign(d)
        self.assertEqual(self.check()["status"],"HOLD_RUST246_ORIGINAL_TESTIMONY_REPLACED")
    def test_rejoin_fork_is_preserved(self):
        d=copy.deepcopy(self.docs[0])
        d["rejoined_head_sha256"]="f"*64
        self.resign(d)
        x=self.check()
        self.assertEqual(x["status"],"HOLD_RUST246_COMPETING_REJOIN_BRANCHES")
        self.assertEqual(x["rejoin_competing_histories"][0]["head_sha256"],"f"*64)
    def test_missing_outside_rejoin_pin(self):
        self.rejoin_pins.clear()
        self.assertEqual(self.check()["status"],"HOLD_RUST246_MISSING_OUTSIDE_REJOIN_PINS")
    def test_fixed_outside_pin_detects_rewrite(self):
        d=copy.deepcopy(self.docs[0]);d["challenge_sha256"]="a"*64
        self.resign(d,False)
        self.assertEqual(self.check()["status"],"HOLD_RUST246_COORDINATED_REPIN_DETECTED")
    def test_replaced_comparison_pin_never_proves_independence(self):
        d=copy.deepcopy(self.docs[0]);d["challenge_sha256"]="a"*64
        self.resign(d)
        self.assertEqual(self.check()["status"],"HOLD_RUST246_INDEPENDENT_REJOIN_CUSTODY_UNPROVEN")
    def test_challenge_replay_rejected(self):
        with self.assertRaisesRegex(ValueError,"RUST246_REPLAYED_CHALLENGE"):
            self.check(["e"*64])
    def test_forged_signature_rejected(self):
        self.signed[0]["signature_b64"]="forged"
        with self.assertRaises(ValueError):self.check()
    def test_wrong_original_external_history(self):
        self.rust245["frozen_historical_pins"]["outside-2"]="f"*64
        self.assertEqual(self.check()["status"],"HOLD_RUST246_ORIGINAL_TESTIMONY_REPLACED")
    def test_wrong_rejoin_parent(self):
        d=copy.deepcopy(self.docs[0]);d["prior_rejoin_sha256"]="f"*64
        self.resign(d)
        self.assertEqual(self.check()["status"],"HOLD_RUST246_REJOIN_ANCESTRY_CONFLICT")
    def test_rejoin_generation_reversal(self):
        d=copy.deepcopy(self.docs[0]);d["historical_generation"]=2
        self.resign(d)
        self.assertEqual(self.check()["status"],"HOLD_RUST246_REJOIN_ANCESTRY_CONFLICT")
    def test_original_survivor_tamper_holds(self):
        self.rust245["available_signed_checkpoints"][0]["signature_b64"]="forged"
        with self.assertRaises(ValueError):self.check()
    def test_one_survivor_cannot_admit_rejoin(self):
        self.rust245["available_signed_checkpoints"]=self.base.signed[:1]
        self.rust245["unavailable_custodians"]=["outside-1","outside-2"]
        self.assertEqual(self.check()["status"],"HOLD_RUST246_SURVIVING_HISTORY_UNQUALIFIED")
    def test_duplicate_returning_witness_rejected(self):
        self.signed.append(copy.deepcopy(self.signed[0]))
        with self.assertRaisesRegex(ValueError,"RUST246_DUPLICATE_OR_UNKNOWN_CUSTODIAN"):
            self.check()
    def test_returning_claim_cannot_be_survivor_voter(self):
        self.rust245["available_signed_checkpoints"]=self.base.signed
        self.rust245["unavailable_custodians"]=[]
        self.assertEqual(self.check()["status"],"HOLD_RUST246_REJOIN_EVIDENCE_INCOMPLETE")
if __name__=="__main__":unittest.main()

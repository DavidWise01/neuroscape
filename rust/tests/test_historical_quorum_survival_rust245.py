#!/usr/bin/env python3
"""RUST-245 survivability and historical branch reconstruction regressions."""
import copy
import unittest
from external_revocation_highwater_rust244 import checkpoint
from pinned_endpoint_identity_rust239 import canonical
from external_receipt_acquisition_rust238 import sha
from historical_quorum_survival_rust245 import qualify
from test_external_revocation_highwater_rust244 import HighwaterCases

class HistoricalSurvivalCases(unittest.TestCase):
    @classmethod
    def setUpClass(cls):pass
    def setUp(self):
        self.base=HighwaterCases("test_signed_historical_pins_still_hold")
        self.base.setUp()
        b=self.base
        self.args={"local_path":b.path,
                   "available_signed_checkpoints":b.signed,
                   "witness_key_pins":b.roots,
                   "frozen_historical_pins":b.pins,
                   "expected_generation":1,
                   "expected_head_sha256":b.head,
                   "prior_external_sha256":b.parent}
    def tearDown(self):self.base.tearDown()
    def check(self,**changes):
        opts=dict(self.args);opts.update(changes)
        return qualify(**opts)
    def test_three_witnesses_hold(self):
        self.assertEqual(self.check()["status"],
                         "HOLD_RUST245_INDEPENDENT_QUORUM_CUSTODY_UNPROVEN")
    def test_two_surviving_witnesses_hold(self):
        self.args["available_signed_checkpoints"]=self.base.signed[:2]
        r=self.check(unavailable_custodians=["outside-2"])
        self.assertEqual(r["status"],"HOLD_RUST245_INDEPENDENT_QUORUM_CUSTODY_UNPROVEN")
        self.assertEqual(r["missing_custodians"],["outside-2"])
    def test_one_survivor_is_not_quorum(self):
        self.args["available_signed_checkpoints"]=self.base.signed[:1]
        self.assertEqual(self.check(unavailable_custodians=["outside-1","outside-2"])["status"],
                         "HOLD_RUST245_INSUFFICIENT_SURVIVING_CUSTODIANS")
    def test_zero_survivors_is_not_quorum(self):
        self.args["available_signed_checkpoints"]=[]
        self.assertEqual(self.check(unavailable_custodians=list(self.base.roots))["status"],
                         "HOLD_RUST245_INSUFFICIENT_SURVIVING_CUSTODIANS")
    def test_missing_historical_pin_rejected(self):
        self.base.pins.pop("outside-2")
        self.assertEqual(self.check()["status"],
                         "HOLD_RUST245_INCOMPLETE_FROZEN_HISTORICAL_REGISTRY")
    def test_unaccounted_offline_identity_rejected(self):
        self.args["available_signed_checkpoints"]=self.base.signed[:2]
        self.assertEqual(self.check()["status"],"HOLD_RUST245_UNACCOUNTED_CUSTODIAN")
    def test_offline_witness_cannot_sign_while_offline(self):
        with self.assertRaisesRegex(ValueError,"RUST245_OFFLINE_CUSTODIAN_SUBSTITUTION"):
            self.check(unavailable_custodians=["outside-2"])
    def test_competing_signed_heads_preserved(self):
        b=self.base
        altered=checkpoint("outside-2",1,"f"*64,b.parent,b.docs[2]["challenge_sha256"])
        b.signed[2]=b.sign(2,altered);b.pins["outside-2"]=sha(canonical(altered))
        r=self.check()
        self.assertEqual(r["status"],"HOLD_RUST245_COMPETING_HISTORICAL_BRANCHES")
        self.assertEqual(len(r["competing_histories"]),2)
    def test_repin_against_original_outside_pin(self):
        b=self.base
        altered=checkpoint("outside-2",1,b.head,b.parent,"a"*64)
        b.signed[2]=b.sign(2,altered)
        self.assertEqual(self.check()["status"],"HOLD_RUST245_HISTORICAL_PIN_REPLACEMENT")
    def test_forged_signature_rejected(self):
        self.base.signed[0]["signature_b64"]="forged"
        with self.assertRaises(ValueError):self.check()
    def test_duplicate_witness_rejected(self):
        self.base.signed[1]=copy.deepcopy(self.base.signed[0])
        with self.assertRaisesRegex(ValueError,"RUST245_DUPLICATE_OR_UNKNOWN_CUSTODIAN"):
            self.check()
    def test_reused_challenge_rejected(self):
        with self.assertRaisesRegex(ValueError,"RUST245_REPLAYED_CHALLENGE"):
            self.check(consumed_challenges=[self.base.docs[0]["challenge_sha256"]])
    def test_local_rollback_quarantined(self):
        self.base.path.unlink()
        self.assertEqual(self.check()["status"],"HOLD_RUST245_LOCAL_HIGHWATER_CONFLICT")
    def test_local_corruption_quarantined(self):
        self.base.path.write_bytes(b"{broken")
        self.assertEqual(self.check()["status"],"HOLD_RUST245_LOCAL_HIGHWATER_CONFLICT")
    def test_changed_generation_rejected(self):
        b=self.base
        altered=checkpoint("outside-2",2,b.head,b.parent,b.docs[2]["challenge_sha256"])
        b.signed[2]=b.sign(2,altered);b.pins["outside-2"]=sha(canonical(altered))
        self.assertEqual(self.check()["status"],"HOLD_RUST245_ANCESTRY_OR_GENERATION_CONFLICT")
    def test_wrong_external_parent_rejected(self):
        b=self.base
        altered=checkpoint("outside-2",1,b.head,"f"*64,b.docs[2]["challenge_sha256"])
        b.signed[2]=b.sign(2,altered);b.pins["outside-2"]=sha(canonical(altered))
        self.assertEqual(self.check()["status"],"HOLD_RUST245_ANCESTRY_OR_GENERATION_CONFLICT")
    def test_no_activation_or_replacement(self):
        r=self.check()
        self.assertFalse(r["recovery_authorized"])
        self.assertFalse(r["successor_authorized"])
        self.assertFalse(r["replacement_authorized"])
        self.assertEqual(r["active_successors"],[])
if __name__=="__main__":unittest.main()

#!/usr/bin/env python3
"""RUST-212 original custodian failover, outage, substitution and rollback tests."""
import copy
import hashlib
import unittest
from reconcile_external_trace_rust175 import canonical
from test_checkpoint_retrieval_rust210 import RetrievalCases
from custody_sessions_rust211 import GENESIS,acquire_and_reconcile,session_receipt
from custody_failover_rust212 import qualify_failover

class FailoverCases(unittest.TestCase):
    @classmethod
    def setUpClass(cls):RetrievalCases.setUpClass()
    @classmethod
    def tearDownClass(cls):RetrievalCases.tearDownClass()
    def setUp(self):
        self.base=RetrievalCases("test_three_signed_retrieved_checkpoints_hold")
        self.base.setUp()
        fourth=self.base.base.sign(3)
        url="https://custodian-3.example.org/checkpoint.json"
        self.base.sources["custodian-3"]=url
        self.base.bodies[url]=canonical(fourth)
        self.base.pins["custodian-3"]=hashlib.sha256(self.base.bodies[url]).hexdigest()
        self.registry=self.base.sources.copy()
        self.heads=self.base.pins.copy()
        self.trusted=self.base.base.trusted.copy()
        self.sessions=[]
        for index in range(2):
            parent=self.sessions[-1]["session_sha256"] if self.sessions else GENESIS
            result=acquire_and_reconcile(self.base.base.base.path,
                "epoch-"+str(index+1),index+1,parent,
                self.base.sources,self.base.pins,self.trusted,
                self.base.base.pin,self.base.base.parent,self.base.fetch)
            self.assertIsNotNone(result["receipt"])
            self.sessions.append(result["receipt"])
        self.fixed=self.sessions[-1]["session_sha256"]
    def tearDown(self):self.base.tearDown()
    def evaluate(self,available=None,checkpoint=None,session_pin=None):
        return qualify_failover(self.base.base.base.path,self.sessions,
            self.fixed if session_pin is None else session_pin,
            ["custodian-0","custodian-1","custodian-2"] if available is None else available,
            self.base.base.pin if checkpoint is None else checkpoint,
            self.base.base.parent,self.base.fetch)
    def test_one_of_four_offline_three_original_signatures_hold(self):
        r=self.evaluate()
        self.assertEqual(r["status"],"HOLD_SURVIVING_CUSTODIAN_QUORUM_NOT_RECOVERY_FINALITY")
        self.assertEqual(r["unavailable"],["custodian-3"])
        self.assertTrue(r["archive_signature_replay_verified"])
    def test_two_original_custodians_not_enough(self):
        r=self.evaluate(["custodian-0","custodian-1"])
        self.assertEqual(r["status"],"HOLD_CUSTODIAN_QUORUM_LOST")
        self.assertFalse(r["recovery_authorized"])
    def test_zero_survivors_hold(self):
        self.assertEqual(self.evaluate([])["status"],"HOLD_CUSTODIAN_QUORUM_LOST")
    def test_any_three_of_original_four_qualify(self):
        r=self.evaluate(["custodian-1","custodian-2","custodian-3"])
        self.assertEqual(r["verified_claims"],3)
        self.assertFalse(r["recovery_authorized"])
    def test_unknown_replacement_rejected(self):
        with self.assertRaisesRegex(ValueError,"UNREGISTERED_FAILOVER_CUSTODIAN"):
            self.evaluate(["custodian-0","custodian-1","replacement"])
    def test_repeated_custodian_rejected(self):
        with self.assertRaisesRegex(ValueError,"DUPLICATE_FAILOVER_CUSTODIAN"):
            self.evaluate(["custodian-0","custodian-0","custodian-1"])
    def test_fixed_session_head_prevents_rewrite(self):
        with self.assertRaisesRegex(ValueError,"FIXED_CUSTODY_SESSION_HEAD_CONFLICT"):
            self.evaluate(session_pin="f"*64)
    def test_forged_checkpoint_pin_rejected(self):
        with self.assertRaisesRegex(ValueError,"FAILOVER_CHECKPOINT_REPIN"):
            self.evaluate(checkpoint="f"*64)
    def test_forged_survivor_signature_rejected(self):
        url=self.base.sources["custodian-0"]
        raw=copy.deepcopy(self.base.base.claims[0])
        raw["signature_b64"]="forged"
        self.base.bodies[url]=canonical(raw)
        with self.assertRaises(ValueError):self.evaluate()
    def test_replaced_body_rejected_against_historical_pin(self):
        url=self.base.sources["custodian-0"]
        self.base.bodies[url]+=b" "
        with self.assertRaisesRegex(ValueError,"FIXED_CHECKPOINT_BODY_PIN_CONFLICT"):
            self.evaluate()
    def test_replaced_endpoint_rejected_by_frozen_source(self):
        url=self.base.sources.pop("custodian-0")
        self.base.sources["custodian-0"]="https://replacement.example.org/new.json"
        self.base.bodies[self.base.sources["custodian-0"]]=self.base.bodies[url]
        # Frozen session records remain unchanged, so failover still fetches original.
        r=self.evaluate()
        self.assertEqual(r["verified_claims"],3)
        self.assertEqual(r["status"],"HOLD_SURVIVING_CUSTODIAN_QUORUM_NOT_RECOVERY_FINALITY")
    def test_replaced_historical_key_rejected(self):
        altered=copy.deepcopy(self.sessions[1]["key_pins"])
        altered["custodian-1"]="f"*64
        old=self.sessions[1]
        self.sessions[1]=session_receipt(old["session_id"],old["sequence"],old["previous_sha256"],
           old["checkpoint_sha256"],old["sources"],old["body_pins"],altered,
           old["observations"],old["transport_mode"])
        self.fixed=self.sessions[1]["session_sha256"]
        with self.assertRaisesRegex(ValueError,"CUSTODY_POLICY_REPIN_BETWEEN_SESSIONS"):
            self.evaluate()
    def test_deleted_issuer_evidence_fails_closed(self):
        self.base.base.base.path.unlink()
        with self.assertRaises(ValueError):self.evaluate()
    def test_old_session_duplicate_rejected(self):
        self.sessions[1]=copy.deepcopy(self.sessions[0])
        with self.assertRaises(ValueError):self.evaluate()
    def test_live_acquisition_not_claimed_for_fixture(self):
        self.assertFalse(self.evaluate()["live_https_retrieval"])
    def test_three_survivors_not_independent_authority(self):
        r=self.evaluate()
        self.assertFalse(r["replacement_authorized"])
        self.assertFalse(r["independent_custody_verified"])
        self.assertFalse(r["recovery_authorized"])
if __name__=="__main__":unittest.main()

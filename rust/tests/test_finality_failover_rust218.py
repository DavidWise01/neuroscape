#!/usr/bin/env python3
"""RUST-218 pinned-original finality witness outage, substitution and fork tests."""
import copy
import hashlib
import unittest
from reconcile_external_trace_rust175 import canonical
from test_finality_acquisition_rust216 import FinalityAcquisitionCases
from finality_sessions_rust217 import GENESIS,acquire_session,acquisition_receipt
from finality_failover_rust218 import qualify_survivors

class FinalityFailoverCases(unittest.TestCase):
    @classmethod
    def setUpClass(cls):FinalityAcquisitionCases.setUpClass()
    @classmethod
    def tearDownClass(cls):FinalityAcquisitionCases.tearDownClass()
    def setUp(self):
        self.base=FinalityAcquisitionCases("test_three_signed_acquired_finalities_hold")
        self.base.setUp()
        fourth=self.base.base.sign(3)
        url="https://witness-3.example.org/finality.json"
        self.base.sources["witness-3"]=url
        self.base.payload[url]=canonical(fourth)
        self.base.pins["witness-3"]=hashlib.sha256(self.base.payload[url]).hexdigest()
        self.history=[]
        for n in (1,2):
            parent=self.history[-1]["session_sha256"] if self.history else GENESIS
            self.history.append(self.take(f"epoch-{n}",n,parent))
        self.fixed=self.history[-1]["session_sha256"]
    def tearDown(self):self.base.tearDown()
    def take(self,name,sequence,parent):
        a=self.base;b=a.base
        result=acquire_session(b.base.base.base.sessions,b.base.base.base.fixed,
            b.base.base.base.base.base.pin,b.base.epochs,b.base.fixed,
            a.sources,a.pins,b.roots,b.pin,b.parent,name,sequence,parent,a.fetch)
        self.assertTrue(result["historical_signatures_reverified"])
        return result["receipt"]
    def check(self,available=None,pin=None,checkpoint=None):
        a=self.base;b=a.base
        return qualify_survivors(b.base.base.base.sessions,b.base.base.base.fixed,
            b.base.base.base.base.base.pin if checkpoint is None else checkpoint,
            b.base.epochs,b.base.fixed,self.history,self.fixed if pin is None else pin,
            b.pin,b.parent,
            ["witness-0","witness-1","witness-2"] if available is None else available,
            a.fetch)
    def test_original_three_survive_one_outage(self):
        result=self.check()
        self.assertEqual(result["status"],"HOLD_SURVIVING_ORIGINAL_WITNESSES_NO_RECOVERY_FINALITY")
        self.assertEqual(result["unavailable"],["witness-3"])
        self.assertEqual(result["verified_witnesses"],3)
    def test_different_three_original_survive(self):
        r=self.check(["witness-1","witness-2","witness-3"])
        self.assertEqual(r["verified_witnesses"],3)
        self.assertFalse(r["recovery_authorized"])
    def test_only_two_survive_quorum_loss(self):
        r=self.check(["witness-0","witness-1"])
        self.assertEqual(r["status"],"HOLD_FINALITY_WITNESS_QUORUM_LOST")
    def test_zero_survivors_quorum_loss(self):
        self.assertEqual(self.check([])["status"],"HOLD_FINALITY_WITNESS_QUORUM_LOST")
    def test_unknown_replacement_witness_rejected(self):
        with self.assertRaisesRegex(ValueError,"UNREGISTERED_FINALITY_REPLACEMENT_WITNESS"):
            self.check(["witness-0","witness-1","replacement"])
    def test_duplicate_surviving_witness_rejected(self):
        with self.assertRaisesRegex(ValueError,"DUPLICATE_FINALITY_FAILOVER_WITNESS"):
            self.check(["witness-0","witness-0","witness-1"])
    def test_frozen_history_head_rejected_when_stale(self):
        with self.assertRaisesRegex(ValueError,"FROZEN_FINALITY_SESSION_HEAD_CONFLICT"):
            self.check(pin="f"*64)
    def test_frozen_checkpoint_rejected(self):
        with self.assertRaisesRegex(ValueError,"FINALITY_FAILOVER_FROZEN_ANCESTRY_CONFLICT"):
            self.check(checkpoint="f"*64)
    def test_forged_witness_signature_rejected(self):
        url=self.base.sources["witness-0"]
        claim=copy.deepcopy(self.base.base.claims[0])
        claim["signature_b64"]="forged"
        self.base.payload[url]=canonical(claim)
        self.base.pins["witness-0"]=hashlib.sha256(self.base.payload[url]).hexdigest()
        with self.assertRaisesRegex(ValueError,"FIXED_FINALITY_RESPONSE_BODY_CONFLICT"):self.check()
    def test_altered_body_rejected_against_fixed_pin(self):
        url=self.base.sources["witness-0"]
        self.base.payload[url]+=b" "
        with self.assertRaisesRegex(ValueError,"FIXED_FINALITY_RESPONSE_BODY_CONFLICT"):self.check()
    def test_mutable_live_source_replacement_does_not_change_frozen_registry(self):
        old=self.base.sources["witness-0"]
        self.base.sources["witness-0"]="https://replacement.example.org/finality.json"
        result=self.check()
        self.assertEqual(result["verified_witnesses"],3)
        self.assertEqual(self.history[0]["sources"]["witness-0"],old)
    def test_modified_historical_key_policy_rejected(self):
        previous=self.history[1]
        keys=copy.deepcopy(previous["witness_key_pins"])
        keys["witness-0"]="f"*64
        self.history[1]=acquisition_receipt(previous["session_id"],previous["sequence"],
            previous["previous_sha256"],previous["finality_pin"],previous["epoch_head"],
            previous["custody_session_head"],previous["checkpoint_pin"],
            previous["sources"],previous["body_pins"],keys,previous["observations"],
            previous["retrieval_mode"],previous["finality_branches"])
        self.fixed=self.history[1]["session_sha256"]
        with self.assertRaisesRegex(ValueError,"COORDINATED_FINALITY_POLICY_REPIN"):self.check()
    def test_signed_surviving_minority_fork_preserved(self):
        a=self.base;b=a.base
        fork=copy.deepcopy(b.doc);fork["epoch_history_sha256"]="e"*64
        url=a.sources["witness-2"]
        a.payload[url]=canonical(b.sign(2,fork))
        # Old pinned response is retained, so changed signed fork must be rejected.
        with self.assertRaisesRegex(ValueError,"FIXED_FINALITY_RESPONSE_BODY_CONFLICT"):self.check()
    def test_missing_old_history_rejected(self):
        self.history.pop(0)
        with self.assertRaises(ValueError):self.check()
    def test_historical_epoch_signature_mutation_rejected(self):
        self.base.base.epochs[0]["claim_set"][0]["successor_signature_b64"]="forged"
        with self.assertRaises(ValueError):self.check()
    def test_fixture_is_not_live_independent_custody(self):
        r=self.check()
        self.assertFalse(r["live_https_retrieval"])
        self.assertFalse(r["independent_custody_verified"])
    def test_survival_does_not_authorize_recovery(self):
        r=self.check()
        self.assertEqual(r["active_successors"],[])
        self.assertFalse(r["replacement_authorized"])
        self.assertFalse(r["recovery_authorized"])
if __name__=="__main__":unittest.main()

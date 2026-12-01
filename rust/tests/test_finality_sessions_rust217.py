#!/usr/bin/env python3
"""RUST-217 repeated finality acquisition and coordinated witness replacement tests."""
import copy
import hashlib
import unittest
from reconcile_external_trace_rust175 import canonical
from test_finality_acquisition_rust216 import FinalityAcquisitionCases
from finality_sessions_rust217 import GENESIS,acquisition_receipt,audit_history,acquire_session

class FinalitySessionCases(unittest.TestCase):
    @classmethod
    def setUpClass(cls):FinalityAcquisitionCases.setUpClass()
    @classmethod
    def tearDownClass(cls):FinalityAcquisitionCases.tearDownClass()
    def setUp(self):
        self.base=FinalityAcquisitionCases("test_three_signed_acquired_finalities_hold")
        self.base.setUp()
        first=self.take("first",1,GENESIS)
        second=self.take("second",2,first["session_sha256"])
        self.history=[first,second]
        self.fixed=second["session_sha256"]
    def tearDown(self):self.base.tearDown()
    def take(self,id,seq,parent):
        f=self.base;b=f.base
        r=acquire_session(b.base.base.base.sessions,b.base.base.base.fixed,
             b.base.base.base.base.base.pin,b.base.epochs,b.base.fixed,
             f.sources,f.pins,b.roots,b.pin,b.parent,id,seq,parent,f.fetch)
        self.assertTrue(r["historical_signatures_reverified"])
        return r["receipt"]
    def audit(self):
        return audit_history(self.history,self.fixed)
    def replace(self,index,**changes):
        old=self.history[index]
        fields={k:copy.deepcopy(old[k]) for k in (
            "session_id","sequence","previous_sha256","finality_pin",
            "epoch_head","custody_session_head","checkpoint_pin",
            "sources","body_pins","witness_key_pins","observations",
            "retrieval_mode","finality_branches")}
        fields.update(changes)
        self.history[index]=acquisition_receipt(**fields)
        self.fixed=self.history[index]["session_sha256"]
    def test_two_sessions_verify_fixed_head(self):
        r=self.audit()
        self.assertEqual(r["session_count"],2)
        self.assertFalse(r["recovery_authorized"])
    def test_retrieval_mode_not_live(self):
        self.assertEqual(self.history[0]["retrieval_mode"],"injected-fixture")
        self.assertFalse(self.audit()["independent_external_custody_verified"])
    def test_duplicate_session_id_rejected(self):
        self.replace(1,session_id="first")
        with self.assertRaisesRegex(ValueError,"DUPLICATE_FINALITY_SESSION_ID"):self.audit()
    def test_broken_ancestry_rejected(self):
        self.replace(1,previous_sha256="f"*64)
        with self.assertRaisesRegex(ValueError,"BROKEN_FINALITY_SESSION_ANCESTRY"):self.audit()
    def test_body_digest_tampering_rejected(self):
        self.history[1]["observations"][0]["retrieved_bytes"]=0
        with self.assertRaisesRegex(ValueError,"FINALITY_SESSION_RECORD_TAMPER"):self.audit()
    def test_external_old_session_pin_defeats_history_replacement(self):
        original=self.fixed
        self.replace(1,session_id="new-second")
        self.fixed=original
        with self.assertRaisesRegex(ValueError,"FROZEN_FINALITY_SESSION_HEAD_CONFLICT"):self.audit()
    def test_witness_key_repin_rejected(self):
        keys=copy.deepcopy(self.history[1]["witness_key_pins"])
        keys["witness-0"]="f"*64
        self.replace(1,witness_key_pins=keys)
        with self.assertRaisesRegex(ValueError,"COORDINATED_FINALITY_POLICY_REPIN"):self.audit()
    def test_endpoint_replacement_rejected(self):
        sources=copy.deepcopy(self.history[1]["sources"])
        sources["witness-0"]="https://replacement.example.org/finality.json"
        self.replace(1,sources=sources)
        with self.assertRaisesRegex(ValueError,"FINALITY_RETRIEVAL_POLICY_CONFLICT"):self.audit()
    def test_body_pin_replacement_rejected(self):
        pins=copy.deepcopy(self.history[1]["body_pins"])
        pins["witness-0"]="e"*64
        self.replace(1,body_pins=pins)
        with self.assertRaisesRegex(ValueError,"FINALITY_RETRIEVAL_POLICY_CONFLICT"):self.audit()
    def test_checkpoint_repin_rejected(self):
        self.replace(1,checkpoint_pin="e"*64)
        with self.assertRaisesRegex(ValueError,"COORDINATED_FINALITY_POLICY_REPIN"):self.audit()
    def test_epoch_head_repin_rejected(self):
        self.replace(1,epoch_head="e"*64)
        with self.assertRaisesRegex(ValueError,"COORDINATED_FINALITY_POLICY_REPIN"):self.audit()
    def test_missing_observation_rejected(self):
        obs=copy.deepcopy(self.history[1]["observations"][:-1])
        self.replace(1,observations=obs)
        with self.assertRaisesRegex(ValueError,"INCOMPLETE_FINALITY_SESSION_OBSERVATIONS"):self.audit()
    def test_duplicate_observation_rejected(self):
        obs=copy.deepcopy(self.history[1]["observations"])
        obs[1]=copy.deepcopy(obs[0])
        self.replace(1,observations=obs)
        with self.assertRaisesRegex(ValueError,"DUPLICATE_OR_UNKNOWN_FINALITY_OBSERVATION"):self.audit()
    def test_concurrent_signed_fork_kept_as_branches(self):
        f=self.base;b=f.base
        altered=copy.deepcopy(b.doc);altered["epoch_history_sha256"]="f"*64
        url=f.sources["witness-2"]
        f.payload[url]=canonical(b.sign(2,altered))
        f.pins["witness-2"]=hashlib.sha256(f.payload[url]).hexdigest()
        result=acquire_session(b.base.base.base.sessions,b.base.base.base.fixed,
             b.base.base.base.base.base.pin,b.base.epochs,b.base.fixed,
             f.sources,f.pins,b.roots,b.pin,b.parent,"fork",3,self.fixed,f.fetch)
        self.assertEqual(result["status"],"HOLD_COMPETING_SIGNED_FINALITY_BRANCHES")
        self.assertEqual(len(result["receipt"]["finality_branches"]),2)
        self.assertFalse(result["recovery_authorized"])
    def test_missing_history_rejected(self):
        with self.assertRaisesRegex(ValueError,"INSUFFICIENT_FINALITY_SESSION_HISTORY"):
            audit_history(self.history[:1],self.fixed)
    def test_replaced_historical_signature_blocks_new_session(self):
        self.base.base.base.epochs[0]["claim_set"][0]["successor_signature_b64"]="forged"
        with self.assertRaises(ValueError):self.take("third",3,self.fixed)
    def test_no_witness_promotion_or_recovery(self):
        result=self.audit()
        self.assertEqual(result["active_successors"],[])
        self.assertFalse(result["replacement_authorized"])
        self.assertFalse(result["recovery_authorized"])
if __name__=="__main__":unittest.main()

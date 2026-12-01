#!/usr/bin/env python3
"""RUST-223 two-session inheritance evidence, witness repinning and HOLD tests."""
import copy
import hashlib
import unittest
from reconcile_external_trace_rust175 import canonical
from test_inheritance_acquisition_rust222 import InheritanceAcquisitionCases
from inheritance_sessions_rust223 import GENESIS,receipt,audit_sessions,acquire_session

class InheritanceSessionCases(unittest.TestCase):
    @classmethod
    def setUpClass(cls):InheritanceAcquisitionCases.setUpClass()
    @classmethod
    def tearDownClass(cls):InheritanceAcquisitionCases.tearDownClass()
    def setUp(self):
        self.base=InheritanceAcquisitionCases("test_three_retrieved_signatures_stay_hold")
        self.base.setUp()
        first=self.take("first",1,GENESIS)
        second=self.take("second",2,first["session_sha256"])
        self.history=[first,second];self.fixed=second["session_sha256"]
    def tearDown(self):self.base.tearDown()
    def take(self,name,sequence,parent):
        a=self.base;b=a.base;h=b.base
        result=acquire_session(h.base.base.history,h.base.base.fixed,
              h.base.base.base.base.pin,h.history,h.pin,a.sources,a.pins,
              b.roots,b.external_pin,b.prior,name,sequence,parent,a.fetch)
        self.assertTrue(result["historical_signatures_reverified"])
        return result["receipt"]
    def check(self):return audit_sessions(self.history,self.fixed)
    def replace(self,i,**changes):
        original=self.history[i]
        fields={k:copy.deepcopy(original[k]) for k in (
            "session_id","sequence","previous_sha256","sources","body_pins",
            "key_pins","statement_pin","prior_anchor_pin","epoch_head",
            "finality_pin","witness_session_head","observations",
            "signed_branches","retrieval_mode")}
        fields.update(changes)
        self.history[i]=receipt(**fields)
        self.fixed=self.history[i]["session_sha256"]
    def test_two_signed_acquisitions_hold(self):
        r=self.check()
        self.assertEqual(r["session_count"],2)
        self.assertFalse(r["recovery_authorized"])
    def test_injected_not_independent(self):
        self.assertEqual(self.history[0]["retrieval_mode"],"injected-fixture")
        self.assertFalse(self.check()["independent_custody_verified"])
    def test_exact_body_pins_retained(self):
        for obs in self.history[0]["observations"]:
            self.assertEqual(obs["retrieved_body_sha256"],self.history[0]["body_pins"][obs["witness_id"]])
    def test_duplicate_session_id_rejected(self):
        self.replace(1,session_id="first")
        with self.assertRaisesRegex(ValueError,"DUPLICATE_INHERITANCE_SESSION_ID"):self.check()
    def test_backward_parent_rejected(self):
        self.replace(1,previous_sha256=GENESIS)
        with self.assertRaisesRegex(ValueError,"BROKEN_INHERITANCE_SESSION_ANCESTRY"):self.check()
    def test_duplicate_sequence_rejected(self):
        self.replace(1,sequence=1)
        with self.assertRaisesRegex(ValueError,"BROKEN_INHERITANCE_SESSION_ANCESTRY"):self.check()
    def test_exact_receipt_tamper_detected(self):
        self.history[1]["observations"][0]["retrieved_bytes"]=0
        with self.assertRaisesRegex(ValueError,"INHERITANCE_SESSION_RECEIPT_TAMPER"):self.check()
    def test_outside_pin_prevents_replacement(self):
        old=self.fixed
        self.replace(1,session_id="rewritten")
        self.fixed=old
        with self.assertRaisesRegex(ValueError,"OUTSIDE_INHERITANCE_SESSION_HEAD_CONFLICT"):self.check()
    def test_endpoint_replacement_detected(self):
        sources=copy.deepcopy(self.history[1]["sources"])
        sources["external-0"]="https://replacement.example.org/inheritance.json"
        self.replace(1,sources=sources)
        with self.assertRaisesRegex(ValueError,"INHERITANCE_OBSERVATION_POLICY_CONFLICT"):self.check()
    def test_body_pin_replacement_detected(self):
        pins=copy.deepcopy(self.history[1]["body_pins"])
        pins["external-0"]="f"*64
        self.replace(1,body_pins=pins)
        with self.assertRaisesRegex(ValueError,"INHERITANCE_OBSERVATION_POLICY_CONFLICT"):self.check()
    def test_key_repin_detected(self):
        keys=copy.deepcopy(self.history[1]["key_pins"])
        keys["external-0"]="e"*64
        self.replace(1,key_pins=keys)
        with self.assertRaisesRegex(ValueError,"COORDINATED_INHERITANCE_POLICY_REPIN"):self.check()
    def test_finality_pin_replacement_detected(self):
        self.replace(1,finality_pin="e"*64)
        with self.assertRaisesRegex(ValueError,"COORDINATED_INHERITANCE_POLICY_REPIN"):self.check()
    def test_epoch_head_replacement_detected(self):
        self.replace(1,epoch_head="f"*64)
        with self.assertRaisesRegex(ValueError,"COORDINATED_INHERITANCE_POLICY_REPIN"):self.check()
    def test_missing_observation_detected(self):
        observations=copy.deepcopy(self.history[1]["observations"][:-1])
        with self.assertRaisesRegex(ValueError,"INCOMPLETE_INHERITANCE_ACQUISITION"):
            self.replace(1,observations=observations)
    def test_duplicate_witness_observation_detected(self):
        obs=copy.deepcopy(self.history[1]["observations"])
        obs[1]=copy.deepcopy(obs[0])
        self.replace(1,observations=obs)
        with self.assertRaisesRegex(ValueError,"DUPLICATE_OR_UNKNOWN_INHERITANCE_WITNESS"):self.check()
    def test_signed_minority_fork_preserved(self):
        a=self.base;b=a.base
        doc=copy.deepcopy(b.doc);doc["history_sha256"]="f"*64
        url=a.sources["external-2"]
        a.bodies[url]=canonical(b.sign(2,doc))
        a.pins["external-2"]=hashlib.sha256(a.bodies[url]).hexdigest()
        r=self.take("fork",3,self.fixed)
        self.assertEqual(len(r["signed_branches"]),2)
        self.assertEqual(r["retrieval_mode"],"injected-fixture")
    def test_historical_issuer_signature_rechecked(self):
        self.base.base.base.history[0]["claims"][0]["successor_signature_b64"]="forged"
        with self.assertRaises(ValueError):self.take("third",3,self.fixed)
    def test_two_sessions_cannot_grant_recovery(self):
        r=self.check()
        self.assertEqual(r["active_successors"],[])
        self.assertFalse(r["replacement_authorized"])
        self.assertFalse(r["recovery_authorized"])
if __name__=="__main__":unittest.main()

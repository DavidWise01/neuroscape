#!/usr/bin/env python3
"""RUST-175 synthetic witness conflict tests; no external custody claims."""
import copy
import hashlib
import unittest
from cabinet_progress_rust172 import ProgressMonitor
from reconcile_external_trace_rust175 import candidate, canonical, reconcile

def fixture():
    m=ProgressMonitor(stall_seconds=900)
    for n in range(85):
        m.observe(float(n),{"turn":f"TURN {n+1} / PLAYER","rhythm":"phase-0",
                             "active":"p","event":str(n),"result":"","terminal":False})
    trace=m.summary(85)
    return {"progress_monitor":trace, "source_commit":"a"*40,
            "arcade_source_sha256":"b"*64,
            "pre_restart_trace_chain_sha256":trace["trace_chain_sha256"]}

class WitnessCases(unittest.TestCase):
    def test_matching_candidate_no_external_pin_is_hold(self):
        receipt=fixture();w=candidate(receipt)
        x=reconcile(receipt,w)
        self.assertEqual(x["status"],"HOLD_NO_OUTSIDE_PIN")
        self.assertFalse(x["independent_custody_verified"])
    def test_valid_prior_pin_is_match_not_independent_custody(self):
        receipt=fixture();w=candidate(receipt)
        pin=hashlib.sha256(canonical(w)).hexdigest()
        x=reconcile(receipt,w,pin)
        self.assertEqual(x["status"],"PIN_MATCH_CUSTODY_INDEPENDENCE_UNVERIFIED")
        self.assertFalse(x["independent_custody_verified"])
    def test_replaced_witness_rejected(self):
        receipt=fixture();w=candidate(receipt)
        pin=hashlib.sha256(canonical(w)).hexdigest()
        w["sample_count_total"]+=1
        with self.assertRaises(ValueError):reconcile(receipt,w,pin)
    def test_conflicting_trace_digest_rejected(self):
        receipt=fixture();w=candidate(receipt)
        w["trace_chain_sha256"]="f"*64
        with self.assertRaises(ValueError):reconcile(receipt,w)
    def test_conflicting_source_rejected(self):
        receipt=fixture();w=candidate(receipt)
        w["source_commit"]="c"*40
        with self.assertRaises(ValueError):reconcile(receipt,w)
    def test_conflicting_prefix_rejected(self):
        receipt=fixture();w=candidate(receipt)
        w["retained_prefix_sha256"]="d"*64
        with self.assertRaises(ValueError):reconcile(receipt,w)
    def test_witness_schema_addition_rejected(self):
        receipt=fixture();w=candidate(receipt)
        w["independent_custody_verified"]=True
        with self.assertRaises(ValueError):reconcile(receipt,w)
    def test_bad_pin_rejected(self):
        receipt=fixture();w=candidate(receipt)
        with self.assertRaises(ValueError):reconcile(receipt,w,"bad")
    def test_wrong_valid_pin_rejected(self):
        receipt=fixture();w=candidate(receipt)
        with self.assertRaises(ValueError):reconcile(receipt,w,"0"*64)
    def test_modified_sample_rejected(self):
        receipt=fixture();w=candidate(receipt)
        receipt["progress_monitor"]["samples"][4]["turn"]="TAMPER"
        with self.assertRaises(ValueError):reconcile(receipt,w)
    def test_rewritten_restart_digest_rejected(self):
        receipt=fixture();receipt["pre_restart_trace_chain_sha256"]="0"*64
        with self.assertRaises(ValueError):candidate(receipt)
    def test_missing_source_identity_rejected(self):
        receipt=fixture();receipt["source_commit"]=""
        with self.assertRaises(ValueError):candidate(receipt)

if __name__=="__main__":
    unittest.main()

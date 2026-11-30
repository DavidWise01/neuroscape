#!/usr/bin/env python3
"""RUST-176: deterministic provenance and adversarial cross-run qualification."""
import unittest
from reconcile_provenance_rust176 import make_checkpoint,reconcile_prior,digest

def pair():
    old=make_checkpoint("100","observer-A","a"*40,"b"*64)
    new=make_checkpoint("101","observer-B","c"*40,"d"*64,digest(old))
    return old,new
class ProvenanceCases(unittest.TestCase):
    def reject(self,change):
        old,new=pair();change(old,new)
        with self.assertRaises(ValueError):reconcile_prior(old,new)
    def test_no_pin_holds(self):
        old,new=pair();v=reconcile_prior(old,new)
        self.assertEqual(v["status"],"HOLD_NO_PREEXISTING_PIN")
        self.assertFalse(v["independent_custody_verified"])
    def test_prior_pin_match_is_not_external_proof(self):
        old,new=pair();v=reconcile_prior(old,new,digest(old))
        self.assertEqual(v["status"],"PRIOR_PIN_MATCH_PROVENANCE_UNVERIFIED")
        self.assertFalse(v["independent_custody_verified"])
    def test_same_controller_rejected(self):
        self.reject(lambda old,new:new.update(controller_id=old["controller_id"]))
    def test_duplicate_run_rejected(self):
        self.reject(lambda old,new:new.update(run_id=old["run_id"]))
    def test_backward_run_rejected(self):
        self.reject(lambda old,new:new.update(run_id="99"))
    def test_parent_replacement_rejected(self):
        self.reject(lambda old,new:new.update(parent_sha256="0"*64))
    def test_changed_prior_rejected(self):
        self.reject(lambda old,new:old.update(trace_sha256="1"*64))
    def test_invalid_current_commit_rejected(self):
        self.reject(lambda old,new:new.update(source_commit="xyz"))
    def test_schema_extension_rejected(self):
        self.reject(lambda old,new:new.update(verified=True))
    def test_missing_parent_rejected(self):
        self.reject(lambda old,new:new.update(parent_sha256=None))
    def test_bad_prior_pin_rejected(self):
        old,new=pair()
        with self.assertRaises(ValueError):reconcile_prior(old,new,"0"*64)
    def test_invalid_prior_pin_rejected(self):
        old,new=pair()
        with self.assertRaises(ValueError):reconcile_prior(old,new,"invalid")
    def test_synthetic_prior_cannot_self_parent(self):
        old,new=pair();old["parent_sha256"]=digest(old)
        with self.assertRaises(ValueError):reconcile_prior(old,new)
if __name__=="__main__":
    unittest.main()

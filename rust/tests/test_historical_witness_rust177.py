#!/usr/bin/env python3
"""RUST-177 historical witness lineage and fork finality negative fixtures."""
import copy
import unittest
from historical_witness_rust177 import validate_history
from reconcile_provenance_rust176 import make_checkpoint,digest

def fixtures():
    a=make_checkpoint("101","observer-A","a"*40,"1"*64)
    b=make_checkpoint("102","observer-B","b"*40,"2"*64,digest(a))
    c=make_checkpoint("103","observer-C","c"*40,"3"*64,digest(b))
    return [a,b,c],{"101":digest(a),"102":digest(b)}
class HistoryCases(unittest.TestCase):
    def reject(self,mutate):
        hist,pins=fixtures()
        mutate(hist,pins)
        with self.assertRaises(ValueError):validate_history(hist,pins)
    def test_contiguous_history_is_hold(self):
        hist,pins=fixtures();out=validate_history(hist,pins)
        self.assertEqual(out["history_length"],3)
        self.assertEqual(out["checked_pins"],2)
        self.assertEqual(out["status"],"HOLD_PROVENANCE_AND_FINALITY_UNVERIFIED")
        self.assertFalse(out["independent_custody_verified"])
    def test_no_pins_is_not_finality(self):
        hist,_=fixtures();out=validate_history(hist,{})
        self.assertEqual(out["checked_pins"],0)
        self.assertFalse(out["independent_custody_verified"])
    def test_replaced_prior_checkpoint(self):
        self.reject(lambda h,p:h[0].update(trace_sha256="f"*64))
    def test_replaced_middle_checkpoint(self):
        self.reject(lambda h,p:h[1].update(trace_sha256="f"*64))
    def test_forked_child(self):
        self.reject(lambda h,p:h[2].update(parent_sha256="0"*64))
    def test_duplicate_run(self):
        self.reject(lambda h,p:h[2].update(run_id="102"))
    def test_backward_run(self):
        self.reject(lambda h,p:h[2].update(run_id="100"))
    def test_missing_pinned_ancestor(self):
        self.reject(lambda h,p:h.pop(0))
    def test_conflicting_pin(self):
        self.reject(lambda h,p:p.update({"102":"f"*64}))
    def test_invalid_pin(self):
        self.reject(lambda h,p:p.update({"102":"wrong"}))
    def test_reordered_history(self):
        self.reject(lambda h,p:h.reverse())
    def test_history_schema_injection(self):
        self.reject(lambda h,p:h[0].update(is_trusted=True))
    def test_empty_history(self):
        with self.assertRaises(ValueError):validate_history([],{})
    def test_unprovided_pins(self):
        hist,_=fixtures()
        with self.assertRaises(ValueError):validate_history(hist,None)
    def test_partial_prefix_is_not_complete(self):
        hist,pins=fixtures();out=validate_history(hist[1:],{"102":pins["102"]})
        self.assertFalse(out["prior_prefix_complete"])
    def test_prior_run_identity_cannot_silently_change(self):
        self.reject(lambda h,p:h[0].update(run_id="99"))
if __name__=="__main__":
    unittest.main()

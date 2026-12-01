#!/usr/bin/env python3
"""RUST-222 signed inheritance HTTPS acquisition and coordinated repinning tests."""
import copy
import hashlib
import unittest
from reconcile_external_trace_rust175 import canonical
from test_finality_inheritance_rust221 import InheritanceFinalityCases
from finality_acquisition_rust216 import acquire_finality
from inheritance_acquisition_rust222 import reconcile_external_inheritance

class InheritanceAcquisitionCases(unittest.TestCase):
    @classmethod
    def setUpClass(cls):InheritanceFinalityCases.setUpClass()
    @classmethod
    def tearDownClass(cls):InheritanceFinalityCases.tearDownClass()
    def setUp(self):
        self.base=InheritanceFinalityCases("test_three_signed_checkpoints_hold")
        self.base.setUp()
        self.sources={f"external-{i}":f"https://external-{i}.example.org/inheritance.json"
                      for i in range(3)}
        self.bodies={self.sources[f"external-{i}"]:canonical(self.base.claims[i])
                     for i in range(3)}
        self.pins={wid:hashlib.sha256(self.bodies[url]).hexdigest()
                   for wid,url in self.sources.items()}
    def tearDown(self):self.base.tearDown()
    def fetch(self,url):
        return {"body":self.bodies[url],"url":url,
                "status":200,"content_type":"application/json"}
    def check(self,consumed=()):
        b=self.base;h=b.base
        return reconcile_external_inheritance(h.base.base.history,h.base.base.fixed,
               h.base.base.base.base.pin,h.history,h.pin,
               self.sources,self.pins,b.roots,b.external_pin,b.prior,
               self.fetch,consumed_challenges=consumed)
    def test_three_retrieved_signatures_stay_hold(self):
        r=self.check()
        self.assertEqual(r["status"],"HOLD_INHERITANCE_INDEPENDENT_CUSTODY_UNVERIFIED")
        self.assertEqual(len(r["acquisition_receipts"]),3)
    def test_injected_fixture_not_live_custody(self):
        r=self.check()
        self.assertFalse(r["live_https_retrieval"])
        self.assertFalse(r["independent_custody_verified"])
    def test_receipts_preserve_exact_body_sha256(self):
        for receipt in self.check()["acquisition_receipts"]:
            self.assertEqual(receipt["retrieved_body_sha256"],self.pins[receipt["witness_id"]])
    def test_body_change_rejected_against_fixed_pin(self):
        u=self.sources["external-0"];self.bodies[u]+=b" "
        with self.assertRaisesRegex(ValueError,"FIXED_FINALITY_RESPONSE_BODY_CONFLICT"):self.check()
    def test_coordinated_body_repin_does_not_forge_signature(self):
        u=self.sources["external-0"];claim=copy.deepcopy(self.base.claims[0])
        claim["signature_b64"]="forged";self.bodies[u]=canonical(claim)
        self.pins["external-0"]=hashlib.sha256(self.bodies[u]).hexdigest()
        with self.assertRaises(ValueError):self.check()
    def test_witness_swap_rejected_even_with_body_repin(self):
        u=self.sources["external-0"];self.bodies[u]=canonical(self.base.claims[1])
        self.pins["external-0"]=hashlib.sha256(self.bodies[u]).hexdigest()
        with self.assertRaisesRegex(ValueError,"FINALITY_SOURCE_WITNESS_SUBSTITUTION"):self.check()
    def test_duplicate_url_rejected(self):
        self.sources["external-0"]=self.sources["external-1"]
        with self.assertRaisesRegex(ValueError,"DUPLICATE_FINALITY_SOURCE_URL"):self.check()
    def test_missing_source_rejected(self):
        del self.sources["external-0"]
        with self.assertRaisesRegex(ValueError,"INCOMPLETE_FINALITY_SOURCE_REGISTRY"):self.check()
    def test_redirect_rejected(self):
        def moved(url):
            r=self.fetch(url);r["url"]="https://other.example.org/claim";return r
        with self.assertRaisesRegex(ValueError,"FINALITY_REDIRECT_OR_BAD_STATUS"):
            acquire_finality(self.sources,self.pins,moved)
    def test_offline_status_rejected(self):
        def offline(url):
            r=self.fetch(url);r["status"]=503;return r
        with self.assertRaisesRegex(ValueError,"FINALITY_REDIRECT_OR_BAD_STATUS"):
            acquire_finality(self.sources,self.pins,offline)
    def test_non_json_content_type_rejected(self):
        def html(url):
            r=self.fetch(url);r["content_type"]="text/html";return r
        with self.assertRaisesRegex(ValueError,"FINALITY_RESPONSE_NOT_JSON_CONTENT_TYPE"):
            acquire_finality(self.sources,self.pins,html)
    def test_oversize_response_rejected(self):
        def oversized(url):
            r=self.fetch(url);r["body"]=b"x"*262145;return r
        with self.assertRaisesRegex(ValueError,"FINALITY_RESPONSE_SIZE_CEILING"):
            acquire_finality(self.sources,self.pins,oversized)
    def test_signed_minority_inheritance_fork_preserved(self):
        doc=copy.deepcopy(self.base.doc);doc["history_sha256"]="f"*64
        u=self.sources["external-2"];self.bodies[u]=canonical(self.base.sign(2,doc))
        self.pins["external-2"]=hashlib.sha256(self.bodies[u]).hexdigest()
        r=self.check()
        self.assertEqual(r["status"],"HOLD_COMPETING_INHERITANCE_FINALITY_BRANCHES")
        self.assertEqual(len(r["signed_branches"]),2)
    def test_coordinated_repin_still_detects_historical_mismatch(self):
        doc=copy.deepcopy(self.base.doc);doc["history_sha256"]="f"*64
        for i in range(3):
            u=self.sources[f"external-{i}"];self.bodies[u]=canonical(self.base.sign(i,doc))
            self.pins[f"external-{i}"]=hashlib.sha256(self.bodies[u]).hexdigest()
        from publication_sessions_rust205 import digest
        self.base.external_pin=digest(doc)
        self.assertEqual(self.check()["status"],"HOLD_INHERITANCE_HISTORY_MISMATCH")
    def test_consumed_challenge_rejected(self):
        with self.assertRaisesRegex(ValueError,"REPLAYED_INHERITANCE_FINALITY_CHALLENGE"):
            self.check((self.base.doc["challenge_sha256"],))
    def test_corrupted_historical_succession_rejected(self):
        self.base.base.history[0]["claims"][0]["successor_signature_b64"]="forged"
        with self.assertRaises(ValueError):self.check()
    def test_fixed_outside_statement_pin_preserves_hold(self):
        self.base.external_pin="f"*64
        self.assertEqual(self.check()["status"],"HOLD_INHERITANCE_OUTSIDE_PIN_CONFLICT")
    def test_external_claims_never_authorize_successor(self):
        r=self.check()
        self.assertFalse(r["recovery_authorized"])
        self.assertFalse(r["replacement_authorized"])
        self.assertEqual(r["active_successors"],[])
if __name__=="__main__":unittest.main()

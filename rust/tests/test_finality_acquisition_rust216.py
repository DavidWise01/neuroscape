#!/usr/bin/env python3
"""RUST-216 finality acquisition, pin preservation, signed forks and HOLD."""
import copy
import hashlib
import unittest
from reconcile_external_trace_rust175 import canonical
from test_succession_finality_rust215 import FinalityCases
from finality_acquisition_rust216 import acquire_finality,reconcile_finality

class FinalityAcquisitionCases(unittest.TestCase):
    @classmethod
    def setUpClass(cls):FinalityCases.setUpClass()
    @classmethod
    def tearDownClass(cls):FinalityCases.tearDownClass()
    def setUp(self):
        self.base=FinalityCases("test_three_signed_finality_claims_hold")
        self.base.setUp()
        self.sources={f"witness-{i}":f"https://witness-{i}.example.org/finality.json"
                      for i in range(3)}
        self.payload={self.sources[f"witness-{i}"]:canonical(self.base.claims[i])
                      for i in range(3)}
        self.pins={name:hashlib.sha256(self.payload[url]).hexdigest()
                   for name,url in self.sources.items()}
    def tearDown(self):self.base.tearDown()
    def fetch(self,url):
        return {"body":self.payload[url],"url":url,
                "status":200,"content_type":"application/json"}
    def retrieve(self):
        return acquire_finality(self.sources,self.pins,self.fetch)
    def check(self):
        b=self.base
        return reconcile_finality(b.base.base.base.sessions,b.base.base.base.fixed,
            b.base.base.base.base.base.pin,b.base.epochs,b.base.fixed,
            self.sources,self.pins,b.roots,b.pin,b.parent,self.fetch)
    def test_three_signed_acquired_finalities_hold(self):
        r=self.check()
        self.assertEqual(r["status"],"HOLD_SIGNED_FINALITY_INDEPENDENCE_UNPROVEN")
        self.assertEqual(len(r["acquisition_receipts"]),3)
    def test_fixture_fetch_not_live_evidence(self):
        r=self.check()
        self.assertFalse(r["live_https_retrieval"])
        self.assertFalse(r["independent_custody_verified"])
    def test_exact_body_hash_captured(self):
        for obs in self.retrieve()["observations"]:
            self.assertEqual(obs["retrieved_body_sha256"],self.pins[obs["witness_id"]])
    def test_coordinated_body_repin_cannot_forge_signature(self):
        url=self.sources["witness-0"]
        fake=copy.deepcopy(self.base.claims[0]);fake["signature_b64"]="forged"
        self.payload[url]=canonical(fake)
        self.pins["witness-0"]=hashlib.sha256(self.payload[url]).hexdigest()
        with self.assertRaises(ValueError):self.check()
    def test_fixed_body_pin_rejects_change(self):
        url=self.sources["witness-0"]
        self.payload[url]+=b" "
        with self.assertRaisesRegex(ValueError,"FIXED_FINALITY_RESPONSE_BODY_CONFLICT"):self.retrieve()
    def test_witness_source_swap_rejected(self):
        url=self.sources["witness-0"]
        self.payload[url]=canonical(self.base.claims[1])
        self.pins["witness-0"]=hashlib.sha256(self.payload[url]).hexdigest()
        with self.assertRaisesRegex(ValueError,"FINALITY_SOURCE_WITNESS_SUBSTITUTION"):self.retrieve()
    def test_duplicate_source_url_rejected(self):
        self.sources["witness-0"]=self.sources["witness-1"]
        with self.assertRaisesRegex(ValueError,"DUPLICATE_FINALITY_SOURCE_URL"):self.retrieve()
    def test_missing_source_rejected(self):
        del self.sources["witness-0"]
        with self.assertRaisesRegex(ValueError,"INCOMPLETE_FINALITY_SOURCE_REGISTRY"):self.retrieve()
    def test_plain_http_rejected(self):
        self.sources["witness-0"]="http://witness-0.example.org/finality.json"
        with self.assertRaisesRegex(ValueError,"PUBLICATION_REQUIRES_DIRECT_HTTPS"):self.retrieve()
    def test_redirect_rejected(self):
        def redirected(url):
            result=self.fetch(url);result["url"]="https://unknown.example.org/claim";return result
        with self.assertRaisesRegex(ValueError,"FINALITY_REDIRECT_OR_BAD_STATUS"):
            acquire_finality(self.sources,self.pins,redirected)
    def test_status_rejected(self):
        def offline(url):
            result=self.fetch(url);result["status"]=503;return result
        with self.assertRaisesRegex(ValueError,"FINALITY_REDIRECT_OR_BAD_STATUS"):
            acquire_finality(self.sources,self.pins,offline)
    def test_oversized_body_rejected(self):
        def huge(url):
            result=self.fetch(url);result["body"]=b"x"*262145;return result
        with self.assertRaisesRegex(ValueError,"FINALITY_RESPONSE_SIZE_CEILING"):
            acquire_finality(self.sources,self.pins,huge)
    def test_wrong_content_type_rejected(self):
        def html(url):
            result=self.fetch(url);result["content_type"]="text/html";return result
        with self.assertRaisesRegex(ValueError,"FINALITY_RESPONSE_NOT_JSON_CONTENT_TYPE"):
            acquire_finality(self.sources,self.pins,html)
    def test_invalid_json_rejected_even_with_updated_pin(self):
        url=self.sources["witness-0"];self.payload[url]=b"{broken"
        self.pins["witness-0"]=hashlib.sha256(self.payload[url]).hexdigest()
        with self.assertRaisesRegex(ValueError,"INVALID_FINALITY_BODY_JSON"):self.retrieve()
    def test_signed_witness_minority_fork_stays_hold(self):
        doc=copy.deepcopy(self.base.doc);doc["epoch_history_sha256"]="f"*64
        url=self.sources["witness-2"]
        self.payload[url]=canonical(self.base.sign(2,doc))
        self.pins["witness-2"]=hashlib.sha256(self.payload[url]).hexdigest()
        self.assertEqual(self.check()["status"],"HOLD_COMPETING_SIGNED_FINALITY_BRANCHES")
    def test_outside_finality_pin_conflict_stays_hold(self):
        self.base.pin="f"*64
        self.assertEqual(self.check()["status"],"HOLD_OUTSIDE_FINALITY_PIN_CONFLICT")
    def test_historical_succession_mutation_rejected(self):
        self.base.base.epochs[0]["claim_set"][0]["predecessor_signature_b64"]="forged"
        with self.assertRaises(ValueError):self.check()
    def test_retrieved_finality_never_activates_successor(self):
        result=self.check()
        self.assertEqual(result["active_successors"],[])
        self.assertFalse(result["replacement_authorized"])
        self.assertFalse(result["recovery_authorized"])
if __name__=="__main__":unittest.main()

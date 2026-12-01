#!/usr/bin/env python3
"""RUST-210 signed custodian fetch parity, coordinated substitution, and HOLD tests."""
import copy
import hashlib
import json
import unittest
from reconcile_external_trace_rust175 import canonical
from test_issuer_checkpoint_rust209 import IssuerCheckpointCases
from checkpoint_retrieval_rust210 import retrieve_claims,reconcile_live_checkpoint

class RetrievalCases(unittest.TestCase):
    @classmethod
    def setUpClass(cls):IssuerCheckpointCases.setUpClass()
    @classmethod
    def tearDownClass(cls):IssuerCheckpointCases.tearDownClass()
    def setUp(self):
        self.base=IssuerCheckpointCases("test_three_signed_checkpoints_hold")
        self.base.setUp()
        self.sources={f"custodian-{i}":f"https://custodian-{i}.example.org/checkpoint.json"
                      for i in range(3)}
        self.bodies={self.sources[f"custodian-{i}"]:canonical(self.base.claims[i])
                     for i in range(3)}
        self.pins={name:hashlib.sha256(self.bodies[url]).hexdigest()
                   for name,url in self.sources.items()}
    def tearDown(self):self.base.tearDown()
    def fetch(self,url):
        return {"body":self.bodies[url],"url":url,"status":200,
                "content_type":"application/json"}
    def retrieve(self):
        return retrieve_claims(self.sources,self.pins,self.fetch)
    def check(self):
        return reconcile_live_checkpoint(self.base.base.path,self.sources,self.pins,
                self.base.trusted,self.base.pin,self.base.parent,self.fetch)
    def test_three_signed_retrieved_checkpoints_hold(self):
        r=self.check()
        self.assertTrue(r["archive_signature_replay_verified"])
        self.assertFalse(r["recovery_authorized"])
    def test_fixture_retrieval_not_live(self):
        self.assertFalse(self.check()["live_https_retrieval"])
        self.assertTrue(all(x["mode"]=="injected-fixture" for x in self.retrieve()["observations"]))
    def test_retrieved_hashes_recorded(self):
        self.assertEqual(len(self.retrieve()["observations"]),3)
    def test_changed_body_fails_prior_outside_pin(self):
        url=self.sources["custodian-0"]
        self.bodies[url]=canonical(self.base.sign(0))
        self.bodies[url]+=b" "
        with self.assertRaisesRegex(ValueError,"FIXED_CHECKPOINT_BODY_PIN_CONFLICT"):
            self.retrieve()
    def test_coordinated_body_repin_not_signature_authority(self):
        url=self.sources["custodian-0"]
        altered=copy.deepcopy(self.base.claims[0])
        altered["signature_b64"]="forged"
        self.bodies[url]=canonical(altered)
        self.pins["custodian-0"]=hashlib.sha256(self.bodies[url]).hexdigest()
        with self.assertRaises(ValueError):self.check()
    def test_coordinated_checkpoint_repin_still_requires_archive_parity(self):
        # Signed archive claim cannot be changed without recomputing trusted key signatures.
        self.base.pin="f"*64
        self.assertEqual(self.check()["status"],"HOLD_EXTERNALLY_PINNED_ISSUER_CHECKPOINT_CONFLICT")
    def test_wrong_source_identity_rejected(self):
        url=self.sources["custodian-0"]
        self.bodies[url]=canonical(self.base.claims[1])
        self.pins["custodian-0"]=hashlib.sha256(self.bodies[url]).hexdigest()
        with self.assertRaisesRegex(ValueError,"CHECKPOINT_SOURCE_IDENTITY_SWAP"):
            self.retrieve()
    def test_duplicate_url_rejected(self):
        self.sources["custodian-1"]=self.sources["custodian-0"]
        with self.assertRaisesRegex(ValueError,"DUPLICATE_CHECKPOINT_URL"):
            self.retrieve()
    def test_missing_custody_source_rejected(self):
        del self.sources["custodian-2"]
        with self.assertRaisesRegex(ValueError,"INCOMPLETE_EXTERNAL_CHECKPOINT_SOURCES"):
            self.retrieve()
    def test_plain_http_rejected(self):
        self.sources["custodian-0"]="http://custodian-0.example.org/checkpoint.json"
        with self.assertRaisesRegex(ValueError,"PUBLICATION_REQUIRES_DIRECT_HTTPS"):
            self.retrieve()
    def test_redirect_rejected(self):
        def redirect(url):
            reply=self.fetch(url);reply["url"]="https://other.example.org/claim";return reply
        with self.assertRaisesRegex(ValueError,"CHECKPOINT_REDIRECT_OR_STATUS"):
            retrieve_claims(self.sources,self.pins,redirect)
    def test_non200_response_rejected(self):
        def unavailable(url):
            reply=self.fetch(url);reply["status"]=503;return reply
        with self.assertRaisesRegex(ValueError,"CHECKPOINT_REDIRECT_OR_STATUS"):
            retrieve_claims(self.sources,self.pins,unavailable)
    def test_oversize_response_rejected(self):
        def oversized(url):
            reply=self.fetch(url);reply["body"]=b"x"*262145;return reply
        with self.assertRaisesRegex(ValueError,"CHECKPOINT_RESPONSE_SIZE"):
            retrieve_claims(self.sources,self.pins,oversized)
    def test_html_mime_rejected(self):
        def html(url):
            reply=self.fetch(url);reply["content_type"]="text/html";return reply
        with self.assertRaisesRegex(ValueError,"CHECKPOINT_CONTENT_TYPE"):
            retrieve_claims(self.sources,self.pins,html)
    def test_malformed_json_with_pinned_body_rejected(self):
        url=self.sources["custodian-2"];self.bodies[url]=b"{bad"
        self.pins["custodian-2"]=hashlib.sha256(self.bodies[url]).hexdigest()
        with self.assertRaisesRegex(ValueError,"CHECKPOINT_BODY_NOT_JSON"):self.retrieve()
    def test_signed_minor_fork_preserved(self):
        fork=copy.deepcopy(self.base.doc);fork["evidence_sha256"]="e"*64
        replacement=self.base.sign(2,fork)
        url=self.sources["custodian-2"];self.bodies[url]=canonical(replacement)
        self.pins["custodian-2"]=hashlib.sha256(self.bodies[url]).hexdigest()
        self.assertEqual(self.check()["status"],"HOLD_CONFLICTING_SIGNED_ISSUER_CHECKPOINTS")
    def test_missing_local_archive_rejected(self):
        self.base.base.path.unlink()
        with self.assertRaises(ValueError):self.check()
    def test_three_different_urls_not_independent_control_proof(self):
        self.assertFalse(self.check()["independent_custody_verified"])
if __name__=="__main__":unittest.main()

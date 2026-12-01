#!/usr/bin/env python3
"""RUST-204: acquisition transport, historical pins and publisher control limits."""
import copy
import json
import unittest
from reconcile_external_trace_rust175 import canonical
from test_external_publication_rust203 import PublicationCases
from publication_acquisition_rust204 import acquire,reconcile_acquisition

class AcquisitionCases(unittest.TestCase):
    @classmethod
    def setUpClass(cls):PublicationCases.setUpClass()
    @classmethod
    def tearDownClass(cls):PublicationCases.tearDownClass()
    def setUp(self):
        self.base=PublicationCases("test_three_pinned_transcripts_agree_hold")
        self.base.setUp()
        self.sources={p:f"https://{p}.example.org/ledger.json" for p in self.base.pins}
        self.payload={url:canonical(self.base.transcripts[pid])
                      for pid,url in self.sources.items()}
    def tearDown(self):self.base.tearDown()
    def fetch(self,url):
        return {"body":self.payload[url],"url":url,"status":200,
                "content_type":"application/json"}
    def check(self):
        return acquire(self.sources,self.base.pins,self.fetch)
    def reconcile(self):
        f=self.base.base
        return reconcile_acquisition(f.fixture.path,self.sources,self.base.pins,
                f.claims,f.trusted,f.pin,f.prior,self.fetch)
    def test_three_fixture_acquisitions_have_provenance(self):
        r=self.check()
        self.assertEqual(len(r["observations"]),3)
        self.assertFalse(r["live_sources_fetched"])
    def test_full_signed_archive_replay_with_acquisition(self):
        r=self.reconcile()
        self.assertTrue(r["archive_verified"])
        self.assertFalse(r["recovery_authorized"])
    def test_fixture_transport_never_claimed_live(self):
        self.assertTrue(all(x["retrieval_mode"]=="injected-fixture"
             for x in self.check()["observations"].values()))
    def test_distinct_domains_not_proof_of_distinct_controllers(self):
        self.assertFalse(self.reconcile()["independent_control_verified"])
    def test_non_https_rejected(self):
        self.sources["publisher-0"]="http://publisher-0.example.org/ledger.json"
        with self.assertRaisesRegex(ValueError,"PUBLICATION_REQUIRES_DIRECT_HTTPS"):
            self.check()
    def test_credentials_in_url_rejected(self):
        self.sources["publisher-0"]="https://a:b@publisher-0.example.org/ledger.json"
        with self.assertRaisesRegex(ValueError,"PUBLICATION_REQUIRES_DIRECT_HTTPS"):
            self.check()
    def test_redirect_rejected(self):
        def redirected(url):
            r=self.fetch(url);r["url"]="https://alternate.example.org/data"
            return r
        with self.assertRaisesRegex(ValueError,"PUBLICATION_HTTP_STATUS_OR_REDIRECT"):
            acquire(self.sources,self.base.pins,redirected)
    def test_non_200_rejected(self):
        def status(url):
            r=self.fetch(url);r["status"]=503;return r
        with self.assertRaisesRegex(ValueError,"PUBLICATION_HTTP_STATUS_OR_REDIRECT"):
            acquire(self.sources,self.base.pins,status)
    def test_oversize_response_rejected(self):
        def oversized(url):
            r=self.fetch(url);r["body"]=b"x"*262145;return r
        with self.assertRaisesRegex(ValueError,"PUBLICATION_SIZE_CEILING"):
            acquire(self.sources,self.base.pins,oversized)
    def test_non_json_rejected(self):
        def wrong(url):
            r=self.fetch(url);r["content_type"]="text/html";return r
        with self.assertRaisesRegex(ValueError,"PUBLICATION_CONTENT_TYPE"):
            acquire(self.sources,self.base.pins,wrong)
    def test_corrupt_json_rejected(self):
        self.payload[self.sources["publisher-1"]]=b"invalid"
        with self.assertRaisesRegex(ValueError,"PUBLICATION_BODY_NOT_JSON"):
            self.check()
    def test_rewritten_history_rejected(self):
        p="publisher-0";url=self.sources[p]
        rows=copy.deepcopy(self.base.transcripts[p])
        rows[0]["sequence"]=5
        self.payload[url]=canonical(rows)
        with self.assertRaisesRegex(ValueError,"REWRITTEN_ACQUIRED_PUBLICATION"):
            self.check()
    def test_repinning_fails_against_prior_fixed_head(self):
        p="publisher-2";url=self.sources[p]
        from external_publication_rust203 import publication
        rows=[publication(p,"f"*64,"0"*64,1)]
        self.payload[url]=canonical(rows)
        with self.assertRaisesRegex(ValueError,"EXTERNALLY_PINNED_PUBLICATION_CONFLICT"):
            self.check()
    def test_missing_source_rejected(self):
        del self.sources["publisher-2"]
        with self.assertRaisesRegex(ValueError,"INVALID_ACQUISITION_SOURCE_REGISTRY"):
            self.check()
    def test_publisher_identity_swap_rejected(self):
        self.payload[self.sources["publisher-0"]]=canonical(self.base.transcripts["publisher-1"])
        with self.assertRaisesRegex(ValueError,"REWRITTEN_ACQUIRED_PUBLICATION"):
            self.check()
    def test_signed_checkpoint_forgery_rejected(self):
        self.base.base.claims[0]["signature_b64"]="forged"
        with self.assertRaises(ValueError):self.reconcile()
    def test_missing_archive_rejected(self):
        self.base.base.fixture.path.unlink()
        with self.assertRaises(ValueError):self.reconcile()
    def test_one_controller_can_supply_three_fixtures_but_no_authority(self):
        r=self.reconcile()
        self.assertEqual(r["status"],"HOLD_PUBLICATION_PARITY_CONTROL_UNVERIFIED")
        self.assertFalse(r["independent_control_verified"])
if __name__=="__main__":unittest.main()

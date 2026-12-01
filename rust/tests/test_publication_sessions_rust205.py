#!/usr/bin/env python3
"""RUST-205 signed-checkpoint-backed repeated acquisition provenance tests."""
import copy
import unittest
from test_publication_acquisition_rust204 import AcquisitionCases
from publication_sessions_rust205 import acquire_session,verify_sessions,receipt

class SessionCases(unittest.TestCase):
    @classmethod
    def setUpClass(cls):AcquisitionCases.setUpClass()
    @classmethod
    def tearDownClass(cls):AcquisitionCases.tearDownClass()
    def setUp(self):
        self.base=AcquisitionCases("test_three_fixture_acquisitions_have_provenance")
        self.base.setUp()
        self.meta={pid:{"controller_id":"control-"+pid,
               "infrastructure_id":"infra-"+pid,
               "issuer_fingerprint":f"{n+1:064x}"}
               for n,pid in enumerate(sorted(self.base.sources))}
        first=self.acquire("one","0"*64)
        second=self.acquire("two",first["session_sha256"])
        self.sessions=[first,second]
        self.pin=second["session_sha256"]
    def tearDown(self):self.base.tearDown()
    def acquire(self,id,parent):
        return acquire_session(self.base.sources,self.base.base.pins,self.meta,id,
              "2026-11-30T17:00:00Z",parent,self.base.fetch)["receipt"]
    def check(self):
        return verify_sessions(self.sessions,self.pin)
    def test_two_session_continuity_still_hold(self):
        r=self.check()
        self.assertEqual(r["status"],"HOLD_CONTROL_INDEPENDENCE_UNPROVEN")
        self.assertFalse(r["independent_custody_verified"])
    def test_one_controller_across_three_publishers_flagged(self):
        for pid in self.meta:self.meta[pid]["controller_id"]="same"
        self.sessions[0]=self.acquire("one","0"*64)
        self.sessions[1]=self.acquire("two",self.sessions[0]["session_sha256"])
        self.pin=self.sessions[-1]["session_sha256"]
        r=self.check()
        self.assertEqual(r["status"],"HOLD_SHARED_CONTROL_OR_INFRASTRUCTURE")
        self.assertEqual(len(r["shared_indicators"]["SHARED_CONTROLLER"][0]),3)
    def test_shared_infrastructure_flagged(self):
        for pid in self.meta:self.meta[pid]["infrastructure_id"]="shared"
        self.sessions[0]=self.acquire("one","0"*64)
        self.sessions[1]=self.acquire("two",self.sessions[0]["session_sha256"])
        self.pin=self.sessions[-1]["session_sha256"]
        self.assertTrue(self.check()["shared_indicators"]["SHARED_INFRASTRUCTURE"])
    def test_duplicate_session_id_rejected(self):
        self.sessions[1]=self.acquire("one",self.sessions[0]["session_sha256"])
        self.pin=self.sessions[1]["session_sha256"]
        with self.assertRaisesRegex(ValueError,"DUPLICATE_ACQUISITION_SESSION"):self.check()
    def test_tampered_acquisition_receipt_rejected(self):
        self.sessions[0]["publishers"]["publisher-0"]["observation"]["retrieved_bytes"]=0
        with self.assertRaisesRegex(ValueError,"ACQUISITION_SESSION_TAMPER"):self.check()
    def test_old_pinned_head_rejects_rewrite(self):
        original=self.pin
        self.sessions[1]=self.acquire("alternative",self.sessions[0]["session_sha256"])
        self.pin=original
        with self.assertRaisesRegex(ValueError,"FIXED_ACQUISITION_SESSION_PIN_CONFLICT"):self.check()
    def test_broken_parent_link_rejected(self):
        self.sessions[1]["prior_session_sha256"]="f"*64
        with self.assertRaisesRegex(ValueError,"BROKEN_ACQUISITION_SESSION_ANCESTRY"):self.check()
    def test_single_session_insufficient(self):
        with self.assertRaisesRegex(ValueError,"MISSING_MULTIPLE_ACQUISITION_SESSIONS"):
            verify_sessions(self.sessions[:1],self.pin)
    def test_changed_published_head_detected(self):
        pid="publisher-0"
        ob=copy.deepcopy(self.sessions[1]["publishers"][pid]["observation"])
        ob["published_head_sha256"]="f"*64
        obs={k:v["observation"] for k,v in self.sessions[1]["publishers"].items()}
        obs[pid]=ob
        meta={k:{"controller_id":v["controller_claim"],
                 "infrastructure_id":v["infrastructure_claim"],
                 "issuer_fingerprint":v["tls_issuer_fingerprint_claim"]}
             for k,v in self.sessions[1]["publishers"].items()}
        self.sessions[1]=receipt("two",self.sessions[1]["observed_at_utc"],
                                self.sessions[0]["session_sha256"],obs,meta)
        self.pin=self.sessions[1]["session_sha256"]
        with self.assertRaisesRegex(ValueError,"HISTORICAL_PUBLICATION_HEAD_CHANGED"):self.check()
    def test_missing_publisher_between_sessions(self):
        pid="publisher-2"
        obs={k:v["observation"] for k,v in self.sessions[1]["publishers"].items() if k!=pid}
        meta={k:{"controller_id":v["controller_claim"],
                 "infrastructure_id":v["infrastructure_claim"],
                 "issuer_fingerprint":v["tls_issuer_fingerprint_claim"]}
             for k,v in self.sessions[1]["publishers"].items() if k!=pid}
        self.sessions[1]=receipt("two",self.sessions[1]["observed_at_utc"],
                                self.sessions[0]["session_sha256"],obs,meta)
        self.pin=self.sessions[1]["session_sha256"]
        with self.assertRaisesRegex(ValueError,"INSUFFICIENT_ACQUISITION_PUBLISHERS"):self.check()
    def test_synthetic_transport_cannot_prove_live_acquisition(self):
        r=acquire_session(self.base.sources,self.base.base.pins,self.meta,
               "test","0"*64,"2026-11-30T17:00:00Z",self.base.fetch)
        self.assertEqual(r["transport_mode"],"injected-fixture")
        self.assertFalse(r["independent_controller_verified"])
    def test_shared_issuer_fingerprint_is_only_indicator(self):
        for pid in self.meta:self.meta[pid]["issuer_fingerprint"]="f"*64
        self.sessions[0]=self.acquire("one","0"*64)
        self.sessions[1]=self.acquire("two",self.sessions[0]["session_sha256"])
        self.pin=self.sessions[1]["session_sha256"]
        self.assertTrue(self.check()["shared_indicators"]["SHARED_ISSUER"])
        self.assertFalse(self.check()["recovery_authorized"])
    def test_invalid_controller_metadata_rejected(self):
        self.meta["publisher-0"]["issuer_fingerprint"]="bad"
        with self.assertRaises(ValueError):self.acquire("bad","0"*64)
    def test_no_recovery_authority_from_repeated_acquisition(self):
        self.assertFalse(self.check()["recovery_authorized"])
if __name__=="__main__":unittest.main()

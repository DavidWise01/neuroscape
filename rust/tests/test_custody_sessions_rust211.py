#!/usr/bin/env python3
"""RUST-211 cross-session custody and coordinated repinning regression tests."""
import copy
import unittest
from test_checkpoint_retrieval_rust210 import RetrievalCases
from custody_sessions_rust211 import GENESIS,session_receipt,audit_sessions,acquire_and_reconcile

class CustodySessionCases(unittest.TestCase):
    @classmethod
    def setUpClass(cls):RetrievalCases.setUpClass()
    @classmethod
    def tearDownClass(cls):RetrievalCases.tearDownClass()
    def setUp(self):
        self.base=RetrievalCases("test_three_signed_retrieved_checkpoints_hold")
        self.base.setUp()
        self.original=self.take("first",1,GENESIS)
        self.successor=self.take("second",2,self.original["session_sha256"])
        self.sessions=[self.original,self.successor]
        self.pin=self.successor["session_sha256"]
    def tearDown(self):self.base.tearDown()
    def take(self,session_id,sequence,parent):
        b=self.base
        r=acquire_and_reconcile(b.base.base.path,session_id,sequence,parent,
                 b.sources,b.pins,b.base.trusted,b.base.pin,b.base.parent,b.fetch)
        self.assertTrue(r["historical_signatures_reverified"])
        return r["receipt"]
    def check(self):
        return audit_sessions(self.sessions,self.pin)
    def rewrite(self,index,**overrides):
        old=self.sessions[index]
        values={key:copy.deepcopy(old[key]) for key in (
            "session_id","sequence","previous_sha256","checkpoint_sha256",
            "sources","body_pins","key_pins","observations","transport_mode")}
        values.update(overrides)
        self.sessions[index]=session_receipt(**values)
    def test_two_signed_archive_replays_hold(self):
        r=self.check()
        self.assertEqual(r["sessions"],2)
        self.assertFalse(r["recovery_authorized"])
    def test_fixture_acquisitions_not_live(self):
        self.assertEqual(self.sessions[0]["transport_mode"],"injected-fixture")
        self.assertFalse(self.check()["independently_retrieved_evidence_verified"])
    def test_duplicate_session_rejected(self):
        self.rewrite(1,session_id="first")
        self.pin=self.sessions[1]["session_sha256"]
        with self.assertRaisesRegex(ValueError,"REUSED_CUSTODY_SESSION_ID"):self.check()
    def test_broken_parent_link_rejected(self):
        self.rewrite(1,previous_sha256="f"*64)
        self.pin=self.sessions[1]["session_sha256"]
        with self.assertRaisesRegex(ValueError,"BROKEN_CUSTODY_SESSION_ANCESTRY"):self.check()
    def test_injected_receipt_tampering_rejected(self):
        self.sessions[1]["observations"][0]["retrieved_bytes"]=0
        with self.assertRaisesRegex(ValueError,"CUSTODY_SESSION_RECEIPT_TAMPER"):self.check()
    def test_old_external_pin_detects_new_session(self):
        self.rewrite(1,session_id="substituted")
        with self.assertRaisesRegex(ValueError,"FIXED_CUSTODY_SESSION_HEAD_CONFLICT"):self.check()
    def test_trust_root_repin_blocked_between_sessions(self):
        keys=copy.deepcopy(self.sessions[1]["key_pins"])
        keys["custodian-0"]="f"*64
        self.rewrite(1,key_pins=keys)
        self.pin=self.sessions[1]["session_sha256"]
        with self.assertRaisesRegex(ValueError,"CUSTODY_POLICY_REPIN_BETWEEN_SESSIONS"):self.check()
    def test_checkpoint_repin_blocked_between_sessions(self):
        self.rewrite(1,checkpoint_sha256="e"*64)
        self.pin=self.sessions[1]["session_sha256"]
        with self.assertRaisesRegex(ValueError,"CUSTODY_POLICY_REPIN_BETWEEN_SESSIONS"):self.check()
    def test_source_url_repin_blocked_between_sessions(self):
        sources=copy.deepcopy(self.sessions[1]["sources"])
        sources["custodian-0"]="https://replacement.example.org/checkpoint.json"
        self.rewrite(1,sources=sources)
        self.pin=self.sessions[1]["session_sha256"]
        with self.assertRaisesRegex(ValueError,"ACQUISITION_RECEIPT_SOURCE_OR_PIN_CONFLICT"):self.check()
    def test_body_pin_repin_blocked_between_sessions(self):
        pins=copy.deepcopy(self.sessions[1]["body_pins"])
        pins["custodian-0"]="e"*64
        self.rewrite(1,body_pins=pins)
        self.pin=self.sessions[1]["session_sha256"]
        with self.assertRaisesRegex(ValueError,"ACQUISITION_RECEIPT_SOURCE_OR_PIN_CONFLICT"):self.check()
    def test_source_identity_swap_rejected_during_live_acquisition(self):
        b=self.base;url=b.sources["custodian-0"]
        b.bodies[url]=b.bodies[b.sources["custodian-1"]]
        import hashlib
        b.pins["custodian-0"]=hashlib.sha256(b.bodies[url]).hexdigest()
        with self.assertRaisesRegex(ValueError,"CHECKPOINT_SOURCE_IDENTITY_SWAP"):
            self.take("third",3,self.pin)
    def test_signed_checkpoint_fork_never_grants_authority(self):
        b=self.base;claim=copy.deepcopy(b.base.claims[2])
        fork=copy.deepcopy(b.base.doc);fork["evidence_sha256"]="f"*64
        claim=b.base.sign(2,fork)
        url=b.sources["custodian-2"]
        from reconcile_external_trace_rust175 import canonical
        import hashlib
        b.bodies[url]=canonical(claim)
        b.pins["custodian-2"]=hashlib.sha256(b.bodies[url]).hexdigest()
        outcome=acquire_and_reconcile(b.base.base.path,"third",3,self.pin,
                 b.sources,b.pins,b.base.trusted,b.base.pin,b.base.parent,b.fetch)
        self.assertIsNone(outcome["receipt"])
        self.assertFalse(outcome["recovery_authorized"])
    def test_missing_local_evidence_fails_closed(self):
        self.base.base.base.path.unlink()
        with self.assertRaises(ValueError):self.take("third",3,self.pin)
    def test_single_session_insufficient(self):
        with self.assertRaisesRegex(ValueError,"MISSING_CROSS_SESSION_CUSTODY_HISTORY"):
            audit_sessions(self.sessions[:1],self.pin)
    def test_replaced_all_local_pins_cannot_establish_external_control(self):
        r=self.check()
        self.assertFalse(r["independent_custody_verified"])
    def test_signed_claim_not_controller_independence(self):
        self.assertFalse(self.check()["recovery_authorized"])
if __name__=="__main__":unittest.main()

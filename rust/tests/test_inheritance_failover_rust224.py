#!/usr/bin/env python3
"""RUST-224 original witness survivor quorum, replay and immutable HOLD cases."""
import copy
import hashlib
import unittest
from reconcile_external_trace_rust175 import canonical
from test_inheritance_acquisition_rust222 import InheritanceAcquisitionCases
from inheritance_sessions_rust223 import GENESIS,acquire_session,receipt
from inheritance_failover_rust224 import qualify_survivors

class InheritanceFailoverCases(unittest.TestCase):
    @classmethod
    def setUpClass(cls):InheritanceAcquisitionCases.setUpClass()
    @classmethod
    def tearDownClass(cls):InheritanceAcquisitionCases.tearDownClass()
    def setUp(self):
        self.base=InheritanceAcquisitionCases("test_three_retrieved_signatures_stay_hold")
        self.base.setUp()
        fourth=self.base.base.sign(3)
        url="https://external-3.example.org/inheritance.json"
        self.base.sources["external-3"]=url
        self.base.bodies[url]=canonical(fourth)
        self.base.pins["external-3"]=hashlib.sha256(self.base.bodies[url]).hexdigest()
        self.sessions=[]
        for n in (1,2):
            parent=self.sessions[-1]["session_sha256"] if self.sessions else GENESIS
            self.sessions.append(self.take(f"session-{n}",n,parent))
        self.fixed=self.sessions[-1]["session_sha256"]
    def tearDown(self):self.base.tearDown()
    def take(self,name,n,parent):
        a=self.base;b=a.base;h=b.base
        result=acquire_session(h.base.base.history,h.base.base.fixed,
                 h.base.base.base.base.pin,h.history,h.pin,a.sources,a.pins,
                 b.roots,b.external_pin,b.prior,name,n,parent,a.fetch)
        self.assertTrue(result["historical_signatures_reverified"])
        return result["receipt"]
    def check(self,available=None,external_head=None,finality_pin=None):
        a=self.base;b=a.base;h=b.base
        return qualify_survivors(
            h.base.base.history,h.base.base.fixed,
            h.base.base.base.base.pin if finality_pin is None else finality_pin,
            h.history,h.pin,self.sessions,
            self.fixed if external_head is None else external_head,
            b.external_pin,b.prior,
            ["external-0","external-1","external-2"] if available is None else available,
            a.fetch)
    def test_three_original_survive_one_offline(self):
        r=self.check()
        self.assertEqual(r["status"],"HOLD_ORIGINAL_INHERITANCE_WITNESS_SURVIVORS")
        self.assertEqual(r["unavailable"],["external-3"])
        self.assertEqual(r["verified_witnesses"],3)
    def test_alternate_original_three_survive(self):
        self.assertEqual(self.check(["external-1","external-2","external-3"])["verified_witnesses"],3)
    def test_only_two_survive_hold(self):
        self.assertEqual(self.check(["external-0","external-1"])["status"],
                         "HOLD_INHERITANCE_WITNESS_QUORUM_LOST")
    def test_no_survivors_hold(self):
        self.assertEqual(self.check([])["status"],"HOLD_INHERITANCE_WITNESS_QUORUM_LOST")
    def test_unknown_substitute_rejected(self):
        with self.assertRaisesRegex(ValueError,"UNREGISTERED_INHERITANCE_REPLACEMENT_WITNESS"):
            self.check(["external-0","external-1","replacement"])
    def test_duplicate_witness_rejected(self):
        with self.assertRaisesRegex(ValueError,"DUPLICATE_INHERITANCE_FAILOVER_WITNESS"):
            self.check(["external-0","external-0","external-1"])
    def test_invalid_witness_selection_rejected(self):
        with self.assertRaisesRegex(ValueError,"INVALID_INHERITANCE_FAILOVER_SELECTION"):
            self.check(["external-0",9])
    def test_stale_outside_head_rejected(self):
        with self.assertRaisesRegex(ValueError,"OUTSIDE_INHERITANCE_SESSION_HEAD_CONFLICT"):
            self.check(external_head="f"*64)
    def test_modified_finality_ancestor_rejected(self):
        with self.assertRaisesRegex(ValueError,"INHERITANCE_FAILOVER_FROZEN_ANCESTRY_CONFLICT"):
            self.check(finality_pin="f"*64)
    def test_live_source_override_cannot_change_original_registry(self):
        old=self.sessions[0]["sources"]["external-0"]
        self.base.sources["external-0"]="https://replacement.example.org/inheritance.json"
        self.assertEqual(self.check()["verified_witnesses"],3)
        self.assertEqual(self.sessions[0]["sources"]["external-0"],old)
    def test_replaced_response_body_rejected(self):
        url=self.sessions[0]["sources"]["external-0"]
        self.base.bodies[url]+=b" "
        with self.assertRaisesRegex(ValueError,"FIXED_FINALITY_RESPONSE_BODY_CONFLICT"):self.check()
    def test_forged_signature_with_local_repin_rejected(self):
        url=self.sessions[0]["sources"]["external-0"]
        claim=copy.deepcopy(self.base.base.claims[0])
        claim["signature_b64"]="forged"
        self.base.bodies[url]=canonical(claim)
        self.base.pins["external-0"]=hashlib.sha256(self.base.bodies[url]).hexdigest()
        with self.assertRaisesRegex(ValueError,"FIXED_FINALITY_RESPONSE_BODY_CONFLICT"):self.check()
    def test_historical_key_repin_rejected(self):
        old=self.sessions[1]
        fields={k:copy.deepcopy(old[k]) for k in (
            "session_id","sequence","previous_sha256","sources","body_pins",
            "key_pins","statement_pin","prior_anchor_pin","epoch_head",
            "finality_pin","witness_session_head","observations",
            "signed_branches","retrieval_mode")}
        fields["key_pins"]["external-0"]="e"*64
        self.sessions[1]=receipt(**fields)
        self.fixed=self.sessions[1]["session_sha256"]
        with self.assertRaisesRegex(ValueError,"COORDINATED_INHERITANCE_POLICY_REPIN"):self.check()
    def test_historical_receipt_tamper_rejected(self):
        self.sessions[1]["observations"][0]["retrieved_bytes"]=0
        with self.assertRaisesRegex(ValueError,"INHERITANCE_SESSION_RECEIPT_TAMPER"):self.check()
    def test_missing_history_rejected(self):
        self.sessions.pop()
        with self.assertRaisesRegex(ValueError,"MISSING_INHERITANCE_SESSION_HISTORY"):self.check()
    def test_original_epoch_signature_tamper_rejected(self):
        self.base.base.base.history[0]["claims"][0]["successor_signature_b64"]="forged"
        with self.assertRaises(ValueError):self.check()
    def test_survival_is_not_independent_recovery(self):
        r=self.check()
        self.assertFalse(r["independent_custody_verified"])
        self.assertFalse(r["replacement_authorized"])
        self.assertFalse(r["recovery_authorized"])
        self.assertEqual(r["active_successors"],[])
if __name__=="__main__":unittest.main()

#!/usr/bin/env python3
"""RUST-196 signed custody-domain survivability and recovery tests."""
import copy
import json
import unittest
from test_cross_archive_rust195 import CrossArchiveCases
from custody_survivability_rust196 import qualify_custody,observe_custody_recovery

class CustodyCases(unittest.TestCase):
    @classmethod
    def setUpClass(cls):CrossArchiveCases.setUpClass()
    @classmethod
    def tearDownClass(cls):CrossArchiveCases.tearDownClass()
    def setUp(self):
        self.base=CrossArchiveCases("test_three_signers_full_archive_replay")
        self.base.setUp()
        self.claims=[copy.deepcopy(self.base.claim(i)) for i in range(4)]
        self.registry={"schema":"rust196-custody-v1","witnesses":{
            f"witness-{i}":{"controller_id":f"operator-{i}",
                           "domain_id":f"domain-{i}",
                           "key_sha256":self.base.keys[i][2],
                           "anchor_sha256":self.base.outside,
                           "compromised":False} for i in range(4)}}
    def tearDown(self):self.base.tearDown()
    def assess(self,claims=None):
        return qualify_custody(self.claims if claims is None else claims,self.registry)
    def test_four_witnesses_hold_for_independence(self):
        r=self.assess()
        self.assertEqual(r["status"],"HOLD_DECLARED_CUSTODY_QUORUM_NOT_INDEPENDENTLY_PROVEN")
        self.assertFalse(r["recovery_authorized"])
        self.assertFalse(r["custody_independence_verified"])
    def test_recovery_replays_original_signatures(self):
        r=observe_custody_recovery(self.base.base.path,self.claims,self.registry)
        self.assertTrue(r["local_archive_matches"])
        self.assertTrue(r["historical_signatures_reverified"])
        self.assertFalse(r["recovery_authorized"])
    def test_one_missing_witness_still_three(self):
        r=self.assess(self.claims[:3])
        self.assertEqual(r["missing"],["witness-3"])
        self.assertEqual(r["candidate"]["eligible_count"],3)
    def test_two_missing_fail_closed(self):
        r=self.assess(self.claims[:2])
        self.assertIsNone(r["candidate"])
        self.assertFalse(r["recovery_authorized"])
    def test_none_available_holds(self):
        r=self.assess([])
        self.assertEqual(r["status"],"HOLD_NO_AVAILABLE_CUSTODIANS")
    def test_one_compromised_witness_four_signed(self):
        self.registry["witnesses"]["witness-3"]["compromised"]=True
        r=self.assess()
        self.assertEqual(r["candidate"]["eligible_count"],3)
    def test_two_compromised_no_quorum(self):
        for i in (2,3):self.registry["witnesses"][f"witness-{i}"]["compromised"]=True
        self.assertIsNone(self.assess()["candidate"])
    def test_shared_controller_does_not_count_twice(self):
        self.registry["witnesses"]["witness-2"]["controller_id"]="operator-1"
        r=self.assess(self.claims[:3])
        self.assertEqual(r["status"],"HOLD_INSUFFICIENT_DISTINCT_CUSTODY_DOMAINS")
    def test_shared_domain_does_not_count_twice(self):
        self.registry["witnesses"]["witness-1"]["domain_id"]="domain-0"
        self.assertIsNone(self.assess(self.claims[:3])["candidate"])
    def test_forged_custody_anchor_pin_rejected(self):
        self.registry["witnesses"]["witness-0"]["anchor_sha256"]="0"*64
        with self.assertRaisesRegex(ValueError,"EXTERNAL_CUSTODY_PIN_CONFLICT"):
            self.assess()
    def test_minority_signed_fork_retained(self):
        a=copy.deepcopy(self.base.snapshot)
        a["archive_sha256"]="e"*64
        self.claims[3]=self.base.claim(3,a)
        self.registry["witnesses"]["witness-3"]["anchor_sha256"]=self.base.outside if False else __import__("hashlib").sha256(__import__("json").dumps(a,sort_keys=True,separators=(",",":"),ensure_ascii=False).encode()).hexdigest()
        # Use the project's canonical SHA to match the exact signature payload.
        from reconcile_external_trace_rust175 import canonical
        import hashlib
        self.registry["witnesses"]["witness-3"]["anchor_sha256"]=hashlib.sha256(canonical(a)).hexdigest()
        r=self.assess()
        self.assertEqual(r["status"],"HOLD_SIGNED_CUSTODY_SPLIT_BRAIN")
        self.assertEqual(len(r["branches"]),2)
        self.assertIsNone(r["candidate"])
    def test_invalid_signature_rejected(self):
        self.claims[0]["signature_b64"]="forged"
        with self.assertRaises(ValueError):self.assess()
    def test_duplicate_custodian_rejected(self):
        self.claims[3]=copy.deepcopy(self.claims[0])
        with self.assertRaises(ValueError):self.assess()
    def test_wrong_key_rejected(self):
        self.registry["witnesses"]["witness-0"]["key_sha256"]="f"*64
        with self.assertRaises(ValueError):self.assess()
    def test_local_archive_replacement_rejected(self):
        self.base.base.path.write_text("[]")
        with self.assertRaises(ValueError):
            observe_custody_recovery(self.base.base.path,self.claims,self.registry)
    def test_invalid_compromise_flag_rejected(self):
        self.registry["witnesses"]["witness-2"]["compromised"]="false"
        with self.assertRaisesRegex(ValueError,"INVALID_COMPROMISE_FLAG"):self.assess()
    def test_duplicate_controller_no_false_authority(self):
        for i in range(4):self.registry["witnesses"][f"witness-{i}"]["controller_id"]="one"
        self.assertFalse(self.assess()["recovery_authorized"])
    def test_quorum_below_three_rejected(self):
        with self.assertRaisesRegex(ValueError,"QUORUM_BELOW_THREE"):
            qualify_custody(self.claims,self.registry,2)
if __name__=="__main__":unittest.main()

#!/usr/bin/env python3
"""RUST-190 real Ed25519 succession disputes and historical one-vote bounds."""
import base64
import hashlib
import subprocess
import unittest
from pathlib import Path
from reconcile_external_trace_rust175 import canonical
from succession_authority_rust190 import intent,verify_succession,arbitrate_successions
from test_custodian_rejoin_rust189 import RejoinCases

class SuccessionCases(unittest.TestCase):
    @classmethod
    def setUpClass(cls):RejoinCases.setUpClass()
    @classmethod
    def tearDownClass(cls):RejoinCases.tearDownClass()
    def setUp(self):
        self.fixture=RejoinCases("test_rejoin_is_hold_not_independent_custody")
        self.fixture.setUp()
        self.claim=self.make_claim()
    def tearDown(self):self.fixture.tearDown()
    def signature(self,document,index):
        path=self.fixture.base.folder
        data=path/f"succession-{index}.bin"
        sig=path/f"succession-sig-{index}.bin"
        data.write_bytes(canonical(document))
        subprocess.run(["openssl","pkeyutl","-sign","-inkey",
            str(self.fixture.base.keys[index][0]),"-rawin","-in",
            str(data),"-out",str(sig)],check=True,capture_output=True)
        return base64.b64encode(sig.read_bytes()).decode()
    def make_claim(self,nonce="e"*64,new_custodian=None,pin=True):
        f=self.fixture
        replacement=f.replacement
        if new_custodian is not None:
            replacement=f.make_replacement(custodian_id=new_custodian)
        doc=intent("id-0",f.pin,f.absence["document"]["head_sha256"],
                   f.prior["trusted_key_sha256"],replacement["trusted_key_sha256"],
                   replacement["document"]["custodian_id"],"202",nonce)
        return {"intent":doc,"old_signature":self.signature(doc,0),
                "new_signature":self.signature(doc,3),
                "old_public_pem":f.prior["public_key_pem"],
                "new_public_pem":replacement["public_key_pem"],
                "replacement_claim":replacement,
                "trusted_intent_pin":hashlib.sha256(canonical(doc)).hexdigest() if pin else None}
    def verify(self,claim=None):
        f=self.fixture
        return verify_succession(self.claim if claim is None else claim,
                f.prior,f.absence,f.registry,"id-0",f.pin)
    def arbitration(self,claims):
        f=self.fixture
        return arbitrate_successions(claims,f.prior,f.absence,f.registry,"id-0",f.pin)
    def test_signed_succession_still_hold(self):
        r=self.arbitration([self.claim])
        self.assertEqual(r["status"],"HOLD_SUCCESSION_AUTHORITY_UNVERIFIED")
        self.assertEqual(r["stable_identity_votes"],1)
        self.assertFalse(r["succession_finality_verified"])
    def test_competing_signed_successions_retained(self):
        other=self.make_claim(nonce="f"*64,new_custodian="custodian-4")
        result=self.arbitration([self.claim,other])
        self.assertEqual(result["status"],"HOLD_CONTESTED_SIGNED_SUCCESSIONS")
        self.assertEqual(len(result["claims"]),2)
        self.assertIsNone(result["selected_successor"])
        self.assertEqual(result["stable_identity_votes"],1)
    def test_old_signature_missing(self):
        self.claim["old_signature"]=""
        with self.assertRaises(ValueError):self.verify()
    def test_new_signature_missing(self):
        self.claim["new_signature"]=""
        with self.assertRaises(ValueError):self.verify()
    def test_old_signature_replaced(self):
        self.claim["old_signature"]=self.claim["new_signature"]
        with self.assertRaises(ValueError):self.verify()
    def test_new_signature_replaced(self):
        self.claim["new_signature"]=self.claim["old_signature"]
        with self.assertRaises(ValueError):self.verify()
    def test_fixed_intent_pin_rejects_resigning(self):
        doc=self.claim["intent"]
        doc["nonce_sha256"]="f"*64
        self.claim["old_signature"]=self.signature(doc,0)
        self.claim["new_signature"]=self.signature(doc,3)
        with self.assertRaisesRegex(ValueError,"FIXED_SUCCESSION_INTENT_CONFLICT"):self.verify()
    def test_prior_checkpoint_change(self):
        self.claim["intent"]["prior_checkpoint_sha256"]="0"*64
        with self.assertRaisesRegex(ValueError,"PRIOR_CHECKPOINT_CONFLICT"):self.verify()
    def test_absence_window_change(self):
        self.claim["intent"]["absence_head_sha256"]="0"*64
        with self.assertRaisesRegex(ValueError,"ABSENCE_HEAD_CONFLICT"):self.verify()
    def test_new_key_substitution(self):
        self.claim["intent"]["new_key_sha256"]="0"*64
        with self.assertRaisesRegex(ValueError,"SUCCESSION_KEY_SUBSTITUTION"):self.verify()
    def test_replaced_successor_custodian(self):
        self.claim["intent"]["replacement_custodian_id"]="another"
        with self.assertRaisesRegex(ValueError,"SUCCESSION_ANCESTRY_OR_CUSTODIAN_CONFLICT"):self.verify()
    def test_repeated_intent_rejected(self):
        with self.assertRaisesRegex(ValueError,"REPLAYED_SUCCESSION_INTENT"):
            self.arbitration([self.claim,self.claim])
    def test_replacement_checkpoint_signature_tamper(self):
        self.claim["replacement_claim"]["signature_b64"]="bad"
        with self.assertRaises(ValueError):self.verify()
    def test_historical_checkpoint_signature_tamper(self):
        self.fixture.prior["signature_b64"]="bad"
        with self.assertRaises(ValueError):self.verify()
    def test_signature_tamper(self):
        self.claim["new_signature"]="invalid"
        with self.assertRaises(ValueError):self.verify()
    def test_claim_schema_injection(self):
        self.claim["authorized"]=True
        with self.assertRaisesRegex(ValueError,"INVALID_SUCCESSION_CLAIM"):self.verify()
    def test_caller_pin_absent_does_not_prove_custody(self):
        candidate=self.make_claim(pin=False)
        result=self.arbitration([candidate])
        self.assertFalse(result["external_authority_verified"])
        self.assertFalse(result["independent_custody_verified"])
if __name__=="__main__":
    unittest.main()

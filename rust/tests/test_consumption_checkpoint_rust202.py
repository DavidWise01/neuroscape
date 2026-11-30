#!/usr/bin/env python3
"""RUST-202: real Ed25519 checkpoint claims and externally fixed archive parity."""
import base64
import copy
import hashlib
import json
import subprocess
import unittest
from pathlib import Path
from reconcile_external_trace_rust175 import canonical
from consumption_evidence_rust201 import load
from consumption_checkpoint_rust202 import checkpoint,digest,verify_checkpoint_claims,observe_checkpoint
from test_consumption_evidence_rust201 import SignedEvidenceCases

class CheckpointCases(unittest.TestCase):
    @classmethod
    def setUpClass(cls):SignedEvidenceCases.setUpClass()
    @classmethod
    def tearDownClass(cls):SignedEvidenceCases.tearDownClass()
    def setUp(self):
        self.fixture=SignedEvidenceCases("test_complete_signed_evidence_retained")
        self.fixture.setUp()
        self.head=self.fixture.commit()["head_sha256"]
        self.keys=self.fixture.base.fixture.keys
        self.prior="0"*64
        self.doc=checkpoint("neuroscape-consumption",1,self.head,
                  digest(load(self.fixture.path)),self.prior,1)
        self.pin=digest(self.doc)
        self.trusted={f"external-{i}":self.keys[i][2] for i in range(4)}
        self.claims=[self.claim(i) for i in range(3)]
    def tearDown(self):self.fixture.tearDown()
    def sign(self,doc,i):
        base=Path(self.fixture.tmp.name)
        data=base/f"checkpoint-{i}.bin";sig=base/f"checkpoint-{i}.sig"
        data.write_bytes(canonical(doc))
        subprocess.run(["openssl","pkeyutl","-sign","-inkey",
              str(self.keys[i][0]),"-rawin","-in",str(data),
              "-out",str(sig)],check=True,capture_output=True)
        return base64.b64encode(sig.read_bytes()).decode()
    def claim(self,i,document=None):
        doc=copy.deepcopy(self.doc if document is None else document)
        return {"checkpoint":doc,"witness_id":f"external-{i}",
                "public_key_pem":self.keys[i][1],
                "signature_b64":self.sign(doc,i)}
    def verify(self,claims=None,pin=None,prior=None):
        return verify_checkpoint_claims(self.claims if claims is None else claims,
                self.trusted,self.pin if pin is None else pin,
                self.prior if prior is None else prior)
    def observe(self,claims=None,pin=None):
        return observe_checkpoint(self.fixture.path,
                self.claims if claims is None else claims,
                self.trusted,self.pin if pin is None else pin,self.prior)
    def test_three_signed_checkpoint_claims_match(self):
        result=self.observe()
        self.assertTrue(result["archive_verified"])
        self.assertTrue(result["historical_signatures_reverified"])
    def test_signed_agreement_never_grants_authority(self):
        result=self.verify()
        self.assertEqual(result["status"],"HOLD_SIGNED_CHECKPOINT_PARITY_INDEPENDENCE_UNPROVEN")
        self.assertFalse(result["recovery_authorized"])
    def test_fixed_outside_checkpoint_detects_change(self):
        result=self.verify(pin="f"*64)
        self.assertEqual(result["status"],"HOLD_FIXED_OUTSIDE_CHECKPOINT_CONFLICT")
        self.assertIsNone(result["candidate"])
    def test_two_signers_insufficient(self):
        with self.assertRaisesRegex(ValueError,"INSUFFICIENT_CHECKPOINT_CLAIMS"):
            self.verify(self.claims[:2])
    def test_signed_minority_fork_retained(self):
        fork=dict(self.doc);fork["archive_sha256"]="e"*64
        result=self.verify([self.claim(0),self.claim(1),self.claim(2,fork)])
        self.assertEqual(result["status"],"HOLD_SIGNED_CHECKPOINT_SPLIT_BRAIN")
        self.assertEqual(len(result["branches"]),2)
        self.assertIsNone(result["candidate"])
    def test_extra_fourth_fork_still_holds(self):
        fork=dict(self.doc);fork["archive_sha256"]="e"*64
        result=self.verify(self.claims+[self.claim(3,fork)])
        self.assertEqual(result["status"],"HOLD_SIGNED_CHECKPOINT_SPLIT_BRAIN")
    def test_duplicate_witness_rejected(self):
        with self.assertRaisesRegex(ValueError,"DUPLICATE_OR_UNKNOWN_CHECKPOINT_WITNESS"):
            self.verify([self.claims[0],self.claims[1],copy.deepcopy(self.claims[1])])
    def test_reused_witness_key_rejected(self):
        self.trusted["external-2"]=self.trusted["external-1"]
        with self.assertRaisesRegex(ValueError,"REUSED_CHECKPOINT_SIGNER_KEY"):
            self.verify()
    def test_forged_signature_rejected(self):
        self.claims[1]["signature_b64"]="forged"
        with self.assertRaises(ValueError):self.verify()
    def test_replaced_public_key_rejected(self):
        self.claims[0]["public_key_pem"]=self.keys[3][1]
        with self.assertRaises(ValueError):self.verify()
    def test_wrong_parent_checkpoint_rejected(self):
        with self.assertRaisesRegex(ValueError,"CHECKPOINT_ANCESTRY_CONFLICT"):
            self.verify(prior="f"*64)
    def test_recomputed_local_archive_hash_cannot_replace_signed_evidence(self):
        rows=load(self.fixture.path)
        rows[0]["evidence"]["envelopes"][0]["signature_b64"]="forged"
        from issued_challenge_rust199 import digest as edigest
        rows[0]["evidence_sha256"]=edigest(rows[0]["evidence"])
        self.fixture.path.write_text(json.dumps(rows))
        with self.assertRaises(ValueError):self.observe()
    def test_missing_archive_with_fixed_pin_rejected(self):
        self.fixture.path.unlink()
        with self.assertRaises(ValueError):self.observe()
    def test_extra_archive_record_rejected(self):
        rows=load(self.fixture.path)
        rows.append(copy.deepcopy(rows[0]))
        self.fixture.path.write_text(json.dumps(rows))
        with self.assertRaises(ValueError):self.observe()
    def test_noncanonical_claim_rejected(self):
        self.claims[0]["checkpoint"]["injected"]=True
        with self.assertRaisesRegex(ValueError,"INVALID_CHECKPOINT_SCHEMA"):
            self.verify()
    def test_external_independence_stays_unverified(self):
        result=self.observe()
        self.assertFalse(result["independent_custody_verified"])
if __name__=="__main__":
    unittest.main()

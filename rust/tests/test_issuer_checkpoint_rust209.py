#!/usr/bin/env python3
"""RUST-209 real Ed25519 checkpoint, archive replay, and coordinated replacement tests."""
import base64
import copy
import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from reconcile_external_trace_rust175 import canonical
from test_durable_issuer_rust208 import DurableIssuerCases
from durable_issuer_rust208 import load
from issuer_checkpoint_rust209 import checkpoint,qualify_claims,observe_archive
from publication_sessions_rust205 import digest

class IssuerCheckpointCases(unittest.TestCase):
    @classmethod
    def setUpClass(cls):DurableIssuerCases.setUpClass()
    @classmethod
    def tearDownClass(cls):DurableIssuerCases.tearDownClass()
    def setUp(self):
        self.base=DurableIssuerCases("test_atomic_retains_all_signed_issuers")
        self.base.setUp()
        self.stored=self.base.commit()
        self.tmp=tempfile.TemporaryDirectory(prefix="rust209-")
        self.keys=[]
        for index in range(4):
            private=Path(self.tmp.name)/f"checkpoint-{index}.key"
            public=Path(self.tmp.name)/f"checkpoint-{index}.pub"
            subprocess.run(["openssl","genpkey","-algorithm","ED25519","-out",str(private)],
                           check=True,capture_output=True)
            subprocess.run(["openssl","pkey","-in",str(private),"-pubout","-out",str(public)],
                           check=True,capture_output=True)
            der=subprocess.run(["openssl","pkey","-pubin","-in",str(public),"-pubout",
                               "-outform","DER"],check=True,capture_output=True).stdout
            import hashlib
            self.keys.append((private,public.read_text(),hashlib.sha256(der).hexdigest()))
        self.trusted={f"custodian-{i}":self.keys[i][2] for i in range(4)}
        self.parent="0"*64
        self.doc=checkpoint("neuroscape-issuer-evidence",digest(load(self.base.path)),
                  self.stored["head_sha256"],1,self.parent,1)
        self.pin=digest(self.doc)
        self.claims=[self.sign(i) for i in range(3)]
    def tearDown(self):
        self.tmp.cleanup();self.base.tearDown()
    def sign(self,i,document=None):
        doc=copy.deepcopy(self.doc if document is None else document)
        msg=Path(self.tmp.name)/f"message-{i}.bin"
        sig=Path(self.tmp.name)/f"signature-{i}.bin"
        msg.write_bytes(canonical(doc))
        subprocess.run(["openssl","pkeyutl","-sign","-inkey",str(self.keys[i][0]),
              "-rawin","-in",str(msg),"-out",str(sig)],check=True,capture_output=True)
        return {"checkpoint":doc,"custodian_id":f"custodian-{i}",
                "public_key_pem":self.keys[i][1],
                "signature_b64":base64.b64encode(sig.read_bytes()).decode()}
    def check(self):
        return qualify_claims(self.claims,self.trusted,self.pin,self.parent)
    def observe(self):
        return observe_archive(self.base.path,self.claims,self.trusted,self.pin,self.parent)
    def test_three_signed_checkpoints_hold(self):
        r=self.check()
        self.assertEqual(r["status"],"HOLD_ISSUER_CHECKPOINT_PARITY_INDEPENDENCE_UNVERIFIED")
        self.assertFalse(r["recovery_authorized"])
    def test_full_durable_issuer_archive_replayed(self):
        self.assertTrue(self.observe()["archive_signature_replay_verified"])
    def test_outside_pin_rejects_coordinated_repin(self):
        self.pin="f"*64
        self.assertEqual(self.check()["status"],"HOLD_EXTERNALLY_PINNED_ISSUER_CHECKPOINT_CONFLICT")
    def test_signed_minority_fork_preserved(self):
        fork=copy.deepcopy(self.doc)
        fork["evidence_sha256"]="f"*64
        self.claims[2]=self.sign(2,fork)
        self.assertEqual(len(self.check()["branches"]),2)
        self.assertEqual(self.check()["status"],"HOLD_CONFLICTING_SIGNED_ISSUER_CHECKPOINTS")
    def test_extra_fourth_signed_fork_still_hold(self):
        fork=copy.deepcopy(self.doc);fork["evidence_sha256"]="e"*64
        self.claims.append(self.sign(3,fork))
        self.assertEqual(self.check()["status"],"HOLD_CONFLICTING_SIGNED_ISSUER_CHECKPOINTS")
    def test_duplicate_custodian_rejected(self):
        self.claims[2]=copy.deepcopy(self.claims[0])
        with self.assertRaisesRegex(ValueError,"DUPLICATE_OR_UNTRUSTED_ISSUER_CUSTODIAN"):
            self.check()
    def test_shared_trust_root_rejected(self):
        self.trusted["custodian-2"]=self.trusted["custodian-1"]
        with self.assertRaisesRegex(ValueError,"REUSED_ISSUER_CUSTODIAN_SIGNER"):
            self.check()
    def test_forged_checkpoint_signature_rejected(self):
        self.claims[0]["signature_b64"]="forged"
        with self.assertRaises(ValueError):self.check()
    def test_substituted_public_key_rejected(self):
        self.claims[0]["public_key_pem"]=self.keys[3][1]
        with self.assertRaises(ValueError):self.check()
    def test_checkpoint_ancestor_repin_rejected(self):
        self.parent="f"*64
        with self.assertRaisesRegex(ValueError,"ISSUER_CHECKPOINT_ANCESTRY_CONFLICT"):
            self.check()
    def test_deleted_archive_fails_against_pin(self):
        self.base.path.unlink()
        with self.assertRaises(ValueError):self.observe()
    def test_rewritten_archive_fails_historical_signature_replay(self):
        rows=load(self.base.path)
        rows[0]["evidence"]["issued"][0]["signature_b64"]="forged"
        rows[0]["evidence_sha256"]=digest(rows[0]["evidence"])
        self.base.path.write_text(json.dumps(rows))
        with self.assertRaises(ValueError):self.observe()
    def test_archive_body_substitution_fails_fixed_checkpoint(self):
        rows=load(self.base.path)
        rows[0]["noncanonical"]=True
        self.base.path.write_text(json.dumps(rows))
        with self.assertRaises(ValueError):self.observe()
    def test_insufficient_signed_custodians_rejected(self):
        self.claims=self.claims[:2]
        with self.assertRaisesRegex(ValueError,"INSUFFICIENT_ISSUER_CHECKPOINT_CLAIMS"):
            self.check()
    def test_agreement_does_not_prove_independent_custody(self):
        self.assertFalse(self.observe()["external_custody_independence_verified"])
    def test_external_pin_is_caller_supplied_not_actually_acquired(self):
        result=self.observe()
        self.assertFalse(result["recovery_authorized"])
if __name__=="__main__":unittest.main()

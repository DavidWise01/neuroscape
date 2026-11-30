#!/usr/bin/env python3
"""RUST-186: genuine signed checkpoint, rollback, and custodian substitution tests."""
import base64
import hashlib
import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from reconcile_external_trace_rust175 import canonical
from signed_recovery_rust186 import checkpoint,verify_attestation,recover_signed
from revocation_ledger_rust183 import entry_digest,GENESIS
from test_revocation_ledger_rust183 import LedgerCases

def cmd(*args):
    return subprocess.run(["openssl",*args],capture_output=True,check=True).stdout

class SignedRecoveryCases(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        LedgerCases.setUpClass()
        cls.ledger_factory=LedgerCases(methodName="test_complete_two_rotations")
        cls.key_dir=tempfile.TemporaryDirectory(prefix="rust186-keys-")
        root=Path(cls.key_dir.name)
        cls.private=root/"key.pem"
        cmd("genpkey","-algorithm","ED25519","-out",str(cls.private))
        cls.public=cmd("pkey","-in",str(cls.private),"-pubout")
        pub=root/"public.pem";pub.write_bytes(cls.public)
        cls.key_pin=hashlib.sha256(cmd("pkey","-pubin","-in",str(pub),
                                      "-pubout","-outform","DER")).hexdigest()
        other=root/"other.pem";cmd("genpkey","-algorithm","ED25519","-out",str(other))
        cls.other_public=cmd("pkey","-in",str(other),"-pubout")
    @classmethod
    def tearDownClass(cls):
        cls.key_dir.cleanup()
        LedgerCases.tearDownClass()
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(prefix="rust186-ledger-")
        self.base=Path(self.temp.name)
        self.path=self.base/"ledger.json"
        self.rows=self.ledger_factory.ledger()
        self.path.write_text(json.dumps(self.rows))
        self.doc=checkpoint("custodian-A",1,1,entry_digest(self.rows[0]),
                            self.ledger_factory.keys[0][2],None,"f"*64)
        self.signature=self.sign(self.doc)
    def tearDown(self):
        self.temp.cleanup()
    def sign(self,document):
        inp=self.base/"input.bin";sig=self.base/"sig.bin"
        inp.write_bytes(canonical(document))
        cmd("pkeyutl","-sign","-inkey",str(self.private),"-rawin",
            "-in",str(inp),"-out",str(sig))
        return base64.b64encode(sig.read_bytes()).decode()
    def verify(self,**args):
        return verify_attestation(args.get("doc",self.doc),args.get("signature",self.signature),
                                  args.get("public",self.public),args.get("pin",self.key_pin),
                                  args.get("minimum",None),args.get("previous",None))
    def test_real_attestation_signature(self):
        result=self.verify()
        self.assertEqual(result["status"],"SIGNED_CHECKPOINT_VALID_PROVENANCE_UNVERIFIED")
        self.assertFalse(result["independent_custody_verified"])
    def test_signed_recovery_from_prior_checkpoint(self):
        out=recover_signed(self.path,self.doc,self.signature,self.public,
                           self.key_pin,self.verify()["checkpoint_sha256"])
        self.assertEqual(out["records"],2)
        self.assertFalse(out["external_rollback_protection_verified"])
    def test_wrong_signer_public_key(self):
        with self.assertRaisesRegex(ValueError,"PUBLIC_KEY_SUBSTITUTION"):
            self.verify(public=self.other_public)
    def test_wrong_trusted_key_pin(self):
        with self.assertRaisesRegex(ValueError,"PUBLIC_KEY_SUBSTITUTION"):
            self.verify(pin="0"*64)
    def test_changed_count_invalidates_signature(self):
        doc=dict(self.doc);doc["records"]=2
        with self.assertRaisesRegex(ValueError,"SIGNATURE_INVALID"):
            self.verify(doc=doc)
    def test_changed_head_invalidates_signature(self):
        doc=dict(self.doc);doc["head_sha256"]="0"*64
        with self.assertRaisesRegex(ValueError,"SIGNATURE_INVALID"):
            self.verify(doc=doc)
    def test_corrupt_signature_rejected(self):
        with self.assertRaises(ValueError):self.verify(signature="corrupt")
    def test_coordinated_replacement_rejected_by_fixed_pin(self):
        doc=dict(self.doc);doc["head_sha256"]="e"*64
        signed=self.sign(doc)
        with self.assertRaisesRegex(ValueError,"COORDINATED_CHECKPOINT_REPLACEMENT"):
            self.verify(doc=doc,signature=signed,minimum=self.verify()["checkpoint_sha256"])
    def test_missing_ledger_rejected(self):
        self.path.unlink()
        with self.assertRaises(ValueError):
            recover_signed(self.path,self.doc,self.signature,self.public,self.key_pin)
    def test_rolled_back_ledger_rejected(self):
        self.path.write_text("[]")
        with self.assertRaises(ValueError):
            recover_signed(self.path,self.doc,self.signature,self.public,self.key_pin)
    def test_pinned_checkpoint_catches_unchanged_signer_repin(self):
        doc=dict(self.doc);doc["nonce_sha256"]="e"*64
        new_signature=self.sign(doc)
        with self.assertRaisesRegex(ValueError,"COORDINATED_CHECKPOINT_REPLACEMENT"):
            self.verify(doc=doc,signature=new_signature,minimum=self.verify()["checkpoint_sha256"])
    def test_invalid_schema_rejected(self):
        doc=dict(self.doc);doc["verified"]=True
        with self.assertRaises(ValueError):self.verify(doc=doc)
    def test_correct_ancestry_success(self):
        previous=self.doc
        doc=checkpoint("custodian-A",2,2,entry_digest(self.rows[1]),
                        self.ledger_factory.keys[0][2],
                        hashlib.sha256(canonical(previous)).hexdigest(),"e"*64)
        out=self.verify(doc=doc,signature=self.sign(doc),previous=previous,
                        minimum=hashlib.sha256(canonical(previous)).hexdigest())
        self.assertEqual(out["records"],2)
    def test_forked_parent_rejected(self):
        doc=checkpoint("custodian-A",2,2,entry_digest(self.rows[1]),
                        self.ledger_factory.keys[0][2],"0"*64,"e"*64)
        with self.assertRaisesRegex(ValueError,"CHECKPOINT_ANCESTRY_REWRITE"):
            self.verify(doc=doc,signature=self.sign(doc),previous=self.doc)
    def test_controller_substitution_rejected(self):
        doc=checkpoint("custodian-B",2,2,entry_digest(self.rows[1]),
                        self.ledger_factory.keys[0][2],
                        hashlib.sha256(canonical(self.doc)).hexdigest(),"e"*64)
        with self.assertRaisesRegex(ValueError,"CUSTODIAN_OR_GENESIS_SUBSTITUTION"):
            self.verify(doc=doc,signature=self.sign(doc),previous=self.doc)
    def test_backward_sequence_rejected(self):
        doc=checkpoint("custodian-A",1,2,entry_digest(self.rows[1]),
                        self.ledger_factory.keys[0][2],
                        hashlib.sha256(canonical(self.doc)).hexdigest(),"e"*64)
        with self.assertRaisesRegex(ValueError,"CHECKPOINT_ROLLBACK"):
            self.verify(doc=doc,signature=self.sign(doc),previous=self.doc)
if __name__=="__main__":
    unittest.main()

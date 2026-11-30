#!/usr/bin/env python3
"""RUST-182: real OpenSSL dual-signature rotation qualification fixtures.

Ephemeral Ed25519 private keys exist only inside a temporary test directory.
No synthetic test key is an independently held production witness.
"""
import base64
import hashlib
import subprocess
import tempfile
import unittest
from pathlib import Path
from reconcile_external_trace_rust175 import canonical
from key_rotation_rust182 import transition,qualify_rotation

def run(*args):
    return subprocess.run(["openssl",*args],check=True,capture_output=True).stdout

class RotationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp=tempfile.TemporaryDirectory(prefix="rust182-tests-")
        cls.base=Path(cls.tmp.name)
        cls.keys=[]
        for i in range(3):
            private=cls.base/f"private-{i}.pem"
            run("genpkey","-algorithm","ED25519","-out",str(private))
            public=run("pkey","-in",str(private),"-pubout")
            pubpath=cls.base/f"public-{i}.pem"
            pubpath.write_bytes(public)
            der=run("pkey","-pubin","-in",str(pubpath),"-pubout","-outform","DER")
            cls.keys.append((private,public,hashlib.sha256(der).hexdigest()))
    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()
    def signed(self):
        document=transition("201","a"*40,"b"*64,"c"*64,5,self.keys[0][2],self.keys[1][2])
        message=self.base/"rotation.bin";message.write_bytes(canonical(document))
        signatures=[]
        for i in range(2):
            sig=self.base/f"sig-{i}.bin"
            run("pkeyutl","-sign","-inkey",str(self.keys[i][0]),"-rawin",
                "-in",str(message),"-out",str(sig))
            signatures.append(base64.b64encode(sig.read_bytes()).decode("ascii"))
        return document,signatures
    def check(self,document,signatures,**changes):
        return qualify_rotation(document,signatures[0],signatures[1],
               changes.get("old_pub",self.keys[0][1]),changes.get("new_pub",self.keys[1][1]),
               changes.get("prior_pin",self.keys[0][2]),
               changes.get("ancestor","b"*64),changes.get("source","a"*40),
               changes.get("used",[]),changes.get("revoked",[]))
    def test_real_dual_signatures_hold_custody(self):
        doc,sig=self.signed()
        r=self.check(doc,sig)
        self.assertEqual(r["status"],"DUAL_SIGNATURES_VALID_CUSTODY_UNVERIFIED")
        self.assertFalse(r["independent_custody_verified"])
    def test_retiring_key_marked_proposed_revoked(self):
        doc,sig=self.signed()
        self.assertIn(self.keys[0][2],self.check(doc,sig)["proposed_revoked_keys"])
    def test_absent_retiring_signature_rejected(self):
        doc,sig=self.signed();sig[0]=""
        with self.assertRaises(ValueError):self.check(doc,sig)
    def test_absent_replacement_signature_rejected(self):
        doc,sig=self.signed();sig[1]=""
        with self.assertRaises(ValueError):self.check(doc,sig)
    def test_wrong_replacement_signature_rejected(self):
        doc,sig=self.signed();sig[1]=sig[0]
        with self.assertRaisesRegex(ValueError,"SIGNATURE_INVALID"):self.check(doc,sig)
    def test_replacement_key_substitution_rejected(self):
        doc,sig=self.signed()
        with self.assertRaisesRegex(ValueError,"PUBLIC_KEY_SUBSTITUTION"):
            self.check(doc,sig,new_pub=self.keys[2][1])
    def test_retiring_key_substitution_rejected(self):
        doc,sig=self.signed()
        with self.assertRaisesRegex(ValueError,"PUBLIC_KEY_SUBSTITUTION"):
            self.check(doc,sig,old_pub=self.keys[2][1])
    def test_unpinned_retiring_key_rejected(self):
        doc,sig=self.signed()
        with self.assertRaisesRegex(ValueError,"NOT_PREPINNED"):
            self.check(doc,sig,prior_pin=self.keys[2][2])
    def test_replayed_transition_rejected(self):
        doc,sig=self.signed();h=hashlib.sha256(canonical(doc)).hexdigest()
        with self.assertRaisesRegex(ValueError,"REPLAYED_ROTATION"):
            self.check(doc,sig,used=[h])
    def test_revoked_old_key_rejected(self):
        doc,sig=self.signed()
        with self.assertRaisesRegex(ValueError,"REVOKED_RETIRING_KEY"):
            self.check(doc,sig,revoked=[self.keys[0][2]])
    def test_revoked_new_key_rejected(self):
        doc,sig=self.signed()
        with self.assertRaisesRegex(ValueError,"REVOKED_REPLACEMENT_KEY"):
            self.check(doc,sig,revoked=[self.keys[1][2]])
    def test_changed_nonce_invalidates_signatures(self):
        doc,sig=self.signed();doc["nonce_sha256"]="d"*64
        with self.assertRaisesRegex(ValueError,"SIGNATURE_INVALID"):self.check(doc,sig)
    def test_changed_epoch_rejected(self):
        doc,sig=self.signed();doc["epoch_after"]=99
        with self.assertRaisesRegex(ValueError,"NONCANONICAL_ROTATION"):self.check(doc,sig)
    def test_changed_ancestor_rejected(self):
        doc,sig=self.signed();doc["ancestor_sha256"]="d"*64
        with self.assertRaisesRegex(ValueError,"ANCESTOR_CONFLICT"):self.check(doc,sig)
    def test_changed_source_rejected(self):
        doc,sig=self.signed();doc["source_commit"]="e"*40
        with self.assertRaisesRegex(ValueError,"SOURCE_COMMIT_SUBSTITUTION"):
            self.check(doc,sig)
    def test_same_key_rotation_rejected(self):
        with self.assertRaisesRegex(ValueError,"SAME_KEY_ROTATION"):
            transition("201","a"*40,"b"*64,"c"*64,5,self.keys[0][2],self.keys[0][2])
    def test_schema_injection_rejected(self):
        doc,sig=self.signed();doc["custody_verified"]=True
        with self.assertRaisesRegex(ValueError,"SCHEMA"):self.check(doc,sig)
    def test_revocation_does_not_mutate_caller(self):
        doc,sig=self.signed();revocations=[]
        self.check(doc,sig,revoked=revocations)
        self.assertEqual(revocations,[])
if __name__=="__main__":
    unittest.main()

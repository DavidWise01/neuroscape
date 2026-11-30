#!/usr/bin/env python3
"""RUST-181: genuine OpenSSL Ed25519 positive / adversarial signature tests.

Private test keys are generated in a temporary directory and never committed.
No result establishes external witness custody.
"""
import base64
import hashlib
import subprocess
import tempfile
import unittest
from pathlib import Path
from reconcile_external_trace_rust175 import canonical
from witness_challenge_rust180 import challenge
from verify_ed25519_rust181 import verify_signed_challenge

def cmd(*args):
    result=subprocess.run(["openssl",*args],check=True,capture_output=True)
    return result.stdout
class Ed25519Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp=tempfile.TemporaryDirectory(prefix="rust181-test-")
        cls.root=Path(cls.temp.name)
        cls.priv=cls.root/"key.pem"
        cls.pub=cls.root/"public.pem"
        cmd("genpkey","-algorithm","ED25519","-out",str(cls.priv))
        cls.pub.write_bytes(cmd("pkey","-in",str(cls.priv),"-pubout"))
        cls.spki=cmd("pkey","-pubin","-in",str(cls.pub),"-pubout","-outform","DER")
        cls.key_hash=hashlib.sha256(cls.spki).hexdigest()
    @classmethod
    def tearDownClass(cls):
        cls.temp.cleanup()
    def make(self):
        c=challenge("200","a"*40,"b"*64,"c"*64,"d"*64)
        data=self.root/"data.bin";sig=self.root/"signature.bin"
        data.write_bytes(canonical(c))
        cmd("pkeyutl","-sign","-inkey",str(self.priv),"-rawin","-in",str(data),"-out",str(sig))
        return c,base64.b64encode(sig.read_bytes()).decode("ascii")
    def verify(self,c,s,**kwargs):
        return verify_signed_challenge(c,s,kwargs.get("pub",self.pub.read_bytes()),
               kwargs.get("pin",self.key_hash),kwargs.get("used",[]),
               kwargs.get("source","a"*40),kwargs.get("ancestor","b"*64))
    def test_real_signature_verifies(self):
        c,s=self.make()
        out=self.verify(c,s)
        self.assertEqual(out["status"],"SIGNATURE_VALID_CUSTODY_UNVERIFIED")
        self.assertFalse(out["independent_custody_verified"])
    def test_source_change_rejected(self):
        c,s=self.make();c["source_commit"]="f"*40
        with self.assertRaises(ValueError):self.verify(c,s)
    def test_trace_change_invalidates_signature(self):
        c,s=self.make();c["trace_sha256"]="f"*64
        with self.assertRaisesRegex(ValueError,"SIGNATURE_INVALID"):self.verify(c,s)
    def test_nonce_change_invalidates_signature(self):
        c,s=self.make();c["nonce_sha256"]="f"*64
        with self.assertRaisesRegex(ValueError,"SIGNATURE_INVALID"):self.verify(c,s)
    def test_ancestor_change_rejected(self):
        c,s=self.make();c["ancestor_sha256"]="f"*64
        with self.assertRaises(ValueError):self.verify(c,s)
    def test_replayed_challenge_rejected(self):
        c,s=self.make()
        with self.assertRaisesRegex(ValueError,"ALREADY_USED"):
            self.verify(c,s,used=[hashlib.sha256(canonical(c)).hexdigest()])
    def test_wrong_key_pin_rejected(self):
        c,s=self.make()
        with self.assertRaisesRegex(ValueError,"PUBLIC_KEY_SUBSTITUTION"):
            self.verify(c,s,pin="0"*64)
    def test_different_key_rejected(self):
        c,s=self.make()
        second=self.root/"other.pem"
        cmd("genpkey","-algorithm","ED25519","-out",str(second))
        other=cmd("pkey","-in",str(second),"-pubout")
        with self.assertRaises(ValueError):self.verify(c,s,pub=other)
    def test_corrupt_signature_rejected(self):
        c,s=self.make();raw=bytearray(base64.b64decode(s));raw[0]^=1
        with self.assertRaisesRegex(ValueError,"SIGNATURE_INVALID"):
            self.verify(c,base64.b64encode(raw).decode())
    def test_truncated_signature_rejected(self):
        c,s=self.make()
        with self.assertRaisesRegex(ValueError,"SIGNATURE_LENGTH"):
            self.verify(c,base64.b64encode(base64.b64decode(s)[:-1]).decode())
    def test_invalid_base64_rejected(self):
        c,s=self.make()
        with self.assertRaisesRegex(ValueError,"ENCODING"):self.verify(c,"not/base64!")
    def test_extra_challenge_field_rejected(self):
        c,s=self.make();c["independent"]=True
        with self.assertRaises(ValueError):self.verify(c,s)
    def test_source_pin_mismatch_rejected(self):
        c,s=self.make()
        with self.assertRaisesRegex(ValueError,"SOURCE_COMMIT_SUBSTITUTION"):
            self.verify(c,s,source="e"*40)
    def test_ancestor_pin_mismatch_rejected(self):
        c,s=self.make()
        with self.assertRaisesRegex(ValueError,"ANCESTOR_SUBSTITUTION"):
            self.verify(c,s,ancestor="e"*64)
    def test_pem_whitespace_not_key_identity(self):
        c,s=self.make()
        out=self.verify(c,s,pub=self.pub.read_bytes()+b"\n")
        self.assertEqual(out["pinned_public_key_sha256"],self.key_hash)
if __name__=="__main__":
    unittest.main()

#!/usr/bin/env python3
"""RUST-240 direct-IP TLS binding and dual-signed rotation test fixtures."""
import base64
import copy
import hashlib
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from pinned_endpoint_identity_rust239 import identity,canonical
from external_receipt_acquisition_rust238 import sha
from peer_bound_rotation_rust240 import fetch_pinned,rotation_statement,qualify_rotation

class SocketAndRotationCases(unittest.TestCase):
    def setUp(self):
        self.t=tempfile.TemporaryDirectory(prefix="rust240-")
        self.folder=Path(self.t.name)
        self.keys=[];self.pins=[]
        for i in range(2):
            private=self.folder/f"key-{i}.pem"
            public=self.folder/f"pub-{i}.pem"
            subprocess.run(["openssl","genpkey","-algorithm","ED25519",
                            "-out",str(private)],check=True,capture_output=True)
            subprocess.run(["openssl","pkey","-in",str(private),"-pubout",
                            "-out",str(public)],check=True,capture_output=True)
            der=subprocess.run(["openssl","pkey","-pubin","-in",str(public),
                                "-pubout","-outform","DER"],capture_output=True,
                               check=True).stdout
            self.keys.append((private,public.read_text()))
            self.pins.append(hashlib.sha256(der).hexdigest())
        self.old=identity("custodian-a","https://witness.example/receipt.json",
                   self.pins[0],"8.8.8.8",1,"2027-03-01T00:00:00Z","0"*64)
        self.old_pin=sha(canonical(self.old))
        self.new=identity("custodian-a","https://witness.example/receipt.json",
                   self.pins[1],"8.8.8.8",2,"2027-05-01T00:00:00Z",self.old_pin)
        self.doc=rotation_statement("custodian-a",self.old_pin,
                   sha(canonical(self.new)),self.pins[0],self.pins[1],"3"*64,1)
        self.signatures=[self.sign(i,self.doc) for i in range(2)]
    def tearDown(self):self.t.cleanup()
    def sign(self,i,doc):
        private,pem=self.keys[i]
        src=self.folder/f"msg-{i}.bin";out=self.folder/f"sig-{i}.bin"
        src.write_bytes(canonical(doc))
        subprocess.run(["openssl","pkeyutl","-sign","-inkey",str(private),
                       "-rawin","-in",str(src),"-out",str(out)],
                       check=True,capture_output=True)
        return {"public_key_pem":pem,
                "signature_b64":base64.b64encode(out.read_bytes()).decode()}
    def qualify(self,consumed=()):
        return qualify_rotation(self.old,self.new,self.doc,
                  self.signatures[0],self.signatures[1],
                  self.old_pin,self.pins[0],consumed_challenges=consumed)
    def test_two_valid_signatures_remain_hold(self):
        result=self.qualify()
        self.assertEqual(result["status"],"HOLD_RUST240_EXTERNAL_ROTATION_CUSTODY_UNPROVEN")
        self.assertFalse(result["rotation_authorized"])
    def test_never_grants_recovery(self):
        self.assertFalse(self.qualify()["recovery_authorized"])
    def test_old_signature_forgery(self):
        self.signatures[0]["signature_b64"]="forged"
        with self.assertRaises(ValueError):self.qualify()
    def test_new_signature_forgery(self):
        self.signatures[1]["signature_b64"]="forged"
        with self.assertRaises(ValueError):self.qualify()
    def test_replay_blocked(self):
        self.assertEqual(self.qualify([self.doc["challenge_sha256"]])["status"],
                         "HOLD_RUST240_ROTATION_REPLAY")
    def test_prior_identity_repin_blocked(self):
        self.old_pin="f"*64
        self.assertEqual(self.qualify()["status"],"HOLD_RUST240_FROZEN_PREDECESSOR_CONFLICT")
    def test_retiring_key_pin_change(self):
        self.pins[0]="f"*64
        self.assertEqual(self.qualify()["status"],"HOLD_RUST240_FROZEN_PREDECESSOR_CONFLICT")
    def test_new_identity_missing_ancestry(self):
        self.new["prior_identity_sha256"]="f"*64
        self.assertEqual(self.qualify()["status"],"HOLD_RUST240_ROTATION_ANCESTRY_CONFLICT")
    def test_epoch_reversal(self):
        self.new["identity_epoch"]=1
        self.assertEqual(self.qualify()["status"],"HOLD_RUST240_ROTATION_ANCESTRY_CONFLICT")
    def test_custodian_substitution(self):
        self.new["custodian_id"]="attacker"
        self.assertEqual(self.qualify()["status"],"HOLD_RUST240_ROTATION_ANCESTRY_CONFLICT")
    def test_statement_change(self):
        self.doc["challenge_sha256"]="f"*64
        with self.assertRaisesRegex(ValueError,"ED25519_SIGNATURE_INVALID"):
            self.qualify()
    def test_reused_key_rotation_rejected(self):
        with self.assertRaisesRegex(ValueError,"RUST240_UNCHANGED_KEY"):
            rotation_statement("custodian-a",self.old_pin,self.old_pin,
                               self.pins[0],self.pins[0],"3"*64,1)
    def test_no_dns_lookup_in_direct_socket_admission(self):
        class FakeSocket:
            def __enter__(self):return self
            def __exit__(self,*args):pass
        class FakeTLS(FakeSocket):
            def getpeername(self):return ("8.8.8.8",443)
            def sendall(self,payload):
                self.payload=payload
        class FakeContext:
            def wrap_socket(self,sock,server_hostname):
                self.host=server_hostname
                return FakeTLS()
        class FakeResponse:
            def __init__(self,sock):self.sock=sock
            def begin(self):self.status=200
            def getheader(self,key):return None
            def read(self,limit):return b"receipt"
        captured=[]
        def connect(address,timeout):
            captured.append(address)
            return FakeSocket()
        context=FakeContext()
        with patch("peer_bound_rotation_rust240.socket.create_connection",connect),patch(
             "peer_bound_rotation_rust240.ssl.create_default_context",return_value=context),patch(
             "peer_bound_rotation_rust240.http.client.HTTPResponse",FakeResponse),patch(
             "peer_bound_rotation_rust240.socket.getaddrinfo",side_effect=AssertionError("DNS used")):
            result=fetch_pinned(self.old)
        self.assertEqual(captured,[("8.8.8.8",443)])
        self.assertEqual(context.host,"witness.example")
        self.assertEqual(result["bytes"],b"receipt")
    def test_actual_peer_substitution_rejected(self):
        class FakeSocket:
            def __enter__(self):return self
            def __exit__(self,*args):pass
            def getpeername(self):return ("1.1.1.1",443)
        class FakeContext:
            def wrap_socket(self,sock,server_hostname):return FakeSocket()
        with patch("peer_bound_rotation_rust240.socket.create_connection",return_value=FakeSocket()),patch(
             "peer_bound_rotation_rust240.ssl.create_default_context",return_value=FakeContext()):
            with self.assertRaisesRegex(ValueError,"RUST240_SOCKET_PEER_SUBSTITUTION"):
                fetch_pinned(self.old)
    def test_no_unsafe_url(self):
        bad=copy.deepcopy(self.old);bad["endpoint_url"]="http://witness.example/receipt"
        with self.assertRaises(ValueError):fetch_pinned(bad)
    def test_oversize_limit_rejected(self):
        with self.assertRaisesRegex(ValueError,"RUST240_INVALID_BYTE_LIMIT"):
            fetch_pinned(self.old,limit=262145)
    def test_invalid_timeout_rejected(self):
        with self.assertRaisesRegex(ValueError,"RUST240_INVALID_TIMEOUT"):
            fetch_pinned(self.old,timeout=300)
if __name__=="__main__":unittest.main()

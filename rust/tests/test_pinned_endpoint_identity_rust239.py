#!/usr/bin/env python3
"""RUST-239 adversarial endpoint and custody provenance qualification."""
import copy
import json
import tempfile
import unittest
from datetime import datetime,timezone
from pathlib import Path
from pinned_endpoint_identity_rust239 import identity,canonical,qualify_and_acquire
from external_receipt_acquisition_rust238 import sha

class EndpointIdentityCases(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(prefix="rust239-")
        self.folder=Path(self.temp.name)
        self.now=datetime(2026,12,1,tzinfo=timezone.utc)
        self.url="https://custodian.example/receipt.json"
        self.statement={"schema":"rust237-external-transaction-receipt-v1",
                        "custodian_id":"witness-0","sequence":1,
                        "local_head_sha256":"1"*64,
                        "prior_external_sha256":"0"*64,
                        "challenge_sha256":"2"*64}
        self.envelope={"statement":self.statement,
                       "public_key_pem":"simulated-pem","signature_b64":"simulated-signature"}
        self.data=canonical(self.envelope)
        self.receipt_pin=sha(self.data)
        self.manifest=identity("witness-0",self.url,"3"*64,"8.8.8.8",
                       1,"2027-01-01T00:00:00Z","0"*64)
        self.identity_pin=sha(canonical(self.manifest))
    def tearDown(self):self.temp.cleanup()
    def transport(self,url,limit):
        return {"bytes":self.data,"peer_ip":"8.8.8.8",
                "tls_host":"custodian.example","tls_verified":True,
                "redirect_count":0}
    def check(self,transport=None,consumed=()):
        return qualify_and_acquire(self.manifest,self.identity_pin,
              self.receipt_pin,self.folder,
              transport=transport if transport is not None else self.transport,
              now=self.now,consumed_receipts=consumed)
    def test_pinned_receipt_remains_hold(self):
        x=self.check()
        self.assertEqual(x["status"],"HOLD_RUST239_INDEPENDENT_ORIGIN_CUSTODY_UNPROVEN")
        self.assertFalse(x["recovery_authorized"])
        self.assertEqual(Path(x["receipt_archive_path"]).read_bytes(),self.data)
    def test_missing_peer_bound_transport_holds(self):
        x=qualify_and_acquire(self.manifest,self.identity_pin,
                            self.receipt_pin,self.folder,now=self.now)
        self.assertEqual(x["status"],"HOLD_RUST239_NO_PEER_BOUND_TRANSPORT")
    def test_stale_identity_pin(self):
        self.manifest["identity_epoch"]=2
        self.assertEqual(self.check()["status"],"HOLD_RUST239_FROZEN_IDENTITY_CONFLICT")
    def test_expired_identity(self):
        self.now=datetime(2027,2,1,tzinfo=timezone.utc)
        self.assertEqual(self.check()["status"],"HOLD_RUST239_EXPIRED_IDENTITY")
    def test_private_peer_rejected(self):
        def bad(url,limit):
            d=self.transport(url,limit);d["peer_ip"]="127.0.0.1";return d
        with self.assertRaisesRegex(ValueError,"RUST239_NONPUBLIC_PEER"):
            self.check(bad)
    def test_private_manifest_rejected(self):
        with self.assertRaisesRegex(ValueError,"RUST239_NONPUBLIC_PEER"):
            identity("witness-0",self.url,"3"*64,"10.0.0.1",1,
                     "2027-01-01T00:00:00Z","0"*64)
    def test_redirect_rejected(self):
        def bad(url,limit):
            d=self.transport(url,limit);d["redirect_count"]=1;return d
        self.assertEqual(self.check(bad)["status"],"HOLD_RUST239_PEER_OR_TLS_BINDING_CONFLICT")
    def test_wrong_tls_host(self):
        def bad(url,limit):
            d=self.transport(url,limit);d["tls_host"]="attacker.example";return d
        self.assertEqual(self.check(bad)["status"],"HOLD_RUST239_PEER_OR_TLS_BINDING_CONFLICT")
    def test_tls_not_verified(self):
        def bad(url,limit):
            d=self.transport(url,limit);d["tls_verified"]=False;return d
        self.assertEqual(self.check(bad)["status"],"HOLD_RUST239_PEER_OR_TLS_BINDING_CONFLICT")
    def test_peer_address_substitution(self):
        def bad(url,limit):
            d=self.transport(url,limit);d["peer_ip"]="1.1.1.1";return d
        self.assertEqual(self.check(bad)["status"],"HOLD_RUST239_PEER_OR_TLS_BINDING_CONFLICT")
    def test_receipt_byte_repin(self):
        def bad(url,limit):
            d=self.transport(url,limit);d["bytes"]=b"changed";return d
        self.assertEqual(self.check(bad)["status"],"HOLD_RUST239_RECEIPT_REPIN_DETECTED")
    def test_replay_register(self):
        self.assertEqual(self.check(consumed=[self.receipt_pin])["status"],
                         "HOLD_RUST239_REPLAYED_RECEIPT")
    def test_http_endpoint_rejected(self):
        with self.assertRaisesRegex(ValueError,"RUST239_INVALID_ENDPOINT"):
            identity("witness-0","http://custodian.example/receipt",
                     "3"*64,"8.8.8.8",1,"2027-01-01T00:00:00Z","0"*64)
    def test_localhost_url_rejected(self):
        with self.assertRaisesRegex(ValueError,"RUST239_LOCAL_ENDPOINT"):
            identity("witness-0","https://localhost/receipt",
                     "3"*64,"8.8.8.8",1,"2027-01-01T00:00:00Z","0"*64)
    def test_embedded_credentials_rejected(self):
        with self.assertRaisesRegex(ValueError,"RUST239_INVALID_ENDPOINT"):
            identity("witness-0","https://user:pw@custodian.example/receipt",
                     "3"*64,"8.8.8.8",1,"2027-01-01T00:00:00Z","0"*64)
    def test_ip_literal_endpoint_rejected(self):
        with self.assertRaisesRegex(ValueError,"RUST239_IP_LITERAL_ENDPOINT"):
            identity("witness-0","https://8.8.8.8/receipt",
                     "3"*64,"8.8.8.8",1,"2027-01-01T00:00:00Z","0"*64)
    def test_noncanonical_identity_rejected(self):
        self.manifest["schema"]="changed"
        with self.assertRaisesRegex(ValueError,"RUST239_NONCANONICAL_IDENTITY"):
            self.check()
    def test_oversize_receipt_rejected(self):
        def bad(url,limit):
            d=self.transport(url,limit);d["bytes"]=b"x"*(limit+1);return d
        with self.assertRaisesRegex(ValueError,"RUST239_INVALID_RECEIPT_BYTES"):
            self.check(bad)

if __name__=="__main__":unittest.main()

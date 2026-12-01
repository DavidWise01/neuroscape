#!/usr/bin/env python3
"""RUST-241 historical key revocation, frozen identity and session replay."""
import base64
import copy
import hashlib
import subprocess
import tempfile
import unittest
from pathlib import Path
from pinned_endpoint_identity_rust239 import identity,canonical
from external_receipt_acquisition_rust238 import sha
from historical_rotation_survival_rust241 import receipt,qualify,GENESIS

class HistoricalRotationCases(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(prefix="rust241-")
        folder=Path(self.tmp.name)
        self.keys=[];self.pins=[]
        for i in range(2):
            key=folder/f"key-{i}.pem";pub=folder/f"pub-{i}.pem"
            subprocess.run(["openssl","genpkey","-algorithm","ED25519",
                            "-out",str(key)],check=True,capture_output=True)
            subprocess.run(["openssl","pkey","-in",str(key),"-pubout",
                            "-out",str(pub)],check=True,capture_output=True)
            der=subprocess.run(["openssl","pkey","-pubin","-in",str(pub),
                                "-pubout","-outform","DER"],check=True,
                               capture_output=True).stdout
            self.keys.append((key,pub.read_text()))
            self.pins.append(hashlib.sha256(der).hexdigest())
        self.old=identity("custodian-a","https://witness.example/receipt.json",
                  self.pins[0],"8.8.8.8",1,"2027-01-01T00:00:00Z",GENESIS)
        self.next=identity("custodian-a","https://witness.example/receipt.json",
                  self.pins[1],"8.8.8.8",2,"2027-02-01T00:00:00Z",sha(canonical(self.old)))
        self.history=[self.old,self.next]
        self.identity_pins={str(i+1):sha(canonical(x)) for i,x in enumerate(self.history)}
        self.documents=[receipt("custodian-a",1,self.identity_pins["1"],GENESIS,"a"*64)]
        self.documents.append(receipt("custodian-a",2,self.identity_pins["2"],
                                      sha(canonical(self.documents[0])),"b"*64))
        self.signed=[self.sign(i,d) for i,d in enumerate(self.documents)]
        self.receipt_pins={str(i+1):sha(canonical(x)) for i,x in enumerate(self.documents)}
        self.revoked=[]
    def tearDown(self):self.tmp.cleanup()
    def sign(self,i,doc):
        key,pem=self.keys[i]
        folder=Path(self.tmp.name)
        inp=folder/f"doc-{i}.bin";out=folder/f"sig-{i}.bin"
        inp.write_bytes(canonical(doc))
        subprocess.run(["openssl","pkeyutl","-sign","-inkey",str(key),
                        "-rawin","-in",str(inp),"-out",str(out)],
                       capture_output=True,check=True)
        return {"statement":copy.deepcopy(doc),"public_key_pem":pem,
                "signature_b64":base64.b64encode(out.read_bytes()).decode()}
    def check(self,consumed=()):
        return qualify(self.history,self.signed,self.identity_pins,
                       self.receipt_pins,self.revoked,consumed)
    def test_valid_history_remains_hold(self):
        x=self.check()
        self.assertEqual(x["status"],"HOLD_RUST241_INDEPENDENT_ROTATION_CUSTODY_UNPROVEN")
        self.assertEqual(len(x["historical_receipts"]),2)
    def test_no_rotation_or_recovery_permission(self):
        x=self.check()
        self.assertFalse(x["rotation_authorized"])
        self.assertFalse(x["recovery_authorized"])
        self.assertEqual(x["active_successors"],[])
    def test_revoked_predecessor_signing_history_held(self):
        self.revoked=[self.pins[0]]
        self.assertEqual(self.check()["status"],"HOLD_RUST241_REVOKED_HISTORICAL_KEY")
    def test_revoked_successor_signing_history_held(self):
        self.revoked=[self.pins[1]]
        self.assertEqual(self.check()["status"],"HOLD_RUST241_REVOKED_HISTORICAL_KEY")
    def test_original_identity_pin_replacement(self):
        self.identity_pins["1"]="f"*64
        self.assertEqual(self.check()["status"],"HOLD_RUST241_REPLACED_IDENTITY")
    def test_missing_original_identity_pin(self):
        self.identity_pins.pop("1")
        self.assertEqual(self.check()["status"],"HOLD_RUST241_MISSING_IDENTITY_PINS")
    def test_frozen_receipt_replacement(self):
        self.receipt_pins["1"]="f"*64
        self.assertEqual(self.check()["status"],"HOLD_RUST241_HISTORICAL_REPIN_DETECTED")
    def test_missing_receipt_pin(self):
        self.receipt_pins.pop("2")
        self.assertEqual(self.check()["status"],"HOLD_RUST241_MISSING_RECEIPT_PINS")
    def test_forged_successor_signature(self):
        self.signed[1]["signature_b64"]="forged"
        with self.assertRaises(ValueError):self.check()
    def test_replayed_prior_session_challenge(self):
        with self.assertRaisesRegex(ValueError,"RUST241_CONSUMED_CHALLENGE_REPLAY"):
            self.check(["a"*64])
    def test_reordered_receipts(self):
        self.signed.reverse()
        with self.assertRaisesRegex(ValueError,"RUST241_RECEIPT_ANCESTRY_CONFLICT"):
            self.check()
    def test_modified_successor_identity_ancestry(self):
        self.history[1]["prior_identity_sha256"]="f"*64
        with self.assertRaisesRegex(ValueError,"RUST241_IDENTITY_ANCESTRY_CONFLICT"):
            self.check()
    def test_identity_epoch_rollback(self):
        self.history[1]["identity_epoch"]=1
        with self.assertRaisesRegex(ValueError,"RUST241_IDENTITY_EPOCH_CONFLICT"):
            self.check()
    def test_original_signature_substitution(self):
        self.signed[0]["public_key_pem"]=self.keys[1][1]
        with self.assertRaises(ValueError):self.check()
    def test_session_history_truncation(self):
        self.signed=self.signed[:1]
        self.assertEqual(self.check()["status"],"HOLD_RUST241_MISSING_RECEIPT_PINS")
    def test_unknown_identity_receipt(self):
        self.signed[1]["statement"]["identity_sha256"]="f"*64
        with self.assertRaisesRegex(ValueError,"RUST241_UNKNOWN_HISTORICAL_IDENTITY"):
            self.check()
if __name__=="__main__":unittest.main()

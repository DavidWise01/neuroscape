#!/usr/bin/env python3
"""RUST-215 independent finality signature, fork, replay and pin qualification cases."""
import base64
import copy
import hashlib
import subprocess
import tempfile
import unittest
from pathlib import Path
from reconcile_external_trace_rust175 import canonical
from publication_sessions_rust205 import digest
from test_succession_epochs_rust214 import EpochCases
from succession_finality_rust215 import finality_statement,qualify_finality

class FinalityCases(unittest.TestCase):
    @classmethod
    def setUpClass(cls):EpochCases.setUpClass()
    @classmethod
    def tearDownClass(cls):EpochCases.tearDownClass()
    def setUp(self):
        self.base=EpochCases("test_two_epochs_signatures_reverified_hold")
        self.base.setUp()
        self.tmp=tempfile.TemporaryDirectory(prefix="rust215-")
        self.keys=[]
        for i in range(4):
            private=Path(self.tmp.name)/f"witness-{i}.key"
            public=Path(self.tmp.name)/f"witness-{i}.pem"
            subprocess.run(["openssl","genpkey","-algorithm","ED25519","-out",str(private)],
                           check=True,capture_output=True)
            subprocess.run(["openssl","pkey","-in",str(private),"-pubout","-out",str(public)],
                           check=True,capture_output=True)
            der=subprocess.run(["openssl","pkey","-pubin","-in",str(public),"-pubout",
                  "-outform","DER"],check=True,capture_output=True).stdout
            self.keys.append((private,public.read_text(),hashlib.sha256(der).hexdigest()))
        self.roots={f"witness-{i}":self.keys[i][2] for i in range(4)}
        self.parent="0"*64
        self.doc=finality_statement("neuroscape-succession",self.base.fixed,
                 digest(self.base.epochs),self.base.base.base.fixed,
                 self.base.base.base.base.base.pin,self.parent,len(self.base.epochs))
        self.pin=digest(self.doc)
        self.claims=[self.sign(i) for i in range(3)]
    def tearDown(self):
        self.tmp.cleanup();self.base.tearDown()
    def sign(self,i,doc=None):
        statement=copy.deepcopy(self.doc if doc is None else doc)
        msg=Path(self.tmp.name)/f"claim-{i}.bin"
        sig=Path(self.tmp.name)/f"claim-{i}.sig"
        msg.write_bytes(canonical(statement))
        subprocess.run(["openssl","pkeyutl","-sign","-inkey",str(self.keys[i][0]),
                "-rawin","-in",str(msg),"-out",str(sig)],
                check=True,capture_output=True)
        return {"witness_id":f"witness-{i}","statement":statement,
                "public_key_pem":self.keys[i][1],
                "signature_b64":base64.b64encode(sig.read_bytes()).decode()}
    def check(self):
        return qualify_finality(self.base.base.base.sessions,self.base.base.base.fixed,
          self.base.base.base.base.base.pin,self.base.epochs,self.base.fixed,
          self.claims,self.roots,self.pin,self.parent)
    def test_three_signed_finality_claims_hold(self):
        result=self.check()
        self.assertEqual(result["status"],"HOLD_SIGNED_FINALITY_INDEPENDENCE_UNPROVEN")
        self.assertEqual(result["witness_signatures_verified"],3)
    def test_no_automatic_successor_activation(self):
        self.assertEqual(self.check()["active_successors"],[])
    def test_no_recovery_authority(self):
        self.assertFalse(self.check()["recovery_authorized"])
    def test_forged_witness_signature_rejected(self):
        self.claims[0]["signature_b64"]="forged"
        with self.assertRaises(ValueError):self.check()
    def test_signer_substitution_rejected(self):
        self.claims[1]["public_key_pem"]=self.keys[3][1]
        with self.assertRaises(ValueError):self.check()
    def test_reused_witness_root_rejected(self):
        self.roots["witness-1"]=self.roots["witness-0"]
        with self.assertRaisesRegex(ValueError,"REUSED_FINALITY_SIGNER"):self.check()
    def test_duplicate_witness_rejected(self):
        self.claims[2]=copy.deepcopy(self.claims[0])
        with self.assertRaisesRegex(ValueError,"DUPLICATE_OR_UNKNOWN_FINALITY_WITNESS"):self.check()
    def test_insufficient_witnesses_rejected(self):
        self.claims=self.claims[:2]
        with self.assertRaisesRegex(ValueError,"INSUFFICIENT_FINALITY_WITNESSES"):self.check()
    def test_old_external_pin_detects_replacement(self):
        self.pin="f"*64
        self.assertEqual(self.check()["status"],"HOLD_OUTSIDE_FINALITY_PIN_CONFLICT")
    def test_competing_signed_witness_branches_preserved(self):
        altered=copy.deepcopy(self.doc)
        altered["epoch_history_sha256"]="f"*64
        self.claims[2]=self.sign(2,altered)
        result=self.check()
        self.assertEqual(result["status"],"HOLD_COMPETING_SIGNED_FINALITY_BRANCHES")
        self.assertEqual(len(result["signed_branches"]),2)
    def test_coordinated_signing_different_history_detected(self):
        alternative=copy.deepcopy(self.doc)
        alternative["epoch_history_sha256"]="e"*64
        self.claims=[self.sign(i,alternative) for i in range(3)]
        self.pin=digest(alternative)
        self.assertEqual(self.check()["status"],"HOLD_FINALITY_HISTORY_COMMITMENT_MISMATCH")
    def test_stale_finality_predecessor_rejected(self):
        self.parent="e"*64
        with self.assertRaisesRegex(ValueError,"FINALITY_ANCESTOR_CONFLICT"):self.check()
    def test_historical_epoch_replacement_fails(self):
        self.base.epochs[0]["claim_set"][0]["successor_signature_b64"]="forged"
        with self.assertRaises(ValueError):self.check()
    def test_contested_signed_successions_still_hold(self):
        # Replace first epoch with two valid successors, then re-sign finality.
        b=self.base
        b.first=b.record(1,"0"*64,[b.base.make(0,0),b.base.make(0,1)])
        b.second=b.record(2,b.first["epoch_sha256"],[
          b.base.make(1,2,previous_succession_sha256=b.first["epoch_sha256"],epoch=2)])
        b.epochs=[b.first,b.second];b.fixed=b.second["epoch_sha256"]
        self.doc=finality_statement("neuroscape-succession",b.fixed,digest(b.epochs),
                 b.base.base.fixed,b.base.base.base.base.pin,self.parent,2)
        self.claims=[self.sign(i) for i in range(3)];self.pin=digest(self.doc)
        result=self.check()
        self.assertEqual(result["status"],"HOLD_CONTESTED_SUCCESSION_HISTORY")
        self.assertEqual(len(result["historical_contested_branches"]),1)
    def test_distinct_witness_signatures_not_custody_proof(self):
        self.assertFalse(self.check()["external_control_independence_verified"])
if __name__=="__main__":unittest.main()

#!/usr/bin/env python3
"""RUST-227 fixed signed finality witnesses, historical replay and branch tests."""
import base64
import copy
import hashlib
import subprocess
import tempfile
import unittest
from pathlib import Path
from reconcile_external_trace_rust175 import canonical
from publication_sessions_rust205 import digest
from test_inheritance_succession_epochs_rust226 import InheritanceEpochCases
from inheritance_succession_finality_rust227 import statement,qualify

class SuccessionFinalityCases(unittest.TestCase):
    @classmethod
    def setUpClass(cls):InheritanceEpochCases.setUpClass()
    @classmethod
    def tearDownClass(cls):InheritanceEpochCases.tearDownClass()
    def setUp(self):
        self.base=InheritanceEpochCases("test_two_epochs_signature_replay_stays_hold")
        self.base.setUp()
        self.tmp=tempfile.TemporaryDirectory(prefix="rust227-")
        self.keys=[]
        for i in range(4):
            private=Path(self.tmp.name)/f"finality-{i}.key"
            public=Path(self.tmp.name)/f"finality-{i}.pem"
            subprocess.run(["openssl","genpkey","-algorithm","ED25519","-out",str(private)],
                           check=True,capture_output=True)
            subprocess.run(["openssl","pkey","-in",str(private),"-pubout","-out",str(public)],
                           check=True,capture_output=True)
            der=subprocess.run(["openssl","pkey","-pubin","-in",str(public),
                     "-pubout","-outform","DER"],check=True,capture_output=True).stdout
            self.keys.append((private,public.read_text(),hashlib.sha256(der).hexdigest()))
        self.roots={f"witness-{i}":self.keys[i][2] for i in range(4)}
        self.prior="0"*64
        self.rebuild()
    def tearDown(self):
        self.tmp.cleanup();self.base.tearDown()
    def rebuild(self):
        b=self.base
        replay=b.check()
        self.doc=statement("neuroscape-inheritance-succession",b.pin,
            digest(b.epochs),digest(replay["contested"]),b.base.base.fixed,
            b.base.base.base.base.external_pin,self.prior,"e"*64,len(b.epochs))
        self.fixed_pin=digest(self.doc)
        self.claims=[self.sign(i) for i in range(3)]
    def sign(self,i,doc=None):
        d=copy.deepcopy(self.doc if doc is None else doc)
        inp=Path(self.tmp.name)/f"witness-{i}.bin"
        out=Path(self.tmp.name)/f"witness-{i}.sig"
        inp.write_bytes(canonical(d))
        subprocess.run(["openssl","pkeyutl","-sign","-inkey",str(self.keys[i][0]),
                   "-rawin","-in",str(inp),"-out",str(out)],
                   check=True,capture_output=True)
        return {"witness_id":f"witness-{i}","statement":d,
                "public_key_pem":self.keys[i][1],
                "signature_b64":base64.b64encode(out.read_bytes()).decode()}
    def check(self,consumed=()):
        b=self.base
        return qualify(b.base.base.sessions,b.base.base.fixed,
           b.base.base.base.base.external_pin,b.epochs,b.pin,self.claims,self.roots,
           self.fixed_pin,self.prior,consumed)
    def test_three_signed_finalities_hold(self):
        r=self.check()
        self.assertEqual(r["status"],"HOLD_SUCCESSION_FINALITY_INDEPENDENCE_UNPROVEN")
        self.assertEqual(r["witness_signatures_verified"],3)
    def test_no_successor_activation(self):
        self.assertEqual(self.check()["active_successors"],[])
    def test_no_recovery(self):
        self.assertFalse(self.check()["recovery_authorized"])
    def test_forged_signature_rejected(self):
        self.claims[0]["signature_b64"]="forged"
        with self.assertRaises(ValueError):self.check()
    def test_substituted_public_key_rejected(self):
        self.claims[0]["public_key_pem"]=self.keys[3][1]
        with self.assertRaises(ValueError):self.check()
    def test_duplicate_witness_rejected(self):
        self.claims[2]=copy.deepcopy(self.claims[0])
        with self.assertRaisesRegex(ValueError,"UNKNOWN_OR_DUPLICATE_SUCCESSION_FINALITY_WITNESS"):self.check()
    def test_signing_key_reuse_rejected(self):
        self.roots["witness-1"]=self.roots["witness-0"]
        with self.assertRaisesRegex(ValueError,"REUSED_SUCCESSION_FINALITY_SIGNING_KEY"):self.check()
    def test_missing_quorum_rejected(self):
        self.claims=self.claims[:2]
        with self.assertRaisesRegex(ValueError,"INSUFFICIENT_SUCCESSION_FINALITY_WITNESSES"):self.check()
    def test_outside_pin_conflict_stays_hold(self):
        self.fixed_pin="f"*64
        self.assertEqual(self.check()["status"],"HOLD_OUTSIDE_SUCCESSION_FINALITY_PIN_CONFLICT")
    def test_signed_minority_fork_preserved(self):
        changed=copy.deepcopy(self.doc);changed["epoch_history_sha256"]="f"*64
        self.claims[2]=self.sign(2,changed)
        result=self.check()
        self.assertEqual(result["status"],"HOLD_COMPETING_SUCCESSION_FINALITY_BRANCHES")
        self.assertEqual(len(result["signed_branches"]),2)
    def test_coordinated_local_repin_still_fails_history(self):
        altered=copy.deepcopy(self.doc);altered["epoch_history_sha256"]="f"*64
        self.claims=[self.sign(i,altered) for i in range(3)]
        self.fixed_pin=digest(altered)
        self.assertEqual(self.check()["status"],"HOLD_SUCCESSION_FINALITY_HISTORY_MISMATCH")
    def test_wrong_finality_parent_rejected(self):
        self.prior="f"*64
        with self.assertRaisesRegex(ValueError,"SUCCESSION_FINALITY_PARENT_CONFLICT"):self.check()
    def test_consumed_finality_challenge_rejected(self):
        with self.assertRaisesRegex(ValueError,"REPLAYED_SUCCESSION_FINALITY_CHALLENGE"):
            self.check([self.doc["challenge_sha256"]])
    def test_historical_predecessor_signature_tampering_rejected(self):
        self.base.epochs[0]["claims"][0]["predecessor_signature_b64"]="forged"
        with self.assertRaises(ValueError):self.check()
    def test_historical_successor_signature_tampering_rejected(self):
        self.base.epochs[1]["claims"][0]["successor_signature_b64"]="forged"
        with self.assertRaises(ValueError):self.check()
    def test_original_acquisition_receipt_tamper_rejected(self):
        self.base.base.base.sessions[0]["observations"][0]["retrieved_bytes"]=0
        with self.assertRaises(ValueError):self.check()
    def test_contested_historical_successors_retained(self):
        b=self.base
        b.first=b.record(1,"0"*64,[b.base.make(0,0),b.base.make(0,1)])
        b.second=b.record(2,b.first["epoch_sha256"],[
            b.base.make(1,2,prior_succession_sha256=b.first["epoch_sha256"],epoch=2)])
        b.epochs=[b.first,b.second];b.pin=b.second["epoch_sha256"]
        self.rebuild()
        r=self.check()
        self.assertEqual(r["status"],"HOLD_CONTESTED_INHERITANCE_SUCCESSION_FINALITY")
        self.assertEqual(len(r["historical_contested_branches"]),1)
    def test_independent_custody_not_inferred(self):
        self.assertFalse(self.check()["independent_custody_verified"])
if __name__=="__main__":unittest.main()

#!/usr/bin/env python3
"""RUST-221 dual-signed historical inheritance, external pins and contested forks."""
import base64
import copy
import hashlib
import subprocess
import tempfile
import unittest
from pathlib import Path
from reconcile_external_trace_rust175 import canonical
from publication_sessions_rust205 import digest
from finality_succession_epochs_rust220 import replay_epochs
from test_finality_succession_epochs_rust220 import WitnessEpochCases
from finality_inheritance_rust221 import finality_statement,qualify_inheritance

class InheritanceFinalityCases(unittest.TestCase):
    @classmethod
    def setUpClass(cls):WitnessEpochCases.setUpClass()
    @classmethod
    def tearDownClass(cls):WitnessEpochCases.tearDownClass()
    def setUp(self):
        self.base=WitnessEpochCases("test_two_epochs_verified_still_hold")
        self.base.setUp()
        self.tmp=tempfile.TemporaryDirectory(prefix="rust221-")
        self.keys=[]
        for i in range(4):
            private=Path(self.tmp.name)/f"finality-{i}.key"
            public=Path(self.tmp.name)/f"finality-{i}.pub"
            subprocess.run(["openssl","genpkey","-algorithm","ED25519","-out",str(private)],
                           check=True,capture_output=True)
            subprocess.run(["openssl","pkey","-in",str(private),"-pubout","-out",str(public)],
                           check=True,capture_output=True)
            der=subprocess.run(["openssl","pkey","-pubin","-in",str(public),
                 "-pubout","-outform","DER"],check=True,capture_output=True).stdout
            self.keys.append((private,public.read_text(),hashlib.sha256(der).hexdigest()))
        self.roots={f"external-{i}":self.keys[i][2] for i in range(4)}
        self.prior="0"*64
        self.rebuild()
    def tearDown(self):
        self.tmp.cleanup();self.base.tearDown()
    def rebuild(self):
        b=self.base
        replay=replay_epochs(b.base.base.history,b.base.base.fixed,
                             b.base.base.base.base.pin,b.history,b.pin)
        self.doc=finality_statement("neuroscape-witness-inheritance",b.pin,
             digest(b.history),digest(replay["contested"]),b.base.base.fixed,
             b.base.base.base.base.pin,self.prior,"e"*64,len(b.history))
        self.external_pin=digest(self.doc)
        self.claims=[self.sign(i) for i in range(3)]
    def sign(self,i,doc=None):
        statement=copy.deepcopy(self.doc if doc is None else doc)
        inp=Path(self.tmp.name)/f"claim-{i}.json"
        out=Path(self.tmp.name)/f"claim-{i}.sig"
        inp.write_bytes(canonical(statement))
        subprocess.run(["openssl","pkeyutl","-sign","-inkey",str(self.keys[i][0]),
                 "-rawin","-in",str(inp),"-out",str(out)],check=True,capture_output=True)
        return {"witness_id":f"external-{i}","statement":statement,
                "public_key_pem":self.keys[i][1],
                "signature_b64":base64.b64encode(out.read_bytes()).decode()}
    def check(self,consumed=()):
        b=self.base
        return qualify_inheritance(b.base.base.history,b.base.base.fixed,
                   b.base.base.base.base.pin,b.history,b.pin,self.claims,
                   self.roots,self.external_pin,self.prior,consumed)
    def test_three_signed_checkpoints_hold(self):
        r=self.check()
        self.assertEqual(r["status"],"HOLD_INHERITANCE_INDEPENDENT_CUSTODY_UNVERIFIED")
        self.assertEqual(r["witness_signatures_verified"],3)
    def test_no_active_successor(self):
        self.assertEqual(self.check()["active_successors"],[])
    def test_no_recovery_authority(self):
        self.assertFalse(self.check()["recovery_authorized"])
    def test_forged_signature_rejected(self):
        self.claims[0]["signature_b64"]="forged"
        with self.assertRaises(ValueError):self.check()
    def test_substituted_public_key_rejected(self):
        self.claims[0]["public_key_pem"]=self.keys[3][1]
        with self.assertRaises(ValueError):self.check()
    def test_duplicate_witness_rejected(self):
        self.claims[2]=copy.deepcopy(self.claims[0])
        with self.assertRaisesRegex(ValueError,"UNKNOWN_OR_DUPLICATE_INHERITANCE_WITNESS"):self.check()
    def test_reused_key_rejected(self):
        self.roots["external-1"]=self.roots["external-0"]
        with self.assertRaisesRegex(ValueError,"REUSED_INHERITANCE_SIGNING_KEY"):self.check()
    def test_below_three_witnesses_rejected(self):
        self.claims=self.claims[:2]
        with self.assertRaisesRegex(ValueError,"INSUFFICIENT_INHERITANCE_WITNESSES"):self.check()
    def test_historical_pin_conflict_stays_hold(self):
        self.external_pin="f"*64
        self.assertEqual(self.check()["status"],"HOLD_INHERITANCE_OUTSIDE_PIN_CONFLICT")
    def test_minority_signed_fork_preserved(self):
        altered=copy.deepcopy(self.doc);altered["history_sha256"]="f"*64
        self.claims[2]=self.sign(2,altered)
        result=self.check()
        self.assertEqual(result["status"],"HOLD_COMPETING_INHERITANCE_FINALITY_BRANCHES")
        self.assertEqual(len(result["signed_branches"]),2)
    def test_coordinated_repin_still_conflicts_with_history(self):
        alternate=copy.deepcopy(self.doc);alternate["history_sha256"]="f"*64
        self.claims=[self.sign(i,alternate) for i in range(3)]
        self.external_pin=digest(alternate)
        self.assertEqual(self.check()["status"],"HOLD_INHERITANCE_HISTORY_MISMATCH")
    def test_old_anchor_rejected(self):
        self.prior="f"*64
        with self.assertRaisesRegex(ValueError,"INHERITANCE_FINALITY_PARENT_CONFLICT"):self.check()
    def test_consumed_challenge_rejected(self):
        with self.assertRaisesRegex(ValueError,"REPLAYED_INHERITANCE_FINALITY_CHALLENGE"):
            self.check(consumed=[self.doc["challenge_sha256"]])
    def test_historical_signature_mutation_rejected(self):
        self.base.history[0]["claims"][0]["successor_signature_b64"]="forged"
        with self.assertRaises(ValueError):self.check()
    def test_contested_original_successors_retained(self):
        b=self.base
        b.first=b.record(1,"0"*64,[b.base.make(0,0),b.base.make(0,1)])
        b.second=b.record(2,b.first["epoch_sha256"],[
            b.base.make(1,2,previous_succession_sha256=b.first["epoch_sha256"],epoch=2)])
        b.history=[b.first,b.second];b.pin=b.second["epoch_sha256"]
        self.rebuild()
        result=self.check()
        self.assertEqual(result["status"],"HOLD_CONTESTED_INHERITANCE_RETAINED")
        self.assertEqual(len(result["historical_contested_branches"]),1)
    def test_external_independence_not_inferred(self):
        self.assertFalse(self.check()["independent_custody_verified"])
if __name__=="__main__":unittest.main()

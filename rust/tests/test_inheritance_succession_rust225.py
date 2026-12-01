#!/usr/bin/env python3
"""RUST-225 dual-signed Ed25519 inheritance succession, replay and contested HOLD."""
import base64
import copy
import hashlib
import subprocess
import tempfile
import unittest
from pathlib import Path
from reconcile_external_trace_rust175 import canonical
from test_inheritance_failover_rust224 import InheritanceFailoverCases
from inheritance_succession_rust225 import succession_statement,qualify_succession

GENESIS="0"*64

class InheritanceSuccessionCases(unittest.TestCase):
    @classmethod
    def setUpClass(cls):InheritanceFailoverCases.setUpClass()
    @classmethod
    def tearDownClass(cls):InheritanceFailoverCases.tearDownClass()
    def setUp(self):
        self.base=InheritanceFailoverCases("test_three_original_survive_one_offline")
        self.base.setUp()
        self.temp=tempfile.TemporaryDirectory(prefix="rust225-")
        self.oldkeys=self.base.base.base.keys
        self.newkeys=[]
        for i in range(3):
            private=Path(self.temp.name)/f"candidate-{i}.key"
            public=Path(self.temp.name)/f"candidate-{i}.pem"
            subprocess.run(["openssl","genpkey","-algorithm","ED25519","-out",str(private)],
                           capture_output=True,check=True)
            subprocess.run(["openssl","pkey","-in",str(private),"-pubout","-out",str(public)],
                           capture_output=True,check=True)
            der=subprocess.run(["openssl","pkey","-pubin","-in",str(public),
                      "-pubout","-outform","DER"],capture_output=True,check=True).stdout
            self.newkeys.append((private,public.read_text(),hashlib.sha256(der).hexdigest()))
        self.roots={f"candidate-{i}":self.newkeys[i][2] for i in range(3)}
        self.claims=[self.make()]
    def tearDown(self):
        self.temp.cleanup();self.base.tearDown()
    def sign(self,document,key,name):
        inp=Path(self.temp.name)/(name+".bin")
        out=Path(self.temp.name)/(name+".sig")
        inp.write_bytes(canonical(document))
        subprocess.run(["openssl","pkeyutl","-sign","-inkey",str(key),"-rawin",
                        "-in",str(inp),"-out",str(out)],capture_output=True,check=True)
        return base64.b64encode(out.read_bytes()).decode()
    def make(self,old=0,new=0,**changes):
        predecessor=f"external-{old}"
        successor=f"candidate-{new}"
        original_key_pin=self.base.sessions[0]["key_pins"][predecessor]
        doc=succession_statement(predecessor,successor,self.base.fixed,
             self.base.base.base.external_pin,original_key_pin,
             self.roots[successor],GENESIS,f"{109+3*old+new:064x}",1)
        doc.update(changes)
        return {"statement":doc,
                "predecessor_public_pem":self.oldkeys[old][1],
                "predecessor_signature_b64":self.sign(doc,self.oldkeys[old][0],f"old-{old}-{new}"),
                "successor_public_pem":self.newkeys[new][1],
                "successor_signature_b64":self.sign(doc,self.newkeys[new][0],f"new-{old}-{new}")}
    def check(self,used=(),head=None):
        return qualify_succession(self.base.sessions,
                self.base.fixed if head is None else head,
                self.base.base.base.external_pin,self.claims,self.roots,GENESIS,used)
    def test_dual_signed_candidate_stays_hold(self):
        result=self.check()
        self.assertEqual(result["status"],"HOLD_DUAL_SIGNED_INHERITANCE_WITNESS_SUCCESSION")
        self.assertEqual(result["candidates"],1)
    def test_no_active_successor(self):
        self.assertEqual(self.check()["active_successors"],[])
    def test_no_recovery(self):
        self.assertFalse(self.check()["recovery_authorized"])
    def test_predecessor_signature_forgery(self):
        self.claims[0]["predecessor_signature_b64"]="forged"
        with self.assertRaises(ValueError):self.check()
    def test_successor_signature_forgery(self):
        self.claims[0]["successor_signature_b64"]="forged"
        with self.assertRaises(ValueError):self.check()
    def test_old_witness_public_key_substitution(self):
        self.claims[0]["predecessor_public_pem"]=self.newkeys[2][1]
        with self.assertRaises(ValueError):self.check()
    def test_new_witness_public_key_substitution(self):
        self.claims[0]["successor_public_pem"]=self.oldkeys[2][1]
        with self.assertRaises(ValueError):self.check()
    def test_new_key_pin_replacement(self):
        self.roots["candidate-0"]="f"*64
        with self.assertRaisesRegex(ValueError,"INHERITANCE_SUCCESSION_SUCCESSOR_KEY_REPIN"):
            self.check()
    def test_old_key_pin_replacement(self):
        self.claims=[self.make(predecessor_key_sha256="f"*64)]
        with self.assertRaisesRegex(ValueError,"INHERITANCE_SUCCESSION_PREDECESSOR_KEY_REPIN"):
            self.check()
    def test_reused_challenge_rejected(self):
        challenge=self.claims[0]["statement"]["challenge_sha256"]
        with self.assertRaisesRegex(ValueError,"REPLAYED_INHERITANCE_SUCCESSION_CHALLENGE"):
            self.check(used=[challenge])
    def test_old_acquisition_head_rejected(self):
        with self.assertRaisesRegex(ValueError,"OUTSIDE_INHERITANCE_SESSION_HEAD_CONFLICT"):
            self.check(head="f"*64)
    def test_old_succession_parent_rejected(self):
        self.claims=[self.make(prior_succession_sha256="f"*64)]
        with self.assertRaisesRegex(ValueError,"INHERITANCE_SUCCESSION_STALE_PARENT_OR_EPOCH"):
            self.check()
    def test_future_epoch_rejected(self):
        self.claims=[self.make(epoch=2)]
        with self.assertRaisesRegex(ValueError,"INHERITANCE_SUCCESSION_STALE_PARENT_OR_EPOCH"):
            self.check()
    def test_competing_valid_successors_preserved(self):
        self.claims=[self.make(0,0),self.make(0,1)]
        result=self.check()
        self.assertEqual(result["status"],"HOLD_CONTESTED_INHERITANCE_WITNESS_SUCCESSION")
        self.assertEqual(len(result["contested_predecessors"]["external-0"]),2)
    def test_duplicate_pair_rejected(self):
        self.claims.append(copy.deepcopy(self.claims[0]))
        with self.assertRaisesRegex(ValueError,"DUPLICATE_INHERITANCE_SUCCESSION_PAIR"):
            self.check()
    def test_reused_successor_key_rejected(self):
        self.claims=[self.make(0,0),self.make(1,0)]
        with self.assertRaisesRegex(ValueError,"INHERITANCE_SUCCESSION_REUSED_SUCCESSOR_KEY"):
            self.check()
    def test_unknown_original_witness_rejected(self):
        self.claims=[self.make(predecessor_id="unknown-original")]
        with self.assertRaisesRegex(ValueError,"UNREGISTERED_OR_ALREADY_ACTIVE_INHERITANCE_WITNESS"):
            self.check()
    def test_historical_receipt_rewrite_rejected(self):
        self.base.sessions[1]["observations"][0]["retrieved_bytes"]=0
        with self.assertRaises(ValueError):self.check()
    def test_independent_custody_not_inferred(self):
        self.assertFalse(self.check()["independent_custody_verified"])

if __name__=="__main__":unittest.main()

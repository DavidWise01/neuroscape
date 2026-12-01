#!/usr/bin/env python3
"""RUST-219 actual Ed25519 finality-witness succession and adversarial tests."""
import base64
import copy
import hashlib
import subprocess
import tempfile
import unittest
from pathlib import Path
from reconcile_external_trace_rust175 import canonical
from test_finality_failover_rust218 import FinalityFailoverCases
from finality_succession_rust219 import statement,qualify

GENESIS="0"*64
class WitnessSuccessionCases(unittest.TestCase):
    @classmethod
    def setUpClass(cls):FinalityFailoverCases.setUpClass()
    @classmethod
    def tearDownClass(cls):FinalityFailoverCases.tearDownClass()
    def setUp(self):
        self.base=FinalityFailoverCases("test_original_three_survive_one_outage")
        self.base.setUp()
        self.temp=tempfile.TemporaryDirectory(prefix="rust219-")
        self.oldkeys=self.base.base.base.keys
        self.newkeys=[]
        for i in range(3):
            private=Path(self.temp.name)/f"candidate-{i}.key"
            public=Path(self.temp.name)/f"candidate-{i}.pub"
            subprocess.run(["openssl","genpkey","-algorithm","ED25519","-out",str(private)],check=True,capture_output=True)
            subprocess.run(["openssl","pkey","-in",str(private),"-pubout","-out",str(public)],check=True,capture_output=True)
            der=subprocess.run(["openssl","pkey","-pubin","-in",str(public),"-pubout","-outform","DER"],check=True,capture_output=True).stdout
            self.newkeys.append((private,public.read_text(),hashlib.sha256(der).hexdigest()))
        self.roots={f"candidate-{i}":self.newkeys[i][2] for i in range(3)}
        self.claims=[self.make()]
    def tearDown(self):
        self.temp.cleanup();self.base.tearDown()
    def sign(self,doc,private,label):
        msg=Path(self.temp.name)/(label+".bin")
        sig=Path(self.temp.name)/(label+".sig")
        msg.write_bytes(canonical(doc))
        subprocess.run(["openssl","pkeyutl","-sign","-inkey",str(private),
                        "-rawin","-in",str(msg),"-out",str(sig)],check=True,capture_output=True)
        return base64.b64encode(sig.read_bytes()).decode()
    def make(self,old=0,new=0,**changes):
        root=self.base.history[0]["witness_key_pins"][f"witness-{old}"]
        doc=statement(f"witness-{old}",f"candidate-{new}",self.base.fixed,
            self.base.base.base.pin,root,self.roots[f"candidate-{new}"],
            GENESIS,f"{old*3+new+109:064x}",1)
        doc.update(changes)
        return {"statement":doc,"predecessor_public_pem":self.oldkeys[old][1],
                "predecessor_signature_b64":self.sign(doc,self.oldkeys[old][0],f"old-{old}-{new}"),
                "successor_public_pem":self.newkeys[new][1],
                "successor_signature_b64":self.sign(doc,self.newkeys[new][0],f"new-{old}-{new}")}
    def check(self,used=(),pin=None):
        return qualify(self.base.history,self.base.fixed if pin is None else pin,
                       self.base.base.base.pin,self.claims,self.roots,GENESIS,used)
    def test_dual_signed_candidate_remains_hold(self):
        r=self.check()
        self.assertEqual(r["status"],"HOLD_DUAL_SIGNED_FINALITY_SUCCESSION_UNAUTHORIZED")
        self.assertEqual(r["candidates"],1)
    def test_never_activates_successor(self):
        self.assertEqual(self.check()["active_successors"],[])
    def test_recovery_never_authorized(self):
        self.assertFalse(self.check()["recovery_authorized"])
    def test_forged_old_witness_signature_rejected(self):
        self.claims[0]["predecessor_signature_b64"]="forged"
        with self.assertRaises(ValueError):self.check()
    def test_forged_new_witness_signature_rejected(self):
        self.claims[0]["successor_signature_b64"]="forged"
        with self.assertRaises(ValueError):self.check()
    def test_old_key_substitution_rejected(self):
        self.claims[0]["predecessor_public_pem"]=self.newkeys[2][1]
        with self.assertRaises(ValueError):self.check()
    def test_new_key_substitution_rejected(self):
        self.claims[0]["successor_public_pem"]=self.oldkeys[2][1]
        with self.assertRaises(ValueError):self.check()
    def test_prepinned_new_key_change_rejected(self):
        self.roots["candidate-0"]="e"*64
        with self.assertRaisesRegex(ValueError,"FINALITY_SUCCESSION_SUCCESSOR_REPIN"):self.check()
    def test_replayed_challenge_rejected(self):
        challenge=self.claims[0]["statement"]["challenge_sha256"]
        with self.assertRaisesRegex(ValueError,"FINALITY_SUCCESSION_REPLAYED_CHALLENGE"):
            self.check(used=[challenge])
    def test_stale_session_anchor_rejected(self):
        with self.assertRaisesRegex(ValueError,"FROZEN_FINALITY_SESSION_HEAD_CONFLICT"):
            self.check(pin="e"*64)
    def test_stale_parent_rejected(self):
        self.claims=[self.make(previous_succession_sha256="f"*64)]
        with self.assertRaisesRegex(ValueError,"FINALITY_SUCCESSION_STALE_EPOCH_OR_PARENT"):self.check()
    def test_future_epoch_rejected(self):
        self.claims=[self.make(epoch=2)]
        with self.assertRaisesRegex(ValueError,"FINALITY_SUCCESSION_STALE_EPOCH_OR_PARENT"):self.check()
    def test_competing_signed_candidates_preserved(self):
        self.claims=[self.make(0,0),self.make(0,1)]
        r=self.check()
        self.assertEqual(r["status"],"HOLD_COMPETING_FINALITY_WITNESS_SUCCESSORS")
        self.assertEqual(len(r["contested_predecessors"]["witness-0"]),2)
    def test_duplicate_pair_rejected(self):
        self.claims.append(copy.deepcopy(self.claims[0]))
        with self.assertRaisesRegex(ValueError,"DUPLICATE_FINALITY_SUCCESSION_PAIR"):self.check()
    def test_same_candidate_key_reused_rejected(self):
        self.claims=[self.make(0,0),self.make(1,0)]
        with self.assertRaisesRegex(ValueError,"FINALITY_SUCCESSION_REUSED_SUCCESSOR_KEY"):self.check()
    def test_existing_witness_cannot_be_successor(self):
        self.claims=[self.make(successor_id="witness-1")]
        with self.assertRaisesRegex(ValueError,"FINALITY_SUCCESSION_UNREGISTERED_OR_EXISTING_WITNESS"):self.check()
    def test_tampered_frozen_history_rejected(self):
        self.base.history[1]["observations"][0]["retrieved_bytes"]=0
        with self.assertRaises(ValueError):self.check()
    def test_separate_keys_not_independent_custody(self):
        self.assertFalse(self.check()["independent_custody_verified"])
if __name__=="__main__":unittest.main()

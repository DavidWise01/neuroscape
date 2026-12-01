#!/usr/bin/env python3
"""RUST-230 rejoin, frozen history, challenge and split-brain regression."""
import copy
import base64
import subprocess
import unittest
from pathlib import Path
from publication_sessions_rust205 import digest
from reconcile_external_trace_rust175 import canonical
from test_inheritance_custody_survival_rust229 import SurvivalCases
from inheritance_custody_rejoin_rust230 import rejoin_statement, qualify

class RejoinCases(unittest.TestCase):
    @classmethod
    def setUpClass(cls):SurvivalCases.setUpClass()
    @classmethod
    def tearDownClass(cls):SurvivalCases.tearDownClass()
    def setUp(self):
        self.base=SurvivalCases("test_survival_remains_hold")
        self.base.setUp()
        b=self.base
        self.args={"rust228_args":b.args,"signed_receipts":b.signed,
                   "external_receipt_pins":b.pins,
                   "custodian_key_roots":b.roots,
                   "unavailable_custodians":b.unavailable}
        self.parent="0"*64
        self.doc=rejoin_statement("witness-2",b.pins["witness-2"],
            b.base.head,self.parent,"9"*64,1,b.base.head)
        self.claims=[self.sign(self.doc)]
        self.head=digest(self.doc)
    def tearDown(self):self.base.tearDown()
    def sign(self,doc):
        key,pub,_=self.base.base.base.keys[2]
        folder=Path(self.base.base.base.tmp.name)
        inp=folder/"rust230-input.bin";out=folder/"rust230-output.sig"
        inp.write_bytes(canonical(doc))
        subprocess.run(["openssl","pkeyutl","-sign","-inkey",str(key),
                        "-rawin","-in",str(inp),"-out",str(out)],
                       check=True,capture_output=True)
        return {"statement":copy.deepcopy(doc),"public_key_pem":pub,
                "signature_b64":base64.b64encode(out.read_bytes()).decode()}
    def check(self,**kwargs):
        return qualify(self.args,self.claims,self.head,self.parent,**kwargs)
    def test_valid_rejoin_is_hold(self):
        self.assertEqual(self.check()["status"],"HOLD_RUST230_INDEPENDENT_REJOIN_UNPROVEN")
    def test_no_activation_or_recovery(self):
        r=self.check();self.assertEqual(r["active_successors"],[])
        self.assertFalse(r["recovery_authorized"])
    def test_forged_signature_rejected(self):
        self.claims[0]["signature_b64"]="forged"
        with self.assertRaises(ValueError):self.check()
    def test_replayed_challenge_rejected(self):
        with self.assertRaisesRegex(ValueError,"REPLAYED_RUST230_REJOIN_CHALLENGE"):
            self.check(consumed_rejoin_challenges=[self.doc["challenge_sha256"]])
    def test_rewritten_original_receipt_hold(self):
        d=copy.deepcopy(self.doc);d["frozen_receipt_sha256"]="f"*64
        self.claims=[self.sign(d)];self.head=digest(d)
        self.assertEqual(self.check()["status"],"HOLD_RUST230_FROZEN_HISTORY_CONFLICT")
    def test_fork_retained(self):
        d=copy.deepcopy(self.doc);d["observed_branch_sha256"]="f"*64
        self.claims=[self.sign(d)];self.head=digest(d)
        self.assertEqual(self.check()["status"],"HOLD_RUST230_SPLIT_BRAIN_BRANCH_RETAINED")
    def test_external_rejoin_head_mismatch(self):
        self.head="f"*64
        self.assertEqual(self.check()["status"],"HOLD_RUST230_OUTSIDE_REJOIN_HEAD_CONFLICT")
    def test_rejoin_parent_conflict(self):
        d=copy.deepcopy(self.doc);d["prior_rejoin_sha256"]="f"*64
        self.claims=[self.sign(d)];self.head=digest(d)
        with self.assertRaisesRegex(ValueError,"RUST230_REJOIN_ANCESTRY_CONFLICT"):self.check()
    def test_duplicate_rejoin_rejected(self):
        self.claims.append(copy.deepcopy(self.claims[0]))
        with self.assertRaisesRegex(ValueError,"DUPLICATE_OR_UNKNOWN_RUST230_REJOIN"):self.check()
    def test_unobserved_outage_rejected(self):
        self.args["unavailable_custodians"]=[]
        with self.assertRaisesRegex(ValueError,"RUST230_UNOBSERVED_OUTAGE"):self.check()
    def test_predecessor_conflict_hold(self):
        self.args["external_receipt_pins"]["witness-0"]="f"*64
        self.assertEqual(self.check()["status"],"HOLD_RUST230_PREDECESSOR_CONFLICT")
    def test_empty_rejoin_hold(self):
        self.claims=[];self.head=self.parent
        self.assertEqual(self.check()["status"],"HOLD_RUST230_NO_REJOIN_EVIDENCE")

if __name__=="__main__":unittest.main()

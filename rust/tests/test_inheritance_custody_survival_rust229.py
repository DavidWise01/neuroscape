#!/usr/bin/env python3
"""RUST-229 historical receipt survival regression."""
import copy
import unittest
from pathlib import Path
import base64
import subprocess
from publication_sessions_rust205 import digest
from reconcile_external_trace_rust175 import canonical
from test_inheritance_custody_finality_rust228 import ExternalCustodyCases
from inheritance_custody_survival_rust229 import receipt, qualify

class SurvivalCases(unittest.TestCase):
    @classmethod
    def setUpClass(cls): ExternalCustodyCases.setUpClass()
    @classmethod
    def tearDownClass(cls): ExternalCustodyCases.tearDownClass()
    def setUp(self):
        self.base=ExternalCustodyCases("test_signed_chain_stays_hold")
        self.base.setUp()
        b=self.base
        self.args=dict(rust227_args=b.args,checkpoints=b.checkpoints,
            witness_roots=b.base.roots,fixed_external_head=b.head,
            retained_custodian_pins=b.pins)
        self.roots=b.base.roots
        self.unavailable=["witness-2"]
        self.docs=[receipt(f"witness-{i}",b.head,"0"*64,format(i+1,"064x"),1)
                   for i in range(3)]
        self.signed=[self.sign(i) for i in range(3)]
        self.pins={f"witness-{i}":digest(self.docs[i]) for i in range(3)}
    def tearDown(self): self.base.tearDown()
    def sign(self,i,doc=None):
        doc=copy.deepcopy(self.docs[i] if doc is None else doc)
        key,pub,_=self.base.base.keys[i]
        work=Path(self.base.base.tmp.name)
        inp=work/f"rust229-{i}.bin"
        out=work/f"rust229-{i}.sig"
        inp.write_bytes(canonical(doc))
        subprocess.run(["openssl","pkeyutl","-sign","-inkey",str(key),
                        "-rawin","-in",str(inp),"-out",str(out)],
                        check=True,capture_output=True)
        return {"receipt":doc,"public_key_pem":pub,
                "signature_b64":base64.b64encode(out.read_bytes()).decode()}
    def check(self):
        return qualify(self.args,self.signed,self.pins,self.roots,self.unavailable)
    def test_survival_remains_hold(self):
        r=self.check()
        self.assertEqual(r["status"],"HOLD_RUST229_INDEPENDENT_SURVIVAL_UNPROVEN")
        self.assertEqual(len(r["surviving_custodians"]),2)
    def test_recovery_never_authorized(self):
        r=self.check()
        self.assertFalse(r["recovery_authorized"])
        self.assertEqual(r["active_successors"],[])
    def test_two_outages_block_quorum(self):
        self.unavailable=["witness-1","witness-2"]
        self.assertEqual(self.check()["status"],"HOLD_RUST229_INSUFFICIENT_SURVIVORS")
    def test_altered_external_pin_detected(self):
        self.pins["witness-1"]="f"*64
        self.assertEqual(self.check()["status"],"HOLD_RUST229_EXTERNAL_RECEIPT_CONFLICT")
    def test_signed_competing_head_retained_hold(self):
        changed=receipt("witness-1","f"*64,"0"*64,self.docs[1]["challenge_sha256"],1)
        self.signed[1]=self.sign(1,changed)
        self.pins["witness-1"]=digest(changed)
        self.assertEqual(self.check()["status"],"HOLD_RUST229_CHECKPOINT_CONFLICT")
    def test_forged_receipt_rejected(self):
        self.signed[0]["signature_b64"]="forged"
        with self.assertRaises(ValueError):self.check()
    def test_replayed_challenge_rejected(self):
        changed=receipt("witness-1",self.base.head,"0"*64,
                        self.docs[0]["challenge_sha256"],1)
        self.signed[1]=self.sign(1,changed)
        with self.assertRaisesRegex(ValueError,"REPLAYED_RUST229_SURVIVAL_CHALLENGE"):self.check()
    def test_duplicate_custodian_rejected(self):
        self.signed[2]=copy.deepcopy(self.signed[0])
        with self.assertRaisesRegex(ValueError,"DUPLICATE_RUST229_CUSTODIAN_RECEIPT"):self.check()
    def test_missing_historical_receipt_hold(self):
        self.signed.pop()
        self.unavailable=[]
        self.assertEqual(self.check()["status"],"HOLD_RUST229_MISSING_HISTORICAL_CUSTODIANS")
    def test_prior_phase_failure_preserved(self):
        self.args["retained_custodian_pins"]["witness-0"]="f"*64
        self.assertEqual(self.check()["status"],"HOLD_RUST229_PREDECESSOR_NOT_QUALIFIED")
    def test_unknown_outage_hold(self):
        self.unavailable=["unknown"]
        self.assertEqual(self.check()["status"],"HOLD_RUST229_UNKNOWN_OUTAGE")

if __name__=="__main__":unittest.main()

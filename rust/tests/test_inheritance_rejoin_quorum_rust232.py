#!/usr/bin/env python3
"""RUST-232 cross-session quorum survival, split-brain and replay regression."""
import base64
import copy
import subprocess
import unittest
from pathlib import Path
from publication_sessions_rust205 import digest
from reconcile_external_trace_rust175 import canonical
from test_inheritance_rejoin_sessions_rust231 import CrossSessionCases
from inheritance_rejoin_quorum_rust232 import vote,qualify

class QuorumSurvivalCases(unittest.TestCase):
    @classmethod
    def setUpClass(cls):CrossSessionCases.setUpClass()
    @classmethod
    def tearDownClass(cls):CrossSessionCases.tearDownClass()
    def setUp(self):
        self.base=CrossSessionCases("test_two_sessions_stay_hold")
        self.base.setUp()
        b=self.base
        self.args=dict(rust230_args=b.args,sessions=b.sessions,
                       external_highwater_pin=b.highwater,
                       historical_session_pins=b.pins)
        self.keys=b.base.base.base.base.keys
        self.roots=b.base.base.base.base.roots
        self.parent="0"*64
        origin=b.base.base.base.head
        self.docs=[vote(f"witness-{i}",b.highwater,origin,self.parent,
                        format(i+3,"064x"),1) for i in range(3)]
        self.signed=[self.sign(i,self.docs[i]) for i in range(3)]
        self.external={f"witness-{i}":digest(self.docs[i]) for i in range(3)}
        self.offline=["witness-2"]
    def tearDown(self):self.base.tearDown()
    def sign(self,i,doc):
        key,pub,_=self.keys[i]
        directory=Path(self.base.base.base.base.tmp.name)
        src=directory/f"rust232-{i}.bin"
        sig=directory/f"rust232-{i}.sig"
        src.write_bytes(canonical(doc))
        subprocess.run(["openssl","pkeyutl","-sign","-inkey",str(key),
                        "-rawin","-in",str(src),"-out",str(sig)],
                       check=True,capture_output=True)
        return {"statement":copy.deepcopy(doc),"public_key_pem":pub,
                "signature_b64":base64.b64encode(sig.read_bytes()).decode()}
    def check(self,consumed=()):
        return qualify(self.args,self.signed,self.roots,self.external,
                       self.parent,self.offline,consumed)
    def test_survival_stays_hold(self):
        r=self.check()
        self.assertEqual(r["status"],"HOLD_RUST232_INDEPENDENT_QUORUM_UNPROVEN")
        self.assertEqual(len(r["surviving_witnesses"]),2)
    def test_no_recovery_or_activation(self):
        r=self.check()
        self.assertFalse(r["recovery_authorized"])
        self.assertEqual(r["active_successors"],[])
    def test_quorum_outage_rejected(self):
        self.offline=["witness-1","witness-2"]
        self.assertEqual(self.check()["status"],"HOLD_RUST232_SURVIVOR_QUORUM_LOST")
    def test_forged_signature_rejected(self):
        self.signed[1]["signature_b64"]="forged"
        with self.assertRaises(ValueError):self.check()
    def test_reused_challenge_rejected(self):
        with self.assertRaisesRegex(ValueError,"RUST232_REPLAYED_CHALLENGE"):
            self.check([self.docs[0]["challenge_sha256"]])
    def test_duplicate_witness_rejected(self):
        self.signed[2]=copy.deepcopy(self.signed[0])
        with self.assertRaisesRegex(ValueError,"RUST232_DUPLICATE_OR_UNKNOWN_WITNESS"):
            self.check()
    def test_external_repin_detected(self):
        self.external["witness-0"]="f"*64
        self.assertEqual(self.check()["status"],"HOLD_RUST232_EXTERNAL_VOTE_CONFLICT")
    def test_missing_historical_pin(self):
        self.external.pop("witness-0")
        self.assertEqual(self.check()["status"],"HOLD_RUST232_MISSING_HISTORICAL_VOTE_PINS")
    def test_signed_competing_highwater(self):
        d=copy.deepcopy(self.docs[1]);d["session_highwater_sha256"]="f"*64
        self.signed[1]=self.sign(1,d);self.external["witness-1"]=digest(d)
        self.assertEqual(self.check()["status"],"HOLD_RUST232_COMPETING_HIGHWATER")
    def test_wrong_quorum_parent(self):
        d=copy.deepcopy(self.docs[0]);d["prior_quorum_sha256"]="f"*64
        self.signed[0]=self.sign(0,d);self.external["witness-0"]=digest(d)
        self.assertEqual(self.check()["status"],"HOLD_RUST232_QUORUM_PARENT_CONFLICT")
    def test_predecessor_rollback(self):
        self.args["external_highwater_pin"]="f"*64
        self.assertEqual(self.check()["status"],"HOLD_RUST232_PREDECESSOR_UNQUALIFIED")
    def test_unknown_outage(self):
        self.offline=["unknown"]
        self.assertEqual(self.check()["status"],"HOLD_RUST232_UNKNOWN_OUTAGE")
    def test_signing_key_reuse(self):
        self.roots["witness-1"]=self.roots["witness-0"]
        with self.assertRaisesRegex(ValueError,"RUST232_REUSED_SIGNING_KEY"):
            self.check()
if __name__=="__main__":unittest.main()

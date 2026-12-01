#!/usr/bin/env python3
"""RUST-233 signed custody provenance, shared control and outside pin tests."""
import base64,copy,subprocess,unittest
from pathlib import Path
from publication_sessions_rust205 import digest
from reconcile_external_trace_rust175 import canonical
from test_inheritance_rejoin_quorum_rust232 import QuorumSurvivalCases
from inheritance_quorum_provenance_rust233 import provenance,qualify

class CustodyProvenanceCases(unittest.TestCase):
    @classmethod
    def setUpClass(cls):QuorumSurvivalCases.setUpClass()
    @classmethod
    def tearDownClass(cls):QuorumSurvivalCases.tearDownClass()
    def setUp(self):
        self.base=QuorumSurvivalCases("test_survival_stays_hold")
        self.base.setUp()
        b=self.base
        self.args=dict(rust231_args=b.args,signed_votes=b.signed,
                       witness_key_roots=b.roots,
                       externally_retained_vote_pins=b.external,
                       prior_quorum_pin=b.parent,
                       offline_custodians=b.offline)
        self.roots=b.roots
        self.keys=b.keys
        self.docs=[provenance(f"witness-{i}",f"controller-{i}",b.base.highwater,
                    b.base.base.base.base.head,digest(b.docs[i]),
                    format(i+10,"064x"),1) for i in range(3)]
        self.signed=[self.sign(i,self.docs[i]) for i in range(3)]
        self.pins={f"witness-{i}":digest(self.docs[i]) for i in range(3)}
    def tearDown(self):self.base.tearDown()
    def sign(self,i,doc):
        key,pub,_=self.keys[i]
        folder=Path(self.base.base.base.base.base.base.tmp.name)
        inp=folder/f"rust233-{i}.bin";out=folder/f"rust233-{i}.sig"
        inp.write_bytes(canonical(doc))
        subprocess.run(["openssl","pkeyutl","-sign","-inkey",str(key),
                        "-rawin","-in",str(inp),"-out",str(out)],
                       check=True,capture_output=True)
        return {"statement":copy.deepcopy(doc),"public_key_pem":pub,
                "signature_b64":base64.b64encode(out.read_bytes()).decode()}
    def check(self,consumed=()):
        return qualify(self.args,self.signed,self.pins,self.roots,consumed)
    def test_distinct_declarations_still_hold(self):
        r=self.check()
        self.assertEqual(r["status"],"HOLD_RUST233_INDEPENDENCE_NOT_EXTERNALLY_PROVEN")
        self.assertFalse(r["independent_custody_verified"])
    def test_recovery_never_authorized(self):
        r=self.check()
        self.assertFalse(r["recovery_authorized"])
        self.assertEqual(r["active_successors"],[])
    def test_shared_controller_detected(self):
        d=copy.deepcopy(self.docs[1]);d["controller_id"]="controller-0"
        self.signed[1]=self.sign(1,d);self.pins["witness-1"]=digest(d)
        self.assertEqual(self.check()["status"],"HOLD_RUST233_SHARED_CONTROLLER")
    def test_coordinated_repin_detected_against_fixed_pin(self):
        for i in range(3):
            d=copy.deepcopy(self.docs[i]);d["controller_id"]="one-controller"
            self.signed[i]=self.sign(i,d)
        self.assertEqual(self.check()["status"],"HOLD_RUST233_COORDINATED_REPIN_DETECTED")
    def test_all_repin_matching_local_baseline_does_not_prove_custody(self):
        for i in range(3):
            d=copy.deepcopy(self.docs[i]);d["controller_id"]="one-controller"
            self.signed[i]=self.sign(i,d)
            self.pins[f"witness-{i}"]=digest(d)
        self.assertEqual(self.check()["status"],"HOLD_RUST233_SHARED_CONTROLLER")
    def test_forged_signature_rejected(self):
        self.signed[0]["signature_b64"]="forged"
        with self.assertRaises(ValueError):self.check()
    def test_reused_challenge_rejected(self):
        with self.assertRaisesRegex(ValueError,"RUST233_REPLAYED_CHALLENGE"):
            self.check([self.docs[0]["challenge_sha256"]])
    def test_duplicate_witness_rejected(self):
        self.signed[2]=copy.deepcopy(self.signed[0])
        with self.assertRaisesRegex(ValueError,"RUST233_UNKNOWN_OR_DUPLICATE_CUSTODIAN"):
            self.check()
    def test_signature_key_reuse_rejected(self):
        self.roots["witness-1"]=self.roots["witness-0"]
        with self.assertRaisesRegex(ValueError,"RUST233_SHARED_SIGNING_KEY"):self.check()
    def test_missing_outside_receipt_hold(self):
        self.pins.pop("witness-0")
        self.assertEqual(self.check()["status"],"HOLD_RUST233_MISSING_OUTSIDE_RECEIPTS")
    def test_original_vote_tamper_detected(self):
        d=copy.deepcopy(self.docs[0]);d["original_vote_sha256"]="f"*64
        self.signed[0]=self.sign(0,d);self.pins["witness-0"]=digest(d)
        self.assertEqual(self.check()["status"],"HOLD_RUST233_ORIGINAL_ANCESTRY_CONFLICT")
    def test_earlier_stage_roll_back_hold(self):
        self.args["rust231_args"]["external_highwater_pin"]="f"*64
        self.assertEqual(self.check()["status"],"HOLD_RUST233_PREDECESSOR_NOT_QUALIFIED")
    def test_insufficient_provenance_quorum(self):
        self.signed=self.signed[:2]
        self.assertEqual(self.check()["status"],"HOLD_RUST233_INSUFFICIENT_WITNESSES")
if __name__=="__main__":unittest.main()

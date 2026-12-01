#!/usr/bin/env python3
"""RUST-234 signed issuance / outside-pin / challenge replay adversarial tests."""
import base64,copy,subprocess,unittest
from pathlib import Path
from publication_sessions_rust205 import digest
from reconcile_external_trace_rust175 import canonical
from test_inheritance_quorum_provenance_rust233 import CustodyProvenanceCases
from inheritance_custody_issuance_rust234 import issuance,qualify

class CustodyIssuanceCases(unittest.TestCase):
    @classmethod
    def setUpClass(cls):CustodyProvenanceCases.setUpClass()
    @classmethod
    def tearDownClass(cls):CustodyProvenanceCases.tearDownClass()
    def setUp(self):
        self.base=CustodyProvenanceCases("test_distinct_declarations_still_hold")
        self.base.setUp()
        b=self.base
        self.args=dict(rust232_args=b.args,signed_provenance=b.signed,
                       frozen_custody_pins=b.pins,original_key_pins=b.roots)
        self.roots=b.roots;self.keys=b.keys;self.parent="0"*64
        self.docs=[issuance(f"witness-{i}",f"witness-{i}",digest(b.docs[i]),
                    b.base.base.highwater,b.base.base.base.base.base.head,
                    self.parent,format(i+20,"064x"),1) for i in range(3)]
        self.signed=[self.sign(i,self.docs[i]) for i in range(3)]
        self.pins={f"witness-{i}":digest(self.docs[i]) for i in range(3)}
    def tearDown(self):self.base.tearDown()
    def sign(self,i,doc):
        key,pub,_=self.keys[i]
        directory=Path(self.base.base.base.base.base.base.tmp.name)
        inp=directory/f"rust234-{i}.bin";out=directory/f"rust234-{i}.sig"
        inp.write_bytes(canonical(doc))
        subprocess.run(["openssl","pkeyutl","-sign","-inkey",str(key),
                        "-rawin","-in",str(inp),"-out",str(out)],
                       check=True,capture_output=True)
        return {"statement":copy.deepcopy(doc),"public_key_pem":pub,
                "signature_b64":base64.b64encode(out.read_bytes()).decode()}
    def check(self,consumed=()):
        return qualify(self.args,self.signed,self.roots,self.pins,self.parent,consumed)
    def test_valid_issuance_stays_hold(self):
        self.assertEqual(self.check()["status"],
                         "HOLD_RUST234_INDEPENDENT_ISSUER_CONTROL_UNPROVEN")
    def test_no_activation_or_recovery(self):
        r=self.check()
        self.assertFalse(r["recovery_authorized"])
        self.assertEqual(r["active_successors"],[])
    def test_missing_issuer_quorum(self):
        self.signed.pop()
        self.assertEqual(self.check()["status"],"HOLD_RUST234_INSUFFICIENT_ISSUERS")
    def test_forged_signature(self):
        self.signed[0]["signature_b64"]="forged"
        with self.assertRaises(ValueError):self.check()
    def test_replayed_issued_challenge(self):
        with self.assertRaisesRegex(ValueError,"RUST234_REPLAYED_CHALLENGE"):
            self.check([self.docs[0]["challenge_sha256"]])
    def test_duplicate_issuer(self):
        self.signed[2]=copy.deepcopy(self.signed[0])
        with self.assertRaisesRegex(ValueError,"RUST234_DUPLICATE_OR_UNKNOWN_ISSUER"):
            self.check()
    def test_duplicate_target(self):
        d=copy.deepcopy(self.docs[2]);d["custodian_id"]="witness-0"
        self.signed[2]=self.sign(2,d)
        with self.assertRaisesRegex(ValueError,"RUST234_DUPLICATE_CUSTODY_TARGET"):
            self.check()
    def test_reused_signing_key(self):
        self.roots["witness-1"]=self.roots["witness-0"]
        with self.assertRaisesRegex(ValueError,"RUST234_REUSED_ISSUER_KEY"):
            self.check()
    def test_outside_pin_conflict(self):
        self.pins["witness-0"]="f"*64
        self.assertEqual(self.check()["status"],"HOLD_RUST234_COORDINATED_ISSUANCE_REPIN")
    def test_missing_outside_pin(self):
        self.pins.pop("witness-0")
        self.assertEqual(self.check()["status"],"HOLD_RUST234_MISSING_OUTSIDE_ISSUANCE_PINS")
    def test_coordinated_issuer_repin_detected(self):
        for i in range(3):
            d=copy.deepcopy(self.docs[i]);d["issuance_epoch"]=2
            self.signed[i]=self.sign(i,d)
        self.assertEqual(self.check()["status"],"HOLD_RUST234_ISSUANCE_ANCESTRY_CONFLICT")
    def test_original_provenance_conflict(self):
        d=copy.deepcopy(self.docs[1]);d["original_provenance_sha256"]="f"*64
        self.signed[1]=self.sign(1,d);self.pins["witness-1"]=digest(d)
        self.assertEqual(self.check()["status"],"HOLD_RUST234_ORIGINAL_CUSTODY_CONFLICT")
    def test_wrong_prior_issuance_pin(self):
        d=copy.deepcopy(self.docs[1]);d["prior_issuance_sha256"]="f"*64
        self.signed[1]=self.sign(1,d);self.pins["witness-1"]=digest(d)
        self.assertEqual(self.check()["status"],"HOLD_RUST234_ISSUANCE_ANCESTRY_CONFLICT")
    def test_original_highwater_rollback(self):
        self.args["rust232_args"]["rust231_args"]["external_highwater_pin"]="f"*64
        self.assertEqual(self.check()["status"],"HOLD_RUST234_PREDECESSOR_CONFLICT")
if __name__=="__main__":unittest.main()

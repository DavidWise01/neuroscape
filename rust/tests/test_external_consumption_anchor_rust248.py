#!/usr/bin/env python3
"""RUST-248 crash-window, signed external ACK and minority testimony tests."""
import base64
import copy
import hashlib
import subprocess
import tempfile
import unittest
from pathlib import Path
from test_rejoin_challenge_consumption_rust247 import RejoinConsumptionCases
from external_consumption_anchor_rust248 import acknowledgment,reconcile
from pinned_endpoint_identity_rust239 import canonical
from external_receipt_acquisition_rust238 import sha
from rejoin_challenge_consumption_rust247 import GENESIS,consume,inspect

class ConsumptionAnchorCases(unittest.TestCase):
    def setUp(self):
        self.base=RejoinConsumptionCases("test_consume_holds_without_recovery")
        self.base.setUp()
        self.temp=tempfile.TemporaryDirectory(prefix="rust248-")
        self.dir=Path(self.temp.name)
        local=self.base.first()
        self.head=local["head_sha256"]
        self.minority=self.base.fixture.base.pins["outside-2"]
        self.roots={};self.pins={};self.docs=[];self.signed=[];self.keys=[]
        for i in range(3):
            private=self.dir/f"key-{i}.pem"
            public=self.dir/f"public-{i}.pem"
            subprocess.run(["openssl","genpkey","-algorithm","ED25519","-out",str(private)],
                           check=True,capture_output=True)
            subprocess.run(["openssl","pkey","-in",str(private),"-pubout","-out",str(public)],
                           check=True,capture_output=True)
            spki=subprocess.run(["openssl","pkey","-pubin","-in",str(public),
                                 "-pubout","-outform","DER"],capture_output=True,check=True).stdout
            wid=f"outside-{i}"
            self.roots[wid]=hashlib.sha256(spki).hexdigest()
            self.keys.append((private,public.read_text()))
            doc=acknowledgment(wid,1,self.head,self.minority,GENESIS,format(i+20,"064x"))
            self.docs.append(doc)
            self.signed.append(self.sign(i,doc))
            self.pins[wid]=sha(canonical(doc))
    def tearDown(self):
        self.temp.cleanup();self.base.tearDown()
    def sign(self,i,doc):
        key,pem=self.keys[i]
        inp=self.dir/f"msg-{i}.bin";out=self.dir/f"sig-{i}.bin"
        inp.write_bytes(canonical(doc))
        subprocess.run(["openssl","pkeyutl","-sign","-inkey",str(key),
                        "-rawin","-in",str(inp),"-out",str(out)],
                       check=True,capture_output=True)
        return {"statement":copy.deepcopy(doc),"public_key_pem":pem,
                "signature_b64":base64.b64encode(out.read_bytes()).decode()}
    def check(self,**kwargs):
        args=dict(local_path=self.base.path,expected_generation=1,
                  expected_local_head=self.head,
                  frozen_minority_checkpoint=self.minority,
                  external_signed_acks=self.signed,
                  witness_key_roots=self.roots,
                  frozen_external_ack_pins=self.pins)
        args.update(kwargs)
        return reconcile(**args)
    def alter(self,i,**changes):
        doc=copy.deepcopy(self.docs[i]);doc.update(changes)
        self.signed[i]=self.sign(i,doc)
        self.pins[f"outside-{i}"]=sha(canonical(doc))
    def test_matching_three_witnesses_still_hold(self):
        result=self.check()
        self.assertEqual(result["status"],"HOLD_RUST248_INDEPENDENT_ACK_CUSTODY_UNPROVEN")
        self.assertTrue(result["historical_minority_preserved"])
    def test_never_grants_recovery(self):
        result=self.check()
        for name in ("recovery_authorized","rejoin_authorized","successor_authorized",
                     "replacement_authorized","external_atomicity_verified"):
            self.assertFalse(result[name])
    def test_after_local_commit_before_external_ack(self):
        self.signed=[]
        self.assertEqual(self.check()["status"],"HOLD_RUST248_LOCAL_ONLY_EXTERNAL_ACK_MISSING")
    def test_insufficient_external_ack(self):
        self.signed=self.signed[:2]
        self.assertEqual(self.check()["status"],"HOLD_RUST248_INSUFFICIENT_EXTERNAL_ACKS")
    def test_missing_external_historical_pin(self):
        self.pins.pop("outside-1")
        self.assertEqual(self.check()["status"],"HOLD_RUST248_MISSING_HISTORICAL_ACK_PINS")
    def test_frozen_ack_repin_detected(self):
        self.alter(0,challenge_sha256="f"*64)
        self.pins["outside-0"]=sha(canonical(self.docs[0]))
        self.assertEqual(self.check()["status"],"HOLD_RUST248_COORDINATED_REPIN_DETECTED")
    def test_all_pins_replaced_does_not_prove_custody(self):
        self.alter(0,challenge_sha256="f"*64)
        self.assertEqual(self.check()["status"],"HOLD_RUST248_INDEPENDENT_ACK_CUSTODY_UNPROVEN")
    def test_split_brain_retains_both_signed_heads(self):
        self.alter(2,consumption_head_sha256="f"*64)
        result=self.check()
        self.assertEqual(result["status"],"HOLD_RUST248_SPLIT_BRAIN_EXTERNAL_ACK")
        self.assertEqual(len(result["competing_external_histories"]),2)
    def test_external_minority_rewrite_rejected(self):
        self.alter(2,minority_checkpoint_sha256="f"*64)
        self.assertEqual(self.check()["status"],"HOLD_RUST248_EXTERNAL_MINORITY_REWRITE")
    def test_external_generation_conflict(self):
        self.alter(2,generation=2)
        self.assertEqual(self.check()["status"],"HOLD_RUST248_ACK_ANCESTRY_CONFLICT")
    def test_external_parent_conflict(self):
        self.alter(2,previous_external_sha256="f"*64)
        self.assertEqual(self.check()["status"],"HOLD_RUST248_ACK_ANCESTRY_CONFLICT")
    def test_local_storage_rollback(self):
        self.base.path.unlink()
        self.assertEqual(self.check()["status"],"HOLD_RUST248_LOCAL_ROLLBACK_OR_CRASH_AMBIGUITY")
    def test_local_storage_corruption(self):
        self.base.path.write_bytes(b"{broken")
        self.assertEqual(self.check()["status"],"HOLD_RUST248_LOCAL_MISSING_OR_CORRUPT")
    def test_forged_signature_rejected(self):
        self.signed[0]["signature_b64"]="forged"
        with self.assertRaises(ValueError):self.check()
    def test_duplicate_witness_rejected(self):
        self.signed[1]=copy.deepcopy(self.signed[0])
        with self.assertRaisesRegex(ValueError,"RUST248_DUPLICATE_OR_UNKNOWN_WITNESS"):
            self.check()
    def test_consumed_ack_challenge_rejected(self):
        with self.assertRaisesRegex(ValueError,"RUST248_REPLAYED_ACK_CHALLENGE"):
            self.check(previously_consumed_ack_challenges=[self.docs[0]["challenge_sha256"]])
    def test_wrong_signing_root_rejected(self):
        self.roots["outside-0"]=self.roots["outside-1"]
        with self.assertRaises(ValueError):self.check()
if __name__=="__main__":unittest.main()

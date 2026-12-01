#!/usr/bin/env python3
"""RUST-244 frozen outside revocation checkpoints and dispute tests."""
import base64,copy,hashlib,subprocess,tempfile,unittest
from pathlib import Path
from persistent_revocation_register_rust243 import append,record,digest,GENESIS
from pinned_endpoint_identity_rust239 import canonical
from external_receipt_acquisition_rust238 import sha
from external_revocation_highwater_rust244 import checkpoint,qualify

class HighwaterCases(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(prefix="rust244-")
        self.dir=Path(self.temp.name)
        self.path=self.dir/"revocations.json"
        entry=record(1,GENESIS,"9"*64,3,"a"*64)
        append(self.path,entry,GENESIS,0)
        self.head=digest(entry)
        self.parent=GENESIS
        self.keys=[];self.pins={};self.roots={};self.docs=[];self.signed=[]
        for i in range(3):
            private=self.dir/f"key-{i}.pem";public=self.dir/f"pub-{i}.pem"
            subprocess.run(["openssl","genpkey","-algorithm","ED25519","-out",str(private)],
                           capture_output=True,check=True)
            subprocess.run(["openssl","pkey","-in",str(private),"-pubout","-out",str(public)],
                           capture_output=True,check=True)
            der=subprocess.run(["openssl","pkey","-pubin","-in",str(public),
                                "-pubout","-outform","DER"],capture_output=True,check=True).stdout
            self.keys.append((private,public.read_text()))
            wid=f"outside-{i}";self.roots[wid]=hashlib.sha256(der).hexdigest()
            doc=checkpoint(wid,1,self.head,self.parent,format(i+11,"064x"))
            self.docs.append(doc);self.signed.append(self.sign(i,doc));self.pins[wid]=sha(canonical(doc))
    def tearDown(self):self.temp.cleanup()
    def sign(self,i,doc):
        key,pem=self.keys[i]
        inp=self.dir/f"input-{i}.bin";out=self.dir/f"sign-{i}.bin"
        inp.write_bytes(canonical(doc))
        subprocess.run(["openssl","pkeyutl","-sign","-inkey",str(key),
                        "-rawin","-in",str(inp),"-out",str(out)],
                       capture_output=True,check=True)
        return {"statement":copy.deepcopy(doc),"public_key_pem":pem,
                "signature_b64":base64.b64encode(out.read_bytes()).decode()}
    def check(self,consumed=()):
        return qualify(self.path,self.signed,self.roots,self.pins,1,self.head,
                       self.parent,consumed)
    def test_signed_historical_pins_still_hold(self):
        x=self.check()
        self.assertEqual(x["status"],"HOLD_RUST244_INDEPENDENT_CUSTODY_UNPROVEN")
        self.assertFalse(x["recovery_authorized"])
    def test_no_successor_or_replacement(self):
        x=self.check()
        self.assertFalse(x["successor_authorized"])
        self.assertFalse(x["replacement_authorized"])
        self.assertEqual(x["active_successors"],[])
    def test_missing_acknowledgements(self):
        self.signed=[]
        self.assertEqual(self.check()["status"],"HOLD_RUST244_EXTERNAL_CHECKPOINTS_MISSING")
    def test_insufficient_signed_witnesses(self):
        self.signed=self.signed[:2]
        self.assertEqual(self.check()["status"],"HOLD_RUST244_INSUFFICIENT_SIGNED_WITNESSES")
    def test_missing_outside_pin(self):
        self.pins.pop("outside-1")
        self.assertEqual(self.check()["status"],"HOLD_RUST244_MISSING_OUTSIDE_PINS")
    def test_coordinated_repin_detected(self):
        for i in range(3):
            changed=checkpoint(f"outside-{i}",1,self.head,self.parent,format(i+50,"064x"))
            self.signed[i]=self.sign(i,changed)
        self.assertEqual(self.check()["status"],"HOLD_RUST244_COORDINATED_REPIN_DETECTED")
    def test_all_pins_replaced_cannot_prove_independence(self):
        for i in range(3):
            changed=checkpoint(f"outside-{i}",1,self.head,self.parent,format(i+50,"064x"))
            self.signed[i]=self.sign(i,changed)
            self.pins[f"outside-{i}"]=sha(canonical(changed))
        self.assertEqual(self.check()["status"],"HOLD_RUST244_INDEPENDENT_CUSTODY_UNPROVEN")
    def test_split_brain_preserves_branch(self):
        changed=checkpoint("outside-2",1,"f"*64,self.parent,self.docs[2]["challenge_sha256"])
        self.signed[2]=self.sign(2,changed);self.pins["outside-2"]=sha(canonical(changed))
        x=self.check()
        self.assertEqual(x["status"],"HOLD_RUST244_COMPETING_CHECKPOINT_HEADS")
        self.assertEqual(len(x["competing_histories"]),2)
    def test_checkpoint_sequence_reversal(self):
        changed=checkpoint("outside-0",2,self.head,self.parent,self.docs[0]["challenge_sha256"])
        self.signed[0]=self.sign(0,changed);self.pins["outside-0"]=sha(canonical(changed))
        self.assertEqual(self.check()["status"],"HOLD_RUST244_EXTERNAL_ANCESTRY_CONFLICT")
    def test_parent_external_ancestry_mismatch(self):
        changed=checkpoint("outside-0",1,self.head,"f"*64,self.docs[0]["challenge_sha256"])
        self.signed[0]=self.sign(0,changed);self.pins["outside-0"]=sha(canonical(changed))
        self.assertEqual(self.check()["status"],"HOLD_RUST244_EXTERNAL_ANCESTRY_CONFLICT")
    def test_replayed_challenge_rejected(self):
        with self.assertRaisesRegex(ValueError,"RUST244_REPLAYED_CHECKPOINT_CHALLENGE"):
            self.check([self.docs[0]["challenge_sha256"]])
    def test_forged_signature_rejected(self):
        self.signed[0]["signature_b64"]="forged"
        with self.assertRaises(ValueError):self.check()
    def test_duplicate_witness_rejected(self):
        self.signed[1]=copy.deepcopy(self.signed[0])
        with self.assertRaisesRegex(ValueError,"RUST244_DUPLICATE_OR_UNKNOWN_WITNESS"):
            self.check()
    def test_local_register_rollback_detected(self):
        self.path.unlink()
        self.assertEqual(self.check()["status"],"HOLD_RUST244_LOCAL_HIGHWATER_ROLLBACK")
    def test_local_register_corruption_quarantined(self):
        self.path.write_bytes(b"{broken")
        self.assertEqual(self.check()["status"],"HOLD_RUST244_LOCAL_REGISTER_UNREADABLE")
    def test_wrong_public_key(self):
        self.signed[0]["public_key_pem"]=self.keys[1][1]
        with self.assertRaises(ValueError):self.check()
if __name__=="__main__":unittest.main()

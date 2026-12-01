#!/usr/bin/env python3
"""RUST-237 local-vs-external transaction finality adversarial regression."""
import base64,copy,hashlib,subprocess,tempfile,unittest
from pathlib import Path
from atomic_consumption_store_rust236 import append,GENESIS,digest
from reconcile_external_trace_rust175 import canonical
from external_transaction_finality_rust237 import statement,reconcile

class TransactionFinalityCases(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(prefix="rust237-")
        self.folder=Path(self.tmp.name)
        self.local=self.folder/"ledger.json"
        self.challenge="1"*64
        self.issuance="2"*64
        self.custodian="local-issuer"
        self.entry={"sequence":1,"prior_receipt_sha256":GENESIS,
                    "issuance_sha256":self.issuance,
                    "challenge_sha256":self.challenge,
                    "custodian_id":self.custodian,"action":"CONSUME"}
        append(self.local,self.entry,GENESIS,
               {self.challenge:(self.issuance,self.custodian)})
        self.head=digest(self.entry)
        self.roots={}
        self.keys=[]
        self.docs=[]
        self.signed=[]
        self.parent="0"*64
        for i in range(3):
            wid=f"outside-{i}"
            key=self.folder/f"witness-{i}.key"
            public=self.folder/f"witness-{i}.pem"
            subprocess.run(["openssl","genpkey","-algorithm","ED25519",
                            "-out",str(key)],check=True,capture_output=True)
            subprocess.run(["openssl","pkey","-in",str(key),"-pubout",
                            "-out",str(public)],check=True,capture_output=True)
            der=subprocess.run(["openssl","pkey","-pubin","-in",str(public),
                                "-pubout","-outform","DER"],check=True,
                               capture_output=True).stdout
            self.keys.append((key,public.read_text()))
            self.roots[wid]=hashlib.sha256(der).hexdigest()
            doc=statement(wid,1,self.head,self.parent,format(i+10,"064x"))
            self.docs.append(doc)
            self.signed.append(self.sign(i,doc))
        self.pins={f"outside-{i}":digest(self.docs[i]) for i in range(3)}
    def tearDown(self):self.tmp.cleanup()
    def sign(self,i,doc):
        key,pem=self.keys[i]
        payload=self.folder/f"message-{i}.bin"
        signature=self.folder/f"signature-{i}.bin"
        payload.write_bytes(canonical(doc))
        subprocess.run(["openssl","pkeyutl","-sign","-inkey",str(key),
                        "-rawin","-in",str(payload),"-out",str(signature)],
                       check=True,capture_output=True)
        return {"statement":copy.deepcopy(doc),"public_key_pem":pem,
                "signature_b64":base64.b64encode(signature.read_bytes()).decode()}
    def check(self):
        return reconcile(self.local,self.head,self.signed,self.roots,
                         self.pins,self.parent)
    def test_matching_ack_holds_external_independence(self):
        result=self.check()
        self.assertEqual(result["status"],"HOLD_RUST237_INDEPENDENT_EXTERNAL_CUSTODY_UNPROVEN")
        self.assertEqual(len(result["external_receipts"]),3)
    def test_never_grants_recovery(self):
        result=self.check()
        self.assertFalse(result["recovery_authorized"])
        self.assertFalse(result["external_atomic_commit_verified"])
        self.assertEqual(result["active_successors"],[])
    def test_crash_before_ack(self):
        self.signed=[]
        self.assertEqual(self.check()["status"],"HOLD_RUST237_EXTERNAL_ACK_MISSING")
    def test_one_surviving_ack_no_quorum(self):
        self.signed=self.signed[:1]
        self.assertEqual(self.check()["status"],"HOLD_RUST237_INSUFFICIENT_EXTERNAL_SIGNATURES")
    def test_missing_frozen_pin(self):
        self.pins.pop("outside-1")
        self.assertEqual(self.check()["status"],"HOLD_RUST237_OUTSIDE_PINS_MISSING")
    def test_coordinated_receipt_repin_against_fixed_pins(self):
        for i in range(3):
            changed=statement(f"outside-{i}",1,self.head,self.parent,format(i+30,"064x"))
            self.signed[i]=self.sign(i,changed)
        self.assertEqual(self.check()["status"],"HOLD_RUST237_COORDINATED_REPIN_DETECTED")
    def test_fixed_outside_pin_substitution(self):
        self.pins["outside-0"]="f"*64
        self.assertEqual(self.check()["status"],"HOLD_RUST237_COORDINATED_REPIN_DETECTED")
    def test_matching_repin_all_baselines_still_hold(self):
        for i in range(3):
            changed=statement(f"outside-{i}",1,self.head,self.parent,format(i+30,"064x"))
            self.signed[i]=self.sign(i,changed)
            self.pins[f"outside-{i}"]=digest(changed)
        self.assertEqual(self.check()["status"],"HOLD_RUST237_INDEPENDENT_EXTERNAL_CUSTODY_UNPROVEN")
    def test_forked_signed_local_head(self):
        changed=statement("outside-2",1,"f"*64,self.parent,self.docs[2]["challenge_sha256"])
        self.signed[2]=self.sign(2,changed)
        self.pins["outside-2"]=digest(changed)
        self.assertEqual(self.check()["status"],"HOLD_RUST237_SPLIT_BRAIN_ACK")
    def test_wrong_ack_sequence(self):
        changed=statement("outside-1",2,self.head,self.parent,self.docs[1]["challenge_sha256"])
        self.signed[1]=self.sign(1,changed);self.pins["outside-1"]=digest(changed)
        self.assertEqual(self.check()["status"],"HOLD_RUST237_EXTERNAL_ANCESTRY_CONFLICT")
    def test_wrong_external_parent(self):
        changed=statement("outside-0",1,self.head,"f"*64,self.docs[0]["challenge_sha256"])
        self.signed[0]=self.sign(0,changed);self.pins["outside-0"]=digest(changed)
        self.assertEqual(self.check()["status"],"HOLD_RUST237_EXTERNAL_ANCESTRY_CONFLICT")
    def test_forged_signature(self):
        self.signed[0]["signature_b64"]="forged"
        with self.assertRaises(ValueError):self.check()
    def test_duplicate_witness(self):
        self.signed[1]=copy.deepcopy(self.signed[0])
        with self.assertRaisesRegex(ValueError,"RUST237_UNKNOWN_OR_DUPLICATE_WITNESS"):self.check()
    def test_replayed_challenge(self):
        changed=statement("outside-1",1,self.head,self.parent,
                          self.docs[0]["challenge_sha256"])
        self.signed[1]=self.sign(1,changed)
        with self.assertRaisesRegex(ValueError,"RUST237_REPLAYED_CHALLENGE"):self.check()
    def test_local_corruption_quarantined(self):
        self.local.write_bytes(b"{invalid")
        self.assertEqual(self.check()["status"],"HOLD_RUST237_LOCAL_STORE_UNREADABLE")
    def test_external_head_rollback(self):
        self.head=GENESIS
        self.assertEqual(self.check()["status"],"HOLD_RUST237_LOCAL_HEAD_ROLLBACK")
    def test_unknown_witness(self):
        self.roots.pop("outside-2")
        with self.assertRaisesRegex(ValueError,"RUST237_UNKNOWN_OR_DUPLICATE_WITNESS"):self.check()

if __name__=="__main__":unittest.main()

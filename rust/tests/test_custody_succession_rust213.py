#!/usr/bin/env python3
"""RUST-213 live Ed25519 dual-signature succession challenge regressions."""
import base64
import copy
import hashlib
import subprocess
import tempfile
import unittest
from pathlib import Path
from reconcile_external_trace_rust175 import canonical
from test_custody_failover_rust212 import FailoverCases
from custody_succession_rust213 import succession,qualify_succession,GENESIS

class SuccessionCases(unittest.TestCase):
    @classmethod
    def setUpClass(cls):FailoverCases.setUpClass()
    @classmethod
    def tearDownClass(cls):FailoverCases.tearDownClass()
    def setUp(self):
        self.base=FailoverCases("test_one_of_four_offline_three_original_signatures_hold")
        self.base.setUp()
        self.tmp=tempfile.TemporaryDirectory(prefix="rust213-")
        self.oldkeys=self.base.base.base.keys
        self.newkeys=[]
        for n in range(3):
            prv=Path(self.tmp.name)/f"new-{n}.key"
            pub=Path(self.tmp.name)/f"new-{n}.pub"
            subprocess.run(["openssl","genpkey","-algorithm","ED25519","-out",str(prv)],check=True,capture_output=True)
            subprocess.run(["openssl","pkey","-in",str(prv),"-pubout","-out",str(pub)],check=True,capture_output=True)
            der=subprocess.run(["openssl","pkey","-pubin","-in",str(pub),
                "-pubout","-outform","DER"],check=True,capture_output=True).stdout
            self.newkeys.append((prv,pub.read_text(),hashlib.sha256(der).hexdigest()))
        self.oldpins=copy.deepcopy(self.base.sessions[0]["key_pins"])
        self.newpins={f"successor-{i}":self.newkeys[i][2] for i in range(3)}
        self.challenge="c"*64
        self.claims=[self.make()]
    def tearDown(self):
        self.tmp.cleanup();self.base.tearDown()
    def sign(self,doc,private,stem):
        msg=Path(self.tmp.name)/f"{stem}.bin"
        out=Path(self.tmp.name)/f"{stem}.sig"
        msg.write_bytes(canonical(doc))
        subprocess.run(["openssl","pkeyutl","-sign","-inkey",str(private),
              "-rawin","-in",str(msg),"-out",str(out)],check=True,capture_output=True)
        return base64.b64encode(out.read_bytes()).decode()
    def make(self,old_index=0,new_index=0,**changes):
        predecessor=f"custodian-{old_index}";successor=f"successor-{new_index}"
        doc=succession(predecessor,successor,self.base.fixed,self.base.base.base.pin,
            self.oldpins[predecessor],self.newpins[successor],GENESIS,
            f"{old_index*3+new_index+101:064x}",1)
        doc.update(changes)
        return {"statement":doc,
                "predecessor_public_pem":self.oldkeys[old_index][1],
                "predecessor_signature_b64":self.sign(doc,self.oldkeys[old_index][0],f"old-{old_index}-{new_index}"),
                "successor_public_pem":self.newkeys[new_index][1],
                "successor_signature_b64":self.sign(doc,self.newkeys[new_index][0],f"new-{old_index}-{new_index}")}
    def check(self,used=(),pin=None):
        return qualify_succession(self.base.sessions,self.base.fixed if pin is None else pin,
              self.base.base.base.pin,self.claims,self.oldpins,self.newpins,
              GENESIS,used)
    def test_dual_signed_succession_remains_hold(self):
        r=self.check()
        self.assertEqual(r["status"],"HOLD_DUAL_SIGNED_SUCCESSION_NO_AUTHORITY_TRANSFER")
        self.assertFalse(r["replacement_authorized"])
    def test_no_sovereign_recovery_after_dual_signature(self):
        self.assertFalse(self.check()["recovery_authorized"])
    def test_forged_predecessor_signature_rejected(self):
        self.claims[0]["predecessor_signature_b64"]="forged"
        with self.assertRaises(ValueError):self.check()
    def test_forged_successor_signature_rejected(self):
        self.claims[0]["successor_signature_b64"]="forged"
        with self.assertRaises(ValueError):self.check()
    def test_changed_predecessor_key_policy_rejected(self):
        self.oldpins["custodian-0"]="f"*64
        with self.assertRaisesRegex(ValueError,"PREDECESSOR_KEY_POLICY_REPIN"):self.check()
    def test_substituted_successor_root_rejected(self):
        self.newpins["successor-0"]="e"*64
        with self.assertRaisesRegex(ValueError,"SUCCESSOR_SIGNER_SUBSTITUTION"):self.check()
    def test_stale_custody_session_pin_rejected(self):
        with self.assertRaisesRegex(ValueError,"FIXED_CUSTODY_SESSION_HEAD_CONFLICT"):
            self.check(pin="f"*64)
    def test_altered_succession_parent_rejected(self):
        self.claims=[self.make(previous_succession_sha256="f"*64)]
        with self.assertRaisesRegex(ValueError,"STALE_SUCCESSION_EPOCH_OR_PARENT"):self.check()
    def test_changed_checkpoint_epoch_rejected(self):
        self.claims=[self.make(epoch=2)]
        with self.assertRaisesRegex(ValueError,"STALE_SUCCESSION_EPOCH_OR_PARENT"):self.check()
    def test_consumed_challenge_rejected(self):
        with self.assertRaisesRegex(ValueError,"REPLAYED_SUCCESSION_CHALLENGE"):
            self.check(used=[self.claims[0]["statement"]["challenge_sha256"]])
    def test_competing_valid_successors_stay_visible(self):
        self.claims=[self.make(0,0),self.make(0,1)]
        r=self.check()
        self.assertEqual(r["status"],"HOLD_COMPETING_SIGNED_SUCCESSORS")
        self.assertEqual(len(r["competing_predecessors"]["custodian-0"]),2)
    def test_duplicate_signed_claim_rejected(self):
        self.claims.append(copy.deepcopy(self.claims[0]))
        with self.assertRaisesRegex(ValueError,"DUPLICATE_SUCCESSION_CLAIM"):self.check()
    def test_reused_successor_key_rejected(self):
        self.claims=[self.make(0,0),self.make(1,0)]
        with self.assertRaisesRegex(ValueError,"REUSED_SUCCESSOR_KEY"):self.check()
    def test_already_registered_successor_rejected(self):
        doc=copy.deepcopy(self.claims[0]["statement"])
        doc["successor_id"]="custodian-1"
        self.claims[0]["statement"]=doc
        with self.assertRaisesRegex(ValueError,"INVALID_OR_ALREADY_REGISTERED_SUCCESSOR"):self.check()
    def test_missing_custody_history_rejected(self):
        self.base.sessions[1]=copy.deepcopy(self.base.sessions[0])
        with self.assertRaises(ValueError):self.check()
    def test_distinct_signing_keys_not_independent_custody_proof(self):
        self.assertFalse(self.check()["independent_custody_verified"])
if __name__=="__main__":unittest.main()

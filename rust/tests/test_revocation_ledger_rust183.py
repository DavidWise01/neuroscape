#!/usr/bin/env python3
"""RUST-183: real Ed25519 ledger replay, rollback and key resurrection tests."""
import base64
import hashlib
import subprocess
import tempfile
import unittest
from pathlib import Path
from reconcile_external_trace_rust175 import canonical
from key_rotation_rust182 import transition
from revocation_ledger_rust183 import append_candidate, verify_ledger, entry_digest, GENESIS

def openssl(*args):
    return subprocess.run(["openssl",*args],capture_output=True,check=True).stdout

class LedgerCases(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp=tempfile.TemporaryDirectory(prefix="rust183-test-")
        cls.base=Path(cls.tmp.name)
        cls.keys=[]
        for i in range(3):
            priv=cls.base/f"secret-{i}.pem"
            openssl("genpkey","-algorithm","ED25519","-out",str(priv))
            pem=openssl("pkey","-in",str(priv),"-pubout")
            pub=cls.base/f"public-{i}.pem";pub.write_bytes(pem)
            spki=openssl("pkey","-pubin","-in",str(pub),"-pubout","-outform","DER")
            cls.keys.append((priv,pem.decode("ascii"),hashlib.sha256(spki).hexdigest()))
    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()
    def sign(self,document,which):
        inp=self.base/f"message-{which}.bin";out=self.base/f"sig-{which}.bin"
        inp.write_bytes(canonical(document))
        openssl("pkeyutl","-sign","-inkey",str(self.keys[which][0]),
                "-rawin","-in",str(inp),"-out",str(out))
        return base64.b64encode(out.read_bytes()).decode("ascii")
    def ledger(self):
        rows=[]
        for i in range(2):
            doc=transition(str(201+i),"a"*40,f"{i+1:064x}",f"{i+10:064x}",
                           i,self.keys[i][2],self.keys[i+1][2])
            rows=append_candidate(rows,doc,self.sign(doc,i),self.sign(doc,i+1),
                                  self.keys[i][1],self.keys[i+1][1])
        return rows
    def verify(self,rows,prior=0,head=GENESIS):
        return verify_ledger(rows,self.keys[0][2],prior,head)
    def test_complete_two_rotations(self):
        res=self.verify(self.ledger())
        self.assertEqual(res["records_verified"],2)
        self.assertEqual(len(res["revoked_key_sha256"]),2)
        self.assertFalse(res["revocation_finality_verified"])
    def test_prior_checkpoint_preserved(self):
        rows=self.ledger()
        self.assertEqual(self.verify(rows,1,entry_digest(rows[0]))["records_verified"],2)
    def test_replaced_prior_checkpoint_rejected(self):
        rows=self.ledger()
        with self.assertRaisesRegex(ValueError,"HIGHWATER"):
            self.verify(rows,1,"f"*64)
    def test_rollback_below_pin_rejected(self):
        rows=self.ledger()
        with self.assertRaisesRegex(ValueError,"ROLLBACK"):
            self.verify(rows[:1],2,entry_digest(rows[-1]))
    def test_sequence_reorder_rejected(self):
        rows=self.ledger()
        rows.reverse()
        with self.assertRaises(ValueError):self.verify(rows)
    def test_missing_first_row_rejected(self):
        rows=self.ledger()
        with self.assertRaises(ValueError):self.verify(rows[1:])
    def test_changed_ancestry_rejected(self):
        rows=self.ledger();rows[1]["previous_sha256"]="f"*64
        with self.assertRaisesRegex(ValueError,"ANCESTRY"):
            self.verify(rows)
    def test_replayed_run_rejected(self):
        rows=self.ledger();rows[1]["transition"]["run_id"]="201"
        with self.assertRaises(ValueError):self.verify(rows)
    def test_replayed_nonce_rejected(self):
        rows=self.ledger();rows[1]["transition"]["nonce_sha256"]=rows[0]["transition"]["nonce_sha256"]
        with self.assertRaisesRegex(ValueError,"NONCE_REPLAY"):
            self.verify(rows)
    def test_epoch_skipping_rejected(self):
        rows=self.ledger();rows[1]["transition"]["epoch_before"]=5
        with self.assertRaisesRegex(ValueError,"EPOCH_DISCONTINUITY"):
            self.verify(rows)
    def test_retired_key_resurrection_rejected(self):
        rows=self.ledger();rows[1]["transition"]["replacement_key_sha256"]=self.keys[0][2]
        with self.assertRaisesRegex(ValueError,"RESURRECTION"):
            self.verify(rows)
    def test_prior_retiring_key_reuse_rejected(self):
        rows=self.ledger();rows[1]["transition"]["retiring_key_sha256"]=self.keys[0][2]
        with self.assertRaisesRegex(ValueError,"RETIRED_KEY_RESURRECTION"):
            self.verify(rows)
    def test_changed_signature_rejected(self):
        rows=self.ledger();rows[1]["replacement_signature"]=rows[0]["replacement_signature"]
        with self.assertRaises(ValueError):self.verify(rows)
    def test_append_is_nonmutating(self):
        rows=self.ledger();before=[dict(x) for x in rows]
        extended=append_candidate(rows,rows[1]["transition"],"x","y","old","new")
        self.assertEqual(rows,before)
        self.assertEqual(len(extended),3)
    def test_genesis_pin_required(self):
        with self.assertRaisesRegex(ValueError,"GENESIS_PIN"):
            self.verify(self.ledger(),0,"f"*64)
    def test_empty_ledger_rejected(self):
        with self.assertRaisesRegex(ValueError,"EMPTY_REVOCATION_LEDGER"):
            self.verify([])
    def test_malformed_entry_rejected(self):
        rows=self.ledger();rows[0]["trust_me"]=True
        with self.assertRaisesRegex(ValueError,"INVALID_LEDGER_ENTRY"):
            self.verify(rows)
    def test_highwater_can_cover_final_record(self):
        rows=self.ledger()
        self.assertEqual(self.verify(rows,2,entry_digest(rows[1]))["head_sha256"],
                         entry_digest(rows[1]))
if __name__=="__main__":
    unittest.main()

#!/usr/bin/env python3
"""RUST-187 signed three-custodian quorum and adversarial split-brain fixtures."""
import base64
import copy
import hashlib
import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from reconcile_external_trace_rust175 import canonical
from signed_recovery_rust186 import checkpoint
from multi_custodian_rust187 import reconcile_claims,observe_recovery
from revocation_ledger_rust183 import entry_digest
from test_revocation_ledger_rust183 import LedgerCases

def openssl(*args):
    return subprocess.run(["openssl",*args],capture_output=True,check=True).stdout

class ThreeCustodianCases(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        LedgerCases.setUpClass()
        cls.fixture=LedgerCases(methodName="test_complete_two_rotations")
        cls.temp_keys=tempfile.TemporaryDirectory(prefix="rust187-keys-")
        root=Path(cls.temp_keys.name)
        cls.keys=[]
        for index in range(4):
            private=root/f"private-{index}.pem"
            openssl("genpkey","-algorithm","ED25519","-out",str(private))
            public=openssl("pkey","-in",str(private),"-pubout")
            pem=root/f"public-{index}.pem";pem.write_bytes(public)
            spki=openssl("pkey","-pubin","-in",str(pem),"-pubout","-outform","DER")
            cls.keys.append((private,public.decode(),hashlib.sha256(spki).hexdigest()))
    @classmethod
    def tearDownClass(cls):
        cls.temp_keys.cleanup()
        LedgerCases.tearDownClass()
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(prefix="rust187-ledger-")
        self.folder=Path(self.tmp.name)
        self.path=self.folder/"ledger.json"
        self.rows=self.fixture.ledger()
        self.path.write_text(json.dumps(self.rows))
        self.head=entry_digest(self.rows[0])
        self.genesis=self.fixture.keys[0][2]
    def tearDown(self):
        self.tmp.cleanup()
    def claim(self,i,head=None,count=1):
        doc=checkpoint(f"custodian-{i}",1,count,head or self.head,
                       self.genesis,None,f"{i+10:064x}")
        source=self.folder/f"payload-{i}.bin"
        signature=self.folder/f"sig-{i}.bin"
        source.write_bytes(canonical(doc))
        openssl("pkeyutl","-sign","-inkey",str(self.keys[i][0]),
                "-rawin","-in",str(source),"-out",str(signature))
        return {"document":doc,
                "signature_b64":base64.b64encode(signature.read_bytes()).decode(),
                "public_key_pem":self.keys[i][1],
                "trusted_key_sha256":self.keys[i][2],
                "trusted_minimum_checkpoint_sha256":hashlib.sha256(canonical(doc)).hexdigest(),
                "previous_checkpoint":None}
    def three(self):
        return [self.claim(i) for i in range(3)]
    def test_three_signed_agreements_remain_hold(self):
        result=reconcile_claims(self.three())
        self.assertEqual(result["status"],"HOLD_QUORUM_SIGNED_CUSTODY_INDEPENDENCE_UNVERIFIED")
        self.assertEqual(result["branches"][0]["signed_claim_count"],3)
        self.assertFalse(result["independent_custody_verified"])
    def test_recovery_matches_signed_candidate(self):
        result=observe_recovery(self.path,self.three())
        self.assertTrue(result["local_ledger_matches_candidate"])
        self.assertFalse(result["recovery_finality_verified"])
    def test_one_divergent_signed_head_retained(self):
        claims=self.three();claims[2]=self.claim(2,head="e"*64)
        result=reconcile_claims(claims)
        self.assertEqual(result["status"],"HOLD_SPLIT_BRAIN_SIGNED_CLAIMS")
        self.assertEqual(len(result["branches"]),2)
        self.assertIsNone(result["candidate"])
    def test_conflicting_quorum_not_promoted(self):
        claims=self.three()+[self.claim(3,head="e"*64)]
        result=reconcile_claims(claims)
        self.assertEqual(result["status"],"HOLD_SPLIT_BRAIN_SIGNED_CLAIMS")
        self.assertIsNone(result["candidate"])
    def test_no_silent_recovery_on_conflict(self):
        claims=self.three();claims[2]=self.claim(2,head="e"*64)
        self.path.unlink()
        result=observe_recovery(self.path,claims)
        self.assertFalse(result["local_ledger_matches_candidate"])
    def test_duplicate_custodian_rejected(self):
        claims=self.three()
        claims[2]["document"]=copy.deepcopy(claims[1]["document"])
        with self.assertRaisesRegex(ValueError,"DUPLICATE_CUSTODIAN_ID"):
            reconcile_claims(claims)
    def test_reused_key_rejected(self):
        claims=self.three()
        claims[2]["trusted_key_sha256"]=claims[1]["trusted_key_sha256"]
        with self.assertRaisesRegex(ValueError,"REUSED_SIGNING_KEY"):
            reconcile_claims(claims)
    def test_invalid_signature_rejected(self):
        claims=self.three();claims[1]["signature_b64"]="invalid"
        with self.assertRaises(ValueError):reconcile_claims(claims)
    def test_wrong_keypin_rejected(self):
        claims=self.three();claims[0]["trusted_key_sha256"]="0"*64
        with self.assertRaisesRegex(ValueError,"PUBLIC_KEY_SUBSTITUTION"):
            reconcile_claims(claims)
    def test_coordinated_repin_conflict_rejected(self):
        claims=self.three()
        claims[0]["trusted_minimum_checkpoint_sha256"]="f"*64
        with self.assertRaisesRegex(ValueError,"COORDINATED_CHECKPOINT_REPLACEMENT"):
            reconcile_claims(claims)
    def test_insufficient_claims_rejected(self):
        with self.assertRaisesRegex(ValueError,"INSUFFICIENT_CUSTODIAN"):
            reconcile_claims(self.three()[:2])
    def test_quorum_below_three_rejected(self):
        with self.assertRaisesRegex(ValueError,"QUORUM_BELOW_THREE"):
            reconcile_claims(self.three(),2)
    def test_schema_injection_rejected(self):
        claims=self.three();claims[0]["external_custody"]=True
        with self.assertRaisesRegex(ValueError,"SCHEMA"):
            reconcile_claims(claims)
    def test_tampered_document_rejected(self):
        claims=self.three();claims[0]["document"]["head_sha256"]="f"*64
        with self.assertRaises(ValueError):reconcile_claims(claims)
    def test_matching_quorum_with_ledger_rollback_rejected(self):
        claims=self.three()
        self.path.write_text("[]")
        with self.assertRaises(ValueError):observe_recovery(self.path,claims)
    def test_four_distinct_signers_one_state(self):
        result=reconcile_claims(self.three()+[self.claim(3)])
        self.assertEqual(result["branches"][0]["signed_claim_count"],4)
        self.assertFalse(result["independent_custody_verified"])

if __name__=="__main__":
    unittest.main()

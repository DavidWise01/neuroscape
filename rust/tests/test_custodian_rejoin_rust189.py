#!/usr/bin/env python3
"""RUST-189: signed rejoin ancestry and historical identity conservation cases."""
import base64
import copy
import hashlib
import subprocess
import unittest
from reconcile_external_trace_rust175 import canonical
from signed_recovery_rust186 import checkpoint
from custodian_rejoin_rust189 import reconstitute
from test_multi_custodian_rust187 import ThreeCustodianCases

class RejoinCases(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        ThreeCustodianCases.setUpClass()
    @classmethod
    def tearDownClass(cls):
        ThreeCustodianCases.tearDownClass()
    def setUp(self):
        self.base=ThreeCustodianCases("test_three_signed_agreements_remain_hold")
        self.base.setUp()
        self.prior=self.base.claim(0)
        self.active=[self.base.claim(1),self.base.claim(2)]
        self.absence=self.active[0]
        self.pin=hashlib.sha256(canonical(self.prior["document"])).hexdigest()
        self.registry={"schema":"rust189-identity-v1",
          "identities":{f"id-{i}":{"custodian_id":f"custodian-{i}",
                         "key_sha256":self.base.keys[i][2],
                         "custody_domain":f"domain-{i}"} for i in range(3)}}
        self.replacement=self.make_replacement()
    def tearDown(self):
        self.base.tearDown()
    def sign(self,doc,index=3):
        inp=self.base.folder/"rejoin-message.bin"
        out=self.base.folder/"rejoin-signature.bin"
        inp.write_bytes(canonical(doc))
        subprocess.run(["openssl","pkeyutl","-sign","-inkey",str(self.base.keys[index][0]),
                        "-rawin","-in",str(inp),"-out",str(out)],check=True,capture_output=True)
        return base64.b64encode(out.read_bytes()).decode("ascii")
    def make_replacement(self,**changes):
        old=self.prior["document"];during=self.absence["document"]
        doc=checkpoint("custodian-3",2,during["records"],during["head_sha256"],
                       during["genesis_key_sha256"],self.pin,"f"*64)
        doc.update(changes)
        return {"document":doc,"signature_b64":self.sign(doc),
                "public_key_pem":self.base.keys[3][1],
                "trusted_key_sha256":self.base.keys[3][2],
                "trusted_minimum_checkpoint_sha256":hashlib.sha256(canonical(doc)).hexdigest(),
                "previous_checkpoint":None}
    def check(self):
        return reconstitute(self.prior,self.replacement,self.absence,
                            self.active,self.registry,"id-0",self.pin)
    def test_rejoin_is_hold_not_independent_custody(self):
        r=self.check()
        self.assertEqual(r["status"],"HOLD_REJOIN_CUSTODY_AND_AUTHORITY_UNVERIFIED")
        self.assertFalse(r["independent_custody_verified"])
        self.assertFalse(r["rotation_authority_verified"])
    def test_three_stable_identities_not_four(self):
        r=self.check()
        self.assertEqual(r["eligible_count"],3)
        self.assertEqual(r["eligible_stable_identities"],["id-0","id-1","id-2"])
        self.assertFalse(r["historical_identity_double_counted"])
    def test_wrong_pinned_checkpoint_rejected(self):
        self.pin="0"*64
        with self.assertRaisesRegex(ValueError,"PREEXISTING_CHECKPOINT_CONFLICT"):
            self.check()
    def test_rejoin_parent_fork_rejected(self):
        self.replacement=self.make_replacement(parent_checkpoint_sha256="0"*64)
        with self.assertRaisesRegex(ValueError,"REJOIN_ANCESTRY_REWRITE"):self.check()
    def test_rejoin_stale_head_rejected(self):
        self.replacement=self.make_replacement(head_sha256="e"*64)
        with self.assertRaisesRegex(ValueError,"ABSENCE_HISTORY_REWRITE"):self.check()
    def test_rejoin_modified_record_count_rejected(self):
        self.replacement=self.make_replacement(records=2)
        with self.assertRaisesRegex(ValueError,"ABSENCE_HISTORY_REWRITE"):self.check()
    def test_rejoin_sequence_replay_rejected(self):
        self.replacement=self.make_replacement(sequence=1)
        with self.assertRaisesRegex(ValueError,"REJOIN_SEQUENCE_ROLLBACK"):self.check()
    def test_reused_old_key_rejected(self):
        self.replacement["trusted_key_sha256"]=self.prior["trusted_key_sha256"]
        with self.assertRaises(ValueError):self.check()
    def test_renamed_active_identity_rejected(self):
        self.registry["identities"]["id-1"]["custodian_id"]="renamed"
        with self.assertRaisesRegex(ValueError,"UNREGISTERED_OR_RENAMED_ACTIVE_IDENTITY"):self.check()
    def test_shared_custody_domain_rejected(self):
        self.registry["identities"]["id-0"]["custody_domain"]="domain-1"
        with self.assertRaisesRegex(ValueError,"SHARED_DECLARED_CUSTODY_DOMAIN"):self.check()
    def test_tampered_absence_signature_rejected(self):
        self.absence["signature_b64"]="bad"
        with self.assertRaises(ValueError):self.check()
    def test_tampered_replacement_signature_rejected(self):
        self.replacement["signature_b64"]="bad"
        with self.assertRaises(ValueError):self.check()
    def test_missing_absence_witness_rejected(self):
        self.absence=self.base.claim(3)
        with self.assertRaises(ValueError):self.check()
    def test_historical_key_substitution_rejected(self):
        self.registry["identities"]["id-0"]["key_sha256"]="e"*64
        with self.assertRaisesRegex(ValueError,"HISTORICAL_IDENTITY_SUBSTITUTION"):self.check()
    def test_duplicate_active_claim_rejected(self):
        self.active=[self.active[0],self.active[0]]
        with self.assertRaisesRegex(ValueError,"DUPLICATE_HISTORICAL_CUSTODIAN"):self.check()
    def test_active_fork_rejected_without_rewriting(self):
        self.active[1]=self.base.claim(2,head="e"*64)
        with self.assertRaisesRegex(ValueError,"ACTIVE_WITNESS_FORK_RETAIN_HOLD"):self.check()
    def test_genesis_rewrite_rejected(self):
        self.replacement=self.make_replacement(genesis_key_sha256="e"*64)
        with self.assertRaisesRegex(ValueError,"GENESIS_SUBSTITUTION"):self.check()

if __name__=="__main__":
    unittest.main()

#!/usr/bin/env python3
"""RUST-199 real Ed25519 issuer challenges and append-only consumption tests."""
import base64
import copy
import hashlib
import subprocess
import unittest
from reconcile_external_trace_rust175 import canonical
from test_recovery_chain_rust198 import ChainCases
from issued_challenge_rust199 import (
    GENESIS,issuance,verify_issuance,consumption_entry,audit_consumption,
    qualify_and_consume)

class ChallengeCases(unittest.TestCase):
    @classmethod
    def setUpClass(cls):ChainCases.setUpClass()
    @classmethod
    def tearDownClass(cls):ChainCases.tearDownClass()
    def setUp(self):
        self.base=ChainCases("test_four_challenged_witnesses_hold")
        self.base.setUp()
        self.keys=self.base.base.fixture.base.keys
        self.issuers={"issuer-control":self.keys[0][2]}
        self.history=[]
        self.head=GENESIS
        self.envelopes=[self.envelope(i) for i in range(4)]
    def tearDown(self):self.base.tearDown()
    def signature(self,doc,index=0):
        folder=self.base.base.fixture.base.base.root
        source=folder/f"issue-{index}.bin"
        dest=folder/f"issue-{index}.sig"
        source.write_bytes(canonical(doc))
        subprocess.run(["openssl","pkeyutl","-sign","-inkey",
            str(self.keys[index][0]),"-rawin","-in",str(source),
            "-out",str(dest)],check=True,capture_output=True)
        return base64.b64encode(dest.read_bytes()).decode()
    def envelope(self,i,**changes):
        cid=f"witness-{i}"
        params={"issuer_id":"issuer-control","custodian_id":cid,
                "challenge_sha256":self.base.challenges[cid],
                "anchor_sha256":self.base.registry["witnesses"][cid]["anchor_sha256"],
                "recovery_epoch":2,"prior_consumption_head_sha256":self.head,
                "issue_sequence":len(self.history)+1}
        params.update(changes)
        doc=issuance(**params)
        return {"issue":doc,"issuer_key_sha256":self.keys[0][2],
                "issuer_public_pem":self.keys[0][1],
                "signature_b64":self.signature(doc)}
    def check(self,envelopes=None,chains=None):
        return qualify_and_consume(self.base.chains if chains is None else chains,
            self.base.registry,self.base.pins,
            self.envelopes if envelopes is None else envelopes,
            self.issuers,self.history,self.head)
    def test_signed_issuance_prepares_no_finality(self):
        result=self.check()
        self.assertEqual(result["status"],"HOLD_PREPARED_CHALLENGE_CONSUMPTION_NOT_FINAL")
        self.assertEqual(len(result["consumption_candidate"]),4)
        self.assertFalse(result["recovery_authorized"])
    def test_challenge_audit_candidate_head(self):
        r=self.check()
        observed=audit_consumption(r["consumption_candidate"],r["candidate_head_sha256"])
        self.assertEqual(len(observed["used_challenges"]),4)
    def test_source_history_remains_unchanged(self):
        self.check()
        self.assertEqual(self.history,[])
    def test_issuer_public_key_substitution(self):
        self.envelopes[0]["issuer_public_pem"]=self.keys[1][1]
        with self.assertRaises(ValueError):self.check()
    def test_forged_issuer_signature(self):
        self.envelopes[0]["signature_b64"]="forged"
        with self.assertRaises(ValueError):self.check()
    def test_issuer_key_repinning(self):
        self.envelopes[0]["issuer_key_sha256"]="f"*64
        with self.assertRaisesRegex(ValueError,"ISSUER_KEY_REPIN"):self.check()
    def test_unregistered_issuer_rejected(self):
        self.envelopes[0]=self.envelope(0,issuer_id="untrusted")
        with self.assertRaisesRegex(ValueError,"UNREGISTERED_CHALLENGE_ISSUER"):self.check()
    def test_signed_stale_prior_head_rejected(self):
        self.envelopes[1]=self.envelope(1,prior_consumption_head_sha256="f"*64)
        with self.assertRaisesRegex(ValueError,"STALE_ISSUANCE_HIGHWATER"):self.check()
    def test_signed_stale_issue_sequence_rejected(self):
        self.envelopes[1]=self.envelope(1,issue_sequence=2)
        with self.assertRaisesRegex(ValueError,"STALE_ISSUANCE_HIGHWATER"):self.check()
    def test_duplicate_issuance_target_rejected(self):
        self.envelopes[3]=copy.deepcopy(self.envelopes[0])
        with self.assertRaisesRegex(ValueError,"DUPLICATE_OR_UNKNOWN_CHALLENGE_TARGET"):self.check()
    def test_missing_issuer_target_rejected(self):
        with self.assertRaisesRegex(ValueError,"INCOMPLETE_ISSUANCE_TARGET_SET"):
            self.check(self.envelopes[:3])
    def test_recycled_nonce_with_new_issuance_rejected(self):
        self.base.chains["witness-1"][-1]["receipt"]["nonce_sha256"]=self.base.challenges["witness-0"]
        with self.assertRaises(ValueError):self.check()
    def test_missing_witness_fails_closed(self):
        chains={k:v for k,v in self.base.chains.items() if k!="witness-3"}
        result=self.check(chains=chains)
        self.assertIsNotNone(result["consumption_candidate"])
        self.assertEqual(len(result["consumption_candidate"]),3)
        self.assertFalse(result["recovery_authorized"])
    def test_majority_witness_loss_no_consumption(self):
        chains={"witness-0":self.base.chains["witness-0"]}
        result=self.check(chains=chains)
        self.assertIsNone(result["consumption_candidate"])
    def test_consume_duplicate_nonce_rejected(self):
        r=self.check()
        entry=r["consumption_candidate"][0]
        forged=consumption_entry(2,"witness-4",entry["challenge_sha256"],
                     "f"*64,"e"*64,entry["entry_sha256"])
        with self.assertRaisesRegex(ValueError,"CHALLENGE_ALREADY_CONSUMED"):
            audit_consumption([entry,forged],forged["entry_sha256"])
    def test_fixed_highwater_detects_rollback(self):
        r=self.check()
        with self.assertRaisesRegex(ValueError,"FIXED_CONSUMPTION_HEAD_CONFLICT"):
            audit_consumption([],r["candidate_head_sha256"])
    def test_modified_consumption_ancestry_rejected(self):
        r=self.check()
        records=copy.deepcopy(r["consumption_candidate"])
        records[1]["previous_head_sha256"]="0"*64
        with self.assertRaisesRegex(ValueError,"CONSUMPTION_CHAIN_REWRITE"):
            audit_consumption(records,r["candidate_head_sha256"])
    def test_consumed_challenge_may_not_be_reissued(self):
        result=self.check()
        self.history=result["consumption_candidate"]
        self.head=result["candidate_head_sha256"]
        self.envelopes=[self.envelope(i) for i in range(4)]
        with self.assertRaisesRegex(ValueError,"CHALLENGE_ALREADY_CONSUMED"):
            self.check()
    def test_independence_never_inferred_from_one_issuer(self):
        r=self.check()
        self.assertFalse(r["issuer_independence_verified"])
        self.assertFalse(r["recovery_authorized"])
if __name__=="__main__":
    unittest.main()

#!/usr/bin/env python3
"""RUST-198 real signed historical recovery chains and challenge tests."""
import copy
import hashlib
import unittest
from reconcile_external_trace_rust175 import canonical
from test_external_recovery_rust197 import RecoveryReceiptCases
from recovery_chain_rust198 import qualify_challenged_chains,observe_challenged_recovery

class ChainCases(unittest.TestCase):
    @classmethod
    def setUpClass(cls):RecoveryReceiptCases.setUpClass()
    @classmethod
    def tearDownClass(cls):RecoveryReceiptCases.tearDownClass()
    def setUp(self):
        self.base=RecoveryReceiptCases("test_four_signed_receipts_still_hold")
        self.base.setUp()
        self.registry=self.base.registry
        self.challenges={f"witness-{i}":f"{i+201:064x}" for i in range(4)}
        self.pins={}
        self.chains={}
        for i in range(4):
            first=self.base.attestations[i]
            pin=hashlib.sha256(canonical(first["receipt"])).hexdigest()
            cid=f"witness-{i}"
            self.pins[cid]=pin
            second=self.base.attest(i,recovery_epoch=2,
                     previous_receipt_sha256=pin,
                     nonce_sha256=self.challenges[cid])
            self.chains[cid]=[first,second]
    def tearDown(self):self.base.tearDown()
    def check(self,chains=None):
        return qualify_challenged_chains(self.chains if chains is None else chains,
                       self.registry,self.pins,self.challenges)
    def recover(self,chains=None):
        return observe_challenged_recovery(self.base.fixture.base.base.path,
                       self.base.claims,self.chains if chains is None else chains,
                       self.registry,self.pins,self.challenges)
    def test_four_challenged_witnesses_hold(self):
        r=self.check()
        self.assertEqual(r["status"],"HOLD_CHALLENGED_QUORUM_CUSTODY_UNVERIFIED")
        self.assertFalse(r["recovery_authorized"])
        self.assertFalse(r["freshness_source_independent_verified"])
    def test_replay_full_archive(self):
        r=self.recover()
        self.assertTrue(r["archive_replay_verified"])
        self.assertFalse(r["custody_independence_verified"])
    def test_one_missing_witness_survives(self):
        chains={k:v for k,v in self.chains.items() if k!="witness-3"}
        r=self.check(chains)
        self.assertEqual(r["missing"],["witness-3"])
        self.assertEqual(r["candidate"]["eligible"],3)
    def test_majority_loss_no_recovery(self):
        r=self.check({"witness-0":self.chains["witness-0"]})
        self.assertIsNone(r["candidate"])
        self.assertFalse(r["recovery_authorized"])
    def test_stale_challenge_rejected(self):
        self.challenges["witness-0"]="a"*64
        with self.assertRaisesRegex(ValueError,"STALE_OR_UNEXPECTED_WITNESS_CHALLENGE"):
            self.check()
    def test_duplicate_challenge_rejected(self):
        self.challenges["witness-1"]=self.challenges["witness-0"]
        with self.assertRaisesRegex(ValueError,"RECYCLED_OR_DUPLICATE_CHALLENGE"):
            self.check()
    def test_fixed_predecessor_mismatch_rejected(self):
        self.pins["witness-0"]="f"*64
        with self.assertRaisesRegex(ValueError,"EXTERNAL_PREDECESSOR_PIN_CONFLICT"):
            self.check()
    def test_broken_receipt_parent_rejected(self):
        cid="witness-0"
        self.chains[cid][1]=self.base.attest(0,recovery_epoch=2,
                previous_receipt_sha256="f"*64,
                nonce_sha256=self.challenges[cid])
        with self.assertRaisesRegex(ValueError,"BROKEN_RECOVERY_RECEIPT_PARENT"):
            self.check()
    def test_epoch_gap_rejected(self):
        cid="witness-0"
        self.chains[cid][1]=self.base.attest(0,recovery_epoch=3,
                previous_receipt_sha256=self.pins[cid],
                nonce_sha256=self.challenges[cid])
        with self.assertRaisesRegex(ValueError,"RECOVERY_EPOCH_GAP_OR_REPLAY"):
            self.check()
    def test_signature_corruption_rejected(self):
        self.chains["witness-1"][0]["signature_b64"]="forged"
        with self.assertRaises(ValueError):self.check()
    def test_modified_historical_anchor_rejected(self):
        self.chains["witness-1"][0]["receipt"]["anchor_sha256"]="e"*64
        with self.assertRaisesRegex(ValueError,"HISTORICAL_CUSTODY_OR_ANCHOR_REWRITE"):
            self.check()
    def test_compromised_witness_excluded(self):
        self.registry["witnesses"]["witness-3"]["compromised"]=True
        self.assertEqual(self.check()["candidate"]["eligible"],3)
    def test_two_compromised_witnesses_hold(self):
        for i in (2,3):self.registry["witnesses"][f"witness-{i}"]["compromised"]=True
        self.assertIsNone(self.check()["candidate"])
    def test_shared_controller_fails_declared_quorum(self):
        self.registry["witnesses"]["witness-2"]["controller_id"]="operator-1"
        cid="witness-2"
        self.chains[cid][0]=self.base.attest(2,controller_id="operator-1")
        self.pins[cid]=hashlib.sha256(canonical(self.chains[cid][0]["receipt"])).hexdigest()
        self.chains[cid][1]=self.base.attest(2,controller_id="operator-1",
                recovery_epoch=2,previous_receipt_sha256=self.pins[cid],
                nonce_sha256=self.challenges[cid])
        limited={k:v for k,v in self.chains.items() if k!="witness-3"}
        self.assertIsNone(self.check(limited)["candidate"])
    def test_conflicting_signed_recovery_epoch_retained(self):
        cid="witness-3"
        self.chains[cid][1]=self.base.attest(3,recovery_epoch=3,
                previous_receipt_sha256=self.pins[cid],
                nonce_sha256=self.challenges[cid])
        with self.assertRaisesRegex(ValueError,"RECOVERY_EPOCH_GAP_OR_REPLAY"):
            self.check()
    def test_archive_replacement_rejected(self):
        self.base.fixture.base.base.path.write_text("[]")
        with self.assertRaises(ValueError):self.recover()
    def test_missing_historical_chain_rejected(self):
        self.chains["witness-0"]=[self.chains["witness-0"][1]]
        with self.assertRaisesRegex(ValueError,"MISSING_HISTORICAL_RECOVERY_CHAIN"):
            self.check()
    def test_no_externally_verified_authority(self):
        r=self.check()
        self.assertFalse(r["custody_independence_verified"])
        self.assertFalse(r["recovery_authorized"])
if __name__=="__main__":unittest.main()

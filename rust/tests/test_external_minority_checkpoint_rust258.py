#!/usr/bin/env python3
"""RUST-258 external checkpoint rollback, fork, and minority preservation tests."""
import copy
import json
import unittest
from test_persistent_minority_rejoin_rust257 import PersistentMinorityRejoinCases
from historical_fork_rejoin_rust256 import qualify as qualify256
from external_minority_checkpoint_rust258 import checkpoint,qualify,GENESIS
from pinned_endpoint_identity_rust239 import canonical
from external_receipt_acquisition_rust238 import sha

class ExternalMinorityCheckpointCases(unittest.TestCase):
    def setUp(self):
        self.base=PersistentMinorityRejoinCases("test_first_consumption_holds")
        self.base.setUp()
        result=self.base.write()
        self.head=result["head_sha256"]
        self.upstream=qualify256(**self.base.args())
        self.history_pin=sha(canonical(self.upstream["original_epoch_history"]))
        self.branches_pin=sha(canonical(self.upstream["competing_epoch_branches"]))
        self.challenge=self.base.fixture.rejoins[1]["statement"]["rejoin_challenge_sha256"]
        self.signers=self.base.fixture.f.f.signers
        self.roots=self.base.fixture.f.f.issuer_roots
        self.docs=[];self.signed=[];self.pins={}
        for i in range(2):
            witness=f"issuer-{i}"
            doc=checkpoint(witness,1,self.head,self.challenge,self.branches_pin,
                           self.history_pin,GENESIS,format(1200+i,"064x"))
            self.docs.append(doc)
            self.signed.append(self.signers.sign(i,doc))
            self.pins[witness]=sha(canonical(doc))
    def tearDown(self):
        self.base.tearDown()
    def check(self,**updates):
        args=dict(ledger_path=self.base.path,rust256_args=self.base.args(),
                  signed_checkpoints=self.signed,witness_key_roots=self.roots,
                  frozen_checkpoint_pins=self.pins,
                  expected_ledger_head_sha256=self.head,expected_generation=1)
        args.update(updates)
        return qualify(**args)
    def revise(self,i,repin=True,**fields):
        doc=copy.deepcopy(self.docs[i]);doc.update(fields)
        self.signed[i]=self.signers.sign(i,doc)
        if repin:self.pins[f"issuer-{i}"]=sha(canonical(doc))
    def test_two_matching_outside_claims_still_hold(self):
        self.assertEqual(self.check()["status"],
                         "HOLD_RUST258_INDEPENDENT_CHECKPOINT_CUSTODY_UNPROVEN")
    def test_recovery_and_successor_never_authorized(self):
        x=self.check()
        for key in ("independent_custody_verified","external_atomicity_verified",
                    "recovery_authorized","rejoin_authorized","successor_authorized"):
            self.assertFalse(x[key])
    def test_original_minority_forks_remain_readable(self):
        x=self.check()
        self.assertEqual(x["minority_branches_sha256"],self.branches_pin)
        self.assertTrue(any("FROZEN_ORIGINAL" in r["issuers"] for r in x["competing_historical_branches"]))
    def test_coherent_local_rollback_detected_against_fixed_head(self):
        self.base.path.unlink()
        self.assertEqual(self.check()["status"],"HOLD_RUST258_LOCAL_ROLLBACK_CONFLICT")
    def test_local_corruption_not_reinterpreted_as_empty(self):
        self.base.path.write_bytes(b"{corrupt")
        self.assertEqual(self.check()["status"],"HOLD_RUST258_LOCAL_LEDGER_MISSING_OR_CORRUPT")
    def test_signed_conflicting_ledger_heads_preserved(self):
        self.revise(1,ledger_head_sha256="f"*64)
        x=self.check()
        self.assertEqual(x["status"],"HOLD_RUST258_SIGNED_CHECKPOINT_FORK")
        self.assertEqual(len(x["competing_checkpoint_heads"]),2)
    def test_signed_generation_fork_preserved(self):
        self.revise(1,generation=2)
        self.assertEqual(self.check()["status"],"HOLD_RUST258_SIGNED_CHECKPOINT_FORK")
    def test_signed_last_challenge_mismatch(self):
        self.revise(1,last_challenge_sha256="f"*64)
        self.assertEqual(self.check()["status"],"HOLD_RUST258_CHECKPOINT_LEDGER_MISMATCH")
    def test_minority_branch_rewrite_rejected(self):
        self.revise(1,minority_branches_sha256="f"*64)
        self.assertEqual(self.check()["status"],"HOLD_RUST258_MINORITY_HISTORY_REWRITE")
    def test_original_epoch_rewrite_rejected(self):
        self.revise(1,original_epoch_history_sha256="f"*64)
        self.assertEqual(self.check()["status"],"HOLD_RUST258_MINORITY_HISTORY_REWRITE")
    def test_external_parent_conflict(self):
        self.revise(1,previous_external_checkpoint_sha256="f"*64)
        self.assertEqual(self.check()["status"],"HOLD_RUST258_EXTERNAL_CHECKPOINT_ANCESTRY_CONFLICT")
    def test_one_signature_does_not_form_quorum(self):
        self.signed=self.signed[:1]
        self.assertEqual(self.check()["status"],"HOLD_RUST258_INSUFFICIENT_EXTERNAL_WITNESSES")
    def test_missing_frozen_pin_detected(self):
        self.pins.pop("issuer-1")
        self.assertEqual(self.check()["status"],"HOLD_RUST258_MISSING_FROZEN_OUTSIDE_PINS")
    def test_original_outside_pin_detects_repackaged_signature(self):
        self.revise(1,repin=False,checkpoint_challenge_sha256="f"*64)
        self.assertEqual(self.check()["status"],"HOLD_RUST258_COORDINATED_REPIN_DETECTED")
    def test_replacing_outside_pin_cannot_prove_independence(self):
        self.revise(1,checkpoint_challenge_sha256="f"*64)
        self.assertEqual(self.check()["status"],
                         "HOLD_RUST258_INDEPENDENT_CHECKPOINT_CUSTODY_UNPROVEN")
    def test_forged_signature_rejected(self):
        self.signed[1]["signature_b64"]="forged"
        with self.assertRaises(ValueError):self.check()
    def test_replayed_checkpoint_challenge_rejected(self):
        with self.assertRaisesRegex(ValueError,"RUST258_CHECKPOINT_CHALLENGE_REPLAY"):
            self.check(consumed_checkpoint_challenges=[self.docs[0]["checkpoint_challenge_sha256"]])
    def test_duplicate_witness_rejected(self):
        self.signed[1]=copy.deepcopy(self.signed[0])
        with self.assertRaisesRegex(ValueError,"RUST258_DUPLICATE_OR_UNKNOWN_WITNESS"):self.check()
if __name__=="__main__":unittest.main()

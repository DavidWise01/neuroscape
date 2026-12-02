#!/usr/bin/env python3
"""RUST-282 external restoration highwater, identity, rollback and fork tests."""
import copy
import unittest
from test_persistent_highwater_consumption_restoration_rust281 import RestorationSourceConsumptionCases
from external_highwater_restoration_consumption_rust282 import checkpoint,qualify,GENESIS
from pinned_endpoint_identity_rust239 import canonical
from external_receipt_acquisition_rust238 import sha

class ExternalHighwaterRestorationConsumptionCases(unittest.TestCase):
    def setUp(self):
        self.base=RestorationSourceConsumptionCases("test_one_use_source_preserves_original_witness")
        self.base.setUp()
        self.consumed=self.base.consume()
        self.signers=self.base.fixture.fixture.f.signers
        self.roots=self.base.fixture.fixture.f.roots
        item=self.base.fixture
        self.docs=[];self.signed=[];self.pins={}
        for i in range(2):
            wid=f"issuer-{i}"
            d=checkpoint(wid,1,self.consumed["head_sha256"],
                item.historical,item.source,item.original_pin,
                item.source_pins[item.source],
                item.claim["acquisition_challenge_sha256"],GENESIS,
                format(2820+i,"064x"))
            self.docs.append(d)
            self.signed.append(self.signers.sign(i,d))
            self.pins[wid]=sha(canonical(d))
    def tearDown(self):self.base.tearDown()
    def check(self,**updates):
        args=dict(ledger_path=self.base.path,
                  signed_checkpoints=self.signed,witness_signing_roots=self.roots,
                  frozen_checkpoint_pins=self.pins,
                  expected_ledger_head_sha256=self.consumed["head_sha256"],
                  expected_generation=1)
        args.update(updates)
        return qualify(**args)
    def change(self,index,repin=True,**fields):
        d=copy.deepcopy(self.docs[index]);d.update(fields)
        self.signed[index]=self.signers.sign(index,d)
        if repin:self.pins[f"issuer-{index}"]=sha(canonical(d))
    def test_two_pinned_signatures_still_hold(self):
        self.assertEqual(self.check()["status"],
            "HOLD_RUST282_INDEPENDENT_EXTERNAL_CUSTODY_UNPROVEN")
    def test_never_finality_or_recovery(self):
        x=self.check()
        for k in ("independent_custody_verified","external_atomicity_verified",
                  "finality_authorized","recovery_authorized","successor_authorized"):
            self.assertFalse(x[k])
    def test_historical_identity_preserved(self):
        x=self.check()
        self.assertTrue(all(r["historical_witness_id"]=="issuer-1"
                            for r in x["signed_external_checkpoints"]))
    def test_withdrawal_preserves_signed_history(self):
        x=self.check(withdrawn_witnesses=["issuer-1"])
        self.assertEqual(x["status"],"HOLD_RUST282_WITHDRAWN_WITNESS_HISTORY_RETAINED")
        self.assertEqual(len(x["signed_external_checkpoints"]),2)
    def test_local_rollback_detected(self):
        self.base.path.unlink()
        self.assertEqual(self.check()["status"],"HOLD_RUST282_LOCAL_HIGHWATER_ROLLBACK")
    def test_corrupted_local_history_detected(self):
        self.base.path.write_bytes(b"invalid")
        self.assertEqual(self.check()["status"],"HOLD_RUST282_CORRUPT_LOCAL_LEDGER")
    def test_signed_external_fork_retained(self):
        self.change(1,ledger_head_sha256="f"*64)
        x=self.check()
        self.assertEqual(x["status"],"HOLD_RUST282_COMPETING_SIGNED_EXTERNAL_HEADS")
        self.assertEqual(len(x["competing_external_heads"]),2)
    def test_competing_epoch_generation_retained(self):
        self.change(1,generation=2)
        self.assertEqual(self.check()["status"],"HOLD_RUST282_COMPETING_SIGNED_EXTERNAL_HEADS")
    def test_historical_witness_substitution_detected(self):
        self.change(1,historical_witness_id="other")
        self.assertEqual(self.check()["status"],"HOLD_RUST282_HISTORICAL_IDENTITY_OR_SOURCE_CONFLICT")
    def test_restoration_source_substitution_detected(self):
        self.change(1,restoration_source_id="other")
        self.assertEqual(self.check()["status"],"HOLD_RUST282_HISTORICAL_IDENTITY_OR_SOURCE_CONFLICT")
    def test_original_envelope_substitution_detected(self):
        self.change(1,original_envelope_sha256="f"*64)
        self.assertEqual(self.check()["status"],"HOLD_RUST282_HISTORICAL_IDENTITY_OR_SOURCE_CONFLICT")
    def test_source_attestation_substitution_detected(self):
        self.change(1,source_claim_sha256="f"*64)
        self.assertEqual(self.check()["status"],"HOLD_RUST282_HISTORICAL_IDENTITY_OR_SOURCE_CONFLICT")
    def test_consumed_source_challenge_substitution_detected(self):
        self.change(1,consumed_challenge_sha256="f"*64)
        self.assertEqual(self.check()["status"],"HOLD_RUST282_HISTORICAL_IDENTITY_OR_SOURCE_CONFLICT")
    def test_external_predecessor_rewrite_detected(self):
        self.change(1,previous_external_sha256="f"*64)
        self.assertEqual(self.check()["status"],"HOLD_RUST282_EXTERNAL_ANCESTRY_CONFLICT")
    def test_insufficient_witnesses_fail_closed(self):
        self.signed=self.signed[:1]
        self.assertEqual(self.check()["status"],"HOLD_RUST282_INSUFFICIENT_WITNESSES")
    def test_missing_original_frozen_pin_detected(self):
        self.pins.pop("issuer-1")
        self.assertEqual(self.check()["status"],"HOLD_RUST282_MISSING_FROZEN_OUTSIDE_PINS")
    def test_fixed_pin_detects_repackaging(self):
        self.change(1,repin=False,checkpoint_challenge_sha256="f"*64)
        self.assertEqual(self.check()["status"],"HOLD_RUST282_COORDINATED_REPIN_DETECTED")
    def test_replacing_all_local_pins_never_proves_independence(self):
        self.change(1,checkpoint_challenge_sha256="f"*64)
        self.assertEqual(self.check()["status"],
                         "HOLD_RUST282_INDEPENDENT_EXTERNAL_CUSTODY_UNPROVEN")
    def test_forged_signature_rejected(self):
        self.signed[1]["signature_b64"]="forged"
        with self.assertRaises(ValueError):self.check()
    def test_duplicate_witness_rejected(self):
        self.signed[1]=copy.deepcopy(self.signed[0])
        with self.assertRaisesRegex(ValueError,"RUST282_DUPLICATE_OR_UNKNOWN_WITNESS"):
            self.check()
    def test_checkpoint_challenge_replay_rejected(self):
        ch=self.docs[0]["checkpoint_challenge_sha256"]
        with self.assertRaisesRegex(ValueError,"RUST282_CHECKPOINT_CHALLENGE_REPLAY"):
            self.check(consumed_checkpoint_challenges=[ch])
    def test_shared_signing_root_rejected(self):
        roots=dict(self.roots);roots["issuer-1"]=roots["issuer-0"]
        with self.assertRaisesRegex(ValueError,"RUST282_SHARED_SIGNING_ROOT"):
            self.check(witness_signing_roots=roots)
if __name__=="__main__":unittest.main()

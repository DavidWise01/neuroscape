#!/usr/bin/env python3
"""RUST-250 exact frozen-pin restoration and crash evidence tests."""
import copy
import unittest
from test_external_ack_survival_rust249 import AckSurvivalCases
from external_receipt_restoration_rust250 import (
    restore,verify_package,reconcile_restoration)
from external_receipt_acquisition_rust238 import sha
from pinned_endpoint_identity_rust239 import canonical

class ReceiptRestorationCases(unittest.TestCase):
    def setUp(self):
        self.base=AckSurvivalCases("test_three_exact_archived_bytes_hold")
        self.base.setUp()
        b=self.base
        self.wid="outside-2"
        self.pin=b.pins[self.wid]
        self.raw=canonical(b.signed[2])
        self.minority=b.base.minority
        self.head=b.base.head
        self.path=b.folder/(self.pin+".json")
        self.path.unlink()
    def tearDown(self):self.base.tearDown()
    def restore(self,raw=None,pins=None,roots=None,**kwargs):
        b=self.base
        return restore(b.folder,self.wid,self.raw if raw is None else raw,
                       b.pins if pins is None else pins,
                       b.roots if roots is None else roots,
                       self.minority,self.head,**kwargs)
    def test_missing_receipt_restored_exactly(self):
        result=self.restore()
        self.assertTrue(result["restored"])
        self.assertEqual(self.path.read_bytes(),self.raw)
        self.assertFalse(result["recovery_authorized"])
    def test_readback_reconciles_after_restore(self):
        self.restore()
        result=reconcile_restoration(self.base.folder,self.base.pins,self.base.roots)
        self.assertEqual(result["status"],
                         "HOLD_RUST250_LOCAL_RECEIPTS_READABLE_EXTERNAL_CUSTODY_UNPROVEN")
        self.assertEqual(len(result["verified_signed_acks"]),3)
    def test_wrong_receipt_digest_rejected(self):
        with self.assertRaisesRegex(ValueError,"RUST250_FROZEN_PIN_CONFLICT"):
            self.restore(raw=self.raw+b"x")
        self.assertFalse(self.path.exists())
    def test_existing_same_bytes_not_overwritten(self):
        self.restore()
        x=self.restore()
        self.assertEqual(x["status"],"HOLD_RUST250_ALREADY_PRESENT_EXACT_MATCH")
        self.assertFalse(x["restored"])
    def test_existing_conflicting_bytes_quarantined(self):
        self.path.write_bytes(b"tampered")
        with self.assertRaisesRegex(ValueError,"RUST250_EXISTING_EVIDENCE_CONFLICT"):
            self.restore()
        self.assertEqual(self.path.read_bytes(),b"tampered")
    def test_pre_replace_failure_keeps_archive_missing(self):
        with self.assertRaisesRegex(RuntimeError,"RUST250_PRE_REPLACE_CRASH"):
            self.restore(fail_at="before_replace")
        self.assertFalse(self.path.exists())
    def test_after_replace_failure_readback_resolves_local_state(self):
        with self.assertRaisesRegex(RuntimeError,"RUST250_POST_REPLACE_CRASH"):
            self.restore(fail_at="after_replace")
        self.assertEqual(self.path.read_bytes(),self.raw)
        self.assertEqual(self.restore()["status"],
                         "HOLD_RUST250_ALREADY_PRESENT_EXACT_MATCH")
    def test_wrong_frozen_historical_pin_rejected(self):
        pins=dict(self.base.pins);pins[self.wid]="f"*64
        with self.assertRaisesRegex(ValueError,"RUST250_FROZEN_PIN_CONFLICT"):
            self.restore(pins=pins)
    def test_invalid_signature_rejected_even_if_repin(self):
        bad=copy.deepcopy(self.base.signed[2])
        bad["signature_b64"]="forged"
        raw=canonical(bad);pins=dict(self.base.pins)
        pins[self.wid]=sha(raw)
        with self.assertRaises(ValueError):
            self.restore(raw=raw,pins=pins)
    def test_minor_checkpoint_replacement_detected(self):
        bad=copy.deepcopy(self.base.signed[2])
        bad["statement"]["minority_checkpoint_sha256"]="f"*64
        bad=self.base.base.sign(2,bad["statement"])
        raw=canonical(bad);pins=dict(self.base.pins)
        pins[self.wid]=sha(raw)
        with self.assertRaisesRegex(ValueError,"RUST250_HISTORICAL_MINORITY_OR_HEAD_CONFLICT"):
            self.restore(raw=raw,pins=pins)
    def test_consumption_head_replacement_detected(self):
        bad=copy.deepcopy(self.base.signed[2])
        bad["statement"]["consumption_head_sha256"]="f"*64
        bad=self.base.base.sign(2,bad["statement"])
        raw=canonical(bad);pins=dict(self.base.pins);pins[self.wid]=sha(raw)
        with self.assertRaisesRegex(ValueError,"RUST250_HISTORICAL_MINORITY_OR_HEAD_CONFLICT"):
            self.restore(raw=raw,pins=pins)
    def test_custodian_identity_substitution_rejected(self):
        bad=copy.deepcopy(self.base.signed[2])
        bad["statement"]["custodian_id"]="outside-1"
        raw=canonical(bad);pins=dict(self.base.pins);pins[self.wid]=sha(raw)
        with self.assertRaisesRegex(ValueError,"RUST250_CUSTODIAN_SUBSTITUTION"):
            self.restore(raw=raw,pins=pins)
    def test_noncanonical_bytes_rejected(self):
        import json
        raw=json.dumps(self.base.signed[2],indent=2).encode()
        pins=dict(self.base.pins);pins[self.wid]=sha(raw)
        with self.assertRaisesRegex(ValueError,"RUST250_NONCANONICAL_ENVELOPE"):
            self.restore(raw=raw,pins=pins)
    def test_wrong_signing_root_rejected(self):
        roots=dict(self.base.roots);roots[self.wid]=roots["outside-1"]
        with self.assertRaises(ValueError):self.restore(roots=roots)
    def test_missing_archive_holds_before_restore(self):
        result=reconcile_restoration(self.base.folder,self.base.pins,self.base.roots)
        self.assertEqual(result["status"],"HOLD_RUST249_MISSING_ARCHIVED_ACK")
    def test_withdrawn_witness_restored_receipt_still_hold(self):
        self.restore()
        r=reconcile_restoration(self.base.folder,self.base.pins,self.base.roots,["outside-2"])
        self.assertEqual(r["status"],"HOLD_RUST250_LOCAL_RECEIPTS_READABLE_EXTERNAL_CUSTODY_UNPROVEN")
        self.assertFalse(r["restoration_finality_authorized"])
    def test_no_temp_files_remain_after_crash(self):
        with self.assertRaises(RuntimeError):self.restore(fail_at="before_replace")
        self.assertFalse(list(self.base.folder.glob(".rust250-*.tmp")))
if __name__=="__main__":unittest.main()
